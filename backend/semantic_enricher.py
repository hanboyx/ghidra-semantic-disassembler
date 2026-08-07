#!/usr/bin/env python3
"""FridaScope semantic enrichment layer for Ghidra headless JSON.

Consumes raw Ghidra export and produces analyst-facing output:
- resolved API/import evidence per function
- behavior findings
- function summaries ranked by suspicion
- analyst guidance: why this matters, where to break, which Frida watcher to run,
  which buffer to dump, and which IOC to expect
- call chain / behavior chain guidance for triage workflows
- breakpoint candidates for Frida/x64dbg/IDA follow-up
- instruction coloring tags
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from api_knowledge_base import (
    get_api_knowledge, action_for_api as kb_action_for_api, chain_role_for_api,
    parameter_tracking_for_api, return_tracking_for_api, expected_iocs_for_api,
    dump_targets_for_api, watchers_for_api,
)

SEVERITY_ORDER = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
BAD_SYMBOL_RE = re.compile(r"^(DAT|LAB|UNK|PTR|OFF|BYTE|WORD|DWORD|QWORD)_[0-9a-fA-F]+$")

# APIs/runtime symbols that terminate the current process/thread or unwind out of it.
# Used to flag "exit paths" in the interprocedural call graph -- edges/nodes on the
# way to one of these are the natural place to look for "when does this stop running
# and why" (kill-switch checks, anti-analysis bailouts, end-of-payload cleanup, etc).
EXIT_APIS = {
    "ExitProcess", "TerminateProcess", "ExitThread", "TerminateThread",
    "RtlExitUserProcess", "RtlExitUserThread", "NtTerminateProcess", "NtTerminateThread",
    "FatalExit", "FatalAppExitA", "FatalAppExitW", "abort", "exit", "_exit", "quick_exit",
    "_Exit", "_cexit", "_c_exit", "_amsg_exit", "UnhandledExceptionFilter",
}

API_ALIASES = {
    "loadlibrarya": "LoadLibraryA", "loadlibraryw": "LoadLibraryW", "loadlibraryexa": "LoadLibraryExA", "loadlibraryexw": "LoadLibraryExW",
    "ldrloaddll": "LdrLoadDll", "getprocaddress": "GetProcAddress", "ldrgetprocedureaddress": "LdrGetProcedureAddress",
    "virtualalloc": "VirtualAlloc", "virtualallocex": "VirtualAllocEx", "virtualprotect": "VirtualProtect", "virtualprotectex": "VirtualProtectEx",
    "ntallocatevirtualmemory": "NtAllocateVirtualMemory", "ntprotectvirtualmemory": "NtProtectVirtualMemory", "ntmapviewofsection": "NtMapViewOfSection", "ntunmapviewofsection": "NtUnmapViewOfSection", "zwunmapviewofsection": "ZwUnmapViewOfSection",
    "openprocess": "OpenProcess", "ntopenprocess": "NtOpenProcess", "writeprocessmemory": "WriteProcessMemory", "ntwritevirtualmemory": "NtWriteVirtualMemory",
    "createremotethread": "CreateRemoteThread", "createremotethreadex": "CreateRemoteThreadEx", "ntcreatethreadex": "NtCreateThreadEx", "rtlcreateuserthread": "RtlCreateUserThread",
    "queueuserapc": "QueueUserAPC", "ntqueueapcthread": "NtQueueApcThread", "setthreadcontext": "SetThreadContext", "resumethread": "ResumeThread",
    "createprocessa": "CreateProcessA", "createprocessw": "CreateProcessW", "ntcreateuserprocess": "NtCreateUserProcess",
    "regcreatekeyexa": "RegCreateKeyExA", "regcreatekeyexw": "RegCreateKeyExW", "regsetvalueexa": "RegSetValueExA", "regsetvalueexw": "RegSetValueExW", "ntcreatekey": "NtCreateKey", "ntsetvaluekey": "NtSetValueKey",
    "internetopena": "InternetOpenA", "internetopenw": "InternetOpenW", "internetconnecta": "InternetConnectA", "internetconnectw": "InternetConnectW",
    "httpopenrequesta": "HttpOpenRequestA", "httpopenrequestw": "HttpOpenRequestW", "httpsendrequesta": "HttpSendRequestA", "httpsendrequestw": "HttpSendRequestW",
    "winhttpopen": "WinHttpOpen", "winhttpconnect": "WinHttpConnect", "winhttpopenrequest": "WinHttpOpenRequest", "winhttpsendrequest": "WinHttpSendRequest",
    "connect": "connect", "send": "send", "recv": "recv", "wsasend": "WSASend", "wsarecv": "WSARecv", "getaddrinfo": "getaddrinfo", "dnsquery_a": "DnsQuery_A", "dnsquery_w": "DnsQuery_W",
    "bcryptdecrypt": "BCryptDecrypt", "bcryptencrypt": "BCryptEncrypt", "cryptdecrypt": "CryptDecrypt", "cryptencrypt": "CryptEncrypt",
    "cryptacquirecontexta": "CryptAcquireContextA", "cryptacquirecontextw": "CryptAcquireContextW", "cryptcreatehash": "CryptCreateHash", "crypthashdata": "CryptHashData", "cryptderivekey": "CryptDeriveKey", "cryptdestroyhash": "CryptDestroyHash", "cryptdestroykey": "CryptDestroyKey",
    "isdebuggerpresent": "IsDebuggerPresent", "checkremotedebuggerpresent": "CheckRemoteDebuggerPresent", "ntqueryinformationprocess": "NtQueryInformationProcess",
    "getcurrentprocess": "GetCurrentProcess", "rtlvirtualunwind": "RtlVirtualUnwind", "rtlcapturecontext": "RtlCaptureContext", "rtllookupfunctionentry": "RtlLookupFunctionEntry",
    "getasynckeystate": "GetAsyncKeyState", "getkeystate": "GetKeyState", "openclipboard": "OpenClipboard", "getclipboarddata": "GetClipboardData",
    "bitblt": "BitBlt", "getdc": "GetDC", "getwindowdc": "GetWindowDC", "createdca": "CreateDCA", "createdcw": "CreateDCW", "createcompatibledc": "CreateCompatibleDC", "createcompatiblebitmap": "CreateCompatibleBitmap", "getdibits": "GetDIBits", "printwindow": "PrintWindow",
    "createfilea": "CreateFileA", "createfilew": "CreateFileW", "readfile": "ReadFile", "writefile": "WriteFile", "deletefilea": "DeleteFileA", "deletefilew": "DeleteFileW",
    "closehandle": "CloseHandle", "exitprocess": "ExitProcess", "terminateprocess": "TerminateProcess",
}
API_SCAN_RE = re.compile(r"\b(" + "|".join(re.escape(k) for k in sorted(API_ALIASES.keys(), key=len, reverse=True)) + r")\b", re.I)

SYSTEM_LIBRARY_NAMES = {
    "kernel32", "kernelbase", "ntdll", "advapi32", "user32", "gdi32", "ws2_32",
    "wininet", "winhttp", "crypt32", "bcrypt", "ole32", "oleaut32", "shell32",
    "msvcrt", "ucrtbase", "vcruntime", "api-ms-win-core", "sechost", "rpcrt4",
}
RUNTIME_NAME_PATTERNS = re.compile(
    r"(?i)^(?:__security_|__scrt|__cxx|_initterm|_crt|_guard_|_except_handler|"
    r"_seh_|__GSHandler|__chkstk|memcpy|memset|memmove|strcpy|strlen|strcmp|operator new|operator delete)"
)

def classify_code_object(obj: Dict[str, Any]) -> str:
    name = str(obj.get("name") or obj.get("function") or "")
    section = str(obj.get("section") or obj.get("section_info", {}).get("name") or "").lower()
    section_class = str(obj.get("section_class") or "").lower()
    imports = obj.get("imports") or []
    is_external = bool(obj.get("is_external"))
    is_thunk = bool(obj.get("is_thunk"))

    lname = name.lower()
    if is_external or "external" in section:
        return "system_api"
    if is_thunk or section_class == "import" or section in {".idata", "idata"}:
        return "import_thunk"
    if RUNTIME_NAME_PATTERNS.search(name):
        return "compiler_runtime"
    if any(lib in lname for lib in SYSTEM_LIBRARY_NAMES):
        return "system_api"
    if imports and len(imports) <= 2 and (lname.startswith("thunk_") or lname.startswith("jmp_")):
        return "import_thunk"
    if section_class == "code" or section in {".text", "text", "code"}:
        return "user_code"
    return "unknown"

def classify_instruction_code(ins: Dict[str, Any], fn_map: Dict[str, Dict[str, Any]]) -> str:
    fname = ins.get("function")
    if fname and fname in fn_map:
        return fn_map[fname].get("code_class") or classify_code_object(fn_map[fname])
    if ins.get("resolved_api") or ins.get("resolved_target"):
        rt = str(ins.get("resolved_api") or ins.get("resolved_target") or "").lower()
        if "!" in rt or any(lib in rt for lib in SYSTEM_LIBRARY_NAMES):
            return "system_api"
    section_class = str(ins.get("section_class") or "").lower()
    if section_class == "code":
        return "user_code"
    if section_class == "import":
        return "import_thunk"
    return "unknown"

def enrich_code_classes(raw: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    enriched_functions: List[Dict[str, Any]] = []
    fn_map: Dict[str, Dict[str, Any]] = {}
    for fn in raw.get("functions", []):
        item = dict(fn)
        item["code_class"] = classify_code_object(item)
        item["is_user_code"] = item["code_class"] == "user_code"
        if item.get("name"):
            fn_map[item["name"]] = item
        enriched_functions.append(item)
    return enriched_functions, fn_map

RULES = [
    {"id": "dynamic_api_resolution", "behavior": "Dynamic API Resolution", "severity": "medium", "confidence": 84,
     "groups": [["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "LdrLoadDll"], ["GetProcAddress", "LdrGetProcedureAddress"]],
     "summary": "Resolves APIs dynamically using LoadLibrary/LdrLoadDll and GetProcAddress/LdrGetProcedureAddress."},
    {"id": "process_injection", "behavior": "Process Injection Candidate", "severity": "high", "confidence": 92,
     "groups": [["OpenProcess", "NtOpenProcess"], ["VirtualAllocEx", "NtAllocateVirtualMemory"], ["WriteProcessMemory", "NtWriteVirtualMemory"], ["CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC", "NtQueueApcThread"]],
     "summary": "Combines remote process access, remote allocation/write, and remote execution primitives."},
    {"id": "remote_write_staging", "behavior": "Remote Memory Write Staging", "severity": "medium", "confidence": 78,
     "groups": [["OpenProcess", "NtOpenProcess"], ["WriteProcessMemory", "NtWriteVirtualMemory"]],
     "summary": "Writes data into another process; inspect target PID, buffer and following execution primitive dynamically."},
    {"id": "process_hollowing", "behavior": "Process Hollowing / RunPE Candidate", "severity": "high", "confidence": 88,
     "groups": [["CreateProcessA", "CreateProcessW", "NtCreateUserProcess"], ["NtUnmapViewOfSection", "ZwUnmapViewOfSection"], ["WriteProcessMemory", "NtWriteVirtualMemory"], ["SetThreadContext"], ["ResumeThread"]],
     "summary": "Creates/manipulates a suspended process and rewrites execution context, consistent with hollowing."},
    {"id": "unpacking_shellcode", "behavior": "Shellcode / Unpacking Candidate", "severity": "medium", "confidence": 80,
     "groups": [["VirtualAlloc", "NtAllocateVirtualMemory"], ["VirtualProtect", "NtProtectVirtualMemory"]], "hints": ["indirect_call", "call_reg", "jmp_reg"],
     "summary": "Allocates/protects memory and performs indirect control transfer; candidate unpacking or shellcode staging."},
    {"id": "memory_exec_transition", "behavior": "Executable Memory Preparation", "severity": "medium", "confidence": 72,
     "groups": [["VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory"]],
     "summary": "Changes memory protection; check for RW→RX/RWX transitions during dynamic analysis."},
    {"id": "registry_persistence", "behavior": "Registry Persistence Candidate", "severity": "medium", "confidence": 86,
     "groups": [["RegSetValueExA", "RegSetValueExW", "NtSetValueKey"]], "string_regex": r"(?i)(currentversion\\run|currentversion\\runonce|\\runonce$|\\run$)",
     "summary": "Writes to registry autorun locations commonly abused for persistence."},
    {"id": "http_c2", "behavior": "HTTP C2 Communication Candidate", "severity": "medium", "confidence": 82,
     "groups": [["InternetOpenA", "InternetOpenW", "WinHttpOpen"], ["InternetConnectA", "InternetConnectW", "WinHttpConnect"], ["HttpSendRequestA", "HttpSendRequestW", "WinHttpSendRequest"]],
     "summary": "Uses WinINet/WinHTTP request sequence consistent with HTTP C2 or downloader behavior."},
    {"id": "socket_network", "behavior": "Raw Socket Communication Candidate", "severity": "medium", "confidence": 74,
     "groups": [["connect", "getaddrinfo", "DnsQuery_A", "DnsQuery_W"], ["send", "WSASend", "recv", "WSARecv"]],
     "summary": "Uses DNS/socket connect and send/receive APIs; inspect remote IP/port and payload dynamically."},
    {"id": "crypto_config", "behavior": "Crypto / Config Decode Candidate", "severity": "low", "confidence": 72,
     "groups": [["BCryptDecrypt", "CryptDecrypt", "BCryptEncrypt", "CryptEncrypt"]],
     "summary": "Uses Windows crypto APIs; decrypted buffers should be captured with Frida watchers."},
    {"id": "anti_debug", "behavior": "Anti-Debug / Anti-Analysis Check", "severity": "low", "confidence": 72,
     "groups": [["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"]],
     "summary": "Uses API commonly associated with debugger or process introspection checks."},
    {"id": "exception_anti_analysis", "behavior": "Exception / Unwind Anti-Analysis Candidate", "severity": "low", "confidence": 58,
     "groups": [["RtlCaptureContext", "RtlVirtualUnwind", "RtlLookupFunctionEntry"]],
     "summary": "Uses context/unwind APIs. Often benign in runtime libraries, but can also appear in anti-analysis or exception-driven control flow."},
    {"id": "keylogging_stealer", "behavior": "Keylogger / Clipboard Stealer Candidate", "severity": "medium", "confidence": 78,
     "groups": [["GetAsyncKeyState", "GetKeyState", "OpenClipboard", "GetClipboardData"]],
     "summary": "Uses keyboard state or clipboard APIs commonly seen in stealers/keyloggers."},
    {"id": "screenshot_capture", "behavior": "Screenshot / RAT Capture Candidate", "severity": "medium", "confidence": 76,
     "groups": [["BitBlt", "GetDC", "GetWindowDC", "CreateDCA", "CreateDCW", "CreateCompatibleDC", "CreateCompatibleBitmap", "GetDIBits", "PrintWindow"]],
     "summary": "Uses screen/device-context capture APIs commonly associated with RAT screenshot capability."},
]

GUIDANCE = {
    "dynamic_api_resolution": {
        "look_at": "API resolver function and callers that consume resolved function pointers.",
        "why": "Malware often hides imports and resolves APIs at runtime. This can indicate unpacking, staged behavior, or import-obfuscation.",
        "watchers": ["dynamic_resolver_watch.js", "loader_unpacker_watch.js"],
        "dump": ["Resolved DLL names", "resolved API names", "function pointer return values"],
        "expect_iocs": ["DLL names", "API names", "API hash constants", "late-loaded modules"],
        "next": ["Break on GetProcAddress/LdrGetProcedureAddress.", "Log lpProcName/hash source and returned pointer.", "Follow callers that immediately call the resolved pointer."],
    },
    "process_injection": {
        "look_at": "Remote process access → remote allocation/write → remote thread/APC execution chain.",
        "why": "This API sequence is a strong candidate for classic process injection.",
        "watchers": ["process_injection_watch.js", "memory_watch.js"],
        "dump": ["WriteProcessMemory/NtWriteVirtualMemory buffer", "remote allocation base", "thread start address", "MZ/PE or shellcode bytes"],
        "expect_iocs": ["Injected PE header", "shellcode bytes", "target PID/process name", "thread start address"],
        "next": ["Break on WriteProcessMemory/NtWriteVirtualMemory and dump lpBuffer.", "Break on CreateRemoteThread/NtCreateThreadEx and compare startAddress with remote allocation.", "Check if buffer starts with MZ or high-entropy shellcode."],
    },
    "remote_write_staging": {
        "look_at": "Remote process handle and remote write calls.",
        "why": "Remote write may be an injection stage even when the execution primitive is hidden or resolved dynamically.",
        "watchers": ["process_injection_watch.js", "memory_watch.js"],
        "dump": ["WriteProcessMemory/NtWriteVirtualMemory buffer", "target process handle/PID"],
        "expect_iocs": ["Injected buffer", "target process", "remote base address"],
        "next": ["Dump remote-write buffer.", "Search following call chain for CreateRemoteThread, QueueUserAPC, SetThreadContext or indirect call."],
    },
    "process_hollowing": {
        "look_at": "Suspended process creation, unmap, remote write, context modification and resume.",
        "why": "This sequence is consistent with process hollowing / RunPE behavior.",
        "watchers": ["process_hollowing_watch.js", "process_injection_watch.js"],
        "dump": ["replacement PE image", "SetThreadContext context", "new entry point"],
        "expect_iocs": ["unpacked payload PE", "created suspended process", "image base replacement"],
        "next": ["Break on CreateProcess with CREATE_SUSPENDED.", "Dump buffers passed to WriteProcessMemory.", "Inspect ResumeThread target context."],
    },
    "unpacking_shellcode": {
        "look_at": "Memory allocation/protection followed by indirect call/jump.",
        "why": "Allocating memory, making it executable and transferring control is common in unpacking/shellcode loaders.",
        "watchers": ["memory_watch.js", "loader_unpacker_watch.js"],
        "dump": ["VirtualAlloc/NtAllocateVirtualMemory region", "buffer before/after VirtualProtect", "RX/RWX memory region"],
        "expect_iocs": ["unpacked PE", "shellcode", "decoded config strings"],
        "next": ["Break on VirtualAlloc/VirtualProtect.", "Dump region when protection becomes executable.", "Set breakpoint at indirect call/jump target."],
    },
    "memory_exec_transition": {
        "look_at": "Memory protection transitions around VirtualProtect/NtProtectVirtualMemory.",
        "why": "Executable transitions may reveal unpacked code or runtime-generated shellcode.",
        "watchers": ["memory_watch.js"],
        "dump": ["memory region whose protection becomes RX/RWX"],
        "expect_iocs": ["unpacked code region", "shellcode bytes"],
        "next": ["Track oldProtect/newProtect.", "Dump region after protection change.", "Disassemble dumped region separately."],
    },
    "registry_persistence": {
        "look_at": "Registry set-value calls and strings around Run/RunOnce locations.",
        "why": "Run/RunOnce values are common persistence locations.",
        "watchers": ["registry_persistence_watch.js"],
        "dump": ["registry key path", "value name", "value data"],
        "expect_iocs": ["autorun key", "payload path", "persistence value name"],
        "next": ["Break on RegSetValueEx/NtSetValueKey.", "Capture full key/value/data.", "Map written path to dropped file if available."],
    },
    "http_c2": {
        "look_at": "WinINet/WinHTTP open/connect/request/send sequence.",
        "why": "This sequence often maps to downloader or HTTP C2 behavior.",
        "watchers": ["network_http_watch.js", "wininet_winhttp_watch.js"],
        "dump": ["hostname", "URI path", "headers", "POST body", "response buffer"],
        "expect_iocs": ["domain", "URL", "URI path", "User-Agent", "HTTP method"],
        "next": ["Break on InternetConnect/WinHttpConnect for host/port.", "Break on HttpSendRequest/WinHttpSendRequest for URI/body.", "Correlate response buffer with crypto/decode functions."],
    },
    "socket_network": {
        "look_at": "DNS/getaddrinfo/connect and send/recv sequence.",
        "why": "Raw socket APIs can indicate custom C2 protocol or beaconing.",
        "watchers": ["network_socket_watch.js"],
        "dump": ["destination IP/port", "send payload", "recv response"],
        "expect_iocs": ["IP", "port", "binary protocol payload", "beacon interval"],
        "next": ["Break on connect/WSAConnect.", "Dump send/recv buffers.", "Check if payload is encrypted and correlate with crypto API calls."],
    },
    "crypto_config": {
        "look_at": "Crypto API call sites and callers that use decrypted output.",
        "why": "Malware commonly decrypts embedded configuration, C2 endpoints or payloads at runtime.",
        "watchers": ["crypto_runtime_decode_watch.js"],
        "dump": ["CryptDecrypt/BCryptDecrypt output buffer", "result length", "plaintext preview", "key material if available"],
        "expect_iocs": ["domain", "URL", "IP", "campaign id", "mutex", "bot id", "embedded PE/payload"],
        "next": ["Break/hook CryptDecrypt or BCryptDecrypt.", "Dump output buffer after the API returns successfully.", "Run IOC extraction over plaintext and dumped buffers."],
    },
    "anti_debug": {
        "look_at": "Debugger-check API and conditional branches after return value is tested.",
        "why": "Anti-debug checks may hide later behavior or terminate execution under analysis.",
        "watchers": ["anti_debug_watch.js"],
        "dump": ["return value", "branch destination", "exit path"],
        "expect_iocs": ["analysis-evasion branch", "early termination behavior"],
        "next": ["Break on IsDebuggerPresent/CheckRemoteDebuggerPresent/NtQueryInformationProcess.", "Force benign return value and compare behavior.", "Inspect conditional jump immediately after the check."],
    },
    "exception_anti_analysis": {
        "look_at": "Exception/unwind helper function and surrounding control flow.",
        "why": "Can be compiler/runtime noise, but unusual use may indicate exception-driven anti-analysis.",
        "watchers": ["anti_debug_watch.js"],
        "dump": ["context record", "exception path", "return address chain"],
        "expect_iocs": ["exception-based control flow", "anti-analysis bypass point"],
        "next": ["Treat as low priority unless paired with debugger checks or abnormal control flow.", "Inspect callers rather than this helper alone."],
    },
    "keylogging_stealer": {
        "look_at": "Keyboard/clipboard collection loops and exfiltration path.",
        "why": "Keyboard state and clipboard APIs are common in stealers and keyloggers.",
        "watchers": ["stealer_keylogger_watch.js"],
        "dump": ["clipboard data", "captured keystroke buffer", "destination network write"],
        "expect_iocs": ["clipboard content access", "keylog buffer", "exfil endpoint"],
        "next": ["Break on GetAsyncKeyState/GetClipboardData.", "Follow buffer to file/network write."],
    },
    "screenshot_capture": {
        "look_at": "Screen/device-context capture calls and later file/network write.",
        "why": "Screen capture APIs can indicate RAT surveillance capability.",
        "watchers": ["screenshot_rat_watch.js"],
        "dump": ["bitmap buffer", "image file output", "network exfil buffer"],
        "expect_iocs": ["screenshot bitmap", "image save path", "C2 upload endpoint"],
        "next": ["Break on BitBlt/GetDIBits/PrintWindow.", "Follow bitmap buffer to WriteFile/send/HttpSendRequest."],
    },
}

SUSPICIOUS_API_BREAKPOINTS = set(API_ALIASES.values())

def is_internal_symbol(value: str | None) -> bool:
    if not value:
        return False
    s = str(value).strip()
    base = s.replace("::", "!").split("!")[-1]
    base = base.replace("__imp_", "").replace("_imp__", "")
    base = re.sub(r"^_+", "", base)
    base = re.sub(r"@[0-9]+$", "", base)
    base = re.sub(r"[^A-Za-z0-9_@]", "", base)
    return bool(re.match(r"^(FUN|SUB|LAB|DAT|UNK|PTR|OFF)_[0-9a-fA-F]+$", base))

def api_base(value: str | None) -> Optional[str]:
    if not value:
        return None
    raw = str(value)
    # If a decompiler/export string accidentally concatenates multiple known APIs,
    # do not treat the whole blob as one API. The caller can scan_apis() instead.
    found = scan_apis(raw) if 'scan_apis' in globals() else set()
    if len(found) > 1:
        return None
    s = raw.replace("::", "!").split("!")[-1]
    s = s.replace("__imp_", "").replace("_imp__", "")
    s = re.sub(r"^_+", "", s)
    s = re.sub(r"@[0-9]+$", "", s)
    s = re.sub(r"[^A-Za-z0-9_@]", "", s)
    if not s or BAD_SYMBOL_RE.match(s) or is_internal_symbol(s):
        return None
    # Known APIs are canonicalized. Unknown external-looking names are kept,
    # but internal Ghidra labels such as FUN_/LAB_/DAT_ are never shown as APIs.
    return API_ALIASES.get(s.lower(), s)

def normalize_api_name(value: str | None) -> Optional[str]:
    if not value:
        return None
    b = api_base(value)
    if not b:
        return None
    return b

def scan_apis(text: str | None) -> Set[str]:
    out: Set[str] = set()
    if not text:
        return out
    for m in API_SCAN_RE.finditer(str(text)):
        out.add(API_ALIASES[m.group(1).lower()])
    return out

def hex_int(value: Any) -> int:
    if isinstance(value, int):
        return value
    if not value:
        return 0
    s = str(value)
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return 0

def rule_by_id(rule_id: str) -> Dict[str, Any]:
    for r in RULES:
        if r["id"] == rule_id:
            return r
    return {}

def instruction_api(ins: Dict[str, Any]) -> Optional[str]:
    api = normalize_api_name(ins.get("resolved_target") or ins.get("resolved_api"))
    if api:
        return api
    txt = "%s %s %s" % (ins.get("operands", ""), ins.get("text", ""), ins.get("raw_target", ""))
    found = scan_apis(txt)
    return sorted(found)[0] if found else None

def collect_function_context(raw: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Collect per-function semantic context and preserve evidence provenance.

    api_calls     = instruction-level resolved CALL/JMP evidence with an address.
    api_mentions  = function/import/decompiler mentions. Useful but weaker than a direct call site.
    string_evidence = strings tied to the function with address/source metadata.
    """
    ctx: Dict[str, Dict[str, Any]] = {}
    for fn in raw.get("functions", []):
        name = fn.get("name") or fn.get("entry") or "unknown"
        apis: Set[str] = set()
        api_evidence: Dict[str, List[str]] = defaultdict(list)
        api_mentions: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        entry = fn.get("entry")

        for item in fn.get("imports", []) or []:
            scanned = scan_apis(str(item))
            if scanned:
                for api in scanned:
                    apis.add(api)
                    api_evidence[api].append(entry)
                    api_mentions[api].append({"api": api, "source": "function_imports", "address": entry, "raw": str(item)})
                continue
            api = normalize_api_name(item)
            if api:
                apis.add(api)
                api_evidence[api].append(entry)
                api_mentions[api].append({"api": api, "source": "function_imports", "address": entry, "raw": str(item)})

        for api in scan_apis(fn.get("decompiled")):
            apis.add(api)
            api_evidence[api].append(entry)
            api_mentions[api].append({"api": api, "source": "decompiled_text", "address": entry, "raw": api})

        ctx[name] = {
            "function": fn,
            "apis": apis,
            "api_evidence": api_evidence,
            "api_mentions": api_mentions,
            "strings": set(fn.get("strings", []) or []),
            "string_evidence": [],
            "instruction_hints": set(),
            "instruction_addresses": [],
            "api_calls": [],
            "calls": set(api for api in apis),
            "unresolved_import_calls": 0,
        }

    for ins in raw.get("instructions", []):
        fname = ins.get("function") or "external"
        if fname not in ctx:
            ctx[fname] = {"function": {"name": fname, "entry": None}, "apis": set(), "api_evidence": defaultdict(list), "api_mentions": defaultdict(list), "strings": set(), "string_evidence": [], "instruction_hints": set(), "instruction_addresses": [], "api_calls": [], "calls": set(), "unresolved_import_calls": 0}
        c = ctx[fname]
        addr = ins.get("address")
        c["instruction_addresses"].append(addr)
        resolved = instruction_api(ins)
        if resolved:
            c["apis"].add(resolved)
            c["calls"].add(resolved)
            c["api_evidence"][resolved].append(addr)
            c["api_calls"].append({"address": addr, "api": resolved, "mnemonic": ins.get("mnemonic"), "operands": ins.get("operands"), "raw_target": ins.get("raw_target"), "source": "instruction_call"})
        if not resolved and str(ins.get("mnemonic", "")).lower() == "call" and str(ins.get("raw_target") or ins.get("operands") or "").upper().find("DAT_") >= 0:
            c["unresolved_import_calls"] += 1
        mnemonic = str(ins.get("mnemonic", "")).lower()
        operands = str(ins.get("operands", "")).lower()
        if mnemonic in {"call", "jmp"} and re.search(r"\b(eax|ebx|ecx|edx|esi|edi|rax|rbx|rcx|rdx|rsi|rdi|r8|r9|r10|r11|r12|r13|r14|r15)\b", operands):
            c["instruction_hints"].add("call_reg" if mnemonic == "call" else "jmp_reg")
            c["instruction_hints"].add("indirect_call")

    for s in raw.get("strings", []):
        fname = s.get("function")
        if fname and fname in ctx and s.get("value"):
            val = str(s.get("value"))
            ctx[fname]["strings"].add(val)
            ctx[fname]["string_evidence"].append({
                "value": val,
                "address": s.get("address"),
                "source": s.get("source") or "ghidra_string",
                "function": fname,
            })
    return ctx

def rule_matches(rule: Dict[str, Any], c: Dict[str, Any]) -> Tuple[bool, List[str], List[str]]:
    apis: Set[str] = c["apis"]
    strings: Set[str] = c["strings"]
    hints: Set[str] = c["instruction_hints"]
    evidence: List[str] = []
    addresses: List[str] = []
    for group in rule.get("groups", []):
        matched = sorted(set(group) & apis)
        if not matched:
            return False, [], []
        for api in matched:
            evidence.append(api)
            addresses.extend(c["api_evidence"].get(api, []))
    if rule.get("hints"):
        matched_hints = set(rule["hints"]) & hints
        if not matched_hints:
            return False, [], []
        evidence.extend(sorted(matched_hints))
    if rule.get("string_regex"):
        rgx = re.compile(rule["string_regex"])
        matched_strings = [s for s in strings if rgx.search(s)]
        if not matched_strings:
            return False, [], []
        evidence.extend(matched_strings[:5])
    return True, sorted(set(evidence)), sorted(set(a for a in addresses if a))

def evidence_addresses(c: Dict[str, Any], evidence: List[str]) -> List[Dict[str, Any]]:
    rows = []
    for api in evidence:
        for addr in sorted(set(c.get("api_evidence", {}).get(api, [])), key=hex_int):
            if addr:
                rows.append({"address": addr, "api": api, "breakpoint": f"bp {addr}", "frida_target": api})
    return rows

def build_analyst_guidance(rule_id: str, function_name: str, function_entry: str | None, evidence: List[str], addresses: List[str]) -> Dict[str, Any]:
    g = GUIDANCE.get(rule_id, {})
    primary_bp = addresses[0] if addresses else function_entry
    return {
        "look_at_function": function_name,
        "look_at_address": function_entry,
        "why_important": g.get("why", "This function matched a malware-analysis behavior rule."),
        "what_to_verify": g.get("look_at", "Verify whether the API sequence is actually reachable and data-dependent."),
        "because_apis": [x for x in evidence if x in API_ALIASES.values()],
        "breakpoint_addresses": addresses[:20],
        "primary_breakpoint": primary_bp,
        "x64dbg_breakpoints": [f"bp {a}" for a in addresses[:12]],
        "ida_breakpoints": [f"set breakpoint at {a}" for a in addresses[:12]],
        "frida_watchers": g.get("watchers", []),
        "buffers_to_dump": g.get("dump", []),
        "expected_iocs": g.get("expect_iocs", []),
        "next_actions": g.get("next", []),
        "confidence_note": "LOW means API presence only; confirm with call-chain, runtime reachability and buffer evidence." if rule_id in {"crypto_config", "anti_debug", "exception_anti_analysis"} else "Confirm dynamically by checking parameters, return values and buffers at the listed call sites.",
    }


def matched_strings_for_rule(rule: Dict[str, Any], c: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not rule.get("string_regex"):
        return []
    rgx = re.compile(rule["string_regex"])
    rows = []
    for se in c.get("string_evidence", []) or []:
        if rgx.search(str(se.get("value", ""))):
            rows.append(se)
    # fallback for older raw where function strings were value-only
    if not rows:
        for value in sorted(c.get("strings", [])):
            if rgx.search(str(value)):
                rows.append({"value": value, "address": c.get("function", {}).get("entry"), "source": "function_strings", "function": c.get("function", {}).get("name")})
    return rows

def evidence_model_for_rule(rule: Dict[str, Any], fname: str, c: Dict[str, Any], ctx: Dict[str, Dict[str, Any]], evidence: List[str]) -> Dict[str, Any]:
    evidence_apis = {e for e in evidence if e in API_ALIASES.values()}
    direct_api_calls = []
    direct_api_mentions = []
    for api in sorted(evidence_apis):
        calls = [x for x in c.get("api_calls", []) if x.get("api") == api]
        if calls:
            for call in calls:
                direct_api_calls.append({
                    "api": api,
                    "address": call.get("address"),
                    "operands": call.get("operands"),
                    "raw_target": call.get("raw_target"),
                    "breakpoint": f"bp {call.get('address')}" if call.get("address") else None,
                    "evidence_type": "direct_call_site",
                })
        else:
            for mention in (c.get("api_mentions", {}) or {}).get(api, [])[:4]:
                direct_api_mentions.append({
                    "api": api,
                    "address": mention.get("address"),
                    "source": mention.get("source"),
                    "raw": mention.get("raw"),
                    "evidence_type": "function_level_mention",
                })
    direct_strings = matched_strings_for_rule(rule, c)
    direct_hints = [e for e in evidence if e not in evidence_apis and not any(str(e) == str(ds.get("value")) for ds in direct_strings)]

    related_callee_evidence = []
    fn = c.get("function", {}) or {}
    for callee in fn.get("callees", []) or []:
        if callee not in ctx:
            continue
        cc = ctx[callee]
        callee_apis = sorted((cc.get("apis", set()) & evidence_apis) or set())
        # for persistence, also explicitly show registry write APIs and Run/RunOnce string in the callee
        if rule.get("id") == "registry_persistence":
            callee_apis = sorted(set(callee_apis) | (cc.get("apis", set()) & {"RegSetValueExA", "RegSetValueExW", "NtSetValueKey"}))
        callee_strings = matched_strings_for_rule(rule, cc)
        if callee_apis or callee_strings:
            related_callee_evidence.append({
                "callee": callee,
                "apis": callee_apis,
                "api_call_sites": [x for x in cc.get("api_calls", []) if x.get("api") in callee_apis],
                "strings": callee_strings[:8],
                "evidence_type": "inferred_from_direct_callee",
            })

    related_caller_evidence = []
    # caller relationship may not be complete in ctx, use function callers field
    for caller in fn.get("callers", []) or []:
        if caller not in ctx:
            continue
        pc = ctx[caller]
        caller_apis = sorted(pc.get("apis", set()) & evidence_apis)
        caller_strings = matched_strings_for_rule(rule, pc)
        if caller_apis or caller_strings:
            related_caller_evidence.append({
                "caller": caller,
                "apis": caller_apis,
                "api_call_sites": [x for x in pc.get("api_calls", []) if x.get("api") in caller_apis],
                "strings": caller_strings[:8],
                "evidence_type": "inferred_from_caller",
            })

    direct_count = len(direct_api_calls) + len(direct_strings)
    mention_count = len(direct_api_mentions)
    inferred_count = len(related_callee_evidence) + len(related_caller_evidence)
    if direct_count:
        evidence_strength = "direct"
        confidence_reason = "Direct evidence exists in this function: API call site and/or matching string is tied to the selected function."
    elif mention_count:
        evidence_strength = "weak_direct_mention"
        confidence_reason = "Evidence is based on function-level import/decompiler mentions, not a confirmed instruction-level call site. Validate in listing or Ghidra."
    elif inferred_count:
        evidence_strength = "inferred"
        confidence_reason = "Evidence is inferred from caller/callee relationship. Follow the related function before treating this as direct behavior."
    else:
        evidence_strength = "rule_match_without_precise_site"
        confidence_reason = "Rule matched but precise evidence location is weak or unavailable; treat as triage hint."

    if rule.get("id") == "registry_persistence":
        reg_sites = [x for x in direct_api_calls if x.get("api") in {"RegSetValueExA", "RegSetValueExW", "NtSetValueKey"}]
        if not reg_sites:
            for rel in related_callee_evidence + related_caller_evidence:
                for site in rel.get("api_call_sites", []) or []:
                    if site.get("api") in {"RegSetValueExA", "RegSetValueExW", "NtSetValueKey"}:
                        reg_sites.append({**site, "breakpoint": f"bp {site.get('address')}" if site.get("address") else None})
        run_strings = direct_strings[:]
        for rel in related_callee_evidence + related_caller_evidence:
            run_strings.extend(rel.get("strings", []) or [])
        persistence_specific = {
            "registry_write_sites": reg_sites,
            "run_key_strings": run_strings[:12],
            "assessment": "Persistence is stronger when registry write API and Run/RunOnce string are in the same function. If one appears only in a callee/caller, treat as inferred until the call path is validated.",
        }
    else:
        persistence_specific = None

    return {
        "evidence_strength": evidence_strength,
        "direct_evidence": {
            "api_calls": direct_api_calls,
            "api_mentions": direct_api_mentions,
            "strings": direct_strings,
            "instruction_hints": direct_hints,
        },
        "inferred_evidence": {
            "from_callees": related_callee_evidence,
            "from_callers": related_caller_evidence,
        },
        "related_evidence": {
            "callees": [x.get("callee") for x in related_callee_evidence],
            "callers": [x.get("caller") for x in related_caller_evidence],
        },
        "confidence_reason": confidence_reason,
        "persistence_evidence": persistence_specific,
    }

def build_findings(raw: Dict[str, Any], ctx: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for fname, c in ctx.items():
        if fname == "external":
            continue
        for rule in RULES:
            matched, evidence, addresses = rule_matches(rule, c)
            if not matched:
                continue
            addresses = addresses or [c["function"].get("entry")]
            guidance = build_analyst_guidance(rule["id"], fname, c["function"].get("entry"), evidence, addresses)
            evidence_model = evidence_model_for_rule(rule, fname, c, ctx, evidence)
            guidance["confidence_note"] = evidence_model.get("confidence_reason") or guidance.get("confidence_note")
            findings.append({
                "id": f"{rule['id']}:{fname}", "rule_id": rule["id"], "severity": rule["severity"], "confidence": rule["confidence"],
                "behavior": rule["behavior"], "function": fname, "function_entry": c["function"].get("entry"),
                "evidence": evidence, "evidence_calls": evidence_addresses(c, evidence), "addresses": addresses,
                "summary": rule["summary"], "analyst_guidance": guidance,
                "evidence_model": evidence_model,
                "direct_evidence": evidence_model.get("direct_evidence"),
                "inferred_evidence": evidence_model.get("inferred_evidence"),
                "related_evidence": evidence_model.get("related_evidence"),
                "confidence_reason": evidence_model.get("confidence_reason"),
            })
        if c.get("unresolved_import_calls", 0) >= 8 and not c["apis"]:
            evidence = [f"{c['unresolved_import_calls']} unresolved DAT/IAT call targets"]
            addresses = [c["function"].get("entry")]
            findings.append({
                "id": f"unresolved_import_dispatch:{fname}", "rule_id": "unresolved_import_dispatch", "severity": "low", "confidence": 50,
                "behavior": "Unresolved Import/Thunk Dispatch Candidate", "function": fname, "function_entry": c["function"].get("entry"),
                "evidence": evidence, "evidence_calls": [], "addresses": addresses,
                "summary": "Many call targets remain unresolved; inspect this function after improving IAT/type recovery or in Ghidra UI.",
                "analyst_guidance": {
                    "look_at_function": fname, "look_at_address": c["function"].get("entry"),
                    "why_important": "The function may dispatch through unresolved IAT/thunk targets; behavior may be hidden from semantic rules.",
                    "what_to_verify": "Open this function in Ghidra and resolve DAT_/IAT call targets, or validate dynamically with Frida Stalker/API resolver hooks.",
                    "because_apis": [], "breakpoint_addresses": addresses, "primary_breakpoint": c["function"].get("entry"),
                    "x64dbg_breakpoints": [f"bp {c['function'].get('entry')}"] if c["function"].get("entry") else [],
                    "frida_watchers": ["dynamic_resolver_watch.js"],
                    "buffers_to_dump": ["resolved function pointer targets"], "expected_iocs": ["late-resolved API names"],
                    "next_actions": ["Improve import/IAT recovery.", "Inspect call targets in Ghidra UI.", "Run dynamic resolver watcher."],
                    "confidence_note": "Low confidence because targets are unresolved.",
                },
            })
    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), -int(f.get("confidence", 0)), hex_int(f.get("function_entry")), f.get("function") or ""))
    return findings

def function_score(severity: str, confidence: int, import_count: int, string_count: int, chain_count: int = 0) -> int:
    return SEVERITY_ORDER.get(severity, 0) * 100 + confidence + min(import_count, 12) * 4 + min(string_count, 8) * 2 + min(chain_count, 4) * 15

def build_call_graph(raw: Dict[str, Any]) -> Tuple[Dict[str, Set[str]], Dict[str, Set[str]]]:
    callers: Dict[str, Set[str]] = defaultdict(set)
    callees: Dict[str, Set[str]] = defaultdict(set)
    fn_names = {fn.get("name") for fn in raw.get("functions", []) if fn.get("name")}
    for fn in raw.get("functions", []):
        name = fn.get("name")
        if not name:
            continue
        for c in fn.get("callees", []) or []:
            if c in fn_names:
                callees[name].add(c)
                callers[c].add(name)
        for c in fn.get("callers", []) or []:
            if c in fn_names:
                callers[name].add(c)
                callees[c].add(name)
    # fallback from xrefs if present
    for xr in raw.get("xrefs", []):
        srcf = xr.get("from_function") or xr.get("source_function")
        dstf = xr.get("to_function") or xr.get("target_function")
        if srcf and dstf and srcf != dstf:
            callees[srcf].add(dstf)
            callers[dstf].add(srcf)
    return callers, callees

def _function_preview_lines(raw: Dict[str, Any], fname: str, fn: Dict[str, Any], max_lines: int = 4) -> List[str]:
    """A short "what happens right after entering this function" peek, so an
    analyst can judge relevance from the call graph without leaving it to open
    the full disassembly. Prefers the real entry basic block (exact addresses,
    matches what Ghidra shows); falls back to the first lines of the decompile
    when no basic-block data was exported for this function.
    """
    graph = (raw.get("basic_blocks") or {}).get(fname)
    entry = fn.get("entry")
    if graph and graph.get("nodes"):
        block = next((b for b in graph["nodes"] if b.get("start") == entry), graph["nodes"][0])
        lines = []
        for ins in (block.get("instructions") or [])[:max_lines]:
            mnem = ins.get("mnemonic") or ""
            ops = ins.get("operands") or ""
            if mnem:
                lines.append(f"{mnem} {ops}".strip())
        if lines:
            return lines
    dec = (fn.get("decompiled") or "").strip()
    if dec:
        return [ln.strip() for ln in dec.splitlines() if ln.strip()][:max_lines]
    return []


def _resolve_entry_node_id(raw: Dict[str, Any], nodes: Dict[str, Dict[str, Any]]) -> Optional[str]:
    """Best-effort match of the graph's true starting point (PE entry point / main),
    so the UI can layer and open the graph the same way an analyst would start
    reading in IDA: from entry outward, not from an arbitrary alphabetical node.
    """
    sample = raw.get("sample") or {}
    for candidate in (sample.get("entry_function"), "entry", "_start", "WinMain", "wWinMain", "main"):
        if candidate and candidate in nodes and nodes[candidate]["kind"] == "function":
            return candidate
    entry_point = sample.get("entry_point")
    if entry_point:
        for nid, n in nodes.items():
            if n["kind"] == "function" and n.get("entry") == entry_point:
                return nid
    roots = sorted(
        (n for n in nodes.values() if n["kind"] == "function" and n.get("is_root")),
        key=lambda n: hex_int(n.get("entry")),
    )
    if roots:
        return roots[0]["id"]
    fn_nodes = sorted(
        (n for n in nodes.values() if n["kind"] == "function"),
        key=lambda n: hex_int(n.get("entry")),
    )
    return fn_nodes[0]["id"] if fn_nodes else None


def build_interprocedural_graph(
    raw: Dict[str, Any],
    ctx: Dict[str, Dict[str, Any]],
    function_summaries: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Function-level (interprocedural) call graph for the UI navigator.

    Unlike build_call_graph() (used internally for chain-of-evidence text),
    this keeps two distinct node kinds so the frontend can render a real
    "where does flow go" graph instead of a single-function basic-block view:

    - kind="function": an internal function (user_code/compiler_runtime/etc).
    - kind="api": a resolved external API target (e.g. CryptDecrypt). These are
      synthesized from per-call evidence (ctx[fn]['api_calls']) rather than the
      raw function list, because Ghidra's exported callee names for imports are
      module-prefixed ("KERNEL32.dll!LoadLibraryA") and don't match the bare
      function-name keys used elsewhere, so they were previously dropped.

    Edges carry kind ("call_function" / "call_api"), a call_count, and a capped
    list of call-site addresses so the UI can offer "jump to call site".
    """
    summary_by_name = {s["name"]: s for s in function_summaries}
    finding_count_by_fn: Dict[str, int] = Counter(f.get("function") for f in findings if f.get("function"))
    fn_names = {fn.get("name") for fn in raw.get("functions", []) if fn.get("name")}

    nodes: Dict[str, Dict[str, Any]] = {}
    edges: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    MAX_ADDRS_PER_EDGE = 25

    def ensure_function_node(name: str) -> Dict[str, Any]:
        if name in nodes:
            return nodes[name]
        c = ctx.get(name, {})
        fn = c.get("function") or {}
        summ = summary_by_name.get(name)
        node = {
            "id": name, "kind": "function", "label": name,
            "entry": fn.get("entry"), "end": fn.get("end"), "size": fn.get("size"),
            "section": fn.get("section"),
            "code_class": fn.get("code_class") or classify_code_object(fn),
            "severity": summ.get("severity") if summ else "info",
            "score": summ.get("score") if summ else 0,
            "behavior_tags": summ.get("behavior_tags") if summ else [],
            "finding_count": finding_count_by_fn.get(name, 0),
            "preview": _function_preview_lines(raw, name, fn),
        }
        nodes[name] = node
        return node

    def ensure_api_node(api: str) -> Dict[str, Any]:
        if api in nodes:
            return nodes[api]
        node = {
            "id": api, "kind": "api", "label": api,
            "code_class": "system_api", "severity": "info", "score": 0,
            "behavior_tags": [], "finding_count": 0,
            "is_exit_api": api in EXIT_APIS,
            "preview": [],
        }
        nodes[api] = node
        return node

    def add_edge(src: str, dst: str, kind: str, address: Optional[str]):
        key = (src, dst, kind)
        edge = edges.get(key)
        if edge is None:
            edge = {"from": src, "to": dst, "kind": kind, "call_count": 0, "addresses": []}
            edges[key] = edge
        edge["call_count"] += 1
        if address and len(edge["addresses"]) < MAX_ADDRS_PER_EDGE and address not in edge["addresses"]:
            edge["addresses"].append(address)

    # Pass 1: direct call-site evidence -> reliable function -> API edges with addresses.
    for fname, c in ctx.items():
        if not c.get("function"):
            continue
        ensure_function_node(fname)
        for call in c.get("api_calls", []) or []:
            api = call.get("api")
            if not api:
                continue
            ensure_api_node(api)
            add_edge(fname, api, "call_api", call.get("address"))

    # Pass 2: internal function -> function edges (callees list + xref fallback).
    callers, callees = build_call_graph(raw)
    for fname, callee_set in callees.items():
        if fname not in ctx:
            continue
        ensure_function_node(fname)
        for callee in callee_set:
            if callee not in fn_names:
                continue
            ensure_function_node(callee)
            add_edge(fname, callee, "call_function", None)

    edge_list = sorted(edges.values(), key=lambda e: (e["from"], e["to"]))
    out_degree = Counter(e["from"] for e in edge_list)
    in_degree = Counter(e["to"] for e in edge_list)
    for nid, node in nodes.items():
        node["out_degree"] = out_degree.get(nid, 0)
        node["in_degree"] = in_degree.get(nid, 0)
        node["is_root"] = node["kind"] == "function" and in_degree.get(nid, 0) == 0 and out_degree.get(nid, 0) > 0
        node["is_leaf"] = out_degree.get(nid, 0) == 0
        node.setdefault("is_exit_api", False)

    # Exit-path reachability: which nodes can reach a process/thread-terminating
    # API, via a reverse BFS seeded at every EXIT_APIS node. Lets the UI answer
    # "why does this branch exist" for kill-switch / anti-analysis bail-outs and
    # end-of-payload cleanup without the analyst tracing it by hand.
    reverse_adj: Dict[str, List[str]] = defaultdict(list)
    for e in edge_list:
        reverse_adj[e["to"]].append(e["from"])
    reaches_exit: Set[str] = set()
    queue = [nid for nid, n in nodes.items() if n.get("is_exit_api")]
    qi = 0
    while qi < len(queue):
        nid = queue[qi]; qi += 1
        for pred in reverse_adj.get(nid, []):
            if pred not in reaches_exit:
                reaches_exit.add(pred)
                queue.append(pred)
    for nid, node in nodes.items():
        node["reaches_exit"] = nid in reaches_exit
    for e in edge_list:
        e["leads_to_exit"] = bool(nodes.get(e["to"], {}).get("is_exit_api") or nodes.get(e["to"], {}).get("reaches_exit"))

    entry_node = _resolve_entry_node_id(raw, nodes)

    node_list = sorted(
        nodes.values(),
        key=lambda n: (-SEVERITY_ORDER.get(n.get("severity"), 0), -int(n.get("score") or 0), n["id"]),
    )
    return {
        "nodes": node_list,
        "edges": edge_list,
        "entry_node": entry_node,
        "stats": {
            "node_count": len(node_list),
            "edge_count": len(edge_list),
            "function_node_count": sum(1 for n in node_list if n["kind"] == "function"),
            "api_node_count": sum(1 for n in node_list if n["kind"] == "api"),
            "root_function_count": sum(1 for n in node_list if n.get("is_root")),
            "exit_api_count": sum(1 for n in node_list if n.get("is_exit_api")),
            "exit_reachable_count": sum(1 for n in node_list if n.get("reaches_exit")),
        },
    }


def api_sequence_hypothesis(apis: List[str], behavior: str | None) -> str:
    """Generate a specific, actionable analysis hypothesis from the observed API sequence."""
    seq = set(apis)
    # Crypto + Network -> config decode feeding C2
    if ({"CryptDecrypt", "BCryptDecrypt"} & seq) and ({"InternetConnectA", "InternetConnectW", "HttpSendRequestA", "HttpSendRequestW", "WinHttpSendRequest", "connect", "send", "WSASend"} & seq):
        return ("HYPOTHESIS: Encrypted C2 config decode feeds network communication. "
                "Break on BCryptDecrypt/CryptDecrypt, dump pbOutput/pbData after return, "
                "then correlate plaintext bytes with hostname/URI in InternetConnect/HttpSendRequest.")
    # File read + Crypto -> payload/config load
    if ({"CreateFileA", "CreateFileW", "ReadFile"} & seq) and ({"CryptDecrypt", "BCryptDecrypt"} & seq):
        return ("HYPOTHESIS: File-based encrypted config/payload. "
                "Capture ReadFile output buffer and compare with decrypted plaintext; "
                "run IOC extraction over both to find C2 endpoints or embedded PE.")
    # Full injection chain
    if ({"OpenProcess", "NtOpenProcess"} & seq) and ({"VirtualAllocEx"} & seq) and ({"WriteProcessMemory", "NtWriteVirtualMemory"} & seq) and ({"CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "RtlCreateUserThread"} & seq):
        return ("HYPOTHESIS: Classic process injection chain. "
                "Sequence: OpenProcess → VirtualAllocEx (remote alloc) → WriteProcessMemory (payload copy) → CreateRemoteThread/APC (execute). "
                "Confirm: dump WriteProcessMemory buffer, verify start address matches remote alloc base.")
    # Remote write without execution primitive (partial injection / staging)
    if ({"OpenProcess", "NtOpenProcess"} & seq) and ({"WriteProcessMemory", "NtWriteVirtualMemory"} & seq) and not ({"CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC"} & seq):
        return ("HYPOTHESIS: Remote memory write staging (execution primitive may be hidden/dynamic). "
                "Dump the WriteProcessMemory buffer; search callees/imports for CreateRemoteThread, "
                "NtCreateThreadEx, QueueUserAPC or SetThreadContext.")
    # Hollowing pattern
    if ({"CreateProcessA", "CreateProcessW", "NtCreateUserProcess"} & seq) and ({"NtUnmapViewOfSection", "ZwUnmapViewOfSection"} & seq):
        return ("HYPOTHESIS: Process hollowing / RunPE. "
                "Sequence: CreateProcess(CREATE_SUSPENDED) → NtUnmapViewOfSection → WriteProcessMemory (inject) → SetThreadContext/ResumeThread (redirect). "
                "Dump WriteProcessMemory buffer; compare new entry point with payload PE header.")
    # Local unpack + exec
    if ({"VirtualAlloc", "NtAllocateVirtualMemory"} & seq) and ({"VirtualProtect", "NtProtectVirtualMemory"} & seq):
        return ("HYPOTHESIS: In-process unpacking or shellcode staging. "
                "Track VirtualAlloc return base; dump region after VirtualProtect RX/RWX transition; "
                "set breakpoint at indirect CALL/JMP into that region.")
    # Dynamic resolution
    if ("GetProcAddress" in seq or "LdrGetProcedureAddress" in seq) and ({"LoadLibraryA", "LoadLibraryW", "LdrLoadDll"} & seq):
        return ("HYPOTHESIS: Import obfuscation via dynamic resolution. "
                "Hook GetProcAddress/LdrGetProcedureAddress to enumerate all resolved API names; "
                "follow indirect calls through stored function pointers.")
    # HTTP C2
    if ({"InternetOpenA", "InternetOpenW", "WinHttpOpen"} & seq) and ({"HttpSendRequestA", "HttpSendRequestW", "WinHttpSendRequest"} & seq):
        return ("HYPOTHESIS: HTTP C2 or downloader. "
                "Capture User-Agent (InternetOpen), hostname (InternetConnect), URI (HttpOpenRequest) "
                "and POST body (HttpSendRequest) to reconstruct the full C2 request.")
    # Registry persistence
    if {"RegSetValueExA", "RegSetValueExW", "NtSetValueKey"} & seq:
        return ("HYPOTHESIS: Registry-based persistence installation. "
                "Break on RegSetValueEx/NtSetValueKey; capture full key path, value name and data; "
                "verify path contains Run/RunOnce/Services/Winlogon to confirm persistence intent.")
    if behavior:
        return (f"HYPOTHESIS: {behavior}. "
                "Validate by checking parameter values, return values and downstream buffer consumers "
                "at each API call site listed in the steps below.")
    return ("Review the ordered API calls, their data dependencies and caller/callee route. "
            "Break at each listed call site to confirm whether parameters and return values "
            "match the expected behavior pattern.")


def build_behavior_chain_for_finding(f: Dict[str, Any], ctx: Dict[str, Dict[str, Any]], callers: Dict[str, Set[str]], callees: Dict[str, Set[str]]) -> Dict[str, Any]:
    fname = f.get("function")
    c = ctx.get(fname, {})
    calls = []
    evidence_set = set(f.get("evidence", []))
    for call in c.get("api_calls", []):
        api = call.get("api")
        kb = get_api_knowledge(api)
        # Keep known APIs plus rule-evidence calls. Unknown APIs are omitted from guidance chains.
        if api in evidence_set or kb:
            calls.append({
                "address": call.get("address"), "api": api, "role": classify_api_role(api),
                "breakpoint": f"bp {call.get('address')}" if call.get("address") else None,
                "knowledge": kb or {},
            })
    calls.sort(key=lambda x: hex_int(x.get("address")))
    steps = []
    for call in calls:
        api = call.get("api")
        action = action_for_api(api)
        kb = call.get("knowledge") or {}
        if api in evidence_set or action:
            steps.append({
                "step": len(steps) + 1,
                "address": call.get("address"),
                "api": api,
                "role": call.get("role"),
                "breakpoint": call.get("breakpoint"),
                "action": action or "Resolve target and determine whether it participates in the behavior chain.",
                "purpose": kb.get("purpose"),
                "analyst_question": kb.get("analyst_question"),
                "parameter_tracking": parameter_tracking_for_api(api),
                "return_tracking": return_tracking_for_api(api),
                "dump_targets": dump_targets_for_api(api),
                "expected_iocs": expected_iocs_for_api(api),
                "frida_watchers": watchers_for_api(api),
            })
    if not steps and f.get("addresses"):
        for a in f.get("addresses", [])[:6]:
            steps.append({"step": len(steps) + 1, "address": a, "api": None, "role": "review",
                          "action": "Resolve this call target first; no API-specific guidance available yet.",
                          "breakpoint": f"bp {a}"})
    upstream = sorted(callers.get(fname, set()))[:8]
    downstream = sorted(callees.get(fname, set()))[:8]
    apis = [s.get("api") for s in steps if s.get("api")]
    hypothesis = api_sequence_hypothesis(apis, f.get("behavior"))

    # Build rich analyst steps with concrete actions per API
    analyst_steps = []
    if upstream:
        analyst_steps.append(
            f"[1] ENTRY: Start at caller '{upstream[0]}' and confirm this function is reachable "
            f"in the {f.get('behavior', 'suspicious')} call path before setting breakpoints.")
    analyst_steps.append(
        f"[2] FOCUS: Navigate to function '{fname}' (entry: {f.get('function_entry', 'unknown')}) "
        f"and locate the API call sites listed below.")
    step_num = 3
    for s in steps[:6]:
        if s.get("breakpoint") and s.get("api"):
            bp = s.get("breakpoint")
            api = s.get("api")
            action = s.get("action") or ""
            q = s.get("analyst_question") or ""
            params = s.get("parameter_tracking") or []
            param_hint = ""
            if params:
                key_params = [p["name"] for p in params[:2]]
                param_hint = f" Track: {', '.join(key_params)}."
            analyst_steps.append(
                f"[{step_num}] BREAK at {bp} ({api}): {action}"
                f"{(' — ' + q) if q else ''}{param_hint}")
            step_num += 1
    if downstream:
        analyst_steps.append(
            f"[{step_num}] FOLLOW: After capturing evidence, inspect callee '{downstream[0]}' "
            f"to trace how returned handles/buffers are consumed downstream.")
    return {
        "id": f"chain:{f.get('id')}",
        "behavior": f.get("behavior"),
        "severity": f.get("severity"),
        "confidence": f.get("confidence"),
        "function": fname,
        "function_entry": f.get("function_entry"),
        "upstream_callers": upstream,
        "downstream_callees": downstream,
        "api_sequence": apis,
        "chain_hypothesis": hypothesis,
        "chain_summary": summarize_chain(f, upstream, downstream, steps),
        "steps": steps,
        "analyst_steps": analyst_steps,
        "recommended_route": build_recommended_route(fname, upstream, downstream, steps),
        "dynamic_plan": f.get("analyst_guidance", {}).get("next_actions", []),
        "frida_watchers": sorted(set(w for s in steps for w in (s.get("frida_watchers") or [])) | set(f.get("analyst_guidance", {}).get("frida_watchers", []))),
        "expected_evidence": {
            "buffers_to_dump": sorted(set(x for s in steps for x in (s.get("dump_targets") or [])) | set(f.get("analyst_guidance", {}).get("buffers_to_dump", []))),
            "expected_iocs": sorted(set(x for s in steps for x in (s.get("expected_iocs") or [])) | set(f.get("analyst_guidance", {}).get("expected_iocs", []))),
        },
    }

def classify_api_role(api: Optional[str]) -> str:
    if not api:
        return "unknown"
    kb = get_api_knowledge(api)
    if kb and kb.get("chain_role"):
        return kb.get("chain_role")
    groups = {
        "resolver": {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "LdrLoadDll", "GetProcAddress", "LdrGetProcedureAddress"},
        "remote_process": {"OpenProcess", "NtOpenProcess", "VirtualAllocEx", "WriteProcessMemory", "NtWriteVirtualMemory", "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext", "ResumeThread"},
        "memory": {"VirtualAlloc", "VirtualProtect", "NtAllocateVirtualMemory", "NtProtectVirtualMemory"},
        "crypto": {"BCryptDecrypt", "BCryptEncrypt", "CryptDecrypt", "CryptEncrypt", "CryptCreateHash", "CryptDeriveKey", "CryptHashData"},
        "network": {"InternetOpenA", "InternetOpenW", "InternetConnectA", "InternetConnectW", "HttpSendRequestA", "HttpSendRequestW", "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest", "connect", "send", "recv", "WSASend", "WSARecv"},
        "registry": {"RegSetValueExA", "RegSetValueExW", "NtSetValueKey"},
        "anti_analysis": {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"},
        "screen_capture": {"BitBlt", "GetDC", "GetWindowDC", "GetDIBits", "PrintWindow"},
        "file": {"CreateFileA", "CreateFileW", "ReadFile", "WriteFile", "DeleteFileA", "DeleteFileW"},
    }
    for role, vals in groups.items():
        if api in vals:
            return role
    return "api"

def action_for_api(api: Optional[str]) -> Optional[str]:
    """Return context-aware guidance.

    Unknown/generic calls intentionally return None so the UI does not spam
    every CALL with a distracting generic action.
    """
    return kb_action_for_api(api)

def summarize_chain(f: Dict[str, Any], upstream: List[str], downstream: List[str], steps: List[Dict[str, Any]]) -> str:
    pieces = []
    if upstream:
        pieces.append(f"called by {', '.join(upstream[:3])}")
    if steps:
        pieces.append(" → ".join([s.get("api") or s.get("role") or "call" for s in steps[:7]]))
    if downstream:
        pieces.append(f"then may call {', '.join(downstream[:3])}")
    return f"{f.get('behavior')} path: " + ("; ".join(pieces) if pieces else "review function and resolved API call sites.")

def build_recommended_route(fname: str, upstream: List[str], downstream: List[str], steps: List[Dict[str, Any]]) -> List[str]:
    route = []
    if upstream:
        route.append(f"Start at caller: {upstream[0]}")
    route.append(f"Inspect function: {fname}")
    for s in steps[:5]:
        if s.get("address"):
            route.append(f"Breakpoint {s.get('address')} ({s.get('api') or s.get('role')})")
    if downstream:
        route.append(f"Follow callee after evidence: {downstream[0]}")
    return route

def build_behavior_chains(raw: Dict[str, Any], ctx: Dict[str, Dict[str, Any]], findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    callers, callees = build_call_graph(raw)
    chains = [build_behavior_chain_for_finding(f, ctx, callers, callees) for f in findings]
    chains.sort(key=lambda c: (-SEVERITY_ORDER.get(c.get("severity"), 0), -int(c.get("confidence", 0)), hex_int(c.get("function_entry"))))
    return chains

def build_function_summaries(raw: Dict[str, Any], ctx: Dict[str, Dict[str, Any]], findings: List[Dict[str, Any]], chains: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_fn: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for f in findings:
        by_fn[f["function"]].append(f)
    chains_by_fn: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ch in chains:
        chains_by_fn[ch.get("function")].append(ch)
    summaries: List[Dict[str, Any]] = []
    for fname, c in ctx.items():
        fn = c["function"]
        ffindings = by_fn.get(fname, [])
        behavior_tags = [x["behavior"] for x in ffindings]
        imports = sorted(c["apis"])
        strings = sorted(c["strings"])
        severity = "info"
        confidence = 0
        analyst_summary = "No high-signal malware behavior pattern identified from imports, strings or control-flow hints."
        if ffindings:
            worst = sorted(ffindings, key=lambda x: SEVERITY_ORDER.get(x["severity"], 0), reverse=True)[0]
            severity = worst["severity"]
            confidence = max(int(x.get("confidence", 0)) for x in ffindings)
            g = worst.get("analyst_guidance", {})
            analyst_summary = f"Look at this function because {g.get('why_important', worst.get('summary'))} Evidence APIs: {', '.join(worst.get('evidence', [])[:8])}. Next: {'; '.join(g.get('next_actions', [])[:2])}"
        elif imports:
            analyst_summary = f"Calls {len(imports)} resolved API/import target(s): {', '.join(imports[:8])}. Review if this function is in the call path of a stronger finding."
            severity = "low" if len(imports) >= 2 else "info"
            confidence = 50 if len(imports) >= 2 else 35
        elif c.get("unresolved_import_calls", 0):
            analyst_summary = f"Contains {c['unresolved_import_calls']} unresolved indirect call target(s); import resolution may be incomplete."
            severity = "low"
            confidence = 30
        summaries.append({
            "name": fname, "entry": fn.get("entry"), "end": fn.get("end"), "size": fn.get("size"),
            "section": fn.get("section"), "section_class": fn.get("section_class"), "code_class": fn.get("code_class") or classify_code_object(fn),
            "behavior_tags": behavior_tags, "imports": imports, "strings": strings[:30], "summary": analyst_summary,
            "severity": severity, "confidence": confidence,
            "score": function_score(severity, confidence, len(imports), len(strings), len(chains_by_fn.get(fname, []))),
            "callers": fn.get("callers", []), "callees": fn.get("callees", []), "decompiled": fn.get("decompiled"),
            "analyst_focus": {
                "should_review": bool(ffindings),
                "primary_finding": ffindings[0].get("behavior") if ffindings else None,
                "watchers": sorted(set(w for f in ffindings for w in f.get("analyst_guidance", {}).get("frida_watchers", []))),
                "breakpoints": sorted(set(a for f in ffindings for a in f.get("addresses", [])), key=hex_int)[:12],
                "expected_iocs": sorted(set(i for f in ffindings for i in f.get("analyst_guidance", {}).get("expected_iocs", []))),
            },
        })
    summaries.sort(key=lambda x: (-int(x.get("score", 0)), hex_int(x.get("entry"))))
    return summaries

def annotate_instructions(raw: Dict[str, Any], findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    finding_by_addr: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    finding_by_fn: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for f in findings:
        finding_by_fn[f.get("function")].append(f)
        for a in f.get("addresses", []):
            finding_by_addr[a].append(f)
    annotated = []
    for ins in raw.get("instructions", []):
        item = dict(ins)
        tags = set(item.get("semantic_tags") or [])
        severity = "info"
        confidence = 0
        api = instruction_api(item)
        if api:
            item["resolved_api"] = api
            tags.add("resolved_import_call")
            kb = get_api_knowledge(api)
            if kb:
                item["api_category"] = kb.get("category")
                item["api_purpose"] = kb.get("purpose")
                item["analyst_question"] = kb.get("analyst_question")
                item["analyst_action"] = action_for_api(api)
                item["parameter_tracking"] = parameter_tracking_for_api(api)
                item["return_tracking"] = return_tracking_for_api(api)
                item["dump_targets"] = dump_targets_for_api(api)
                item["expected_iocs"] = expected_iocs_for_api(api)
                item["frida_watchers"] = watchers_for_api(api)
        if str(item.get("flow_type", "")).lower().find("jump") >= 0 or str(item.get("mnemonic", "")).lower().startswith("j"):
            tags.add("control_flow_branch")
        if item.get("is_function_entry"):
            tags.add("function_entry")
        related_findings = finding_by_addr.get(item.get("address"), [])
        if not related_findings and api:
            related_findings = finding_by_fn.get(item.get("function"), [])
        if related_findings:
            tags.add("suspicious_behavior")
            top = sorted(related_findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 0), reverse=True)[0]
            severity = top["severity"]
            confidence = int(top.get("confidence", 0))
            item["behavior"] = top["behavior"]
            item["why_important"] = top.get("analyst_guidance", {}).get("why_important")
            item["frida_watchers"] = sorted(set(item.get("frida_watchers", [])) | set(top.get("analyst_guidance", {}).get("frida_watchers", [])))
            item["buffers_to_dump"] = sorted(set(item.get("dump_targets", [])) | set(top.get("analyst_guidance", {}).get("buffers_to_dump", [])))
            item["expected_iocs"] = sorted(set(item.get("expected_iocs", [])) | set(top.get("analyst_guidance", {}).get("expected_iocs", [])))
        item["semantic_tags"] = sorted(tags)
        item["severity"] = severity
        item["confidence"] = confidence
        annotated.append(item)
    return annotated

def build_breakpoint_candidates(raw: Dict[str, Any], findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_addr = {ins.get("address"): ins for ins in raw.get("instructions", [])}
    candidates: List[Dict[str, Any]] = []
    for f in findings:
        g = f.get("analyst_guidance", {})
        for a in f.get("addresses", []):
            ins = by_addr.get(a, {})
            api = instruction_api(ins) or None
            if api and api in SUSPICIOUS_API_BREAKPOINTS:
                candidates.append({
                    "address": a, "function": f.get("function"), "api": api, "reason": f.get("behavior"),
                    "severity": f.get("severity"), "confidence": f.get("confidence"),
                    "x64dbg": f"bp {a}", "ida": f"set breakpoint at {a}",
                    "frida_watchers": sorted(set(g.get("frida_watchers", [])) | set(watchers_for_api(api))),
                    "dump_targets": sorted(set(g.get("buffers_to_dump", [])) | set(dump_targets_for_api(api))),
                    "expected_iocs": sorted(set(g.get("expected_iocs", [])) | set(expected_iocs_for_api(api))),
                    "analyst_action": action_for_api(api),
                    "parameter_tracking": parameter_tracking_for_api(api),
                    "return_tracking": return_tracking_for_api(api),
                    "api_purpose": (get_api_knowledge(api) or {}).get("purpose"),
                    "analyst_question": (get_api_knowledge(api) or {}).get("analyst_question"),
                })
    seen = set(); out = []
    for c in candidates:
        key = (c["address"], c["api"], c["function"])
        if key in seen:
            continue
        seen.add(key); out.append(c)
    out.sort(key=lambda x: (-SEVERITY_ORDER.get(x["severity"], 0), -int(x.get("confidence", 0)), hex_int(x.get("address"))))
    return out

def extract_iocs(raw: Dict[str, Any]) -> Dict[str, List[Dict[str, str]]]:
    domain_re = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
    ip_re = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
    url_re = re.compile(r"https?://[^\s'\"<>]+", re.I)
    out = {"domains": [], "ips": [], "urls": []}
    seen = set()
    for s in raw.get("strings", []):
        val = str(s.get("value", ""))
        src = s.get("address") or s.get("function") or "string"
        for kind, rgx in [("urls", url_re), ("ips", ip_re), ("domains", domain_re)]:
            for m in rgx.finditer(val):
                v = m.group(0).strip('.,;:')
                if v.lower().endswith((".dll", ".exe")):
                    continue
                key = (kind, v.lower())
                if key in seen:
                    continue
                seen.add(key)
                out[kind].append({"value": v, "source": src, "function": s.get("function"), "address": s.get("address")})
    return out

def build_ioc_function_map(raw: Dict[str, Any], ctx: Dict[str, Dict[str, Any]], iocs: Dict[str, List[Dict[str, str]]]) -> List[Dict[str, Any]]:
    """Map each IOC to its source function with nearby API context and specific analysis guidance."""
    NETWORK_APIS = {"InternetConnectA", "InternetConnectW", "HttpSendRequestA", "HttpSendRequestW",
                    "WinHttpSendRequest", "connect", "send", "recv", "WSASend", "WSARecv",
                    "WinHttpConnect", "HttpOpenRequestA"}
    CRYPTO_APIS = {"CryptDecrypt", "BCryptDecrypt", "CryptEncrypt", "BCryptEncrypt",
                   "CryptDeriveKey", "CryptCreateHash"}
    REGISTRY_APIS = {"RegSetValueExA", "RegSetValueExW", "NtSetValueKey"}
    FILE_APIS = {"CreateFileA", "CreateFileW", "WriteFile", "ReadFile"}

    rows: List[Dict[str, Any]] = []
    for kind, vals in iocs.items():
        for item in vals:
            fn = item.get("function") or item.get("source")
            fn_ctx = ctx.get(fn, {}) if fn in (ctx or {}) else {}
            fn_apis = set(fn_ctx.get("apis", []))
            api_list = sorted(fn_apis)

            # Determine analysis hint based on nearby API context
            network_match = fn_apis & NETWORK_APIS
            crypto_match = fn_apis & CRYPTO_APIS
            registry_match = fn_apis & REGISTRY_APIS
            file_match = fn_apis & FILE_APIS

            if kind in ("domains", "urls") and network_match:
                hint = (f"STRONG SIGNAL: This {kind[:-1]} string appears in a function with network APIs "
                        f"({', '.join(sorted(network_match)[:3])}). Likely C2 endpoint or download URL. "
                        "Break on InternetConnect/connect and verify this value is passed as hostname/URI.")
            elif kind in ("domains", "urls") and crypto_match:
                hint = (f"This {kind[:-1]} may be encrypted C2 config decrypted at runtime. "
                        f"Function also contains crypto APIs ({', '.join(sorted(crypto_match)[:3])}). "
                        "Run crypto watcher to capture decrypted output and verify if this value appears.")
            elif kind == "ips" and network_match:
                hint = (f"IP address string in a function with network APIs "
                        f"({', '.join(sorted(network_match)[:3])}). Likely hardcoded C2 IP. "
                        "Break on connect/getaddrinfo and verify this IP is used as destination.")
            elif registry_match:
                hint = (f"String in a function with registry write APIs ({', '.join(sorted(registry_match)[:3])}). "
                        "May be the persistence key path or value data. "
                        "Break on RegSetValueEx/NtSetValueKey and capture full key path.")
            elif file_match:
                hint = (f"String in a function with file I/O APIs ({', '.join(sorted(file_match)[:3])}). "
                        "May be a file path for dropped payload or config file. "
                        "Break on CreateFile and verify lpFileName matches this string.")
            elif fn_apis:
                hint = (f"String/IOC co-located with APIs: {', '.join(api_list[:5])}. "
                        "Review whether this string is passed as a parameter to the nearby API calls.")
            else:
                hint = ("String found without nearby resolved API calls. "
                        "Check if Ghidra fully resolved imports; may need dynamic validation.")

            # Frida watcher suggestion based on context
            if network_match:
                suggested_watcher = "network_http_watch.js or network_socket_watch.js"
            elif crypto_match:
                suggested_watcher = "crypto_runtime_decode_watch.js"
            elif registry_match:
                suggested_watcher = "registry_persistence_watch.js"
            else:
                suggested_watcher = None

            rows.append({
                "type": kind[:-1] if kind.endswith("s") else kind,
                "value": item.get("value"),
                "function": fn,
                "address": item.get("address"),
                "nearby_apis": api_list[:12],
                "nearby_network_apis": sorted(network_match)[:6],
                "nearby_crypto_apis": sorted(crypto_match)[:6],
                "analysis_hint": hint,
                "suggested_watcher": suggested_watcher,
                "confidence": "high" if (network_match or crypto_match or registry_match) else "medium" if fn_apis else "low",
            })
    # Sort: high confidence first, then by type
    rows.sort(key=lambda r: ({"high": 0, "medium": 1, "low": 2}.get(r.get("confidence", "low"), 2), r.get("type", "")))
    return rows

def build_function_details(raw: Dict[str, Any], ctx: Dict[str, Dict[str, Any]], findings: List[Dict[str, Any]], chains: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Build a UI-friendly function navigation map.

    Direct API calls, internal callees and related evidence are separated so the
    analyst does not confuse FUN_xxx labels with resolved Windows APIs.
    """
    findings_by_fn: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for f in findings:
        findings_by_fn[f.get("function")].append(f)
    chains_by_fn: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ch in chains:
        chains_by_fn[ch.get("function")].append(ch)

    out: Dict[str, Dict[str, Any]] = {}
    for fname, c in ctx.items():
        fn = c.get("function", {}) or {}
        entry = fn.get("entry")
        instruction_addrs = [a for a in c.get("instruction_addresses", []) if a]
        direct_api_calls = sorted(c.get("api_calls", []), key=lambda x: hex_int(x.get("address")))
        api_names = sorted(set(call.get("api") for call in direct_api_calls if call.get("api")))
        direct_api_mentions = []
        for api, mentions in (c.get("api_mentions", {}) or {}).items():
            if api not in api_names:
                direct_api_mentions.extend(mentions[:4])
        internal_callees = []
        for callee in fn.get("callees", []) or []:
            if is_internal_symbol(callee) or str(callee).startswith(("FUN_", "SUB_")):
                internal_callees.append(callee)
        direct_findings = findings_by_fn.get(fname, [])
        out[fname] = {
            "name": fname,
            "entry": entry,
            "start": entry or (min(instruction_addrs, key=hex_int) if instruction_addrs else None),
            "end": max(instruction_addrs, key=hex_int) if instruction_addrs else None,
            "instruction_count": len(instruction_addrs),
            "direct_api_calls": direct_api_calls,
            "direct_api_names": api_names,
            "direct_api_mentions": direct_api_mentions,
            "direct_strings": c.get("string_evidence", [])[:50],
            "internal_callees": sorted(set(internal_callees)),
            "callers": sorted(set(fn.get("callers", []) or [])),
            "callees": sorted(set(fn.get("callees", []) or [])),
            "strings": sorted(c.get("strings", []))[:40],
            "related_findings": [{
                "behavior": f.get("behavior"),
                "severity": f.get("severity"),
                "confidence": f.get("confidence"),
                "addresses": f.get("addresses", []),
                "why": f.get("analyst_guidance", {}).get("why_important"),
                "evidence_strength": f.get("evidence_model", {}).get("evidence_strength"),
                "direct_evidence": f.get("direct_evidence"),
                "inferred_evidence": f.get("inferred_evidence"),
                "confidence_reason": f.get("confidence_reason"),
            } for f in direct_findings],
            "related_chains": [{
                "behavior": ch.get("behavior"),
                "severity": ch.get("severity"),
                "confidence": ch.get("confidence"),
                "hypothesis": ch.get("chain_hypothesis"),
            } for ch in chains_by_fn.get(fname, [])],
            "navigation_hint": f"You are inside {fname}. Direct API calls are listed separately from internal callees. Use API call rows as breakpoint targets; use internal callees to continue the call path.",
        }
    return out

def build_analyst_workflow(findings: List[Dict[str, Any]], chains: List[Dict[str, Any]], breakpoints: List[Dict[str, Any]], iocs: Dict[str, List[Dict[str, str]]]) -> Dict[str, Any]:
    top = findings[0] if findings else None
    if not top:
        return {
            "priority": "No strong semantic finding yet.",
            "next_steps": ["Check API tab for resolved imports.", "Improve import resolution if many DAT_/IAT calls remain unresolved.", "Run dynamic baseline watchers if static signal is weak."],
            "top_function": None,
        }
    g = top.get("analyst_guidance", {})
    return {
        "priority": f"Start with {top.get('function')} because it matched {top.get('behavior')}.",
        "top_function": top.get("function"),
        "why": g.get("why_important"),
        "break_here_first": g.get("primary_breakpoint"),
        "run_watchers": g.get("frida_watchers", []),
        "dump_these": g.get("buffers_to_dump", []),
        "expect_iocs": g.get("expected_iocs", []),
        "next_steps": g.get("next_actions", []),
        "top_chain": chains[0] if chains else None,
        "top_breakpoints": breakpoints[:8],
        "current_iocs": iocs,
    }


def enrich_basic_blocks(raw: Dict[str, Any], instructions: List[Dict[str, Any]], fn_class_map: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    by_addr = {i.get("address"): i for i in instructions if i.get("address")}
    out: Dict[str, Any] = {}
    for fname, graph in (raw.get("basic_blocks") or {}).items():
        g = dict(graph)
        nodes = []
        for n in g.get("nodes", []) or []:
            node = dict(n)
            enriched_instr = []
            node_tags: Set[str] = set()
            node_code_class = fn_class_map.get(fname, {}).get("code_class", "unknown")
            for bi in node.get("instructions", []) or []:
                ii = by_addr.get(bi.get("address"))
                item = dict(bi)
                if ii:
                    item.update({k: ii.get(k) for k in ("section", "section_class", "code_class", "resolved_api", "resolved_target", "behavior", "severity", "semantic_tags") if k in ii})
                    node_tags.update(ii.get("semantic_tags") or [])
                    node_code_class = ii.get("code_class") or node_code_class
                enriched_instr.append(item)
            node["instructions"] = enriched_instr
            node["semantic_tags"] = sorted(node_tags)
            node["code_class"] = node_code_class
            if not node.get("section") and enriched_instr:
                node["section"] = enriched_instr[0].get("section")
            nodes.append(node)
        g["nodes"] = nodes
        out[fname] = g
    return out

def enrich(raw: Dict[str, Any]) -> Dict[str, Any]:
    enriched_functions, fn_class_map = enrich_code_classes(raw)
    raw = {**raw, "functions": enriched_functions}
    ctx = collect_function_context(raw)
    findings = build_findings(raw, ctx)
    behavior_chains = build_behavior_chains(raw, ctx, findings)
    function_summaries = build_function_summaries(raw, ctx, findings, behavior_chains)
    function_details = build_function_details(raw, ctx, findings, behavior_chains)
    instructions = annotate_instructions(raw, findings)
    for item in instructions:
        item["code_class"] = classify_instruction_code(item, fn_class_map)
        if item["code_class"] in {"compiler_runtime", "import_thunk", "system_api"}:
            tags = set(item.get("semantic_tags") or [])
            tags.add(item["code_class"])
            item["semantic_tags"] = sorted(tags)
    basic_blocks = enrich_basic_blocks(raw, instructions, fn_class_map)
    breakpoint_candidates = build_breakpoint_candidates({**raw, "instructions": instructions}, findings)
    api_counter = Counter()
    for c in ctx.values():
        api_counter.update(c["apis"])
    iocs = extract_iocs(raw)
    ioc_function_map = build_ioc_function_map(raw, ctx, iocs)
    analyst_workflow = build_analyst_workflow(findings, behavior_chains, breakpoint_candidates, iocs)
    interprocedural_graph = build_interprocedural_graph(raw, ctx, function_summaries, findings)
    return {
        "schema_version": "fridascope.semantic_disasm.v7",
        "engine": {"base": "ghidra-headless", "enrichment": "fridascope-semantic-rules-v7-interprocedural-graph"},
        "sample": raw.get("sample", {}),
        "analyst_workflow": analyst_workflow,
        "executive_summary": {
            "finding_count": len(findings),
            "high_count": sum(1 for f in findings if f.get("severity") == "high"),
            "medium_count": sum(1 for f in findings if f.get("severity") == "medium"),
            "low_count": sum(1 for f in findings if f.get("severity") == "low"),
            "top_behaviors": [f.get("behavior") for f in findings[:6]],
            "top_functions": [{"name": f.get("name"), "entry": f.get("entry"), "severity": f.get("severity"), "summary": f.get("summary")} for f in function_summaries[:8]],
        },
        "sections": raw.get("sections", []),
        "functions": raw.get("functions", []),
        "function_details": function_details,
        "function_summaries": function_summaries,
        "instructions": instructions,
        "imports": raw.get("imports", []),
        "exports": raw.get("exports", []),
        "basic_blocks": basic_blocks,
        "api_index": [{"api": k, "function_count": v} for k, v in api_counter.most_common()],
        "strings": raw.get("strings", []),
        "iocs": iocs,
        "ioc_function_map": ioc_function_map,
        "xrefs": raw.get("xrefs", []),
        "findings": findings,
        "behavior_chains": behavior_chains,
        "interprocedural_graph": interprocedural_graph,
        "breakpoint_candidates": breakpoint_candidates,
        "raw_stats": {
            "function_count": len(raw.get("functions", [])), "instruction_count": len(raw.get("instructions", [])),
            "section_count": len(raw.get("sections", [])),
            "user_code_function_count": sum(1 for f in raw.get("functions", []) if f.get("code_class") == "user_code"),
            "runtime_helper_function_count": sum(1 for f in raw.get("functions", []) if f.get("code_class") == "compiler_runtime"),
            "import_thunk_function_count": sum(1 for f in raw.get("functions", []) if f.get("code_class") == "import_thunk"),
            "import_count": len(raw.get("imports", [])), "export_count": len(raw.get("exports", [])), "basic_block_function_count": len(raw.get("basic_blocks", {})), "string_count": len(raw.get("strings", [])),
            "xref_count": len(raw.get("xrefs", [])), "finding_count": len(findings),
            "behavior_chain_count": len(behavior_chains),
            "breakpoint_candidate_count": len(breakpoint_candidates), "ioc_count": sum(len(v) for v in iocs.values()),
            "interprocedural_node_count": interprocedural_graph["stats"]["node_count"],
            "interprocedural_edge_count": interprocedural_graph["stats"]["edge_count"],
        },
    }

def main() -> int:
    ap = argparse.ArgumentParser(description="Enrich Ghidra semantic disassembly JSON")
    ap.add_argument("--input", required=True, help="Raw Ghidra JSON from ExportSemanticDisasm.py")
    ap.add_argument("--out", required=True, help="Enriched semantic JSON output")
    args = ap.parse_args()
    raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
    enriched = enrich(raw)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(enriched, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
