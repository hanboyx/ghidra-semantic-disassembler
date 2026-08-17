#!/usr/bin/env python3
"""FridaScope semantic enrichment layer for Ghidra headless JSON.

Consumes raw Ghidra export and produces analyst-facing output:
- resolved API/import evidence per function
- behavior findings
- function summaries ranked by suspicion
- analyst guidance: why this matters, where to break, which behavior to observe,
  which buffer to dump, and which IOC to expect
- call chain / behavior chain guidance for triage workflows
- breakpoint candidates for Frida/x64dbg/IDA follow-up
- instruction coloring tags
"""
from __future__ import annotations

import argparse
import base64
import binascii
import bisect
import json
import math
import re
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from api_knowledge_base import (
    get_api_knowledge, action_for_api as kb_action_for_api, chain_role_for_api,
    parameter_tracking_for_api, return_tracking_for_api, expected_iocs_for_api,
    dump_targets_for_api, behavior_hints_for_api,
)
from analysis_scope import assess_rules, build_scope_assessment
from go_language_api import GO_BEHAVIOR_API_NAMES, resolve_go_language_api
from pipeline import SEMANTIC_SCHEMA_VERSION, analyze_pcode, run_static_pipeline
from rule_loader import load_default_rule_pack
from toolchain import detect_toolchain, go_symbol_class

# The only place the output schema version is defined. Bump it on any breaking
# change to the emitted document, and update docs/SCHEMA.md in the same commit —
# tests/test_enricher_smoke.py fails if the two disagree.
SCHEMA_VERSION = SEMANTIC_SCHEMA_VERSION

SEVERITY_ORDER = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
BAD_SYMBOL_RE = re.compile(r"^(DAT|LAB|UNK|PTR|OFF|BYTE|WORD|DWORD|QWORD)_[0-9a-fA-F]+$", re.I)
DATA_LABEL_RE = re.compile(
    r"^(?:s|u|us|w|str|string|image|resource|guid|clsid|iid|rdata|data|const)_.+_(?:0x)?[0-9a-f]{5,16}$",
    re.I,
)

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
    "getmodulehandlea": "GetModuleHandleA", "getmodulehandlew": "GetModuleHandleW",
    "openprocesstoken": "OpenProcessToken", "lookupprivilegevaluea": "LookupPrivilegeValueA", "lookupprivilegevaluew": "LookupPrivilegeValueW", "adjusttokenprivileges": "AdjustTokenPrivileges",
    "findresourcea": "FindResourceA", "findresourcew": "FindResourceW", "loadresource": "LoadResource", "sizeofresource": "SizeofResource", "lockresource": "LockResource",
    "regopenkeyexa": "RegOpenKeyExA", "regopenkeyexw": "RegOpenKeyExW",
    "getfiletime": "GetFileTime", "setfiletime": "SetFileTime",
    "findfirstfilea": "FindFirstFileA", "findfirstfilew": "FindFirstFileW", "findnextfilea": "FindNextFileA", "findnextfilew": "FindNextFileW",
    "urldownloadtofilea": "URLDownloadToFileA", "urldownloadtofilew": "URLDownloadToFileW",
    "internetreadfile": "InternetReadFile", "winhttpreaddata": "WinHttpReadData",
    "createtoolhelp32snapshot": "CreateToolhelp32Snapshot", "process32firsta": "Process32FirstA", "process32firstw": "Process32FirstW",
    "process32nexta": "Process32NextA", "process32nextw": "Process32NextW",
    "findwindowa": "FindWindowA", "findwindoww": "FindWindowW",
    "addvectoredexceptionhandler": "AddVectoredExceptionHandler",
    "getthreadcontext": "GetThreadContext", "ntgetcontextthread": "NtGetContextThread",
    "zwgetcontextthread": "ZwGetContextThread", "ntyieldexecution": "NtYieldExecution",
}
API_SCAN_RE = re.compile(r"\b(" + "|".join(re.escape(k) for k in sorted(API_ALIASES.keys(), key=len, reverse=True)) + r")\b", re.I)

SYSTEM_LIBRARY_NAMES = {
    "kernel32", "kernelbase", "ntdll", "advapi32", "user32", "gdi32", "ws2_32",
    "wininet", "winhttp", "crypt32", "bcrypt", "ole32", "oleaut32", "shell32",
    "msvcrt", "ucrtbase", "vcruntime", "api-ms-win-core", "sechost", "rpcrt4",
}
RUNTIME_NAME_PATTERNS = re.compile(
    r"(?i)^(?:__security_|__scrt|_+crt|__cxx|_+call_report|_+raise_|_+report_gs|"
    r"_?invoke_watson|_?getptd|_?localeupdate|_?doserrno|_?fileno|_?(?:un)?lock_fhandle|"
    r"_?initmultiplemonitorstubs|_+is_lfh_enabled|_+encode_pointer|_+decode_pointer|"
    r"_+initptd|_+mtinit|_+ms_p5_mp_test_fdiv|"
    r"_+write_nolock|write_(?:double|text)_.*_nolock|expand_argument_wildcards|"
    r"_seh_(?:prolog|epilog)|_initterm|_crt|_guard_|_except_handler|_?seh_|_?eh4_|"
    r"__gshandler|__chkstk|__acrt|__vcrt|__dcrt|memcpy|memset|memmove|strcpy|strlen|strcmp|operator new|operator delete)"
)
RUNTIME_EXACT_NAMES = {
    "try_get_function", "capture_current_context", "capture_previous_context",
    "invoke_watson", "getptd", "localeupdate", "doserrno", "fileno", "unlock_fhandle",
}
RUNTIME_API_EXACT_NORMALIZED = {
    "lock", "unlock", "read", "write", "close", "flush", "commit", "onexit",
    "filbuf", "flsbuf", "freebuf", "callnewh", "invalidparameter", "amsgexit",
    "nmsgwrite", "cinit", "cexit", "heapinit", "ioinit", "mtinit", "mtinitlocks",
    "initterm", "initterme", "securityinitcookie", "xcpfilter",
    "mallocbase", "callocbase", "reallocbase", "recallocbase", "freebase", "msizebase",
    "invokewatson", "getptd", "getptdnoexit", "localeupdate", "doserrno", "fileno",
    "unlockfhandle", "raiseexc", "initmultiplemonitorstubs", "islfhenabled",
    "encodepointer", "decodepointer", "initptd", "msp5mptestfdiv",
    "lockfhandle", "sehfilterexe",
}
RUNTIME_API_FAMILY_PREFIXES = (
    "acrt", "scrt", "vcrt", "dcrt", "crt", "guarddispatch", "guardcheck",
    "securityinit", "reportsecurity", "raiseexc", "registeronexit",
    "executeonexit", "configureargv", "updatetlocinfo", "setmbcpnolock",
    "callreport", "sehprolog", "sehepilog", "eh4",
)
TYPE_FIELD_LABEL_RE = re.compile(
    r"^(?:IMAGE_[A-Z0-9_]+|PEB|TEB|DOS_HEADER|NT_HEADERS)(?:_[0-9a-fA-F]+)?(?:_[A-Za-z][A-Za-z0-9_]*)?$",
    re.I,
)

def classify_code_object(obj: Dict[str, Any], toolchain: Optional[Dict[str, Any]] = None) -> str:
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
    go_class, _ = go_symbol_class(name, toolchain or obj.get("toolchain") or {})
    if go_class:
        return go_class
    if (
        RUNTIME_NAME_PATTERNS.search(name) or lname in RUNTIME_EXACT_NAMES
        or bool(obj.get("is_library"))
        or bool((obj.get("runtime_classification") or {}).get("is_runtime_support"))
    ):
        return "compiler_runtime"
    if any(lib in lname for lib in SYSTEM_LIBRARY_NAMES):
        return "system_api"
    if imports and len(imports) <= 2 and (lname.startswith("thunk_") or lname.startswith("jmp_")):
        return "import_thunk"
    if section_class == "code" or section in {".text", "text", "code"}:
        return "user_code"
    return "unknown"


def is_runtime_api_name(value: Any) -> bool:
    """Reject CRT helper symbols from the behavior-facing API index."""
    name = str(value or "").split("!")[-1].split("::")[-1]
    normalized = re.sub(r"[^a-z0-9]", "", name.lower())
    return bool(
        normalized in RUNTIME_API_EXACT_NORMALIZED
        or normalized.startswith(RUNTIME_API_FAMILY_PREFIXES)
        or normalized.endswith(("nolock", "crt"))
    )


def code_classification_evidence(
    obj: Dict[str, Any], code_class: str, toolchain: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Explain code classification without treating any one classifier as truth."""
    name = str(obj.get("name") or obj.get("function") or "")
    lname = name.lower()
    sources = []
    runtime = obj.get("runtime_classification") or {}
    go_class, go_reason = go_symbol_class(name, toolchain or obj.get("toolchain") or {})
    if obj.get("is_library"):
        sources.append("ghidra_library_function")
    sources.extend(str(item) for item in runtime.get("reasons") or [])
    if RUNTIME_NAME_PATTERNS.search(name) or lname in RUNTIME_EXACT_NAMES:
        sources.append("runtime_name_pattern")
    if go_class == code_class and go_reason:
        sources.append(go_reason)
    if obj.get("is_thunk"):
        sources.append("ghidra_thunk")
    if str(obj.get("section_class") or "").lower() == "import":
        sources.append("import_section")
    sources = sorted(set(sources))
    if code_class == "compiler_runtime":
        confidence = 98 if "ghidra_library_function" in sources and len(sources) > 1 else 92 if sources else 70
    elif code_class in {"import_thunk", "system_api"}:
        confidence = 95
    elif code_class == "user_code":
        confidence = 80
    else:
        confidence = 45
    return {
        "class": code_class,
        "confidence": confidence,
        "sources": sources or ["section_and_symbol_context"],
        "classifier": "multi_signal_runtime_classifier_v2",
        "fid_available": bool(obj.get("is_library") or "fid_match" in sources),
    }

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

def enrich_code_classes(
    raw: Dict[str, Any], toolchain: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    enriched_functions: List[Dict[str, Any]] = []
    fn_map: Dict[str, Dict[str, Any]] = {}
    for fn in raw.get("functions", []):
        item = dict(fn)
        item["code_class"] = classify_code_object(item, toolchain)
        item["code_classification"] = code_classification_evidence(item, item["code_class"], toolchain)
        item["is_user_code"] = item["code_class"] == "user_code"
        if item.get("name"):
            fn_map[item["name"]] = item
        enriched_functions.append(item)
    return enriched_functions, fn_map

# Rules are versioned data, not engine code.
RULE_PACK = load_default_rule_pack()
RULES = RULE_PACK["rules"]
RULE_API_NAMES = frozenset(
    str(api) for rule in RULES for group in rule.get("groups") or [] for api in group
)

GUIDANCE = {
    "dynamic_api_resolution": {
        "look_at": "API resolver function and callers that consume resolved function pointers.",
        "why": "Malware often hides imports and resolves APIs at runtime. This can indicate unpacking, staged behavior, or import-obfuscation.",
        "behavior_hints": ["dynamic_api_resolution", "unpacking"],
        "dump": ["Resolved DLL names", "resolved API names", "function pointer return values"],
        "expect_iocs": ["DLL names", "API names", "API hash constants", "late-loaded modules"],
        "next": ["Break on GetProcAddress/LdrGetProcedureAddress.", "Log lpProcName/hash source and returned pointer.", "Follow callers that immediately call the resolved pointer."],
    },
    "process_injection": {
        "look_at": "Remote process access → remote allocation/write → remote thread/APC execution chain.",
        "why": "This API sequence is a strong candidate for classic process injection.",
        "behavior_hints": ["process_injection", "memory_activity"],
        "dump": ["WriteProcessMemory/NtWriteVirtualMemory buffer", "remote allocation base", "thread start address", "MZ/PE or shellcode bytes"],
        "expect_iocs": ["Injected PE header", "shellcode bytes", "target PID/process name", "thread start address"],
        "next": ["Break on WriteProcessMemory/NtWriteVirtualMemory and dump lpBuffer.", "Break on CreateRemoteThread/NtCreateThreadEx and compare startAddress with remote allocation.", "Check if buffer starts with MZ or high-entropy shellcode."],
    },
    "remote_write_staging": {
        "look_at": "Remote process handle and remote write calls.",
        "why": "Remote write may be an injection stage even when the execution primitive is hidden or resolved dynamically.",
        "behavior_hints": ["process_injection", "memory_activity"],
        "dump": ["WriteProcessMemory/NtWriteVirtualMemory buffer", "target process handle/PID"],
        "expect_iocs": ["Injected buffer", "target process", "remote base address"],
        "next": ["Dump remote-write buffer.", "Search following call chain for CreateRemoteThread, QueueUserAPC, SetThreadContext or indirect call."],
    },
    "process_hollowing": {
        "look_at": "Suspended process creation, unmap, remote write, context modification and resume.",
        "why": "This sequence is consistent with process hollowing / RunPE behavior.",
        "behavior_hints": ["process_hollowing", "process_injection"],
        "dump": ["replacement PE image", "SetThreadContext context", "new entry point"],
        "expect_iocs": ["unpacked payload PE", "created suspended process", "image base replacement"],
        "next": ["Break on CreateProcess with CREATE_SUSPENDED.", "Dump buffers passed to WriteProcessMemory.", "Inspect ResumeThread target context."],
    },
    "unpacking_shellcode": {
        "look_at": "Memory allocation/protection followed by indirect call/jump.",
        "why": "Allocating memory, making it executable and transferring control is common in unpacking/shellcode loaders.",
        "behavior_hints": ["memory_activity", "unpacking"],
        "dump": ["VirtualAlloc/NtAllocateVirtualMemory region", "buffer before/after VirtualProtect", "RX/RWX memory region"],
        "expect_iocs": ["unpacked PE", "shellcode", "decoded config strings"],
        "next": ["Break on VirtualAlloc/VirtualProtect.", "Dump region when protection becomes executable.", "Set breakpoint at indirect call/jump target."],
    },
    "memory_exec_transition": {
        "look_at": "Memory protection transitions around VirtualProtect/NtProtectVirtualMemory.",
        "why": "Executable transitions may reveal unpacked code or runtime-generated shellcode.",
        "behavior_hints": ["memory_activity"],
        "dump": ["memory region whose protection becomes RX/RWX"],
        "expect_iocs": ["unpacked code region", "shellcode bytes"],
        "next": ["Track oldProtect/newProtect.", "Dump region after protection change.", "Disassemble dumped region separately."],
    },
    "registry_persistence": {
        "look_at": "Registry set-value calls and strings around Run/RunOnce locations.",
        "why": "Run/RunOnce values are common persistence locations.",
        "behavior_hints": ["registry_persistence"],
        "dump": ["registry key path", "value name", "value data"],
        "expect_iocs": ["autorun key", "payload path", "persistence value name"],
        "next": ["Break on RegSetValueEx/NtSetValueKey.", "Capture full key/value/data.", "Map written path to dropped file if available."],
    },
    "http_c2": {
        "look_at": "WinINet/WinHTTP open/connect/request/send sequence.",
        "why": "This sequence often maps to downloader or HTTP C2 behavior.",
        "behavior_hints": ["network_http"],
        "dump": ["hostname", "URI path", "headers", "POST body", "response buffer"],
        "expect_iocs": ["domain", "URL", "URI path", "User-Agent", "HTTP method"],
        "next": ["Break on InternetConnect/WinHttpConnect for host/port.", "Break on HttpSendRequest/WinHttpSendRequest for URI/body.", "Correlate response buffer with crypto/decode functions."],
    },
    "socket_network": {
        "look_at": "DNS/getaddrinfo/connect and send/recv sequence.",
        "why": "Raw socket APIs can indicate custom C2 protocol or beaconing.",
        "behavior_hints": ["network_socket"],
        "dump": ["destination IP/port", "send payload", "recv response"],
        "expect_iocs": ["IP", "port", "binary protocol payload", "beacon interval"],
        "next": ["Break on connect/WSAConnect.", "Dump send/recv buffers.", "Check if payload is encrypted and correlate with crypto API calls."],
    },
    "crypto_config": {
        "look_at": "Crypto API call sites and callers that use decrypted output.",
        "why": "Malware commonly decrypts embedded configuration, C2 endpoints or payloads at runtime.",
        "behavior_hints": ["crypto_runtime_decode"],
        "dump": ["CryptDecrypt/BCryptDecrypt output buffer", "result length", "plaintext preview", "key material if available"],
        "expect_iocs": ["domain", "URL", "IP", "campaign id", "mutex", "bot id", "embedded PE/payload"],
        "next": ["Break/hook CryptDecrypt or BCryptDecrypt.", "Dump output buffer after the API returns successfully.", "Run IOC extraction over plaintext and dumped buffers."],
    },
    "anti_debug": {
        "look_at": "Debugger-check API and conditional branches after return value is tested.",
        "why": "Anti-debug checks may hide later behavior or terminate execution under analysis.",
        "behavior_hints": ["anti_debug"],
        "dump": ["return value", "branch destination", "exit path"],
        "expect_iocs": ["analysis-evasion branch", "early termination behavior"],
        "next": ["Break on IsDebuggerPresent/CheckRemoteDebuggerPresent/NtQueryInformationProcess.", "Force benign return value and compare behavior.", "Inspect conditional jump immediately after the check."],
    },
    "exception_anti_analysis": {
        "look_at": "Exception/unwind helper function and surrounding control flow.",
        "why": "Can be compiler/runtime noise, but unusual use may indicate exception-driven anti-analysis.",
        "behavior_hints": ["anti_debug"],
        "dump": ["context record", "exception path", "return address chain"],
        "expect_iocs": ["exception-based control flow", "anti-analysis bypass point"],
        "next": ["Treat as low priority unless paired with debugger checks or abnormal control flow.", "Inspect callers rather than this helper alone."],
    },
    "thread_context_anti_debug": {
        "look_at": "Thread-context lookup, indirect invocation and the CONTEXT fields consumed afterward.",
        "why": "Thread-context inspection can expose debugger state, but a resolver-name string alone does not prove the indirect target.",
        "behavior_hints": ["anti_debug", "environment_evasion"],
        "dump": ["CONTEXT flags", "debug-register fields", "resolved function pointer"],
        "expect_iocs": ["thread-context anti-debug branch"],
        "next": ["Resolve the indirect call target.", "Verify CONTEXT flags and DR0-DR7 consumers before promoting confidence."],
    },
    "timing_yield_evasion": {
        "look_at": "Yield/timing calls inside repeated or backward control flow.",
        "why": "Repeated scheduler yields can distort timing or expose debugger/sandbox scheduling behavior.",
        "behavior_hints": ["anti_debug", "environment_evasion"],
        "dump": ["iteration count", "elapsed time", "branch result"],
        "expect_iocs": ["timing-evasion gate"],
        "next": ["Count runtime iterations.", "Compare the branch outcome with and without instrumentation."],
    },
    "seh_control_flow_evasion": {
        "look_at": "Deliberate exception site, filter/handler and resumed control-flow target.",
        "why": "An intentional exception paired with explicit Try/Except metadata is stronger than ordinary compiler unwind support.",
        "behavior_hints": ["anti_debug", "exception_evasion"],
        "dump": ["exception record", "context record", "resume address"],
        "expect_iocs": ["exception-driven control-flow gate"],
        "next": ["Break at the real INT3/ICEBP instruction.", "Trace the selected exception handler and continuation."],
    },
    "keylogging_stealer": {
        "look_at": "Keyboard/clipboard collection loops and exfiltration path.",
        "why": "Keyboard state and clipboard APIs are common in stealers and keyloggers.",
        "behavior_hints": ["keylogging_clipboard"],
        "dump": ["clipboard data", "captured keystroke buffer", "destination network write"],
        "expect_iocs": ["clipboard content access", "keylog buffer", "exfil endpoint"],
        "next": ["Break on GetAsyncKeyState/GetClipboardData.", "Follow buffer to file/network write."],
    },
    "screenshot_capture": {
        "look_at": "Screen/device-context capture calls and later file/network write.",
        "why": "Screen capture APIs can indicate RAT surveillance capability.",
        "behavior_hints": ["screen_capture"],
        "dump": ["bitmap buffer", "image file output", "network exfil buffer"],
        "expect_iocs": ["screenshot bitmap", "image save path", "C2 upload endpoint"],
        "next": ["Break on BitBlt/GetDIBits/PrintWindow.", "Follow bitmap buffer to WriteFile/send/HttpSendRequest."],
    },
    "debug_privilege": {
        "look_at": "Token handle, requested privilege LUID, attributes and return values across the three-call sequence.",
        "why": "Enabling SeDebugPrivilege can unlock access to protected processes, but the later use of that privilege must still be proven.",
        "behavior_hints": ["privilege_escalation"], "dump": ["token handle", "TOKEN_PRIVILEGES", "previous privilege state"],
        "expect_iocs": ["SeDebugPrivilege", "subsequently opened PID/process"],
        "next": ["Break on AdjustTokenPrivileges.", "Confirm ERROR_NOT_ALL_ASSIGNED is not returned.", "Follow the token-enabled path to OpenProcess or service access."],
    },
    "embedded_resource_drop": {
        "look_at": "Resource identifier/type and the exact buffer passed from LockResource/LoadResource into WriteFile.",
        "why": "An embedded object is materialized on disk; its type, output path and later consumer establish intent.",
        "behavior_hints": ["file_activity"], "dump": ["resource bytes", "output path", "WriteFile buffer"],
        "expect_iocs": ["resource identifier", "dropped-file SHA256", "output path"],
        "next": ["Dump the resource buffer before WriteFile.", "Hash and inspect the dropped artifact.", "Follow references to the output path and any process launch."],
    },
    "uac_policy_tamper": {
        "look_at": "Full registry key, value name, type and bytes supplied to the registry write.",
        "why": "Changing UAC/security policy can weaken host protections and materially alter later execution.",
        "behavior_hints": ["security_policy_tamper", "defense_evasion"], "dump": ["registry key", "value name", "value data"],
        "expect_iocs": ["Policies\\System", "ConsentPromptBehaviorAdmin", "DWORD policy value"],
        "next": ["Break on RegSetValueEx/NtSetValueKey.", "Record the exact DWORD and previous value.", "Check whether elevation or reboot/logon is required."],
    },
    "timestamp_manipulation": {
        "look_at": "Source and destination file handles plus creation/access/write timestamps.",
        "why": "Copying or changing timestamps may hide a dropped artifact or preserve metadata during replacement.",
        "behavior_hints": ["file_activity"], "dump": ["file paths", "original FILETIME values", "new FILETIME values"],
        "expect_iocs": ["timestamp source file", "modified destination file"],
        "next": ["Correlate both handles with CreateFile paths.", "Compare old/new timestamps.", "Do not label timestomping if values are merely restored after a benign copy."],
    },
    "process_launch": {
        "look_at": "Application path, full command line, creation flags and returned PID/TID.",
        "why": "A process launch is an execution boundary; command line and flags determine whether it is ordinary execution or a staging primitive.",
        "behavior_hints": ["file_activity"], "dump": ["command line", "environment", "PROCESS_INFORMATION"],
        "expect_iocs": ["child image path", "arguments", "child PID"],
        "next": ["Break on CreateProcess.", "Capture the complete mutable command-line buffer.", "Follow the child only after confirming successful return."],
    },
    "file_enumeration": {
        "look_at": "Search pattern and every returned WIN32_FIND_DATA path.",
        "why": "The path pattern reveals collection, propagation, cleanup or targeting scope.",
        "behavior_hints": ["file_activity"], "dump": ["search pattern", "matched paths"],
        "expect_iocs": ["target extensions", "directories", "excluded names"],
        "next": ["Capture the FindFirstFile pattern.", "Follow each matched path to read/write/delete/encrypt operations."],
    },
    "download_execute": {
        "look_at": "Network response buffer, file write destination, and child process command line across the bounded call path.",
        "why": "Retrieval, materialization and execution form a high-value chain only if the same artifact is shown to flow through all stages.",
        "behavior_hints": ["network_http", "file_activity"], "dump": ["response bytes", "written file", "command line"],
        "expect_iocs": ["download URL/host", "payload path", "payload SHA256", "child PID"],
        "next": ["Correlate buffer hashes/paths between network and WriteFile.", "Confirm CreateProcess receives that path.", "Treat the static composition as a hypothesis until data flow is validated."],
    },
    "process_discovery": {
        "look_at": "Snapshot flags, returned PROCESSENTRY32 names/PIDs and downstream comparisons.",
        "why": "Process enumeration becomes meaningful when selected names drive termination, injection or evasion.",
        "behavior_hints": ["process_discovery"], "dump": ["process names", "PIDs", "snapshot flags"],
        "expect_iocs": ["target process names", "security-tool process names"],
        "next": ["Break on Process32Next.", "Capture each process name/PID.", "Follow comparisons and actions on matched entries."],
    },
    "process_termination": {
        "look_at": "The enumerated process name/PID, OpenProcess access mask and TerminateProcess handle.",
        "why": "A discovery-to-termination chain may disable defensive software or competing processes.",
        "behavior_hints": ["process_discovery", "process_termination", "defense_evasion"],
        "dump": ["selected process name", "PID", "exit code"], "expect_iocs": ["terminated process name"],
        "next": ["Prove the enumerated PID owns the terminated handle.", "Record the name filter and requested access rights."],
    },
    "analysis_tool_window_detection": {
        "look_at": "Every FindWindow class/title argument and the branch taken on a match.",
        "why": "Repeated probes for debugger or analysis-tool windows are a concrete environment-evasion signal.",
        "behavior_hints": ["environment_evasion", "anti_debug"], "dump": ["window class", "window title"],
        "expect_iocs": ["analysis-tool window names"],
        "next": ["Capture all FindWindow arguments.", "Map successful matches to exit, sleep or behavior suppression branches."],
    },
    "veh_exception_evasion": {
        "look_at": "VEH handler address, handler order, deliberate exception site and resumed execution target.",
        "why": "A registered VEH combined with an intentional exception can hide control flow or interfere with debugging.",
        "behavior_hints": ["exception_evasion", "anti_debug"], "dump": ["handler pointer", "exception record", "context record"],
        "expect_iocs": ["exception code", "resume address"],
        "next": ["Break on AddVectoredExceptionHandler.", "Break on the real deliberate-exception instruction.", "Trace handler return disposition."],
    },
    "composite_evasion": {
        "look_at": "The common function and branches that combine the independent evasion signals.",
        "why": "Multiple independent anti-analysis mechanisms in one user-code function are materially stronger than any individual API-presence signal.",
        "behavior_hints": ["defense_evasion", "environment_evasion", "anti_debug"],
        "dump": ["window names", "exception context", "resolved API names"],
        "expect_iocs": ["analysis-tool names", "exception code", "late-resolved APIs"],
        "next": ["Break at each contributing call site.", "Record which checks gate execution.", "Validate that the common function is reachable."],
    },
    "go_process_execution": {
        "look_at": "The user-code call site and the os/exec Cmd receiver fields consumed by Run/Start/Output.",
        "why": "The call crosses from user Go code into an execution method; unlike Command construction, this method can create a process.",
        "behavior_hints": ["process_execution"],
        "dump": ["executable path", "argument vector", "environment", "working directory"],
        "expect_iocs": ["command line", "dropped executable path"],
        "next": ["Recover the Cmd.Path and Cmd.Args values.", "Confirm that the call is reachable and inspect its returned error/output."],
    },
    "go_http_request": {
        "look_at": "The request/client values at the user-code call into Client.Do or a package-level request helper.",
        "why": "This boundary performs HTTP I/O; NewRequest alone is deliberately not treated as a dispatch.",
        "behavior_hints": ["network_http"],
        "dump": ["method", "URL", "headers", "body", "proxy"],
        "expect_iocs": ["URL", "domain", "user-agent", "authorization header"],
        "next": ["Recover the request URL and method.", "Follow the response body into decode, file-write, or execution consumers."],
    },
    "go_file_write": {
        "look_at": "The path, byte slice and permission mode passed from user code to os.WriteFile.",
        "why": "A direct file write is useful triage evidence but is common in benign software without suspicious path or data flow.",
        "behavior_hints": ["file_activity"],
        "dump": ["destination path", "written bytes", "permission mode"],
        "expect_iocs": ["dropped path", "payload hash"],
        "next": ["Recover the destination path.", "Correlate the buffer with network, embedded-resource, or decoded data."],
    },
}

SUSPICIOUS_API_BREAKPOINTS = set(API_ALIASES.values()) | set(GO_BEHAVIOR_API_NAMES)

def is_internal_symbol(value: Optional[str]) -> bool:
    if not value:
        return False
    s = str(value).strip()
    base = s.replace("::", "!").split("!")[-1]
    base = base.replace("__imp_", "").replace("_imp__", "")
    base = re.sub(r"^_+", "", base)
    base = re.sub(r"@[0-9]+$", "", base)
    base = re.sub(r"[^A-Za-z0-9_@]", "", base)
    return bool(re.match(r"^(FUN|SUB|LAB|DAT|UNK|PTR|OFF)_[0-9a-fA-F]+$", base, re.I))

def api_base(value: Optional[str]) -> Optional[str]:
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
    if not s or BAD_SYMBOL_RE.match(s) or DATA_LABEL_RE.match(s) or TYPE_FIELD_LABEL_RE.match(s) or is_internal_symbol(s):
        return None
    # Known APIs are canonicalized. Unknown external-looking names are kept,
    # but internal Ghidra labels such as FUN_/LAB_/DAT_ are never shown as APIs.
    return API_ALIASES.get(s.lower(), s)

def normalize_api_name(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    b = api_base(value)
    if not b:
        return None
    return b

def scan_apis(text: Optional[str]) -> Set[str]:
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
    mnemonic = str(ins.get("mnemonic") or "").strip().lower()
    # Instruction mnemonics are authoritative here.  Ghidra reference/flow
    # labels can associate a conditional branch with an API-bearing successor;
    # Jcc is never an API invocation or semantic breakpoint site.
    if not (mnemonic.startswith("call") or mnemonic == "jmp"):
        return None
    language_api = ins.get("language_api") or {}
    if language_api:
        return language_api.get("canonical_api") if language_api.get("behavior_trigger") else None
    if ins.get("internal_call_target"):
        return None
    api = normalize_api_name(
        ins.get("control_transfer_target") or ins.get("resolved_api") or ins.get("resolved_target")
    )
    if api:
        return api
    txt = "%s %s %s" % (ins.get("operands", ""), ins.get("text", ""), ins.get("raw_target", ""))
    found = scan_apis(txt)
    return sorted(found)[0] if found else None

def collect_function_context(
    raw: Dict[str, Any], toolchain: Optional[Dict[str, Any]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Collect per-function semantic context and preserve evidence provenance.

    api_calls     = instruction-level resolved CALL/JMP evidence with an address.
    api_mentions  = function/import/decompiler mentions. Useful but weaker than a direct call site.
    string_evidence = strings tied to the function with address/source metadata.
    """
    ctx: Dict[str, Dict[str, Any]] = {}
    known_functions = {str(fn.get("name")) for fn in raw.get("functions", []) or [] if fn.get("name")}
    for fn in raw.get("functions", []):
        name = fn.get("name") or fn.get("entry") or "unknown"
        apis: Set[str] = set()
        mentioned_apis: Set[str] = set()
        api_evidence: Dict[str, List[str]] = defaultdict(list)
        api_mentions: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        entry = fn.get("entry")

        for item in fn.get("imports", []) or []:
            raw_item_name = str(item).replace("::", "!").split("!")[-1]
            if raw_item_name in known_functions:
                continue
            scanned = scan_apis(str(item))
            if scanned:
                for api in scanned:
                    apis.add(api)
                    api_mentions[api].append({"api": api, "source": "function_imports", "address": entry, "raw": str(item)})
                continue
            api = normalize_api_name(item)
            if api:
                apis.add(api)
                api_mentions[api].append({"api": api, "source": "function_imports", "address": entry, "raw": str(item)})

        for api in scan_apis(fn.get("decompiled")):
            mentioned_apis.add(api)
            api_mentions[api].append({"api": api, "source": "decompiled_text", "address": entry, "raw": api})

        ctx[name] = {
            "function": fn,
            "apis": apis,
            "mentioned_apis": mentioned_apis,
            "api_evidence": api_evidence,
            "api_mentions": api_mentions,
            "strings": set(fn.get("strings", []) or []),
            "string_evidence": [],
            "instruction_hints": set(),
            "instruction_addresses": [],
            "api_calls": [], "language_api_calls": [],
            "calls": set(api for api in apis),
            "unresolved_import_calls": 0,
        }

    for ins in raw.get("instructions", []):
        fname = ins.get("function") or "external"
        if fname not in ctx:
            ctx[fname] = {"function": {"name": fname, "entry": None}, "apis": set(), "mentioned_apis": set(), "api_evidence": defaultdict(list), "api_mentions": defaultdict(list), "strings": set(), "string_evidence": [], "instruction_hints": set(), "instruction_addresses": [], "api_calls": [], "language_api_calls": [], "calls": set(), "unresolved_import_calls": 0}
        c = ctx[fname]
        addr = ins.get("address")
        c["instruction_addresses"].append(addr)
        raw_target_symbol = str(
            ins.get("control_transfer_target") or ins.get("resolved_target") or ins.get("resolved_function") or ""
        )
        raw_resolved_name = raw_target_symbol.replace("::", "!").split("!")[-1]
        caller_class = str((c.get("function") or {}).get("code_class") or "unknown")
        language_api = resolve_go_language_api(raw_target_symbol, caller_class, toolchain or {})
        if language_api:
            ins["language_api"] = language_api
            c["language_api_calls"].append({
                "address": addr, "caller": fname, "mnemonic": ins.get("mnemonic"), **language_api,
            })
            resolved = language_api.get("canonical_api") if language_api.get("behavior_trigger") else None
        else:
            resolved = instruction_api(ins)
        known_internal_name = raw_target_symbol if raw_target_symbol in known_functions else raw_resolved_name
        if known_internal_name in known_functions and not language_api:
            ins["internal_call_target"] = known_internal_name
            resolved = None
        if resolved:
            c["apis"].add(resolved)
            c["calls"].add(resolved)
            c["api_evidence"][resolved].append(addr)
            c["api_calls"].append({
                "address": addr, "api": resolved, "mnemonic": ins.get("mnemonic"),
                "operands": ins.get("operands"), "raw_target": ins.get("raw_target"),
                "source": "go_language_api_call" if language_api else "instruction_call",
                "language_api": language_api,
            })
        if not resolved and str(ins.get("mnemonic", "")).lower() == "call" and str(ins.get("raw_target") or ins.get("operands") or "").upper().find("DAT_") >= 0:
            c["unresolved_import_calls"] += 1
        mnemonic = str(ins.get("mnemonic", "")).lower()
        operands = str(ins.get("operands", "")).lower()
        flow_type = str(ins.get("flow_type") or "").lower()
        if mnemonic.startswith("j") and mnemonic != "jmp":
            target_match = re.search(r"(?:0x)?([0-9a-f]{6,16})", operands)
            if target_match:
                try:
                    branch_target = int(target_match.group(1), 16)
                except ValueError:
                    branch_target = 0
                if branch_target and branch_target < hex_int(addr):
                    c["instruction_hints"].add("backward_branch")
        if mnemonic in {"call", "jmp"} and re.search(r"\b(eax|ebx|ecx|edx|esi|edi|rax|rbx|rcx|rdx|rsi|rdi|r8|r9|r10|r11|r12|r13|r14|r15)\b", operands):
            c["instruction_hints"].add("call_reg" if mnemonic == "call" else "jmp_reg")
            c["instruction_hints"].add("indirect_call")
        elif mnemonic in {"call", "jmp"} and any(token in flow_type for token in ("computed", "indirect")):
            c["instruction_hints"].add("indirect_call")
        if mnemonic in {"int3", "icebp"} or (mnemonic == "int" and operands.strip() in {"3", "0x3"}):
            c["instruction_hints"].add("deliberate_exception")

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


def build_language_api_index(ctx: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Roll up direct language-library boundaries without indexing library internals."""
    grouped: Dict[str, Dict[str, Any]] = {}
    for c in ctx.values():
        for call in c.get("language_api_calls") or []:
            api = str(call.get("canonical_api") or "")
            if not api:
                continue
            row = grouped.setdefault(api, {
                "api": api,
                "language": call.get("language") or "go",
                "surface": call.get("surface") or "stdlib",
                "family": call.get("family"),
                "effect": call.get("effect"),
                "behavior_trigger": bool(call.get("behavior_trigger")),
                "call_count": 0,
                "callers": set(),
                "symbols": set(),
                "addresses": [],
            })
            row["call_count"] += 1
            if call.get("caller"):
                row["callers"].add(str(call["caller"]))
            if call.get("symbol"):
                row["symbols"].add(str(call["symbol"]))
            if call.get("address"):
                row["addresses"].append(str(call["address"]))
    output = []
    for row in grouped.values():
        output.append({
            **row,
            "caller_count": len(row["callers"]),
            "callers": sorted(row["callers"]),
            "symbols": sorted(row["symbols"]),
            "addresses": sorted(set(row["addresses"]), key=hex_int),
        })
    return sorted(output, key=lambda row: (not row["behavior_trigger"], row["api"]))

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
    minimum_calls = int(rule.get("min_api_call_count") or 0)
    if minimum_calls:
        matched_api_names = {api for group in rule.get("groups", []) for api in group if api in apis}
        call_count = sum(1 for call in c.get("api_calls", []) if call.get("api") in matched_api_names)
        if call_count < minimum_calls:
            return False, [], []
        evidence.append("%d direct API call sites" % call_count)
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
                call = next((
                    item for item in c.get("api_calls", [])
                    if item.get("api") == api and item.get("address") == addr
                ), {})
                rows.append({
                    "address": addr, "function": c.get("function", {}).get("name"),
                    "api": api, "breakpoint": f"bp {addr}",
                    "frida_target": api, "source": call.get("source") or "instruction_call",
                    "language_api": call.get("language_api"),
                })
    return rows

def build_analyst_guidance(rule_id: str, function_name: str, function_entry: Optional[str], evidence: List[str], addresses: List[str]) -> Dict[str, Any]:
    g = GUIDANCE.get(rule_id, {})
    primary_bp = addresses[0] if addresses else function_entry
    return {
        "look_at_function": function_name,
        "look_at_address": function_entry,
        "why_important": g.get("why", "This function matched a malware-analysis behavior rule."),
        "what_to_verify": g.get("look_at", "Verify whether the API sequence is actually reachable and data-dependent."),
        "because_apis": [x for x in evidence if x in RULE_API_NAMES],
        "breakpoint_addresses": addresses[:20],
        "primary_breakpoint": primary_bp,
        "x64dbg_breakpoints": [f"bp {a}" for a in addresses[:12]],
        "ida_breakpoints": [f"set breakpoint at {a}" for a in addresses[:12]],
        "behavior_hints": g.get("behavior_hints", []),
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
    evidence_apis = {e for e in evidence if e in RULE_API_NAMES}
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
                    "source": call.get("source") or "instruction_call",
                    "language_api": call.get("language_api"),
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

def calibrate_finding(rule: Dict[str, Any], c: Dict[str, Any], evidence_model: Dict[str, Any]) -> Tuple[str, int, Dict[str, Any]]:
    """Calibrate confidence from evidence quality; ATT&CK labels never contribute."""
    base = int(rule.get("confidence") or 0)
    direct = evidence_model.get("direct_evidence") or {}
    direct_calls = direct.get("api_calls") or []
    direct_strings = direct.get("strings") or []
    mentions = direct.get("api_mentions") or []
    high_ops = len((c.get("function") or {}).get("high_pcode") or [])
    high_complete = bool((c.get("function") or {}).get("high_pcode_complete"))
    confidence = base
    factors: List[Dict[str, Any]] = []
    if direct_calls:
        factors.append({"factor": "instruction_call_sites", "effect": 0, "count": len(direct_calls)})
    elif mentions:
        confidence -= 18
        factors.append({"factor": "function_call_summary_without_instruction_site", "effect": -18, "count": len(mentions)})
    if rule.get("string_regex") and direct_strings:
        confidence += 2
        factors.append({"factor": "function_local_required_string", "effect": 2, "count": len(direct_strings)})
    if rule.get("parameter_sensitive"):
        if high_ops:
            effect = 3 if high_complete else 0
            confidence += effect
            factors.append({"factor": "high_pcode_parameter_visibility", "effect": effect, "complete": high_complete})
        else:
            confidence = min(confidence, 78)
            factors.append({"factor": "parameter_flow_unavailable", "effect": "cap_78", "complete": False})
    confidence = max(20, min(95, confidence))
    severity = str(rule.get("severity") or "info")
    if severity == "critical" and not (direct_calls and high_ops and high_complete):
        severity = "high"
        factors.append({"factor": "critical_requires_complete_direct_parameter_evidence", "effect": "severity_high"})
    return severity, confidence, {
        "base_rule_confidence": base, "final_confidence": confidence, "factors": factors,
        "high_pcode_available": bool(high_ops), "high_pcode_complete": high_complete,
        "attack_mapping_present": bool((rule.get("attack") or {}).get("techniques")),
        "attack_mapping_used_for_confidence": False, "static_only_cap": 95,
    }


def build_findings(raw: Dict[str, Any], ctx: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for fname, c in ctx.items():
        if fname == "external":
            continue
        for rule in RULES:
            if rule.get("kind") == "composite":
                continue
            runtime_context = c.get("function", {}).get("code_class") == "compiler_runtime"
            if runtime_context and rule.get("id") != "dynamic_api_resolution":
                continue
            # MSVC's stack-cookie/report-gsfailure path captures unwind context,
            # records IsDebuggerPresent and terminates the process after a cookie
            # mismatch. API-presence-only rules used to promote that ubiquitous
            # compiler helper as the first malware anti-analysis gate.
            if rule.get("id") in {"anti_debug", "exception_anti_analysis"} and _v5_is_compiler_security_context(c):
                continue
            matched, evidence, addresses = rule_matches(rule, c)
            if not matched:
                continue
            guidance = build_analyst_guidance(rule["id"], fname, c["function"].get("entry"), evidence, addresses)
            evidence_model = evidence_model_for_rule(rule, fname, c, ctx, evidence)
            severity, confidence, confidence_model = calibrate_finding(rule, c, evidence_model)
            finding_scope = "behavior_candidate"
            exclude_from_rollups = False
            if runtime_context:
                severity = "info"
                confidence = min(confidence, 45)
                confidence_model["final_confidence"] = confidence
                confidence_model.setdefault("factors", []).append({
                    "factor": "compiler_runtime_context", "effect": "severity_info_confidence_cap_45"
                })
                finding_scope = "runtime_context"
                exclude_from_rollups = True
            guidance["confidence_note"] = evidence_model.get("confidence_reason") or guidance.get("confidence_note")
            findings.append({
                "id": f"{rule['id']}:{fname}", "rule_id": rule["id"], "severity": severity, "confidence": confidence,
                "behavior": rule["behavior"], "function": fname, "function_entry": c["function"].get("entry"),
                "evidence": evidence,
                "evidence_calls": evidence_addresses(c, evidence),
                "evidence_mentions": [
                    mention for api in evidence for mention in (c.get("api_mentions", {}).get(api, []) or [])
                ],
                "addresses": addresses,
                "navigation_addresses": [c["function"].get("entry")] if c["function"].get("entry") else [],
                "summary": rule["summary"], "analyst_guidance": guidance,
                "evidence_model": evidence_model,
                "direct_evidence": evidence_model.get("direct_evidence"),
                "inferred_evidence": evidence_model.get("inferred_evidence"),
                "related_evidence": evidence_model.get("related_evidence"),
                "confidence_reason": evidence_model.get("confidence_reason"),
                "confidence_model": confidence_model,
                "evidence_scope": "intraprocedural_direct" if evidence_model.get("direct_evidence", {}).get("api_calls") else "intraprocedural_summary",
                "parameter_evidence": [], "return_evidence": [], "contributes_to": [],
                "attack": rule.get("attack") or {"techniques": []},
                "finding_scope": finding_scope,
                "exclude_from_rollups": exclude_from_rollups,
            })
        if c.get("unresolved_import_calls", 0) >= 8 and not c["apis"]:
            evidence = [f"{c['unresolved_import_calls']} unresolved DAT/IAT call targets"]
            addresses = [c["function"].get("entry")]
            findings.append({
                "id": f"unresolved_import_dispatch:{fname}", "rule_id": "unresolved_import_dispatch", "severity": "low", "confidence": 50,
                "behavior": "Unresolved Import/Thunk Dispatch Candidate", "function": fname, "function_entry": c["function"].get("entry"),
                "evidence": evidence, "evidence_calls": [], "addresses": addresses,
                "summary": "Many call targets remain unresolved; inspect this function after improving IAT/type recovery or in Ghidra UI.",
                "evidence_scope": "structural_summary", "parameter_evidence": [], "return_evidence": [], "contributes_to": [],
                "analyst_guidance": {
                    "look_at_function": fname, "look_at_address": c["function"].get("entry"),
                    "why_important": "The function may dispatch through unresolved IAT/thunk targets; behavior may be hidden from semantic rules.",
                    "what_to_verify": "Open this function in Ghidra and resolve DAT_/IAT call targets, or validate dynamically with Frida Stalker/API resolver hooks.",
                    "because_apis": [], "breakpoint_addresses": addresses, "primary_breakpoint": c["function"].get("entry"),
                    "x64dbg_breakpoints": [f"bp {c['function'].get('entry')}"] if c["function"].get("entry") else [],
                    "behavior_hints": ["dynamic_api_resolution"],
                    "buffers_to_dump": ["resolved function pointer targets"], "expected_iocs": ["late-resolved API names"],
                    "next_actions": ["Improve import/IAT recovery.", "Inspect call targets in Ghidra UI.", "Run dynamic resolver watcher."],
                    "confidence_note": "Low confidence because targets are unresolved.",
                },
            })
    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), -int(f.get("confidence", 0)), hex_int(f.get("function_entry")), f.get("function") or ""))
    return findings


INTERPROCEDURAL_RULE_IDS = {"http_c2", "socket_network", "process_injection", "process_hollowing", "download_execute"}


def _rule_group_indexes(rule: Dict[str, Any], api: Any) -> Set[int]:
    return {
        index for index, group in enumerate(rule.get("groups") or [])
        if str(api or "") in set(group)
    }


def _bounded_parameter_links(
    rule: Dict[str, Any], root: str, neighborhood: List[str], pcode_analysis: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Find root-attributed values that reach rule APIs through parameters.

    A caller binding is not enough by itself.  The target parameter must be
    observed as an argument of a matching API, either in that callee or after a
    bounded chain of parameter-to-parameter bindings.
    """
    neighborhood_set = set(neighborhood)
    max_chain_depth = max(1, min(3, int(rule.get("max_parameter_chain_depth") or 3)))
    bindings = [
        row for row in pcode_analysis.get("interprocedural_parameter_bindings", []) or []
        if row.get("caller") in neighborhood_set and row.get("callee") in neighborhood_set
        and row.get("has_nontrivial_origin")
    ]
    uses_by_parameter: Dict[Tuple[str, int], List[Dict[str, Any]]] = defaultdict(list)
    for use in pcode_analysis.get("function_parameter_uses", []) or []:
        if use.get("function") not in neighborhood_set or not _rule_group_indexes(rule, use.get("consumer_api")):
            continue
        try:
            key = (str(use.get("function")), int(use.get("parameter_ordinal")))
        except (TypeError, ValueError):
            continue
        uses_by_parameter[key].append(use)

    edges: Dict[Tuple[str, int], List[Tuple[Tuple[str, int], Dict[str, Any]]]] = defaultdict(list)
    for binding in bindings:
        parameter = binding.get("callee_parameter") or {}
        try:
            target = (str(binding.get("callee")), int(parameter.get("ordinal", binding.get("argument_index"))))
        except (TypeError, ValueError):
            continue
        for ordinal in binding.get("caller_parameter_ordinals") or []:
            try:
                source = (str(binding.get("caller")), int(ordinal))
            except (TypeError, ValueError):
                continue
            edges[source].append((target, binding))

    source_flows: Dict[str, Dict[str, Any]] = {}
    for binding in bindings:
        if binding.get("caller") != root:
            continue
        parameter = binding.get("callee_parameter") or {}
        try:
            target = (str(binding.get("callee")), int(parameter.get("ordinal", binding.get("argument_index"))))
        except (TypeError, ValueError):
            continue
        for origin in binding.get("nontrivial_origins") or []:
            origin_id = str(origin.get("id") or "")
            if not origin_id:
                continue
            flow = source_flows.setdefault(origin_id, {
                "origin": origin, "seeds": {}, "root_bindings": [], "producer_uses": [],
            })
            flow["seeds"][target] = min(1, flow["seeds"].get(target, 1))
            flow["root_bindings"].append(binding)
            for ordinal in binding.get("caller_parameter_ordinals") or []:
                caller_parameter = (root, int(ordinal))
                flow["seeds"][caller_parameter] = 0
            producer_api = origin.get("producer_api")
            if producer_api and _rule_group_indexes(rule, producer_api):
                flow["producer_uses"].append({
                    "function": root, "consumer_api": producer_api,
                    "consumer_address": origin.get("producer_address"),
                    "argument_index": None, "evidence_strength": "direct_api_return_origin",
                    "chain_depth": 0,
                })

    linked: List[Dict[str, Any]] = []
    seen_rows = set()
    for origin_id, flow in source_flows.items():
        queue = sorted(flow["seeds"].items(), key=lambda item: item[1])
        visited_depth: Dict[Tuple[str, int], int] = {}
        traversed: List[Tuple[Dict[str, Any], int]] = []
        linked_uses = list(flow["producer_uses"])
        while queue and len(visited_depth) < 64:
            parameter, depth = queue.pop(0)
            if depth > max_chain_depth or visited_depth.get(parameter, max_chain_depth + 1) <= depth:
                continue
            visited_depth[parameter] = depth
            linked_uses.extend({**use, "chain_depth": depth} for use in uses_by_parameter.get(parameter, []))
            if depth >= max_chain_depth:
                continue
            for target, binding in edges.get(parameter, []):
                next_depth = depth + 1
                traversed.append((binding, next_depth))
                if visited_depth.get(target, max_chain_depth + 1) > next_depth:
                    queue.append((target, next_depth))
        group_indexes = sorted({
            index for use in linked_uses
            for index in _rule_group_indexes(rule, use.get("consumer_api"))
        })
        distinct_calls = {
            (use.get("consumer_api"), use.get("consumer_address")) for use in linked_uses
            if use.get("consumer_api")
        }
        if len(group_indexes) < 2 or len(distinct_calls) < 2:
            continue
        chain_depth = max((int(use.get("chain_depth") or 0) for use in linked_uses), default=0)
        downstream = [
            {**row, "chain_depth": depth} for row, depth in traversed if row.get("caller") != root
        ]
        for binding in flow["root_bindings"]:
            key = (
                binding.get("caller"), binding.get("callee"), binding.get("call_site"),
                binding.get("argument_index"), origin_id,
            )
            if key in seen_rows:
                continue
            seen_rows.add(key)
            item = dict(binding)
            item.update({
                "linked_origin_id": origin_id,
                "linked_rule_group_indexes": group_indexes,
                "linked_parameter_uses": linked_uses[:24],
                "downstream_bindings": downstream[:24],
                "chain_depth": chain_depth,
                "max_chain_depth": max_chain_depth,
                "evidence_strength": "bounded_parameter_to_api_use",
            })
            linked.append(item)
    return linked[:24]


def _bounded_return_links(
    rule: Dict[str, Any], root: str, neighborhood: List[str], ctx: Dict[str, Dict[str, Any]],
    pcode_analysis: Dict[str, Any],
) -> List[Dict[str, Any]]:
    neighborhood_set = set(neighborhood)
    output = []
    for row in pcode_analysis.get("internal_return_uses", []) or []:
        producer = row.get("producer_function")
        consumer = row.get("consumer_function")
        if producer not in neighborhood_set or consumer not in neighborhood_set:
            continue
        if producer != root and consumer != root:
            continue
        producer_apis = sorted(
            api for api in (ctx.get(producer, {}).get("apis") or set())
            if _rule_group_indexes(rule, api)
        )
        consumer_api = row.get("consumer_api")
        group_indexes = set(_rule_group_indexes(rule, consumer_api))
        for api in producer_apis:
            group_indexes.update(_rule_group_indexes(rule, api))
        if len(group_indexes) < 2:
            continue
        item = dict(row)
        item["producer_apis"] = producer_apis
        item["linked_rule_group_indexes"] = sorted(group_indexes)
        item["chain_depth"] = 1
        output.append(item)
    max_chain_depth = max(1, min(3, int(rule.get("max_parameter_chain_depth") or 3)))
    uses_by_parameter: Dict[Tuple[str, int], List[Dict[str, Any]]] = defaultdict(list)
    for use in pcode_analysis.get("function_parameter_uses", []) or []:
        if use.get("function") not in neighborhood_set or not _rule_group_indexes(rule, use.get("consumer_api")):
            continue
        try:
            key = (str(use.get("function")), int(use.get("parameter_ordinal")))
        except (TypeError, ValueError):
            continue
        uses_by_parameter[key].append(use)
    parameter_edges: Dict[Tuple[str, int], List[Tuple[Tuple[str, int], Dict[str, Any]]]] = defaultdict(list)
    for binding in pcode_analysis.get("interprocedural_parameter_bindings", []) or []:
        if binding.get("caller") not in neighborhood_set or binding.get("callee") not in neighborhood_set:
            continue
        parameter = binding.get("callee_parameter") or {}
        try:
            target = (str(binding.get("callee")), int(parameter.get("ordinal", binding.get("argument_index"))))
        except (TypeError, ValueError):
            continue
        for ordinal in binding.get("caller_parameter_ordinals") or []:
            try:
                source = (str(binding.get("caller")), int(ordinal))
            except (TypeError, ValueError):
                continue
            parameter_edges[source].append((target, binding))

    seen = set()
    for row in pcode_analysis.get("internal_return_argument_uses", []) or []:
        producer = str(row.get("producer_function") or "")
        carrier = str(row.get("carrier_function") or "")
        consumer = str(row.get("consumer_function") or "")
        if not {producer, carrier, consumer} <= neighborhood_set or carrier != root:
            continue
        origin = row.get("origin") or {}
        if origin.get("origin_kind") != "call_result" or not origin.get("producer_address"):
            continue
        producer_apis = sorted(
            api for api in (ctx.get(producer, {}).get("apis") or set())
            if _rule_group_indexes(rule, api)
        )
        if not producer_apis:
            continue
        try:
            seed = (consumer, int(row.get("consumer_parameter_ordinal", row.get("argument_index"))))
        except (TypeError, ValueError):
            continue
        queue: List[Tuple[Tuple[str, int], int]] = [(seed, 2)]
        visited: Dict[Tuple[str, int], int] = {}
        linked_uses: List[Dict[str, Any]] = []
        downstream: List[Dict[str, Any]] = []
        while queue and len(visited) < 64:
            parameter, depth = queue.pop(0)
            if depth > max_chain_depth or visited.get(parameter, max_chain_depth + 1) <= depth:
                continue
            visited[parameter] = depth
            linked_uses.extend({**use, "chain_depth": depth} for use in uses_by_parameter.get(parameter, []))
            if depth >= max_chain_depth:
                continue
            for target, binding in parameter_edges.get(parameter, []):
                next_depth = depth + 1
                downstream.append({**binding, "chain_depth": next_depth})
                if visited.get(target, max_chain_depth + 1) > next_depth:
                    queue.append((target, next_depth))
        group_indexes = {
            index for api in producer_apis for index in _rule_group_indexes(rule, api)
        }
        group_indexes.update(
            index for use in linked_uses for index in _rule_group_indexes(rule, use.get("consumer_api"))
        )
        distinct_calls = {
            (producer, api, hex(hex_int(row.get("producer_address")))) for api in producer_apis
        }
        distinct_calls.update(
            (use.get("function"), use.get("consumer_api"), hex(hex_int(use.get("consumer_address"))))
            for use in linked_uses if use.get("consumer_api")
        )
        if len(group_indexes) < 2 or len(distinct_calls) < 2:
            continue
        key = (
            producer, hex(hex_int(row.get("producer_address"))), carrier,
            str(row.get("carrier_id") or ""), consumer, hex(hex_int(row.get("consumer_call_site"))),
        )
        if key in seen:
            continue
        seen.add(key)
        output.append({
            **row,
            "producer_apis": producer_apis,
            "linked_rule_group_indexes": sorted(group_indexes),
            "linked_parameter_uses": linked_uses[:24],
            "downstream_bindings": downstream[:24],
            "chain_depth": max([int(use.get("chain_depth") or 0) for use in linked_uses] + [2]),
            "max_chain_depth": max_chain_depth,
            "evidence_strength": "bounded_internal_return_to_argument_use",
        })
    return output[:24]


def build_interprocedural_findings(
    raw: Dict[str, Any], ctx: Dict[str, Dict[str, Any]], existing: List[Dict[str, Any]],
    pcode_analysis: Optional[Dict[str, Any]] = None,
    max_depth: int = 2, max_nodes: int = 64,
) -> List[Dict[str, Any]]:
    """Compose strong behaviors across a small, explicit call neighborhood.

    Static API presence outside this bounded graph is never combined.  A rule
    must be satisfied by at least two related functions, and every evidence row
    retains its source function/call site.  This prevents isolated names such as
    VirtualAllocEx from becoming a process-injection claim.
    """
    _, callees = build_call_graph(raw)
    all_parameter_bindings = (pcode_analysis or {}).get("interprocedural_parameter_bindings") or []
    existing_ids = {item.get("id") for item in existing}
    output: List[Dict[str, Any]] = []
    for root, root_ctx in ctx.items():
        if root == "external" or root_ctx.get("function", {}).get("code_class") in {"compiler_runtime", "system_api", "import_thunk"}:
            continue
        neighborhood: List[str] = []
        queue: List[Tuple[str, int]] = [(root, 0)]
        seen: Set[str] = set()
        while queue and len(neighborhood) < max_nodes:
            name, depth = queue.pop(0)
            if name in seen or name not in ctx:
                continue
            seen.add(name); neighborhood.append(name)
            if depth < max_depth:
                for child in sorted(callees.get(name, set()), key=lambda n: hex_int(ctx.get(n, {}).get("function", {}).get("entry"))):
                    queue.append((child, depth + 1))
        if len(neighborhood) < 2:
            continue
        api_sources: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for name in neighborhood:
            c = ctx[name]
            calls_by_api = defaultdict(list)
            for call in c.get("api_calls", []) or []:
                calls_by_api[call.get("api")].append(call)
            for api in c.get("apis", set()):
                sites = calls_by_api.get(api) or []
                if sites:
                    for site in sites:
                        api_sources[api].append({"function": name, "address": site.get("address"), "api": api, "source": "instruction_call"})
                else:
                    api_sources[api].append({"function": name, "address": None, "navigation_address": c.get("function", {}).get("entry"), "api": api, "source": "resolved_function_call_summary"})
        available = set(api_sources)
        for rule in RULES:
            if rule.get("id") not in INTERPROCEDURAL_RULE_IDS:
                continue
            matched_groups: List[str] = []
            rows: List[Dict[str, Any]] = []
            matched = True
            for group in rule.get("groups", []):
                choices = sorted(set(group) & available)
                if not choices:
                    matched = False; break
                chosen = choices[0]
                matched_groups.append(chosen)
                rows.extend(api_sources[chosen][:4])
            source_functions = sorted({row.get("function") for row in rows if row.get("function")})
            parameter_context = [
                binding for binding in all_parameter_bindings
                if binding.get("caller") in neighborhood and binding.get("callee") in neighborhood
                and (binding.get("caller") in source_functions or binding.get("callee") in source_functions)
                and binding.get("has_nontrivial_origin")
            ][:24]
            linked_parameter_evidence = _bounded_parameter_links(
                rule, root, neighborhood, pcode_analysis or {},
            )
            return_evidence = _bounded_return_links(
                rule, root, neighborhood, ctx, pcode_analysis or {},
            )
            finding_id = "%s:interprocedural:%s" % (rule["id"], root)
            if (
                not matched or len(source_functions) < 2 or finding_id in existing_ids
                or (rule.get("requires_parameter_link_interprocedural") and not (linked_parameter_evidence or return_evidence))
            ):
                continue
            direct_rows = [row for row in rows if row.get("source") == "instruction_call" and row.get("address")]
            mention_rows = [row for row in rows if row.get("source") != "instruction_call"]
            addresses = sorted({row.get("address") for row in direct_rows}, key=hex_int)
            guidance = build_analyst_guidance(rule["id"], root, root_ctx.get("function", {}).get("entry"), matched_groups, addresses)
            has_parameter_link = bool(linked_parameter_evidence or return_evidence)
            parameter_chain_depth = max(
                [int(row.get("chain_depth") or 0) for row in linked_parameter_evidence]
                + [int(row.get("chain_depth") or 0) for row in return_evidence]
                + [0]
            )
            chain_depth_penalty = max(0, parameter_chain_depth - 1) * 2
            confidence = max(
                40,
                int(rule["confidence"]) - (6 + chain_depth_penalty if has_parameter_link else 20),
            )
            guidance["confidence_note"] = (
                "The API stages are connected by bounded High P-code caller/parameter or return-use evidence "
                "at chain depth %d. This is static value-flow evidence, not proof of runtime reachability or mutation."
                % parameter_chain_depth
                if has_parameter_link else
                "The API stages are composed only from a bounded caller/callee topology. No parameter link was recovered; confirm shared data and runtime reachability before treating the chain as executed."
            )
            output.append({
                "id": finding_id, "rule_id": rule["id"], "severity": rule["severity"],
                "confidence": confidence, "behavior": rule["behavior"],
                "function": root, "function_entry": root_ctx.get("function", {}).get("entry"),
                "evidence": matched_groups, "evidence_calls": direct_rows, "evidence_mentions": mention_rows, "addresses": addresses,
                "summary": rule["summary"], "analyst_guidance": guidance,
                "evidence_scope": "bounded_interprocedural_parameter" if has_parameter_link else "bounded_interprocedural_topology",
                "parameter_evidence": linked_parameter_evidence, "parameter_context": parameter_context, "return_evidence": return_evidence,
                "confidence_model": {
                    "base_rule_confidence": int(rule["confidence"]),
                    "final_confidence": confidence,
                    "parameter_or_return_link": has_parameter_link,
                    "parameter_chain_depth": parameter_chain_depth,
                    "chain_depth_penalty": chain_depth_penalty,
                    "max_parameter_chain_depth": 3,
                    "topology_only_penalty": 0 if has_parameter_link else 20,
                    "static_only_cap": 95,
                    "attack_mapping_present": bool((rule.get("attack") or {}).get("techniques")),
                    "attack_mapping_used_for_confidence": False,
                },
                "evidence_model": {
                    "evidence_strength": "interprocedural_parameter_static" if has_parameter_link else "interprocedural_topology_static",
                    "direct_evidence": {"api_calls": direct_rows, "api_mentions": mention_rows, "strings": [], "instruction_hints": []},
                    "inferred_evidence": {"functions": source_functions, "max_depth": max_depth, "parameter_bindings": linked_parameter_evidence, "return_uses": return_evidence},
                    "confidence_reason": guidance["confidence_note"],
                },
                "direct_evidence": {"api_calls": direct_rows, "api_mentions": mention_rows, "strings": [], "instruction_hints": []},
                "inferred_evidence": {"functions": source_functions, "max_depth": max_depth, "parameter_bindings": linked_parameter_evidence, "return_uses": return_evidence},
                "related_evidence": {"callees": source_functions[1:], "callers": []},
                "confidence_reason": guidance["confidence_note"],
                "contributes_to": [],
                "finding_scope": "behavior_candidate",
                "chain_depth": max(1, parameter_chain_depth),
                "attack": rule.get("attack") or {"techniques": []},
            })
    output.sort(key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), -int(f.get("confidence", 0)), hex_int(f.get("function_entry"))))
    return output


def attach_intraprocedural_value_evidence(
    findings: List[Dict[str, Any]], pcode_analysis: Optional[Dict[str, Any]],
) -> None:
    """Attach same-function argument/return links without changing rule truth."""
    rule_map = {str(rule.get("id")): rule for rule in RULES}
    shared_by_function: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for row in (pcode_analysis or {}).get("shared_value_evidence", []) or []:
        if row.get("function"):
            shared_by_function[str(row["function"])].append(row)
    for finding in findings:
        confidence_model = finding.setdefault("confidence_model", {})
        confidence_model.setdefault("parameter_or_return_link", False)
        finding.setdefault("parameter_evidence", [])
        finding.setdefault("return_evidence", [])
        finding.setdefault("contributes_to", [])
        if str(finding.get("evidence_scope") or "").startswith("bounded_interprocedural"):
            continue
        rule = rule_map.get(str(finding.get("rule_id") or ""))
        if not rule or rule.get("kind") == "composite":
            continue
        direct_calls = finding.get("evidence_calls") or []
        direct_sites = {
            (str(row.get("api") or ""), str(row.get("address") or "")) for row in direct_calls
        }
        linked_rows = []
        for row in shared_by_function.get(str(finding.get("function") or ""), []):
            if row.get("eligible_for_value_link") is not True:
                continue
            linked_uses = [
                use for use in row.get("uses", []) or []
                if (str(use.get("api") or ""), str(use.get("address") or "")) in direct_sites
            ]
            group_indexes = sorted({
                index for use in linked_uses
                for index in _rule_group_indexes(rule, use.get("api"))
            })
            distinct_calls = {(use.get("api"), use.get("address")) for use in linked_uses}
            if len(group_indexes) < 2 or len(distinct_calls) < 2:
                continue
            linked_rows.append({
                "caller": finding.get("function"), "callee": None,
                "call_site": linked_uses[0].get("address") if linked_uses else None,
                "linked_origin_id": row.get("origin_varnode"),
                "origin": row.get("origin") or {},
                "linked_rule_group_indexes": group_indexes,
                "linked_parameter_uses": linked_uses,
                "evidence_strength": "intraprocedural_shared_argument_origin",
                "evidence_status": row.get("evidence_status"),
                "chain_depth": 0,
                "max_chain_depth": 0,
            })
        if not linked_rows:
            continue
        finding["parameter_evidence"] = linked_rows[:24]
        finding["evidence_scope"] = "intraprocedural_direct_parameter"
        confidence_model["parameter_or_return_link"] = True
        confidence_model.setdefault("factors", []).append({
            "factor": "bounded_intraprocedural_argument_link", "effect": 0,
            "count": len(linked_rows),
        })


def build_composite_findings(
    findings: List[Dict[str, Any]], ctx: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Promote multiple independent same-function evasion signals."""
    output = []
    for rule in (item for item in RULES if item.get("kind") == "composite"):
        allowed = set(rule.get("contributor_rule_ids") or [])
        minimum = int(rule.get("min_contributors") or 3)
        family_map = rule.get("contributor_families") or {}
        minimum_families = int(rule.get("min_contributor_families") or minimum)
        strong_threshold = int(rule.get("strong_confidence_threshold") or 80)
        minimum_strong = int(rule.get("min_strong_contributors") or 1)
        by_function: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for finding in findings:
            if finding.get("rule_id") in allowed and not finding.get("exclude_from_rollups") and finding.get("function"):
                by_function[str(finding["function"])].append(finding)
        for function, contributors in by_function.items():
            unique = {}
            for finding in contributors:
                unique.setdefault(str(finding.get("rule_id")), finding)
            by_family: Dict[str, Dict[str, Any]] = {}
            for rule_id, finding in unique.items():
                family = str(family_map.get(rule_id) or rule_id)
                current = by_family.get(family)
                if current is None or (
                    SEVERITY_ORDER.get(str(finding.get("severity")), 0), int(finding.get("confidence") or 0)
                ) > (
                    SEVERITY_ORDER.get(str(current.get("severity")), 0), int(current.get("confidence") or 0)
                ):
                    by_family[family] = finding
            selected = list(by_family.values())
            strong = [item for item in selected if int(item.get("confidence") or 0) >= strong_threshold]
            if len(selected) < minimum or len(by_family) < minimum_families or len(strong) < minimum_strong:
                continue
            composite_id = "%s:%s" % (rule["id"], function)
            calls = []
            mentions = []
            for contributor in selected:
                contributor.setdefault("contributes_to", []).append(composite_id)
                calls.extend(contributor.get("evidence_calls") or [])
                mentions.extend(contributor.get("evidence_mentions") or [])
            call_keys = set()
            direct_calls = []
            for call in calls:
                key = (call.get("function"), call.get("address"), call.get("api"))
                if key not in call_keys:
                    call_keys.add(key); direct_calls.append(call)
            addresses = sorted({call.get("address") for call in direct_calls if call.get("address")}, key=hex_int)
            contributor_ids = sorted(item.get("id") for item in selected if item.get("id"))
            contributor_rules = sorted(str(item.get("rule_id")) for item in selected)
            has_parameter_link = any(
                bool((item.get("confidence_model") or {}).get("parameter_or_return_link"))
                for item in selected
            )
            confidence_cap = int(
                rule.get("linked_confidence_cap") if has_parameter_link
                else rule.get("unlinked_confidence_cap")
                or (93 if has_parameter_link else 88)
            )
            confidence = min(
                confidence_cap,
                int(rule.get("confidence") or 88)
                + min(2, len(selected) - minimum)
                + (3 if has_parameter_link else 0),
            )
            entry = (ctx.get(function, {}).get("function") or {}).get("entry")
            guidance = build_analyst_guidance(rule["id"], function, entry, contributor_rules, addresses)
            guidance["confidence_note"] = (
                "High severity is based on %d independent same-function evasion families "
                "(%d at confidence >= %d); the composite does not imply runtime reachability."
                % (len(by_family), len(strong), strong_threshold)
            )
            output.append({
                "id": composite_id, "rule_id": rule["id"], "severity": rule["severity"],
                "confidence": confidence, "behavior": rule["behavior"], "function": function,
                "function_entry": entry, "evidence": contributor_rules,
                "evidence_calls": direct_calls, "evidence_mentions": mentions[:24],
                "addresses": addresses, "navigation_addresses": [entry] if entry else [],
                "summary": rule["summary"], "analyst_guidance": guidance,
                "evidence_scope": "composite_same_function", "parameter_evidence": [],
                "return_evidence": [], "contributing_findings": contributor_ids,
                "contributor_families": {
                    family: finding.get("id") for family, finding in sorted(by_family.items())
                },
                "contributes_to": [], "finding_scope": "behavior_composite",
                "exclude_from_rollups": False,
                "confidence_model": {
                    "base_rule_confidence": int(rule.get("confidence") or 90),
                    "final_confidence": confidence,
                    "independent_contributor_count": len(selected),
                    "independent_family_count": len(by_family),
                    "strong_contributor_count": len(strong),
                    "strong_confidence_threshold": strong_threshold,
                    "parameter_or_return_link": has_parameter_link,
                    "composite_confidence_cap": confidence_cap,
                    "attack_mapping_present": bool((rule.get("attack") or {}).get("techniques")),
                    "attack_mapping_used_for_confidence": False, "static_only_cap": 95,
                },
                "direct_evidence": {"api_calls": direct_calls, "api_mentions": mentions[:24], "strings": [], "instruction_hints": []},
                "inferred_evidence": {"contributing_findings": contributor_ids},
                "related_evidence": {"contributing_findings": contributor_ids},
                "confidence_reason": guidance["confidence_note"],
                "attack": rule.get("attack") or {"techniques": []},
            })
    return output


def build_neighborhood_evasion_findings(
    raw: Dict[str, Any], findings: List[Dict[str, Any]], ctx: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Join string and instruction signals only across a bounded call edge.

    This is intentionally limited to rules that opt in with
    ``neighborhood_hints``. It does not generalize arbitrary string/API
    proximity into behavior evidence.
    """
    existing = {(str(item.get("rule_id")), str(item.get("function"))) for item in findings}
    callers, callees = build_call_graph(raw)
    output = []
    for rule in (item for item in RULES if item.get("neighborhood_hints")):
        regex = re.compile(str(rule.get("string_regex") or ""))
        required_hints = set(rule.get("hints") or [])
        max_depth = max(1, min(2, int(rule.get("max_neighborhood_depth") or 1)))
        for root, root_ctx in ctx.items():
            if root == "external" or (str(rule.get("id")), root) in existing:
                continue
            matched_strings = [
                row for row in root_ctx.get("string_evidence", []) or []
                if regex.search(str(row.get("value") or ""))
            ]
            if not matched_strings:
                continue
            queue = [(root, 0)]
            visited = {root}
            hint_sites = []
            while queue:
                function, depth = queue.pop(0)
                function_ctx = ctx.get(function) or {}
                matched_hints = sorted(required_hints & set(function_ctx.get("instruction_hints") or []))
                if matched_hints:
                    addresses = [
                        instruction.get("address") for instruction in raw.get("instructions", []) or []
                        if instruction.get("function") == function
                        and (
                            str(instruction.get("mnemonic") or "").lower() in {"int3", "icebp"}
                            or str(instruction.get("mnemonic") or "").lower() == "int"
                        )
                    ]
                    hint_sites.append({"function": function, "hints": matched_hints, "addresses": addresses})
                if depth >= max_depth:
                    continue
                for neighbor in set(callers.get(function, set())) | set(callees.get(function, set())):
                    if neighbor not in visited:
                        visited.add(neighbor); queue.append((neighbor, depth + 1))
            if not hint_sites:
                continue
            addresses = sorted({
                address for row in hint_sites for address in row.get("addresses") or [] if address
            }, key=hex_int)
            entry = (root_ctx.get("function") or {}).get("entry")
            guidance = build_analyst_guidance(rule["id"], root, entry, [row["value"] for row in matched_strings], addresses)
            guidance["confidence_note"] = "String and deliberate-exception evidence are linked only by a bounded call-graph neighborhood; validate runtime reachability."
            output.append({
                "id": "%s:neighborhood:%s" % (rule["id"], root),
                "rule_id": rule["id"], "severity": rule["severity"],
                "confidence": min(int(rule.get("confidence") or 0), 74),
                "behavior": rule["behavior"], "function": root, "function_entry": entry,
                "evidence": [row["value"] for row in matched_strings] + sorted({hint for row in hint_sites for hint in row["hints"]}),
                "evidence_calls": [], "evidence_mentions": [], "addresses": addresses,
                "navigation_addresses": [entry] if entry else [], "summary": rule["summary"],
                "analyst_guidance": guidance, "evidence_scope": "bounded_neighborhood_string_instruction",
                "parameter_evidence": [], "return_evidence": [], "contributes_to": [],
                "finding_scope": "behavior_candidate", "exclude_from_rollups": False,
                "confidence_model": {
                    "base_rule_confidence": int(rule.get("confidence") or 0), "final_confidence": min(int(rule.get("confidence") or 0), 74),
                    "bounded_neighborhood_depth": max_depth, "parameter_or_return_link": False,
                    "attack_mapping_present": bool((rule.get("attack") or {}).get("techniques")),
                    "attack_mapping_used_for_confidence": False, "static_only_cap": 74,
                },
                "direct_evidence": {"api_calls": [], "api_mentions": [], "strings": matched_strings, "instruction_hints": hint_sites},
                "inferred_evidence": {"bounded_call_graph": sorted(visited)},
                "related_evidence": {"functions": sorted(visited)},
                "confidence_reason": guidance["confidence_note"], "attack": rule.get("attack") or {"techniques": []},
            })
    return output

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



# ── Analyst Path + Branch Explanation Engine ────────────────────────────────
ANTI_ANALYSIS_APIS = {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"}
TERMINATION_APIS = {"ExitProcess", "TerminateProcess"}
DECODER_MNEMONICS = {"xor", "rol", "ror", "shl", "shr", "add", "sub"}
JCC_MEANING = {
    "jz": ("zero/equal", "ZF=1"), "je": ("zero/equal", "ZF=1"),
    "jnz": ("non-zero/not-equal", "ZF=0"), "jne": ("non-zero/not-equal", "ZF=0"),
    "ja": ("above/unsigned greater", "CF=0 and ZF=0"), "jnbe": ("above/unsigned greater", "CF=0 and ZF=0"),
    "jae": ("above-or-equal/unsigned >=", "CF=0"), "jnb": ("above-or-equal/unsigned >=", "CF=0"),
    "jb": ("below/unsigned <", "CF=1"), "jnae": ("below/unsigned <", "CF=1"),
    "jbe": ("below-or-equal/unsigned <=", "CF=1 or ZF=1"), "jna": ("below-or-equal/unsigned <=", "CF=1 or ZF=1"),
    "jg": ("greater/signed >", "ZF=0 and SF=OF"), "jnle": ("greater/signed >", "ZF=0 and SF=OF"),
    "jge": ("greater-or-equal/signed >=", "SF=OF"), "jnl": ("greater-or-equal/signed >=", "SF=OF"),
    "jl": ("less/signed <", "SF!=OF"), "jnge": ("less/signed <", "SF!=OF"),
    "jle": ("less-or-equal/signed <=", "ZF=1 or SF!=OF"), "jng": ("less-or-equal/signed <=", "ZF=1 or SF!=OF"),
    "js": ("sign set", "SF=1"), "jns": ("sign clear", "SF=0"),
    "jc": ("carry set", "CF=1"), "jnc": ("carry clear", "CF=0"),
    "jo": ("overflow", "OF=1"), "jno": ("no overflow", "OF=0"),
}

def _norm_mnemonic(v: Any) -> str:
    return str(v or "").strip().lower()

def _block_id(n: Dict[str, Any]) -> str:
    return str(n.get("id") or n.get("start") or n.get("address") or "")

def _edge_from(e: Dict[str, Any]) -> str:
    return str(e.get("from") or e.get("source") or e.get("src") or "")

def _edge_to(e: Dict[str, Any]) -> str:
    return str(e.get("to") or e.get("target") or e.get("dst") or "")

def _edge_type(e: Dict[str, Any]) -> str:
    return str(e.get("type") or e.get("kind") or e.get("flow_type") or "").lower()

def normalize_cfg_edge_roles(edges: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Assign IDA-style taken/not-taken/normal roles without losing FlowType."""
    normalized = [dict(edge) for edge in edges]
    conditional_sources: Set[str] = set()
    for edge in normalized:
        role = str(edge.get("branch_role") or edge.get("edge_role") or "").lower().replace("-", "_")
        flow = _edge_type(edge)
        if role in {"taken", "true"} or ("conditional" in flow and "unconditional" not in flow):
            conditional_sources.add(_edge_from(edge))
    for edge in normalized:
        role = str(edge.get("branch_role") or edge.get("edge_role") or "").lower().replace("-", "_")
        flow = _edge_type(edge)
        if role in {"not_taken", "false"} or "false" in flow or "not_taken" in flow:
            edge["branch_role"] = "not_taken"
        elif role in {"taken", "true"} or "true" in flow or ("conditional" in flow and "unconditional" not in flow):
            edge["branch_role"] = "taken"
        elif "fall" in flow and _edge_from(edge) in conditional_sources:
            edge["branch_role"] = "not_taken"
        else:
            edge["branch_role"] = "normal"
    return normalized

def _hex_in_text(s: Any) -> Optional[str]:
    m = re.search(r"0x[0-9a-fA-F]+|\b[0-9a-fA-F]{6,16}\b", str(s or ""))
    if not m:
        return None
    v = m.group(0)
    return v if v.lower().startswith("0x") else "0x" + v

def _api_call_in_instruction(ins: Dict[str, Any]) -> Optional[str]:
    api = ins.get("resolved_api") or instruction_api(ins)
    if api:
        return api
    txt = " ".join(str(ins.get(k) or "") for k in ("text", "mnemonic", "operands", "resolved_target"))
    m = API_SCAN_RE.search(txt)
    return API_ALIASES.get(m.group(1).lower()) if m else None

def _branch_api_meaning(api: str) -> Dict[str, str]:
    if api == "IsDebuggerPresent":
        return {
            "category": "Anti-debug technique",
            "return_register": "EAX/RAX",
            "return_true": "non-zero means debugger detected",
            "return_false": "zero means debugger not detected",
            "analyst_guidance": "At this point, check the return register after the call. If the jump follows the debugger-detected path, patch/force the register to 0 during controlled debugging to continue normal execution.",
        }
    if api == "CheckRemoteDebuggerPresent":
        return {
            "category": "Anti-debug technique",
            "return_register": "BOOL return + pbDebuggerPresent output parameter",
            "return_true": "pbDebuggerPresent may become TRUE when debugger is detected",
            "return_false": "FALSE/zero output means debugger not detected",
            "analyst_guidance": "Track the output BOOL parameter and the conditional branch that consumes it. Force the debugger-present value to FALSE to explore normal execution.",
        }
    if api == "NtQueryInformationProcess":
        return {
            "category": "Anti-debug / process information query",
            "return_register": "NTSTATUS in EAX/RAX and queried output buffer",
            "return_true": "ProcessDebugPort/ProcessDebugFlags/ProcessDebugObjectHandle values may indicate debugging",
            "return_false": "normal/non-debug values continue execution",
            "analyst_guidance": "Identify ProcessInformationClass and the output buffer. Watch for ProcessDebugPort, ProcessDebugFlags or ProcessDebugObjectHandle checks before the conditional jump.",
        }
    return {
        "category": "Branch after API result",
        "return_register": "return register or output parameter",
        "return_true": "condition-specific success/non-zero path",
        "return_false": "condition-specific zero/failure path",
        "analyst_guidance": "Validate the tested register/variable dynamically and follow both taken and not-taken paths if behavior is ambiguous.",
    }

def _condition_explanation(test_ins: Optional[Dict[str, Any]], jcc_ins: Dict[str, Any]) -> Dict[str, str]:
    jcc = _norm_mnemonic(jcc_ins.get("mnemonic"))
    meaning, flags = JCC_MEANING.get(jcc, ("conditional jump", "CPU flags decide branch"))
    test_text = ""
    if test_ins:
        test_text = (str(test_ins.get("mnemonic") or "") + " " + str(test_ins.get("operands") or "")).strip()
    return {
        "jump_mnemonic": jcc,
        "jump_condition": meaning,
        "flag_condition": flags,
        "test_instruction": test_text,
    }

def explain_basic_block_branch(fname: str, node: Dict[str, Any], edges: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    instrs = node.get("instructions") or []
    if not instrs:
        return None
    jcc_idx = None
    for i in range(len(instrs) - 1, -1, -1):
        m = _norm_mnemonic(instrs[i].get("mnemonic"))
        if m.startswith("j") and m != "jmp":
            jcc_idx = i
            break
    if jcc_idx is None:
        return None
    jcc = instrs[jcc_idx]
    test_ins = None
    for i in range(jcc_idx - 1, max(-1, jcc_idx - 5), -1):
        m = _norm_mnemonic(instrs[i].get("mnemonic"))
        if m in {"test", "cmp", "or", "and"}:
            test_ins = instrs[i]
            break
    call_ins = None
    api = None
    for i in range((jcc_idx if test_ins is None else instrs.index(test_ins)) - 1, max(-1, jcc_idx - 9), -1):
        m = _norm_mnemonic(instrs[i].get("mnemonic"))
        cand_api = _api_call_in_instruction(instrs[i])
        if m.startswith("call") or cand_api:
            call_ins = instrs[i]
            api = cand_api
            if api:
                break
    if not api and not test_ins:
        return None

    bid = _block_id(node)
    outgoing = [e for e in edges if _edge_from(e) == bid]
    taken = _hex_in_text(jcc.get("operands"))
    true_target = None
    false_target = None
    for e in outgoing:
        et = _edge_type(e)
        to = _edge_to(e)
        if et in {"true", "taken", "conditional_taken"}:
            true_target = to
        elif et in {"false", "fallthrough", "not_taken", "conditional_not_taken"}:
            false_target = to
    if not true_target:
        true_target = taken or (outgoing[0] and _edge_to(outgoing[0]) if outgoing else None)
    if not false_target and len(outgoing) > 1:
        false_target = next((_edge_to(e) for e in outgoing if _edge_to(e) != true_target), None)

    cond = _condition_explanation(test_ins, jcc)
    api_meta = _branch_api_meaning(api or "")
    anti = api in ANTI_ANALYSIS_APIS
    category = api_meta["category"] if api else "Conditional branch / decision point"
    if api and api in TERMINATION_APIS:
        category = "Exit / termination path"
    action = api_meta["analyst_guidance"] if api else "Review the tested value and both branch destinations. Label the taken and not-taken paths after dynamic validation."

    if api == "IsDebuggerPresent":
        meaning = [
            "IsDebuggerPresent returns non-zero in EAX/RAX when a debugger is attached.",
            f"{cond['test_instruction'] or 'test/cmp on return value'} feeds {cond['jump_mnemonic'].upper()}.",
            f"Jump taken ({cond['flag_condition']}) likely follows debugger-detected path → {true_target or 'unknown target'}.",
            f"Jump not taken likely follows normal execution path → {false_target or 'fallthrough/unknown'}.",
        ]
    else:
        meaning = [
            f"{api or 'A value'} is checked before a conditional branch.",
            f"{cond['jump_mnemonic'].upper()} is taken when {cond['flag_condition']}.",
            f"Taken path → {true_target or 'unknown target'}.",
            f"Not-taken/fallthrough path → {false_target or 'unknown'}.",
        ]

    return {
        "id": f"branch:{fname}:{node.get('start') or bid}",
        "function": fname,
        "block_id": bid,
        "block_start": node.get("start"),
        "category": category,
        "api": api,
        "api_call_address": call_ins.get("address") if call_ins else None,
        "condition_address": test_ins.get("address") if test_ins else None,
        "jump_address": jcc.get("address"),
        "jump_mnemonic": cond["jump_mnemonic"],
        "condition": cond,
        "true_target": true_target,
        "false_target": false_target,
        "risk": "high" if anti else "medium",
        "tags": ["anti_analysis", "branch_explanation"] if anti else ["branch_explanation"],
        "meaning": meaning,
        "analyst_guidance": action,
        "debugger_note": "Controlled debugging: validate EAX/RAX or output parameter after API return; force non-debug value to continue normal path." if anti else None,
    }

def compute_function_interest(c: Dict[str, Any], summ: Optional[Dict[str, Any]], callers: Set[str], callees: Set[str]) -> Dict[str, Any]:
    fn = c.get("function") or {}
    apis = set(c.get("apis") or set())
    strings = set(c.get("strings") or set())
    tags = set((summ or {}).get("behavior_tags") or [])
    score = int((summ or {}).get("score") or 0)
    reasons: List[str] = []
    warnings: List[str] = []
    lname = str(fn.get("name") or c.get("name") or "").lower()
    if lname in {"main", "wmain", "winmain", "wwinmain"} or "winmain" in lname:
        reasons.append("Main candidate: function name/signature matches main/WinMain user entry logic.")
    if not callers:
        reasons.append("Entry/root candidate: no internal caller was exported for this function.")
    if len(callees) >= 3:
        reasons.append(f"Dispatcher/main candidate: calls {len(callees)} internal function(s).")
    if len(apis) >= 3:
        reasons.append(f"API-dense function: uses {len(apis)} resolved API/API mentions.")
    if strings:
        reasons.append(f"String/xref signal: references {min(len(strings), 20)} string value(s).")
    if apis & ANTI_ANALYSIS_APIS:
        reasons.append("Anti-analysis signal: debugger/process-information API is present.")
        tags.add("anti_analysis")
    if apis & {"VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC"}:
        reasons.append("Execution/injection signal: memory or remote execution API is present.")
    if apis & {"InternetConnectA", "InternetConnectW", "HttpSendRequestA", "HttpSendRequestW", "WinHttpSendRequest", "connect", "send", "recv"}:
        reasons.append("Network signal: C2/downloader-related API is present.")
    if apis & {"CryptDecrypt", "BCryptDecrypt", "CryptEncrypt", "BCryptEncrypt", "CryptDeriveKey"}:
        reasons.append("Crypto/decode signal: encrypted config or payload handling may occur here.")
    code_class = fn.get("code_class") or classify_code_object(fn)
    if code_class in {"compiler_runtime", "import_thunk", "system_api"}:
        warnings.append(f"Possible low-priority runtime/import code ({code_class}). Do not discard automatically; review only if it is on a suspicious path.")
    if not apis and not strings and len(callees) == 0 and int(fn.get("size") or 0) <= 32:
        warnings.append("Low-interest candidate: tiny leaf function with no resolved API or string evidence. Keep visible but triage later unless referenced by suspicious code.")
    if score >= 400 or tags:
        priority = "critical" if score >= 480 else "high"
    elif reasons:
        priority = "medium"
    elif warnings:
        priority = "low"
    else:
        priority = "context"
    if not reasons:
        reasons.append("Context function: no strong malware behavior identified yet; keep as supporting call-path context.")
    return {"priority": priority, "reasons": reasons[:8], "warnings": warnings[:5], "behavior_tags": sorted(tags)}

def infer_analyst_role(c: Dict[str, Any], summ: Optional[Dict[str, Any]], callers: Set[str], callees: Set[str]) -> str:
    apis = set(c.get("apis") or set())
    behaviors = " ".join((summ or {}).get("behavior_tags") or []) + " " + str((summ or {}).get("analyst_summary") or "")
    name = str((c.get("function") or {}).get("name") or c.get("name") or "").lower()
    if name in {"main", "wmain", "winmain", "wwinmain"} or "winmain" in name:
        return "Main candidate"
    if not callers and len(callees) >= 2:
        return "Entry/runtime start candidate"
    if apis & ANTI_ANALYSIS_APIS or "anti" in behaviors.lower():
        return "Anti-analysis gate"
    if apis & {"CryptDecrypt", "BCryptDecrypt", "CryptDeriveKey", "CryptCreateHash"}:
        return "Config/Payload decode candidate"
    if apis & {"InternetConnectA", "InternetConnectW", "HttpSendRequestA", "HttpSendRequestW", "WinHttpSendRequest", "connect", "send", "recv"}:
        return "Network/C2 candidate"
    if apis & {"RegSetValueExA", "RegSetValueExW", "NtSetValueKey"}:
        return "Persistence candidate"
    if apis & {"VirtualAlloc", "VirtualProtect", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC"}:
        return "Memory execution / injection candidate"
    if len(callees) >= 4:
        return "Dispatcher / control hub"
    return "Context function"

def build_interprocedural_graph_legacy_v8(
    raw: Dict[str, Any],
    ctx: Dict[str, Dict[str, Any]],
    function_summaries: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Analyst Path Graph.

    Keeps the full interprocedural call graph, but enriches each function node
    with role/reason/next-step guidance and produces a default analyst_path view
    that starts from entry/root/main candidates and prioritizes suspicious API
    paths. Nothing is deleted; low-interest/runtime candidates are warned/faded
    in the UI rather than hidden.
    """
    summary_by_name = {s["name"]: s for s in function_summaries}
    finding_count_by_fn: Dict[str, int] = Counter(f.get("function") for f in findings if f.get("function"))
    finding_by_fn: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for f in findings:
        if f.get("function"):
            finding_by_fn[f.get("function")].append(f)
    fn_names = {fn.get("name") for fn in raw.get("functions", []) if fn.get("name")}
    callers, callees = build_call_graph(raw)

    nodes: Dict[str, Dict[str, Any]] = {}
    edges: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    MAX_ADDRS_PER_EDGE = 25

    def add_edge(src: str, dst: str, kind: str, address: Optional[str]):
        key = (src, dst, kind)
        edge = edges.get(key)
        if edge is None:
            edge = {"from": src, "to": dst, "kind": kind, "call_count": 0, "addresses": []}
            edges[key] = edge
        edge["call_count"] += 1
        if address and len(edge["addresses"]) < MAX_ADDRS_PER_EDGE and address not in edge["addresses"]:
            edge["addresses"].append(address)

    def ensure_function_node(name: str) -> Dict[str, Any]:
        if name in nodes:
            return nodes[name]
        c = ctx.get(name, {})
        fn = c.get("function") or {}
        summ = summary_by_name.get(name)
        interest = compute_function_interest(c, summ, callers.get(name, set()), callees.get(name, set()))
        role = infer_analyst_role(c, summ, callers.get(name, set()), callees.get(name, set()))
        fnds = finding_by_fn.get(name, [])
        top_finding = fnds[0] if fnds else None
        node = {
            "id": name, "kind": "function", "label": name,
            "entry": fn.get("entry"), "end": fn.get("end"), "size": fn.get("size"),
            "section": fn.get("section"),
            "code_class": fn.get("code_class") or classify_code_object(fn),
            "severity": summ.get("severity") if summ else "info",
            "score": summ.get("score") if summ else 0,
            "behavior_tags": sorted(set((summ.get("behavior_tags") if summ else []) or []) | set(interest.get("behavior_tags") or [])),
            "finding_count": finding_count_by_fn.get(name, 0),
            "role": role,
            "priority": interest["priority"],
            "reasons": interest["reasons"],
            "warnings": interest["warnings"],
            "recommendation": (top_finding or {}).get("analyst_guidance", {}).get("what_to_verify") or "Use this node as call-path context. Follow suspicious callees/APIs first, then come back if evidence points here.",
            "why_start_here": (summ or {}).get("analyst_summary") or (interest["reasons"][0] if interest["reasons"] else "Function participates in the exported call graph."),
            "direct_api_names": sorted(c.get("apis") or []),
            "string_count": len(c.get("strings") or []),
            "caller_count": len(callers.get(name, set())),
            "callee_count": len(callees.get(name, set())),
        }
        nodes[name] = node
        return node

    def ensure_api_node(api: str) -> Dict[str, Any]:
        if api in nodes:
            return nodes[api]
        kb = get_api_knowledge(api) or {}
        role = classify_api_role(api)
        severity = "high" if api in ANTI_ANALYSIS_APIS or api in {"WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "VirtualAllocEx"} else "info"
        node = {
            "id": api, "kind": "api", "label": api,
            "code_class": "system_api", "severity": severity, "score": 0,
            "behavior_tags": [role] if role != "unknown" else [], "finding_count": 0,
            "role": kb.get("category") or role.replace("_", " ").title(),
            "priority": "high" if severity == "high" else "context",
            "reasons": [kb.get("purpose") or f"Resolved external API categorized as {role}."] ,
            "warnings": [],
            "recommendation": kb.get("analyst_question") or action_for_api(api) or "Inspect caller, parameters and return value at the call site.",
            "return_tracking": return_tracking_for_api(api),
            "parameter_tracking": parameter_tracking_for_api(api),
        }
        nodes[api] = node
        return node

    # Reliable function -> API edges with call-site addresses.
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

    # Internal function -> function edges.
    for fname, callee_set in callees.items():
        if fname not in ctx:
            continue
        ensure_function_node(fname)
        for callee in callee_set:
            if callee not in fn_names:
                continue
            ensure_function_node(callee)
            add_edge(fname, callee, "call_function", None)

    edge_list = sorted(edges.values(), key=lambda e: (e["from"], e["to"], e["kind"]))
    out_degree = Counter(e["from"] for e in edge_list)
    in_degree = Counter(e["to"] for e in edge_list)
    outgoing: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in edge_list:
        outgoing[e["from"]].append(e)

    for nid, node in nodes.items():
        node["out_degree"] = out_degree.get(nid, 0)
        node["in_degree"] = in_degree.get(nid, 0)
        node["is_root"] = node["kind"] == "function" and in_degree.get(nid, 0) == 0 and out_degree.get(nid, 0) > 0
        node["is_leaf"] = out_degree.get(nid, 0) == 0

    # Build per-node Next guidance after degrees are known.
    for nid, node in list(nodes.items()):
        if node.get("kind") != "function":
            continue
        next_rows = []
        for e in sorted(outgoing.get(nid, []), key=lambda e: (0 if nodes.get(e["to"], {}).get("priority") in {"critical", "high"} else 1, e["to"]))[:10]:
            dst = nodes.get(e["to"], {})
            label = dst.get("label") or e["to"]
            next_rows.append({
                "target": e["to"],
                "kind": e.get("kind"),
                "role": dst.get("role") or classify_api_role(label),
                "priority": dst.get("priority") or "context",
                "call_sites": e.get("addresses", []),
                "why": (dst.get("reasons") or ["Follow this edge to continue the reachable call path."])[0],
            })
        node["next"] = next_rows

    # Analyst path: default readable route from roots/main candidates to suspicious APIs/functions.
    root_candidates = [n for n in nodes.values() if n.get("kind") == "function" and n.get("is_root")]
    if not root_candidates:
        root_candidates = [n for n in nodes.values() if n.get("kind") == "function"][:3]
    def _root_rank(n):
        role = str(n.get("role") or "")
        name = str(n.get("id") or "").lower()
        main_bonus = 0 if "Main candidate" in role or "winmain" in name or name in {"main", "wmain"} else 1
        runtime_penalty = 1 if n.get("code_class") == "compiler_runtime" or name in {"start", "_start"} else 0
        return (main_bonus, runtime_penalty, -int(n.get("score") or 0), n["id"])
    root_candidates = sorted(root_candidates, key=_root_rank)[:2]
    path_nodes: Set[str] = set(n["id"] for n in root_candidates)
    path_edges: Set[Tuple[str, str, str]] = set()
    queue = [(n["id"], 0) for n in root_candidates]
    seen_depth: Dict[str, int] = {n["id"]: 0 for n in root_candidates}
    while queue and len(path_nodes) < 28:
        src, depth = queue.pop(0)
        ranked = sorted(outgoing.get(src, []), key=lambda e: (
            0 if nodes.get(e["to"], {}).get("priority") in {"critical", "high"} else 1,
            0 if e.get("kind") == "call_api" else 1,
            -int(nodes.get(e["to"], {}).get("score") or 0),
            e["to"],
        ))
        for e in ranked[:4]:
            dst = e["to"]
            dst_node = nodes.get(dst, {})
            keep = depth < 3 or dst_node.get("priority") in {"critical", "high"} or (dst_node.get("kind") == "api" and dst_node.get("priority") in {"critical", "high"})
            if not keep:
                continue
            path_nodes.add(dst)
            path_edges.add((e["from"], e["to"], e["kind"]))
            if dst_node.get("kind") == "function" and (dst not in seen_depth or seen_depth[dst] > depth + 1):
                seen_depth[dst] = depth + 1
                queue.append((dst, depth + 1))

    analyst_steps = []
    for idx, n in enumerate(root_candidates, 1):
        analyst_steps.append({
            "step": idx,
            "function": n["id"],
            "role": n.get("role"),
            "entry": n.get("entry"),
            "why": n.get("why_start_here"),
            "next": n.get("next", [])[:4],
        })

    node_list = sorted(nodes.values(), key=lambda n: (-SEVERITY_ORDER.get(n.get("severity"), 0), -int(n.get("score") or 0), n["id"]))
    return {
        "nodes": node_list,
        "edges": edge_list,
        "analyst_path": {
            "node_ids": sorted(path_nodes),
            "edge_keys": [list(x) for x in sorted(path_edges)],
            "roots": [n["id"] for n in root_candidates],
            "steps": analyst_steps,
            "summary": "Default route is entry/root/main candidates plus suspicious API/function paths. No function is deleted; switch to All Graph to review everything.",
        },
        "stats": {
            "node_count": len(node_list),
            "edge_count": len(edge_list),
            "function_node_count": sum(1 for n in node_list if n["kind"] == "function"),
            "api_node_count": sum(1 for n in node_list if n["kind"] == "api"),
            "root_function_count": sum(1 for n in node_list if n.get("is_root")),
            "analyst_path_node_count": len(path_nodes),
        },
    }

RULE_HYPOTHESES = {
    "uac_policy_tamper": (
        "HYPOTHESIS: UAC/security policy tampering. Capture the complete registry key, "
        "value name, type, new value and previous value; do not classify it as persistence."
    ),
    "debug_privilege": (
        "HYPOTHESIS: SeDebugPrivilege enablement. Confirm AdjustTokenPrivileges succeeds, "
        "then follow the enabled token to protected-process or service access."
    ),
    "registry_persistence": (
        "HYPOTHESIS: Registry-based persistence installation. Break on RegSetValueEx/NtSetValueKey; "
        "capture full key path, value name and data; verify an autorun location."
    ),
}


def api_sequence_hypothesis(apis: List[str], behavior: Optional[str], rule_id: Optional[str] = None) -> str:
    """Generate a specific, actionable analysis hypothesis from the observed API sequence."""
    if rule_id in RULE_HYPOTHESES:
        return RULE_HYPOTHESES[rule_id]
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
        kb = get_api_knowledge(api, include_fallback=api in evidence_set)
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
                "behavior_hints": behavior_hints_for_api(api),
            })
    if not steps and f.get("addresses"):
        for a in f.get("addresses", [])[:6]:
            steps.append({"step": len(steps) + 1, "address": a, "api": None, "role": "review",
                          "action": "Resolve this call target first; no API-specific guidance available yet.",
                          "breakpoint": f"bp {a}"})
    upstream = sorted(callers.get(fname, set()))[:8]
    downstream = sorted(callees.get(fname, set()))[:8]
    apis = [s.get("api") for s in steps if s.get("api")]
    hypothesis = api_sequence_hypothesis(apis, f.get("behavior"), f.get("rule_id"))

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
        "behavior_hints": sorted(set(w for s in steps for w in (s.get("behavior_hints") or [])) | set(f.get("analyst_guidance", {}).get("behavior_hints", []))),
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
    for chain in chains:
        chain["chain_kind"] = "semantic_behavior"
        chain["confirmed_behavior"] = True
    chains.sort(key=lambda c: (-SEVERITY_ORDER.get(c.get("severity"), 0), -int(c.get("confidence", 0)), hex_int(c.get("function_entry"))))
    return chains


def build_structural_investigation_chain(
    raw: Dict[str, Any], interprocedural_graph: Dict[str, Any], call_transitions: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Keep the analyst moving when no behavior rule is defensibly proven.

    This is deliberately not a malware finding.  It is a navigation route
    derived from Entry/Main/call evidence and is explicitly labelled as an
    unconfirmed structural investigation.
    """
    itinerary = (interprocedural_graph or {}).get("analysis_itinerary") or {}
    route_steps = itinerary.get("steps") or []
    if not route_steps:
        return None
    entry = itinerary.get("entry") or {}
    main = itinerary.get("main_candidate") or {}
    transition_by_site = {
        row.get("call_site"): row for row in call_transitions if row.get("call_site")
    }
    analyst_steps = []
    detail_steps = []
    for index, step in enumerate(route_steps[:24], 1):
        function = step.get("function")
        address = step.get("call_site") or step.get("entry")
        transition = transition_by_site.get(step.get("call_site")) or {}
        purpose = step.get("purpose") or transition.get("purpose") or "Inspect this function's direct calls, branches, inputs, and side effects."
        prefix = "START" if index == 1 else "FOLLOW"
        analyst_steps.append(
            "[%d] %s %s at %s: %s" % (index, prefix, function or "unresolved function", address or "unknown", purpose)
        )
        detail_steps.append({
            "step": index,
            "address": address,
            "api": None,
            "role": step.get("phase") or step.get("kind") or "structural_call",
            "function": function,
            "caller": step.get("caller"),
            "breakpoint": "bp %s" % address if address else None,
            "action": step.get("analyst_action") or "Follow the static call edge and verify purpose before assigning behavior.",
            "purpose": purpose,
            "analyst_question": "What inputs enter this function, which branches gate execution, and what observable side effects can be proven?",
            "parameter_tracking": [],
            "return_tracking": {},
            "dump_targets": [],
            "expected_iocs": [],
            "behavior_hints": [],
        })
    root_function = main.get("function") or entry.get("function") or route_steps[0].get("function")
    root_entry = main.get("entry") or entry.get("address") or route_steps[0].get("entry")
    return {
        "id": "chain:structural:%s" % (root_function or "entry"),
        "chain_kind": "structural_investigation",
        "confirmed_behavior": False,
        "behavior": "Structural Investigation Route",
        "severity": "info",
        "confidence": int(main.get("confidence") or 40),
        "function": root_function,
        "function_entry": root_entry,
        "upstream_callers": [],
        "downstream_callees": [step.get("function") for step in route_steps[1:8] if step.get("function") and step.get("function") != root_function],
        "api_sequence": [],
        "chain_hypothesis": "No semantic malware behavior was confirmed. This route preserves the statically evidenced Entry/Main/CALL order for manual verification.",
        "chain_summary": itinerary.get("summary") or "Follow the exported call topology without treating navigation as confirmed behavior.",
        "steps": detail_steps,
        "analyst_steps": analyst_steps,
        "recommended_route": analyst_steps,
        "dynamic_plan": [],
        "behavior_hints": [],
        "expected_evidence": {"buffers_to_dump": [], "expected_iocs": []},
        "limitations": [
            "This is a structural route, not a behavior finding.",
            "Packed or dynamically resolved code may hide APIs and strings from static analysis.",
        ],
    }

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
                "behavior_hints": sorted(set(w for f in ffindings for w in f.get("analyst_guidance", {}).get("behavior_hints", []))),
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
                item["behavior_hints"] = behavior_hints_for_api(api)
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
            item["behavior_hints"] = sorted(set(item.get("behavior_hints", [])) | set(top.get("analyst_guidance", {}).get("behavior_hints", [])))
            item["buffers_to_dump"] = sorted(set(item.get("dump_targets", [])) | set(top.get("analyst_guidance", {}).get("buffers_to_dump", [])))
            item["expected_iocs"] = sorted(set(item.get("expected_iocs", [])) | set(top.get("analyst_guidance", {}).get("expected_iocs", [])))
        item["semantic_tags"] = sorted(tags)
        item["severity"] = severity
        item["confidence"] = confidence
        annotated.append(item)
    return annotated

class FunctionTargetIndex:
    """Reusable internal-function resolver for large native binaries.

    Exact symbol and address lookups cover ordinary Ghidra CALL/JMP exports in
    constant or logarithmic time.  The legacy ordered name scan remains as a
    conservative fallback for decorated free-form target text, preserving the
    prior resolution semantics without paying O(call_sites * functions) for the
    common case.
    """

    def __init__(self, raw: Dict[str, Any]) -> None:
        self.functions = raw.get("functions", []) or []
        self.names = [str(fn.get("name")) for fn in self.functions if fn.get("name")]
        self.by_exact = {name: name for name in self.names}
        self._decorated_cache: Dict[str, Optional[str]] = {}
        self.by_normalized: Dict[str, str] = {}
        self.by_entry: Dict[int, str] = {}
        ranges = []
        for fn in self.functions:
            name = fn.get("name")
            if not name:
                continue
            normalized = _v5_norm_name(name)
            if normalized and normalized not in self.by_normalized:
                self.by_normalized[normalized] = str(name)
            start = hex_int(fn.get("entry"))
            end = hex_int(fn.get("end")) or start + int(fn.get("size") or 0)
            if start:
                self.by_entry.setdefault(start, str(name))
                ranges.append((start, end, str(name)))
        self.ranges = sorted(ranges, key=lambda item: item[0])
        self.range_starts = [item[0] for item in self.ranges]
        self._metrics: Counter = Counter()

    def at_address(self, address: Any) -> Optional[str]:
        value = hex_int(address)
        if not value:
            return None
        exact = self.by_entry.get(value)
        if exact:
            return exact
        index = bisect.bisect_right(self.range_starts, value) - 1
        best = None
        best_start = -1
        # Overlapping function bodies are uncommon. Walk backward only while a
        # range can still improve the legacy "highest containing start" result.
        while index >= 0:
            start, end, name = self.ranges[index]
            if start < best_start:
                break
            if start <= value and (not end or value <= end):
                best = name
                best_start = start
                break
            index -= 1
        return best

    def resolve_call_instruction(self, instruction: Dict[str, Any]) -> Optional[str]:
        mnemonic = str(instruction.get("mnemonic") or "").strip().lower()
        if not (mnemonic.startswith("call") or mnemonic == "jmp"):
            self._metrics["non_control_transfer_rejection_count"] += 1
            return None
        self._metrics["instruction_resolution_attempt_count"] += 1
        candidates = [
            instruction.get("target_function"), instruction.get("function_target"),
            instruction.get("call_target_name"), instruction.get("control_transfer_target"),
            instruction.get("resolved_target"), instruction.get("raw_target"),
            instruction.get("target"), instruction.get("operands"), instruction.get("text"),
        ]
        candidates.extend(instruction.get("refs_to") or [])
        resolved = self.resolve_candidates(candidates)
        if resolved is None:
            self._metrics["unresolved_instruction_count"] += 1
        return resolved

    def resolve_candidates(self, candidates: List[Any]) -> Optional[str]:
        for candidate in candidates:
            text = str(candidate or "").strip()
            if not text:
                continue
            self._metrics["candidate_count"] += 1
            bare = text.split("!")[-1]
            exact = self.by_exact.get(bare)
            if exact:
                self._metrics["exact_symbol_hit_count"] += 1
                return exact
            for address_text in re.findall(r"(?:0x)?[0-9A-Fa-f]{6,16}", text):
                target = self.at_address(address_text)
                if target:
                    self._metrics["address_hit_count"] += 1
                    return target
            # Preserve candidate and function-list ordering for unusual
            # decorated target strings. Repeated indirect forms such as [RAX]
            # are memoized, so an unresolved form incurs this scan only once.
            if text not in self._decorated_cache:
                self._metrics["decorated_fallback_scan_count"] += 1
                self._decorated_cache[text] = next((
                    name for name in self.names
                    if re.search(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % re.escape(name), text)
                ), None)
            else:
                self._metrics["decorated_fallback_cache_hit_count"] += 1
            if self._decorated_cache[text]:
                self._metrics["decorated_fallback_hit_count"] += 1
                return self._decorated_cache[text]
        return None

    def metrics(self) -> Dict[str, Any]:
        """Return deterministic complexity telemetry for regression gates."""
        keys = (
            "instruction_resolution_attempt_count", "non_control_transfer_rejection_count",
            "candidate_count", "exact_symbol_hit_count", "address_hit_count",
            "decorated_fallback_scan_count", "decorated_fallback_cache_hit_count",
            "decorated_fallback_hit_count", "unresolved_instruction_count",
        )
        return {
            "strategy": "indexed_exact_address_memoized_fallback",
            "function_count": len(self.functions),
            "indexed_symbol_count": len(self.by_exact),
            "indexed_range_count": len(self.ranges),
            **{key: int(self._metrics.get(key, 0)) for key in keys},
        }

    def resolve_v5_token(self, token: Any) -> Optional[str]:
        text = str(token or "").strip()
        if not text:
            return None
        exact = self.by_exact.get(text)
        if exact:
            return exact
        normalized = _v5_norm_name(text.split("!")[-1])
        exact_normalized = self.by_normalized.get(normalized)
        if exact_normalized:
            return exact_normalized
        address = _hex_in_text(text)
        if address:
            target = self.at_address(address)
            if target:
                return target
        # Keep the original suffix compatibility behavior as a rare fallback.
        for name in self.names:
            candidate = _v5_norm_name(name)
            if candidate.endswith(normalized) or normalized.endswith(candidate):
                return name
        return None


def resolve_internal_call_target(
    raw: Dict[str, Any], instruction: Dict[str, Any],
    function_index: Optional[FunctionTargetIndex] = None,
) -> Optional[str]:
    """Resolve a CALL/JMP target to an exported internal function conservatively."""
    return (function_index or FunctionTargetIndex(raw)).resolve_call_instruction(instruction)

def build_call_transitions(
    raw: Dict[str, Any],
    instructions: List[Dict[str, Any]],
    function_summaries: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    function_details: Dict[str, Dict[str, Any]],
    function_index: Optional[FunctionTargetIndex] = None,
) -> List[Dict[str, Any]]:
    """Explain why an internal call transition is worth following.

    The explanation is evidence-bounded: a detected behavior or resolved API in
    the callee can support a concrete purpose; otherwise the output says that
    the purpose is not yet proven instead of inventing intent from a FUN_ name.
    """
    summary_by_name = {item.get("name"): item for item in function_summaries}
    findings_by_name: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for finding in findings:
        if finding.get("function"):
            findings_by_name[finding["function"]].append(finding)
    ordered_by_function: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for instruction in instructions:
        if instruction.get("function"):
            ordered_by_function[instruction["function"]].append(instruction)
    next_address: Dict[Tuple[str, str], Optional[str]] = {}
    for function, rows in ordered_by_function.items():
        rows.sort(key=lambda item: hex_int(item.get("address")))
        for index, row in enumerate(rows):
            next_address[(function, row.get("address"))] = rows[index + 1].get("address") if index + 1 < len(rows) else None

    function_index = function_index or FunctionTargetIndex(raw)
    transitions = []
    for instruction in instructions:
        caller = instruction.get("function")
        callee = resolve_internal_call_target(raw, instruction, function_index)
        if not caller or not callee or caller == callee:
            continue
        summary = summary_by_name.get(callee) or {}
        target_findings = sorted(
            findings_by_name.get(callee, []),
            key=lambda item: (-SEVERITY_ORDER.get(item.get("severity"), 0), -int(item.get("confidence") or 0)),
        )
        imports = list(summary.get("imports") or [])
        evidence = [{
            "kind": "direct_call_site",
            "address": instruction.get("address"),
            "detail": "%s transfers control to %s." % (instruction.get("mnemonic") or "CALL", callee),
        }]
        language_api = instruction.get("language_api") or {}
        if language_api:
            purpose = language_api.get("description") or "Cross a named Go standard-library boundary."
            basis = "go_language_api_boundary"
            confidence = 82 if language_api.get("behavior_trigger") else 65
            evidence.append({
                "kind": "go_language_api",
                "api": language_api.get("canonical_api"),
                "symbol": language_api.get("symbol"),
                "effect": language_api.get("effect"),
                "behavior_trigger": bool(language_api.get("behavior_trigger")),
            })
        elif target_findings:
            top = target_findings[0]
            purpose = "Continue the statically detected %s behavior inside %s." % (top.get("behavior"), callee)
            basis = "callee_finding"
            confidence = min(95, max(70, int(top.get("confidence") or 0)))
            evidence.append({
                "kind": "callee_finding", "behavior": top.get("behavior"),
                "severity": top.get("severity"), "detail": top.get("summary"),
            })
        elif imports:
            shown = ", ".join(imports[:4])
            purpose = "%s delegates work to a helper that directly references %s." % (caller, shown)
            basis = "callee_api_evidence"
            confidence = 68
            evidence.append({"kind": "callee_apis", "apis": imports[:8], "detail": summary.get("summary")})
        elif summary.get("code_class") == "compiler_runtime":
            purpose = "Enter a compiler/runtime helper used for startup, cleanup, or language support."
            basis = "callee_code_class"
            confidence = 60
            evidence.append({"kind": "callee_class", "code_class": "compiler_runtime"})
        else:
            purpose = "Enter internal helper %s; its precise purpose is not yet proven by static evidence." % callee
            basis = "direct_call_only"
            confidence = 42
        kind = "tail_jump" if str(instruction.get("mnemonic") or "").lower() == "jmp" else "call"
        transition = {
            "id": "transition:%s:%s:%s" % (caller, instruction.get("address"), callee),
            "caller": caller,
            "callee": callee,
            "call_site": instruction.get("address"),
            "callee_entry": (function_details.get(callee) or {}).get("entry") or summary.get("entry"),
            "return_to": None if kind == "tail_jump" else next_address.get((caller, instruction.get("address"))),
            "kind": kind,
            "purpose": purpose,
            "purpose_basis": basis,
            "confidence": confidence,
            "evidence": evidence,
            "analyst_guidance": [
                "Before following the edge, record the argument registers/stack values at the call site.",
                "Inside the callee, confirm which incoming values reach resolved APIs, comparisons, or memory writes.",
                ("After RET, continue at %s and track the return value and mutated arguments." % next_address.get((caller, instruction.get("address"))))
                if kind == "call" and next_address.get((caller, instruction.get("address")))
                else "This is a tail transfer; control is not expected to return to the caller at this site.",
            ],
        }
        instruction["call_transition"] = transition
        instruction["semantic_tags"] = sorted(set(instruction.get("semantic_tags") or []) | {"internal_call_transition"})
        transitions.append(transition)
        function_details.setdefault(caller, {}).setdefault("outgoing_transitions", []).append(transition)
        function_details.setdefault(callee, {}).setdefault("incoming_transitions", []).append(transition)
    return transitions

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
                    "address": a, "function": ins.get("function"), "api": api, "reason": f.get("behavior"),
                    "anchor_function": f.get("function"), "anchor_finding_id": f.get("id"),
                    "severity": f.get("severity"), "confidence": f.get("confidence"),
                    "x64dbg": f"bp {a}", "ida": f"set breakpoint at {a}",
                    "behavior_hints": sorted(set(g.get("behavior_hints", [])) | set(behavior_hints_for_api(api))),
                    "dump_targets": sorted(set(g.get("buffers_to_dump", [])) | set(dump_targets_for_api(api))),
                    "expected_iocs": sorted(set(g.get("expected_iocs", [])) | set(expected_iocs_for_api(api))),
                    "analyst_action": action_for_api(api),
                    "parameter_tracking": parameter_tracking_for_api(api),
                    "return_tracking": return_tracking_for_api(api),
                    "api_purpose": (get_api_knowledge(api, include_fallback=True) or {}).get("purpose"),
                    "analyst_question": (get_api_knowledge(api, include_fallback=True) or {}).get("analyst_question"),
                    "breakpoint_kind": "semantic_api",
                    "semantic_fallback": False,
                })
    seen = set(); out = []
    for c in candidates:
        key = c["address"]
        if key in seen:
            continue
        seen.add(key); out.append(c)
    out.sort(key=lambda x: (-SEVERITY_ORDER.get(x["severity"], 0), -int(x.get("confidence", 0)), hex_int(x.get("address"))))
    return out


def build_structural_breakpoint_candidates(
    raw: Dict[str, Any], interprocedural_graph: Dict[str, Any], instructions: List[Dict[str, Any]], limit: int = 16,
) -> List[Dict[str, Any]]:
    """Return honest navigation breakpoints when semantic rules yield none."""
    itinerary = (interprocedural_graph or {}).get("analysis_itinerary") or {}
    candidates: List[Dict[str, Any]] = []
    instruction_functions = {
        str(item.get("address")): item.get("function")
        for item in instructions if item.get("address")
    }

    def instruction_function(address: Any, fallback: Any = None) -> Any:
        return instruction_functions.get(str(address)) or fallback

    def add(address: Any, function: Any, label: str, reason: str, question: str, confidence: int, kind: str) -> None:
        if not address or len(candidates) >= limit:
            return
        candidates.append({
            "address": address,
            "function": function,
            "api": label,
            "breakpoint_kind": kind,
            "semantic_fallback": True,
            "reason": reason,
            "severity": "info",
            "confidence": confidence,
            "x64dbg": "bp %s" % address,
            "ida": "set breakpoint at %s" % address,
            "behavior_hints": [],
            "dump_targets": [],
            "expected_iocs": [],
            "analyst_action": "Break here, record arguments/registers and follow the next statically resolved control transfer.",
            "parameter_tracking": [],
            "return_tracking": {},
            "api_purpose": reason,
            "analyst_question": question,
        })

    entry = itinerary.get("entry") or {}
    entry_address = entry.get("address") or (raw.get("sample") or {}).get("entry_point")
    entry_function = entry.get("function") or _v5_function_at_address(raw, entry_address)
    add(
        entry_address, entry_function, "EntryPoint", "Initial control-transfer anchor from the PE header.",
        "Which startup calls lead from the PE entry point into user-controlled logic?", 100, "entry_point",
    )

    main = itinerary.get("main_candidate") or {}
    main_call_site = main.get("call_site")
    add(
        main_call_site, instruction_function(main_call_site), "Main transition",
        "Statically ranked transition from startup into the proposed Main function.",
        "Does this transition enter user behavior, or another compiler/runtime bridge?", int(main.get("confidence") or 55), "main_transition",
    )

    for callback in raw.get("tls_callbacks") or (raw.get("pe_metadata") or {}).get("tls_callbacks") or []:
        address = callback.get("va") or callback.get("address")
        add(
            address, _v5_function_at_address(raw, address), "TLS callback", "PE TLS callback executes before the normal entry route.",
            "What initialization or anti-analysis behavior occurs before EntryPoint?", 90, "tls_callback",
        )

    for step in (itinerary.get("steps") or [])[1:]:
        call_site = step.get("call_site")
        add(
            call_site, instruction_function(call_site, step.get("caller")),
            "Route CALL", step.get("purpose") or "Call site in the ordered static analysis itinerary.",
            "Which arguments cross this call, and does the callee's observed behavior match its structural role?",
            int(step.get("confidence") or 50), "itinerary_call",
        )

    for instruction in instructions:
        mnemonic = str(instruction.get("mnemonic") or "").lower()
        if not (mnemonic.startswith("call") or mnemonic.startswith("jmp")):
            continue
        if instruction.get("resolved_api") or instruction.get("resolved_target") or instruction.get("call_transition"):
            continue
        raw_target = instruction.get("raw_target") or instruction.get("operands")
        if not raw_target:
            continue
        add(
            instruction.get("address"), instruction.get("function"), "Unresolved %s" % mnemonic.upper(),
            "Indirect or unresolved control transfer may hide dynamically resolved behavior.",
            "What address is computed at runtime, where was it written, and which module/function owns the target?",
            45, "unresolved_control_transfer",
        )

    seen = set()
    output = []
    for candidate in candidates:
        key = candidate.get("address")
        if key in seen:
            continue
        seen.add(key)
        output.append(candidate)
    return output[:limit]

PUBLIC_SUFFIX_SNAPSHOT_VERSION = "2026-08-12"
FORMAT_TOKEN_RE = re.compile(r"%(?:[-+0 #]*\d*(?:\.\d+)?)?[A-Za-z]|\{[A-Za-z0-9_.-]+\}|\$\{[^{}]+\}")
CONNECTIVITY_PROBE_URLS = {
    "http://www.google.com/webhp", "https://www.google.com/webhp",
    "http://www.msftconnecttest.com/connecttest.txt", "https://www.msftconnecttest.com/connecttest.txt",
    "http://www.msftncsi.com/ncsi.txt", "https://www.msftncsi.com/ncsi.txt",
}
CONNECTIVITY_PROBE_HOSTS = {"www.msftconnecttest.com", "ipv6.msftncsi.com", "www.msftncsi.com"}
DUAL_USE_SERVICE_SUFFIXES = {
    "github.com", "githubusercontent.com", "google.com", "microsoft.com", "windows.com",
    "windowsupdate.com", "amazonaws.com", "cloudfront.net", "azureedge.net", "discord.com",
    "discordapp.com", "dropbox.com", "telegram.org", "t.me", "pastebin.com", "facebook.com",
    "twitter.com", "x.com",
}


def _public_suffixes() -> Set[str]:
    path = Path(__file__).resolve().parent / "data" / "public_suffixes.txt"
    return {
        line.strip().lower() for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }


def _shannon_entropy(data: Any) -> float:
    values = list(data.encode("ascii", errors="ignore") if isinstance(data, str) else bytes(data or b""))
    if not values:
        return 0.0
    counts = Counter(values)
    total = float(len(values))
    return -sum((count / total) * math.log(count / total, 2) for count in counts.values())


def _is_likely_base64_blob(candidate: str) -> bool:
    """Validate Base64 content instead of accepting long API identifiers."""
    if len(candidate) < 20 or len(candidate) % 4:
        return False
    # Plain symbol/API names are the dominant false-positive class.  Requiring
    # non-alpha content still permits padded and ordinary alphanumeric Base64.
    windows_api_identifier = re.match(
        r"^(?:Add|Adjust|Check|Close|Create|Crypt|Delete|Enter|Exit|Find|Free|Get|Http|"
        r"Internet|Is|Leave|Load|Lookup|Nt|Open|Process|Read|Reg|Resume|Rtl|Set|Sizeof|"
        r"Terminate|Unhandled|Virtual|WinHttp|Write|Zw)[A-Z0-9]",
        candidate,
    )
    if (
        candidate.isalpha()
        or get_api_knowledge(candidate) is not None
        or windows_api_identifier
        or _shannon_entropy(candidate) < 3.5
    ):
        return False
    try:
        decoded = base64.b64decode(candidate, validate=True)
    except (binascii.Error, ValueError):
        return False
    if len(decoded) < 12:
        return False
    printable_ratio = sum(byte in {9, 10, 13} or 32 <= byte <= 126 for byte in decoded) / float(len(decoded))
    return printable_ratio >= 0.70 or _shannon_entropy(decoded) >= 3.0


def _observable_host(value: str) -> str:
    host = value.lower().split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].strip(".")
    return host


def _is_connectivity_probe(value: str, source_value: Optional[str] = None) -> bool:
    candidate = value.lower().rstrip("/")
    source = str(source_value or value).lower().rstrip("/")
    return (
        candidate in CONNECTIVITY_PROBE_URLS
        or source in CONNECTIVITY_PROBE_URLS
        or _observable_host(candidate) in CONNECTIVITY_PROBE_HOSTS
    )


def _is_dual_use_service(value: str) -> bool:
    host = _observable_host(value)
    return any(host == suffix or host.endswith("." + suffix) for suffix in DUAL_USE_SERVICE_SUFFIXES)


def _observable_policy(
    kind: str, value: str, confidence: int, role: str, source_value: Optional[str] = None,
) -> Tuple[str, int, str, List[str]]:
    """Separate unresolved templates and probes without suppressing dual-use IOCs."""
    tags: List[str] = []
    has_template = bool(FORMAT_TOKEN_RE.search(value))
    if kind == "url" and has_template:
        return "url_template", min(confidence, 45), "template", ["runtime_substitution_required"]
    if kind == "mutex" and has_template:
        return "mutex_template", min(confidence, 45), "template", ["runtime_substitution_required"]
    if kind == "dga_template_candidate":
        return kind, min(confidence, 40), "template", ["runtime_generation_candidate"]
    if kind in {"url", "domain"} and _is_connectivity_probe(value, source_value):
        return kind, min(confidence, 35), "connectivity_probe", ["connectivity_probe"]
    if kind in {"url", "domain"} and _is_dual_use_service(value):
        return kind, confidence, role, ["dual_use_service"]
    return kind, confidence, role, tags


def extract_observables(raw: Dict[str, Any]) -> List[Dict[str, Any]]:
    domain_re = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
    ip_re = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
    url_re = re.compile(r"https?://[^\s'\"<>]+", re.I)
    email_re = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
    eth_re = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
    btc_re = re.compile(r"\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
    registry_re = re.compile(r"(?i)\b(?:HKEY_[A-Z_]+|HKLM|HKCU|Software|System)\\[^\r\n\"']+")
    path_re = re.compile(r"(?i)(?:[A-Z]:\\|%[A-Z0-9_]+%\\|\\\\[A-Z0-9_.-]+\\)[^\r\n\"'<>|]+")
    base64_re = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/])")
    suffixes = _public_suffixes()
    strings = list(raw.get("strings", []) or [])
    version_labels = [
        item for item in strings
        if str(item.get("value") or "").strip().lower() in {"fileversion", "productversion"}
        and str(item.get("section") or "").lower() == ".rsrc"
    ]

    def is_version_resource_value(item: Dict[str, Any], value: str) -> bool:
        if str(item.get("section") or "").lower() != ".rsrc" or item.get("function"):
            return False
        if item.get("xrefs"):
            return False
        address = hex_int(item.get("address"))
        return bool(
            re.fullmatch(r"\d{1,5}(?:\.\d{1,5}){3}", value)
            and any(abs(address - hex_int(label.get("address"))) <= 0x100 for label in version_labels)
        )

    def is_internet_template(value: str) -> bool:
        # A format token followed by .dll/.ocx is a filename template, not DGA.
        hostish = value.lower().split("://", 1)[-1].split("/", 1)[0]
        tail = hostish.rsplit(".", 1)[-1].strip(". ;:'\"()[]")
        return tail in suffixes
    output: List[Dict[str, Any]] = []
    by_key: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def references_for(item: Dict[str, Any]) -> List[Dict[str, Any]]:
        refs = []
        for xref in item.get("xrefs", []) or []:
            if xref.get("from"):
                refs.append({
                    "function": xref.get("function"), "address": xref.get("from"),
                    "xref_type": xref.get("type"), "source": "string_xref",
                })
        if not refs and item.get("address"):
            refs.append({
                "function": item.get("function"), "address": item.get("address"),
                "xref_type": "STRING_DEFINITION", "source": "defined_string",
            })
        return refs

    def add(kind: str, value: str, item: Dict[str, Any], confidence: int, role: str) -> None:
        normalized = value.strip('.,;:()[]').strip()
        kind, confidence, role, policy_tags = _observable_policy(
            kind, normalized, confidence, role, str(item.get("value") or normalized),
        )
        key = (kind, normalized.lower())
        if not normalized:
            return
        refs = references_for(item)
        if key in by_key:
            existing = by_key[key]
            ref_keys = {(ref.get("function"), ref.get("address"), ref.get("xref_type")) for ref in existing["references"]}
            existing["references"].extend(
                ref for ref in refs
                if (ref.get("function"), ref.get("address"), ref.get("xref_type")) not in ref_keys
            )
            existing["functions"] = sorted({ref.get("function") for ref in existing["references"] if ref.get("function")})
            existing["evidence_addresses"] = sorted({ref.get("address") for ref in existing["references"] if ref.get("address")}, key=hex_int)
            existing["confidence"] = max(int(existing.get("confidence") or 0), confidence)
            return
        observable = {
            "id": "observable:%s:%d" % (kind, len(output) + 1),
            "kind": kind, "value": normalized, "normalized_value": normalized.lower(),
            "role": role, "confidence": confidence,
            "source": "defined_string", "source_address": item.get("address"),
            "references": refs,
            "functions": sorted({ref.get("function") for ref in refs if ref.get("function")}),
            "evidence_addresses": sorted({ref.get("address") for ref in refs if ref.get("address")}, key=hex_int),
            "public_suffix_snapshot": PUBLIC_SUFFIX_SNAPSHOT_VERSION if kind in {"domain", "email", "url"} else None,
            "classification_tags": policy_tags,
            "dual_use_service": "dual_use_service" in policy_tags,
        }
        by_key[key] = observable
        output.append(observable)

    for s in strings:
        val = str(s.get("value", ""))
        has_template = bool(FORMAT_TOKEN_RE.search(val))
        for match in url_re.finditer(val):
            add("url", match.group(0), s, 90, "ioc")
        for match in ip_re.finditer(val):
            if is_version_resource_value(s, match.group(0)):
                add("version_resource_value", match.group(0), s, 95, "metadata")
            else:
                add("ip", match.group(0), s, 90, "ioc")
        for match in email_re.finditer(val):
            add("email", match.group(0), s, 85, "ioc")
        template_domain_added = False
        if has_template and is_internet_template(val) and re.search(r"(?i)(?:%[-+0 #0-9.]*[a-z]|\{[^{}]+\}|\$\{[^{}]+\})[^\s/]*\.[a-z]{2,}", val):
            add("dga_template_candidate", val, s, 40, "template")
            template_domain_added = True
        for match in domain_re.finditer(val):
            if template_domain_added:
                continue
            candidate = match.group(0).lower().strip(".")
            matched_suffix = next((suffix for suffix in suffixes if candidate == suffix or candidate.endswith("." + suffix)), None)
            if matched_suffix:
                add("domain", candidate, s, 80, "ioc")
        if re.search(r"(?i)mozilla/\d|user-agent:", val):
            add("user_agent", val, s, 85, "artifact")
        if re.search(r"(?i)^(?:global|local)\\[^\\\s]{3,}$", val):
            add("mutex", val, s, 75, "ioc")
        for match in registry_re.finditer(val):
            add("registry_path", match.group(0), s, 85, "artifact")
        for match in path_re.finditer(val):
            kind = "pdb_path" if match.group(0).lower().endswith(".pdb") else "file_path"
            add(kind, match.group(0), s, 80, "artifact")
        if re.search(r"(?i)(?:cmd(?:\.exe)?\s+/c|powershell(?:\.exe)?\s+|rundll32(?:\.exe)?\s+|\.(?:exe|dll)\s+[-/])", val):
            add("command_line", val, s, 75, "artifact")
        for match in eth_re.finditer(val):
            add("wallet", match.group(0), s, 90, "ioc")
        for match in btc_re.finditer(val):
            add("wallet", match.group(0), s, 90, "ioc")
        for match in base64_re.finditer(val):
            candidate = match.group(0)
            if _is_likely_base64_blob(candidate):
                add("base64_blob", candidate, s, 60, "artifact")
    output.sort(key=lambda row: (-int(row.get("confidence") or 0), row.get("kind") or "", row.get("normalized_value") or ""))
    return output


def observables_to_legacy_iocs(observables: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    out = {"domains": [], "ips": [], "urls": []}
    mapping = {"domain": "domains", "ip": "ips", "url": "urls"}
    for observable in observables:
        if observable.get("role") != "ioc":
            continue
        bucket = mapping.get(observable.get("kind"))
        if not bucket:
            continue
        refs = observable.get("references") or [{}]
        first = refs[0]
        out[bucket].append({
            "value": observable.get("value"),
            "source": observable.get("source_address") or first.get("address") or "string",
            "function": first.get("function"), "address": first.get("address"),
            "observable_id": observable.get("id"),
        })
    return out


def extract_iocs(raw: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    """Deprecated v9 compatibility view over schema-v10 observables."""
    return observables_to_legacy_iocs(extract_observables(raw))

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
                suggested_watcher = "network_http or network_socket"
            elif crypto_match:
                suggested_watcher = "crypto_runtime_decode"
            elif registry_match:
                suggested_watcher = "registry_persistence"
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

def build_analyst_workflow(
    findings: List[Dict[str, Any]], chains: List[Dict[str, Any]], breakpoints: List[Dict[str, Any]],
    iocs: Dict[str, List[Dict[str, str]]], interprocedural_graph: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    top = findings[0] if findings else None
    if not top:
        itinerary = (interprocedural_graph or {}).get("analysis_itinerary") or {}
        route_steps = itinerary.get("steps") or []
        entry = itinerary.get("entry") or {}
        main = itinerary.get("main_candidate") or {}
        top_function = main.get("function") or entry.get("function") or (route_steps[0].get("function") if route_steps else None)
        next_steps = []
        for index, step in enumerate(route_steps[:12], 1):
            next_steps.append(
                "[%d] %s at %s: %s" % (
                    index, step.get("function") or "unresolved function",
                    step.get("call_site") or step.get("entry") or "unknown",
                    step.get("analyst_action") or step.get("purpose") or "Inspect direct calls and branch gates.",
                )
            )
        if not next_steps:
            next_steps = [
                "Start at the PE EntryPoint and enumerate direct internal CALL targets.",
                "Resolve indirect CALL/JMP targets before assigning behavior.",
                "Review strings and imports; packed code may require runtime validation.",
            ]
        return {
            "mode": "structural_fallback",
            "evidence_status": "no_confirmed_semantic_finding",
            "priority": "Follow the static Entry/Main/CALL route; no malware behavior is confirmed yet.",
            "why": itinerary.get("summary") or "The disassembler recovered structural evidence but behavior rules did not receive enough resolved API/string evidence.",
            "next_steps": next_steps,
            "top_function": top_function,
            "break_here_first": (breakpoints[0].get("address") if breakpoints else entry.get("address")),
            "top_breakpoints": breakpoints[:8],
            "top_chain": chains[0] if chains else None,
            "current_iocs": iocs,
            "limitations": [
                "Structural navigation is not a behavior finding.",
                "Packed or dynamically resolved code can suppress static API evidence.",
            ],
        }
    g = top.get("analyst_guidance", {})
    return {
        "mode": "semantic_findings",
        "priority": f"Start with {top.get('function')} because it matched {top.get('behavior')}.",
        "top_function": top.get("function"),
        "why": g.get("why_important"),
        "break_here_first": g.get("primary_breakpoint"),
        "run_behavior_hints": g.get("behavior_hints", []),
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
    for graph_id, graph in (raw.get("basic_blocks") or {}).items():
        g = dict(graph)
        fname = str(g.get("function") or graph_id)
        edges = normalize_cfg_edge_roles(g.get("edges", []) or [])
        g["edges"] = edges
        nodes = []
        explanations: List[Dict[str, Any]] = []
        for n in g.get("nodes", []) or []:
            node = dict(n)
            enriched_instr = []
            node_tags: Set[str] = set()
            node_code_class = fn_class_map.get(fname, {}).get("code_class", "unknown")
            for bi in node.get("instructions", []) or []:
                ii = by_addr.get(bi.get("address"))
                item = dict(bi)
                if ii:
                    item.update({k: ii.get(k) for k in ("section", "section_class", "code_class", "resolved_api", "resolved_target", "behavior", "severity", "semantic_tags", "analyst_action", "api_purpose", "return_tracking", "parameter_tracking", "call_transition") if k in ii})
                    node_tags.update(ii.get("semantic_tags") or [])
                    node_code_class = ii.get("code_class") or node_code_class
                enriched_instr.append(item)
            node["instructions"] = enriched_instr
            node["semantic_tags"] = sorted(node_tags)
            node["code_class"] = node_code_class
            if not node.get("section") and enriched_instr:
                node["section"] = enriched_instr[0].get("section")
            explanation = explain_basic_block_branch(fname, node, edges)
            if explanation:
                node["branch_explanation"] = explanation
                node["semantic_tags"] = sorted(set(node.get("semantic_tags") or []) | set(explanation.get("tags") or []))
                explanations.append(explanation)
                # Attach explanation to the most relevant instruction(s), so clicking
                # the call/test/jcc in Listing also opens human-readable guidance.
                for addr_key in ("api_call_address", "condition_address", "jump_address"):
                    addr = explanation.get(addr_key)
                    if addr and addr in by_addr:
                        ins = by_addr[addr]
                        ins["branch_explanation"] = explanation
                        tags = set(ins.get("semantic_tags") or [])
                        tags.update(explanation.get("tags") or [])
                        ins["semantic_tags"] = sorted(tags)
                        if explanation.get("api") in ANTI_ANALYSIS_APIS:
                            ins["behavior"] = ins.get("behavior") or "Anti-analysis branch gate"
                            ins["analyst_action"] = ins.get("analyst_action") or explanation.get("analyst_guidance")
            nodes.append(node)
        g["nodes"] = nodes
        g["branch_explanations"] = explanations
        g["control_flow_summary"] = {
            "function": fname,
            "branch_explanation_count": len(explanations),
            "anti_analysis_gate_count": sum(1 for e in explanations if "anti_analysis" in (e.get("tags") or [])),
            "analyst_guidance": "Open a block popup to see condition, taken/not-taken targets and debugger guidance. Block Graph is intentionally scoped to the selected function only.",
        }
        out[str(g.get("function_id") or graph_id)] = g
    return out

def merge_pe_context(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Merge bounded PE-header facts without replacing Ghidra evidence."""
    pe = raw.get("pe_metadata") or {}
    if not isinstance(pe, dict) or not pe.get("valid_pe"):
        return raw
    merged = dict(raw)
    sample = dict(raw.get("sample") or {})
    for key, value in {
        "arch": pe.get("architecture"),
        "image_base": pe.get("image_base"),
        "entry_point": pe.get("entry_point_va"),
        "subsystem": pe.get("subsystem"),
        "compile_timestamp_utc": pe.get("compile_timestamp_utc"),
        "dll_characteristics": pe.get("dll_characteristic_flags"),
    }.items():
        if value not in (None, "", []):
            sample.setdefault(key, value)
    merged["sample"] = sample

    pe_sections = pe.get("sections") or []
    by_name: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for item in pe_sections:
        by_name[str(item.get("name") or "").strip().lower()].append(item)
    sections = []
    for index, section in enumerate(raw.get("sections") or []):
        item = dict(section)
        candidates = by_name.get(str(item.get("name") or "").strip().lower()) or []
        # Never merge PE-header facts positionally: Ghidra memory blocks may
        # include synthetic/header blocks whose indices do not match PE sections.
        pe_section = candidates.pop(0) if candidates else {}
        for key in (
            "virtual_address", "virtual_address_rva", "virtual_size", "raw_offset", "raw_size",
            "characteristics", "characteristic_flags", "entropy", "sha256", "raw_data_truncated",
        ):
            if key in pe_section:
                item.setdefault(key, pe_section[key])
        sections.append(item)
    if not sections:
        sections = list(pe_sections)
    merged["sections"] = sections
    return merged


def rollup_top_behaviors(findings: List[Dict[str, Any]], limit: int = 8) -> List[Dict[str, Any]]:
    grouped: Dict[str, Dict[str, Any]] = {}
    for finding in findings:
        if finding.get("exclude_from_rollups") or finding.get("finding_scope") == "runtime_context":
            continue
        behavior_id = str(finding.get("rule_id") or finding.get("behavior") or "unknown")
        row = grouped.setdefault(behavior_id, {
            "behavior_id": behavior_id,
            "behavior": finding.get("behavior"),
            "finding_count": 0,
            "functions": set(),
            "max_severity": "info",
            "max_confidence": 0,
            "finding_ids": [],
        })
        row["finding_count"] += 1
        if finding.get("function"):
            row["functions"].add(finding.get("function"))
        if SEVERITY_ORDER.get(str(finding.get("severity")), 0) > SEVERITY_ORDER.get(row["max_severity"], 0):
            row["max_severity"] = finding.get("severity")
        row["max_confidence"] = max(row["max_confidence"], int(finding.get("confidence") or 0))
        if finding.get("id"):
            row["finding_ids"].append(finding.get("id"))
    output = []
    for row in grouped.values():
        item = dict(row)
        item["function_count"] = len(item.pop("functions"))
        item["finding_ids"] = sorted(item["finding_ids"])
        output.append(item)
    output.sort(key=lambda item: (
        -SEVERITY_ORDER.get(item["max_severity"], 0),
        -int(item["max_confidence"]), -int(item["finding_count"]), item["behavior_id"],
    ))
    return output[:limit]


def build_dynamic_api_resolutions(pcode_analysis: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Recover plaintext GetProcAddress telemetry without claiming invocation.

    A resolved name is capability evidence only.  It is intentionally marked
    ineligible for behavioral rules until a later stage proves that the
    returned pointer reaches an indirect CALL.
    """
    calls = list((pcode_analysis or {}).get("api_calls") or [])
    by_address = {str(item.get("address")): item for item in calls if item.get("address")}

    def string_origin(argument: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        for origin in argument.get("origins") or []:
            value = origin.get("string")
            if value:
                return {"value": str(value), "origin": origin}
        return None

    output = []
    for call in calls:
        api = normalize_api_name(call.get("api"))
        if api not in {"GetProcAddress", "LdrGetProcedureAddress"}:
            continue
        arguments = call.get("arguments") or []
        module_name = None
        module_evidence = None
        if arguments:
            direct_module = string_origin(arguments[0])
            if direct_module:
                module_name, module_evidence = direct_module["value"], direct_module["origin"]
            else:
                for origin in arguments[0].get("origins") or []:
                    producer = by_address.get(str(origin.get("producer_address") or ""))
                    if normalize_api_name((producer or {}).get("api")) not in {
                        "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
                        "GetModuleHandleA", "GetModuleHandleW",
                    }:
                        continue
                    producer_args = (producer or {}).get("arguments") or []
                    resolved_module = string_origin(producer_args[0]) if producer_args else None
                    if resolved_module:
                        module_name, module_evidence = resolved_module["value"], resolved_module["origin"]
                        break
        procedure_name = None
        procedure_evidence = None
        ordinal = None
        name_index = 1 if api == "GetProcAddress" else 2
        if len(arguments) > name_index:
            resolved_name = string_origin(arguments[name_index])
            if resolved_name and re.match(r"^[A-Za-z_][A-Za-z0-9_@$?]{1,255}$", resolved_name["value"]):
                procedure_name, procedure_evidence = resolved_name["value"], resolved_name["origin"]
            else:
                for origin in arguments[name_index].get("origins") or []:
                    if origin.get("origin_kind") == "constant":
                        try:
                            value = int(str(origin.get("value") or origin.get("offset") or "0"), 0)
                        except (TypeError, ValueError):
                            continue
                        if 0 < value <= 0xFFFF:
                            ordinal = value
                            procedure_evidence = origin
                            break
        status = "resolved_name" if procedure_name else "resolved_ordinal" if ordinal else "unresolved_argument"
        output.append({
            "id": "dynamic_resolution:%s:%s" % (call.get("function"), call.get("address")),
            "resolver_api": api,
            "function": call.get("function"),
            "address": call.get("address"),
            "module": module_name,
            "procedure": procedure_name,
            "ordinal": ordinal,
            "status": status,
            "evidence_class": "dynamically_resolved",
            "module_evidence": module_evidence,
            "procedure_evidence": procedure_evidence,
            "invocation_status": "not_traced",
            "behavior_evidence_eligible": False,
            "limitations": "Resolution does not prove that the returned pointer is invoked.",
        })
    output.sort(key=lambda item: (hex_int(item.get("address")), str(item.get("function") or "")))
    return output


def attach_group_evidence(findings: List[Dict[str, Any]]) -> None:
    """Describe each rule stage independently and derive a truthful summary."""
    rule_map = {str(rule.get("id")): rule for rule in RULES}
    strength = {"unobserved": 0, "mention": 1, "topology": 2, "direct": 3, "return_linked": 4, "parameter_linked": 5}
    for finding in findings:
        rule = rule_map.get(str(finding.get("rule_id") or ""))
        if not rule or rule.get("kind") == "composite":
            finding.setdefault("group_evidence", [])
            finding.setdefault("evidence_scope_summary", finding.get("evidence_scope"))
            continue
        groups = list(rule.get("groups") or [])
        group_ids = list(rule.get("group_ids") or ["operation_%d" % (index + 1) for index in range(len(groups))])
        rows = []
        for index, group in enumerate(groups):
            accepted = {normalize_api_name(api) or str(api) for api in group}
            observations = []
            for call in finding.get("evidence_calls") or []:
                api = normalize_api_name(call.get("api"))
                if api not in accepted:
                    continue
                scope = "direct" if call.get("function") == finding.get("function") else "topology"
                observations.append({
                    "scope": scope, "api": api, "address": call.get("address"),
                    "function": call.get("function"), "source": call.get("source"),
                })
            for mention in finding.get("evidence_mentions") or []:
                api = normalize_api_name(mention.get("api"))
                if api in accepted and not any(item.get("api") == api for item in observations):
                    observations.append({
                        "scope": "mention", "api": api, "address": mention.get("address"),
                        "function": mention.get("function"), "source": mention.get("source"),
                    })
            for parameter in finding.get("parameter_evidence") or []:
                for use in parameter.get("linked_parameter_uses") or []:
                    api = normalize_api_name(use.get("consumer_api") or use.get("api"))
                    if api not in accepted:
                        continue
                    link_scope = "direct" if use.get("evidence_strength") == "direct_api_return_origin" else "parameter_linked"
                    observations.append({
                        "scope": link_scope, "api": api,
                        "address": use.get("consumer_address") or use.get("address"),
                        "function": use.get("function"),
                        "argument_index": use.get("argument_index"),
                        "resource_identity": parameter.get("linked_origin_id"),
                        "source": use.get("evidence_strength"),
                    })
            for returned in finding.get("return_evidence") or []:
                api = normalize_api_name(returned.get("consumer_api"))
                if api in accepted:
                    observations.append({
                        "scope": "return_linked", "api": api,
                        "address": returned.get("consumer_address"),
                        "function": returned.get("consumer_function"),
                        "source": returned.get("evidence_strength"),
                    })
            observed_scopes = [item["scope"] for item in observations]
            strongest = max(observed_scopes, key=lambda item: strength.get(item, 0), default="unobserved")
            rows.append({
                "group_id": group_ids[index], "group_index": index,
                "accepted_apis": sorted(accepted), "matched": bool(observations),
                "strongest_scope": strongest,
                "observations": sorted(
                    observations,
                    key=lambda item: (hex_int(item.get("address")), str(item.get("api") or ""), str(item.get("scope") or "")),
                ),
            })
        finding["group_evidence"] = rows
        finding["legacy_evidence_scope"] = finding.get("evidence_scope")
        matched = [row for row in rows if row["matched"]]
        scopes = {row["strongest_scope"] for row in matched}
        parameter_count = sum(row["strongest_scope"] in {"parameter_linked", "return_linked"} for row in matched)
        if parameter_count and len(scopes) > 1 and str(finding.get("evidence_scope") or "").startswith("bounded_interprocedural"):
            summary = "hybrid_partial_parameter"
        else:
            summary = str(finding.get("evidence_scope") or "intraprocedural_summary")
        finding["evidence_scope"] = summary
        finding["evidence_scope_summary"] = summary
        model = finding.setdefault("confidence_model", {})
        model.update({
            "required_group_count": len(rows),
            "matched_group_count": len(matched),
            "direct_group_count": sum(row["strongest_scope"] == "direct" for row in matched),
            "topology_group_count": sum(row["strongest_scope"] == "topology" for row in matched),
            "parameter_linked_group_count": parameter_count,
            "parameter_link_coverage": round(parameter_count / float(len(rows)), 4) if rows else 0.0,
        })
        if summary == "hybrid_partial_parameter":
            reason = (
                "%d/%d rule stages have bounded parameter/return evidence; the remaining matched stages use direct or topology evidence. "
                "This is a hybrid static candidate, not proof that the complete chain executes."
                % (parameter_count, len(rows))
            )
            finding["confidence_reason"] = reason
            if finding.get("analyst_guidance"):
                finding["analyst_guidance"]["confidence_note"] = reason


def calibrate_link_coverage_confidence(findings: List[Dict[str, Any]]) -> None:
    """Penalize interprocedural claims when only part of the rule is value-linked."""
    for finding in findings:
        model = finding.get("confidence_model") or {}
        if not model.get("parameter_or_return_link") or ":interprocedural:" not in str(finding.get("id") or ""):
            continue
        required = int(model.get("required_group_count") or 0)
        linked = int(model.get("parameter_linked_group_count") or 0)
        if required <= 0 or linked >= required:
            continue
        if any(factor.get("factor") == "partial_parameter_link_coverage" for factor in model.get("factors") or []):
            continue
        coverage = linked / float(required)
        penalty = int(math.ceil((1.0 - coverage) * 8.0))
        previous = int(finding.get("confidence") or model.get("final_confidence") or 0)
        calibrated = max(40, previous - penalty)
        finding["confidence"] = calibrated
        model["final_confidence"] = calibrated
        model.setdefault("factors", []).append({
            "factor": "partial_parameter_link_coverage", "effect": -penalty,
            "linked_group_count": linked, "required_group_count": required,
            "coverage": round(coverage, 4),
        })
        reason = (
            "%d/%d rule stages have bounded parameter/return evidence; confidence is reduced from %d to %d. "
            "Unlinked stages remain direct/topology evidence and require runtime confirmation."
            % (linked, required, previous, calibrated)
        )
        finding["confidence_reason"] = reason
        if isinstance(finding.get("evidence_model"), dict):
            finding["evidence_model"]["confidence_reason"] = reason
        if finding.get("analyst_guidance"):
            finding["analyst_guidance"]["confidence_note"] = reason


def _finding_resource_identities(finding: Dict[str, Any]) -> Set[str]:
    identities = set()
    for parameter in finding.get("parameter_evidence") or []:
        if parameter.get("linked_origin_id"):
            identities.add(str(parameter["linked_origin_id"]))
        origin = parameter.get("origin") or {}
        if origin.get("id"):
            identities.add(str(origin["id"]))
    for returned in finding.get("return_evidence") or []:
        for key in ("origin_id", "producer_origin_id", "linked_origin_id"):
            if returned.get(key):
                identities.add(str(returned[key]))
    return identities


def build_behavior_rollups(findings: List[Dict[str, Any]], raw: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Group instances by resource lineage, then bounded non-runtime topology."""
    behavior_findings = [
        item for item in findings
        if not item.get("exclude_from_rollups") and item.get("finding_scope") != "runtime_context"
    ]
    _, callees = build_call_graph(raw)
    fn_class = {str(item.get("name")): item.get("code_class") for item in raw.get("functions") or []}

    def near(left: str, right: str) -> bool:
        if not left or not right:
            return False
        if left == right:
            return True
        queue = [(left, 0)]
        visited = {left}
        while queue:
            node, depth = queue.pop(0)
            if depth >= 2:
                continue
            neighbors = set(callees.get(node, set()))
            if len(neighbors) > 20:
                continue
            for target in neighbors:
                if target == right:
                    return True
                if target in visited or fn_class.get(target) in {"compiler_runtime", "import_thunk", "system_api"}:
                    continue
                visited.add(target)
                queue.append((target, depth + 1))
        return False

    output = []
    by_rule: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for finding in behavior_findings:
        by_rule[str(finding.get("rule_id") or finding.get("behavior") or "unknown")].append(finding)
    for rule_id, instances in sorted(by_rule.items()):
        parent = list(range(len(instances)))

        def find(index: int) -> int:
            while parent[index] != index:
                parent[index] = parent[parent[index]]
                index = parent[index]
            return index

        def union(left: int, right: int) -> None:
            a, b = find(left), find(right)
            if a != b:
                parent[b] = a

        resources = [_finding_resource_identities(item) for item in instances]
        for left in range(len(instances)):
            for right in range(left + 1, len(instances)):
                if resources[left] & resources[right] or near(
                    str(instances[left].get("function") or ""), str(instances[right].get("function") or ""),
                ):
                    union(left, right)
        components: Dict[int, List[int]] = defaultdict(list)
        for index in range(len(instances)):
            components[find(index)].append(index)
        for component_index, indexes in enumerate(components.values(), 1):
            members = [instances[index] for index in indexes]
            anchor = max(members, key=lambda item: (
                int((item.get("confidence_model") or {}).get("parameter_linked_group_count") or 0),
                SEVERITY_ORDER.get(str(item.get("severity") or "info"), 0),
                int(item.get("confidence") or 0),
                -hex_int(item.get("function_entry")),
            ))
            resource_ids = sorted(set().union(*[resources[index] for index in indexes]))
            output.append({
                "id": "rollup:%s:%d" % (rule_id, component_index),
                "rule_id": rule_id, "behavior": anchor.get("behavior"),
                "anchor_finding_id": anchor.get("id"),
                "severity": max((item.get("severity") or "info" for item in members), key=lambda item: SEVERITY_ORDER.get(item, 0)),
                "confidence": max(int(item.get("confidence") or 0) for item in members),
                "finding_count": len(members),
                "finding_ids": sorted(str(item.get("id")) for item in members if item.get("id")),
                "resource_identities": resource_ids,
                "grouping_basis": "resource_identity" if resource_ids else "bounded_user_code_topology" if len(members) > 1 else "single_instance",
                "additional_sites": [
                    {"finding_id": item.get("id"), "function": item.get("function"), "addresses": item.get("addresses") or []}
                    for item in members if item is not anchor
                ],
            })
    output.sort(key=lambda item: (
        -SEVERITY_ORDER.get(str(item.get("severity") or "info"), 0),
        -int(item.get("confidence") or 0), str(item.get("rule_id") or ""), str(item.get("id") or ""),
    ))
    return output


def enrich(raw: Dict[str, Any]) -> Dict[str, Any]:
    raw = merge_pe_context(raw)
    toolchain = detect_toolchain(raw)
    enriched_functions, fn_class_map = enrich_code_classes(raw, toolchain)
    raw = {**raw, "functions": enriched_functions}
    ctx = collect_function_context(raw, toolchain)
    language_api_index = build_language_api_index(ctx)
    try:
        preliminary_pcode = analyze_pcode(raw, raw.get("instructions", []) or [], instruction_api)
    except Exception:
        # Optional High P-code must never suppress established static results.
        preliminary_pcode = None
    dynamic_api_resolutions = build_dynamic_api_resolutions(preliminary_pcode)
    dynamic_api_invocations: List[Dict[str, Any]] = []
    scope_assessment = build_scope_assessment(
        raw, enriched_functions, preliminary_pcode or {}, RULES, dynamic_api_resolutions,
        toolchain=toolchain,
    )
    rule_assessability = assess_rules(RULES, scope_assessment["channel_visibility"])
    assessability_by_rule = {str(item.get("rule_id")): item for item in rule_assessability}
    findings = build_findings(raw, ctx)
    findings.extend(build_interprocedural_findings(raw, ctx, findings, preliminary_pcode))
    attach_intraprocedural_value_evidence(findings, preliminary_pcode)
    findings.extend(build_neighborhood_evasion_findings(raw, findings, ctx))
    findings.extend(build_composite_findings(findings, ctx))
    for finding in findings:
        if finding.get("finding_scope") is None:
            finding["finding_scope"] = "behavior_candidate"
        if finding.get("chain_depth") is None:
            finding["chain_depth"] = 0
    attach_group_evidence(findings)
    calibrate_link_coverage_confidence(findings)
    for finding in findings:
        finding["assessability"] = assessability_by_rule.get(str(finding.get("rule_id") or ""), {})
    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), -int(f.get("confidence", 0)), hex_int(f.get("function_entry")), f.get("function") or ""))
    behavior_rollups = build_behavior_rollups(findings, raw)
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
    call_target_index = FunctionTargetIndex(raw)
    call_resolution_started = time.perf_counter()
    call_transitions = build_call_transitions(
        raw, instructions, function_summaries, findings, function_details,
        call_target_index,
    )
    call_resolution_metrics = call_target_index.metrics()
    call_resolution_metrics["elapsed_seconds"] = round(time.perf_counter() - call_resolution_started, 6)
    basic_blocks = enrich_basic_blocks(raw, instructions, fn_class_map)
    breakpoint_candidates = build_breakpoint_candidates({**raw, "instructions": instructions}, findings)
    api_counter = Counter()
    for c in ctx.values():
        if c.get("function", {}).get("code_class") == "compiler_runtime":
            continue
        api_counter.update(api for api in c["apis"] if not is_runtime_api_name(api))
    observables = extract_observables(raw)
    iocs = observables_to_legacy_iocs(observables)
    ioc_function_map = build_ioc_function_map(raw, ctx, iocs)
    interprocedural_graph = build_interprocedural_graph(raw, ctx, function_summaries, findings)
    if not behavior_chains:
        structural_chain = build_structural_investigation_chain(raw, interprocedural_graph, call_transitions)
        if structural_chain:
            behavior_chains.append(structural_chain)
    if not breakpoint_candidates:
        breakpoint_candidates = build_structural_breakpoint_candidates(raw, interprocedural_graph, instructions)
    analyst_workflow = build_analyst_workflow(
        findings, behavior_chains, breakpoint_candidates, iocs, interprocedural_graph,
    )
    if scope_assessment["coverage_verdict"]["overall"] == "low":
        analyst_workflow["mode"] = "coverage_limited"
        analyst_workflow["coverage_verdict"] = scope_assessment["coverage_verdict"]
        analyst_workflow["primary_verdict"] = "Static behavior coverage is low; do not interpret missing findings as clean behavior."
        analyst_workflow["recommended_action"] = "Unpack or provide a related analyst dump, then re-run semantic analysis."
    static_pipeline = run_static_pipeline(raw, instructions, findings, instruction_api, preliminary_pcode)
    # High P-code is an internal, bounded normalization input. Keep compact
    # origin/API facts and coverage metadata in the analyst result, but do not
    # copy large operation arrays into the main semantic JSON.
    public_functions = []
    for function in raw.get("functions", []) or []:
        item = dict(function)
        high_count = len(item.get("high_pcode") or [])
        item.pop("high_pcode", None)
        item.setdefault("deep_analysis", {})["normalized_high_pcode_op_count"] = high_count
        public_functions.append(item)
    return {
        "schema_version": SCHEMA_VERSION,
        "capture_provenance": "native_v12_export",
        "analysis_environment": raw.get("analysis_environment", {}),
        "analyzer_observations": raw.get("analyzer_observations", {}),
        "analyzer_outcomes": raw.get("analyzer_outcomes", {}),
        "symbol_recovery": raw.get("symbol_recovery", {}),
        "engine": {
            "base": "ghidra-headless",
            "enrichment": "semantic-rules-v12-channel-aware-evidence",
            "rule_pack_version": RULE_PACK["version"],
            "rule_pack_content_sha256": RULE_PACK["content_sha256"],
            "minimum_consumer_schema": "fridascope.semantic_disasm.v12",
            "compatibility": {"findings_alias": "finding_instances", "evidence_scope_is_summary": True},
        },
        "rule_pack": {
            "schema_version": RULE_PACK["schema_version"],
            "version": RULE_PACK["version"],
            "content_sha256": RULE_PACK["content_sha256"],
        },
        "sample": raw.get("sample", {}),
        "sample_class": scope_assessment["sample_class"],
        "channel_visibility": scope_assessment["channel_visibility"],
        "analysis_limitations": scope_assessment["analysis_limitations"],
        "coverage_verdict": scope_assessment["coverage_verdict"],
        "rule_assessability": rule_assessability,
        "export_mode": raw.get("export_mode", "legacy"),
        "export_limits": raw.get("export_limits", {}),
        "export_budget": raw.get("export_budget", {}),
        "deep_analysis": raw.get("deep_analysis", {}),
        "export_warnings": raw.get("export_warnings", []),
        "pipeline": static_pipeline["pipeline"],
        "performance_metrics": {
            "call_transition_resolution": call_resolution_metrics,
        },
        "analyst_workflow": analyst_workflow,
        "executive_summary": {
            "finding_count": len(findings),
            "behavior_rollup_count": len(behavior_rollups),
            "high_count": sum(1 for f in findings if f.get("severity") == "high"),
            "medium_count": sum(1 for f in findings if f.get("severity") == "medium"),
            "low_count": sum(1 for f in findings if f.get("severity") == "low"),
            "top_behaviors": rollup_top_behaviors(findings),
            "top_functions": [{"name": f.get("name"), "entry": f.get("entry"), "severity": f.get("severity"), "summary": f.get("summary")} for f in function_summaries[:8]],
        },
        "sections": raw.get("sections", []),
        "pe_metadata": raw.get("pe_metadata", {}),
        "resources": (raw.get("pe_metadata") or {}).get("resources", []),
        "tls_callbacks": (raw.get("pe_metadata") or {}).get("tls_callbacks", []),
        "overlay": (raw.get("pe_metadata") or {}).get("overlay", {"present": False, "size": 0}),
        "functions": public_functions,
        "function_details": function_details,
        "call_transitions": call_transitions,
        "function_summaries": function_summaries,
        "instructions": instructions,
        "imports": raw.get("imports", []),
        "exports": raw.get("exports", []),
        "basic_blocks": basic_blocks,
        "api_index": [{"api": k, "function_count": v} for k, v in api_counter.most_common()],
        "language_api_index": language_api_index,
        "strings": raw.get("strings", []),
        "observables": observables,
        "iocs": iocs,
        "ioc_function_map": ioc_function_map,
        "xrefs": raw.get("xrefs", []),
        "findings": findings,
        "finding_instances": findings,
        "behavior_rollups": behavior_rollups,
        "dynamic_api_resolutions": dynamic_api_resolutions,
        "dynamic_api_invocations": dynamic_api_invocations,
        "behavior_chains": behavior_chains,
        "interprocedural_graph": interprocedural_graph,
        "analysis_itinerary": interprocedural_graph.get("analysis_itinerary", {}),
        "pcode_analysis": static_pipeline["pcode_analysis"],
        "evidence_graph": static_pipeline["evidence_graph"],
        "breakpoint_candidates": breakpoint_candidates,
        "raw_stats": {
            "function_count": len(raw.get("functions", [])), "instruction_count": len(raw.get("instructions", [])),
            "section_count": len(raw.get("sections", [])),
            "user_code_function_count": sum(1 for f in raw.get("functions", []) if f.get("code_class") == "user_code"),
            "runtime_helper_function_count": sum(1 for f in raw.get("functions", []) if f.get("code_class") == "compiler_runtime"),
            "import_thunk_function_count": sum(1 for f in raw.get("functions", []) if f.get("code_class") == "import_thunk"),
            "import_count": len(raw.get("imports", [])), "export_count": len(raw.get("exports", [])), "basic_block_function_count": len(raw.get("basic_blocks", {})), "string_count": len(raw.get("strings", [])),
            "api_count": len(api_counter),
            "language_api_count": len(language_api_index),
            "language_api_call_count": sum(int(item.get("call_count") or 0) for item in language_api_index),
            "resolved_api_call_count": sum(len(c.get("api_calls") or []) for c in ctx.values()),
            "xref_count": len(raw.get("xrefs", [])), "finding_count": len(findings),
            "behavior_chain_count": len(behavior_chains),
            "confirmed_behavior_chain_count": sum(1 for chain in behavior_chains if chain.get("confirmed_behavior", True)),
            "structural_investigation_chain_count": sum(1 for chain in behavior_chains if chain.get("chain_kind") == "structural_investigation"),
            "decompile_skipped_count": int((raw.get("stats", {}) or {}).get("decompile_skipped_count") or (raw.get("export_budget", {}) or {}).get("skipped_functions") or 0),
            "high_pcode_truncated_function_count": int((raw.get("export_budget", {}) or {}).get("high_pcode_truncated_functions") or 0),
            "raw_pcode_truncated": bool((raw.get("export_budget", {}) or {}).get("raw_pcode_truncated")),
            "breakpoint_candidate_count": len(breakpoint_candidates),
            "semantic_breakpoint_candidate_count": sum(1 for item in breakpoint_candidates if not item.get("semantic_fallback")),
            "structural_breakpoint_candidate_count": sum(1 for item in breakpoint_candidates if item.get("semantic_fallback")),
            "ioc_count": sum(len(v) for v in iocs.values()),
            "observable_count": len(observables),
            "call_transition_count": len(call_transitions),
            "interprocedural_node_count": interprocedural_graph["stats"]["node_count"],
            "interprocedural_edge_count": interprocedural_graph["stats"]["edge_count"],
            "raw_pcode_op_count": static_pipeline["pcode_analysis"]["stats"]["raw_op_count"],
            "high_pcode_op_count": static_pipeline["pcode_analysis"]["stats"]["high_op_count"],
            "internal_pcode_call_count": static_pipeline["pcode_analysis"]["stats"].get("internal_call_count", 0),
            "interprocedural_parameter_binding_count": static_pipeline["pcode_analysis"]["stats"].get("parameter_binding_count", 0),
            "internal_return_use_count": static_pipeline["pcode_analysis"]["stats"].get("internal_return_use_count", 0),
            "internal_return_argument_use_count": static_pipeline["pcode_analysis"]["stats"].get("internal_return_argument_use_count", 0),
            "constant_origin_percent": static_pipeline["pcode_analysis"]["stats"].get("constant_origin_percent", 0.0),
            "deep_candidate_count": int((raw.get("deep_analysis", {}) or {}).get("candidate_count") or 0),
            "deep_analyzed_count": int((raw.get("deep_analysis", {}) or {}).get("analyzed_count") or 0),
            "deep_coverage_percent": float((raw.get("deep_analysis", {}) or {}).get("coverage_percent") or 0.0),
            "deep_coverage_of_all_functions_percent": float((raw.get("deep_analysis", {}) or {}).get("coverage_of_all_functions_percent") or 0.0),
            "deep_coverage_of_prioritized_candidates_percent": float((raw.get("deep_analysis", {}) or {}).get("coverage_of_prioritized_candidates_percent") or 0.0),
            "evidence_graph_node_count": static_pipeline["evidence_graph"]["stats"]["node_count"],
            "evidence_graph_edge_count": static_pipeline["evidence_graph"]["stats"]["edge_count"],
        },
    }


# ── V5 Entry→Main Analyst Path + richer branch explanation overrides ───────────
def _v5_norm_name(name: Any) -> str:
    return str(name or "").replace("@", "").strip().lower()

def _v5_is_entry_like(name: Any) -> bool:
    n = _v5_norm_name(name)
    return n in {"entry", "start", "_start", "public start"} or n.endswith("!start")

def _v5_is_runtime_startup(name: Any) -> bool:
    n = _v5_norm_name(name)
    return any(x in n for x in ["tmaincrtstartup", "maincrtstartup", "scrt_common_main", "crtstartup", "winmaincrtstartup"])

def _v5_is_user_main(name: Any) -> bool:
    n = _v5_norm_name(name)
    return n in {"main", "wmain", "winmain", "wwinmain"} or "winmain" in n or n.endswith("main")

def _v5_entry_addr(raw: Dict[str, Any]) -> Optional[str]:
    sample = raw.get("sample") or {}
    for k in ("entry_point", "entry", "entrypoint", "entry_address"):
        if sample.get(k):
            return sample.get(k)
    for f in raw.get("functions", []) or []:
        if _v5_is_entry_like(f.get("name")) and f.get("entry"):
            return f.get("entry")
    return None

def _v5_function_at_address(
    raw: Dict[str, Any], addr: Optional[str],
    function_index: Optional[FunctionTargetIndex] = None,
) -> Optional[str]:
    if not addr:
        return None
    return (function_index or FunctionTargetIndex(raw)).at_address(addr)

def _v5_resolve_function_name(
    raw: Dict[str, Any], token: Any,
    function_index: Optional[FunctionTargetIndex] = None,
) -> Optional[str]:
    if not token:
        return None
    return (function_index or FunctionTargetIndex(raw)).resolve_v5_token(token)

def _v5_direct_function_edges_from_instructions(raw: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    function_index = FunctionTargetIndex(raw)
    for ins in raw.get("instructions", []) or []:
        src = ins.get("function")
        if not src:
            continue
        m = _norm_mnemonic(ins.get("mnemonic"))
        if not (m.startswith("call") or m == "jmp"):
            continue
        target_text = ins.get("resolved_target") or ins.get("target") or ins.get("operands") or ins.get("text")
        dst = _v5_resolve_function_name(raw, target_text, function_index)
        if dst and dst != src:
            out[src].append({"from": src, "to": dst, "kind": "tail_jump" if m == "jmp" else "call_function", "address": ins.get("address"), "mnemonic": m, "target_text": str(target_text)})
    return out

def _v5_is_compiler_security_context(c: Dict[str, Any]) -> bool:
    """Recognize MSVC cookie/report-gsfailure helpers from behavior, not names."""
    apis = set(c.get("apis") or [])
    crash_path = {
        "RtlCaptureContext", "RtlLookupFunctionEntry", "RtlVirtualUnwind",
        "UnhandledExceptionFilter", "SetUnhandledExceptionFilter",
        "GetCurrentProcess", "TerminateProcess",
    }
    callers = (c.get("function") or {}).get("callers") or []
    return (
        "TerminateProcess" in apis
        and len(apis & crash_path) >= 4
        and len(callers) >= 3
    )

def _v5_function_is_compiler_security(raw: Dict[str, Any], name: str) -> bool:
    fn = next((item for item in raw.get("functions", []) or [] if item.get("name") == name), {})
    apis = set(fn.get("callees") or []) | set(fn.get("imports") or [])
    crash_path = {
        "RtlCaptureContext", "RtlLookupFunctionEntry", "RtlVirtualUnwind",
        "KERNEL32.DLL!RtlLookupFunctionEntry", "KERNEL32.DLL!RtlVirtualUnwind",
        "UnhandledExceptionFilter", "SetUnhandledExceptionFilter",
        "GetCurrentProcess", "TerminateProcess",
    }
    return (
        "TerminateProcess" in apis
        and len(apis & crash_path) >= 4
        and len(fn.get("callers") or []) >= 3
    )

def _v5_itinerary_api_names(raw: Dict[str, Any], name: str, node: Optional[Dict[str, Any]] = None) -> Set[str]:
    fn = next((item for item in raw.get("functions", []) or [] if item.get("name") == name), {})
    names = set(fn.get("callees") or []) | set(fn.get("imports") or [])
    if node:
        names |= set(node.get("direct_api_names") or [])
    return {str(item).split("!")[-1] for item in names if item}

def _v5_itinerary_is_noise(raw: Dict[str, Any], name: str, node: Optional[Dict[str, Any]] = None) -> Tuple[bool, Optional[str]]:
    node = node or {}
    norm = _v5_norm_name(name)
    code_class = node.get("code_class")
    if code_class in {"compiler_runtime", "import_thunk", "system_api"}:
        return True, "Compiler/runtime or import-thunk support code."
    if _v5_function_is_compiler_security(raw, name):
        return True, "MSVC stack-cookie/report-gsfailure path; not a primary malware behavior stage."
    runtime_tokens = (
        "security_check_cookie", "report_gsfailure", "chkstk", "invalid_parameter",
        "rtc_", "nmsg_", "cinit", "cexit", "initterm", "crtcor", "msgbanner",
        "mtinit", "wsetargv", "wsetenvp", "heap_init", "ioinit", "wwincmdln",
        "getenvironmentstrings", "getcommandline", "getstartupinfo", "amsg_exit",
    )
    if any(token in norm for token in runtime_tokens):
        return True, "Compiler/runtime initialization, validation, or cleanup helper."
    apis = _v5_itinerary_api_names(raw, name, node)
    if int(node.get("size") or 0) <= 96 and apis & {"ExitProcess", "crtCorExitProcess"}:
        return True, "Small CRT termination wrapper reached from startup/error handling."
    return False, None

def _v5_itinerary_behavior(raw: Dict[str, Any], name: str, node: Dict[str, Any]) -> Dict[str, Any]:
    fn = next((item for item in raw.get("functions", []) or [] if item.get("name") == name), {})
    apis = _v5_itinerary_api_names(raw, name, node)
    # Orchestrators frequently delegate the concrete WinINet/WinHTTP call to a
    # one-hop helper. Include that bounded evidence without flattening the full
    # descendant graph into the current function.
    for callee in fn.get("callees") or []:
        if callee in {item.get("name") for item in raw.get("functions", []) or []}:
            apis |= _v5_itinerary_api_names(raw, callee)
    strings = {str(item) for item in (fn.get("strings") or [])}
    text = " ".join(strings).lower()

    def result(phase: str, title: str, purpose: str, action: str, side_effects: List[str]) -> Dict[str, Any]:
        evidence = sorted(apis)[:10] + sorted(strings)[:8]
        return {
            "phase": phase,
            "title": title,
            "purpose": purpose,
            "analyst_action": action,
            "side_effects": side_effects,
            "evidence": evidence,
        }

    if (apis & {"RegSetValueExA", "RegSetValueExW", "NtSetValueKey"}) and ("currentversion\\run" in text or "runonce" in text):
        return result(
            "setup", "Install persistence",
            "Build a destination path, copy the sample, and register it for autorun.",
            "Open this function first; record source/destination paths and the complete registry value name/data.",
            ["Copies or relocates the executable", "Writes an autorun registry value"],
        )
    if (apis & {"FindResourceA", "FindResourceW", "LoadResource", "LockResource"}) and (apis & {"WriteFile", "CreateFileA", "CreateFileW"}):
        return result(
            "configuration", "Extract embedded resource",
            "Read a PE resource and materialize it as a file or configuration buffer.",
            "Follow the resource pointer into WriteFile and capture the resource type, identifier, destination, and byte count.",
            ["Reads an embedded PE resource", "Creates or overwrites a local artifact"],
        )
    config_tokens = {"uri", "exec", "file", "conf", "exit", "sleep", "encode"}
    if len({token for token in config_tokens if token in text}) >= 3 or ((apis & {"sscanf", "FID_conflict:sscanf"}) and "sleep" in text):
        return result(
            "configuration", "Parse configuration",
            "Decode named configuration fields that control C2, command, file, exit, sleep, or encoding behavior.",
            "Map each parsed field to its destination structure offset and note which later functions consume it.",
            ["Populates the runtime configuration structure"],
        )
    if (apis & {"InternetOpenA", "InternetOpenW", "InternetConnectA", "InternetConnectW", "WinHttpConnect", "HttpOpenRequestA", "HttpOpenRequestW"}) or ((apis & {"GetComputerNameA", "GetComputerNameW"}) and any("querysysteminformation" in x.lower() for x in apis)):
        return result(
            "command_loop", "Prepare beacon and connect to C2",
            "Collect host context, encode the beacon material, and open the outbound HTTP session/request.",
            "Recover the hostname, URI, port, method, headers, and encoded host/process data at the call sites.",
            ["Collects host/process context", "Creates an outbound network connection"],
        )
    if apis & {"InternetReadFile", "WinHttpReadData", "recv", "WSARecv"}:
        return result(
            "command_loop", "Receive C2 response",
            "Read the server response into a dynamically managed buffer for later parsing or dispatch.",
            "Track the response handle, allocated buffer, accumulated length, and the consumer reached after return.",
            ["Allocates or grows a response buffer", "Reads bytes from the network"],
        )
    if apis & {"CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW", "WinExec"}:
        return result(
            "command_loop", "Dispatch received command",
            "Interpret the command type and execute the corresponding process, exit, configuration, or file action.",
            "Enumerate the command IDs and follow each branch; capture process command lines and decoded buffers.",
            ["May start a child process", "May signal exit or update configuration/files"],
        )
    if (apis & {"RegDeleteValueA", "RegDeleteValueW", "NtDeleteValueKey"}) or ((apis & {"DeleteFileA", "DeleteFileW", "MoveFileExA", "MoveFileExW"}) and "brbconfig" in text):
        return result(
            "cleanup", "Remove persistence and artifacts",
            "Delete temporary/configuration artifacts, schedule executable removal, and remove the autorun value.",
            "Confirm every deleted path and registry value, and determine which condition reaches this cleanup path.",
            ["Deletes local artifacts", "Removes registry persistence"],
        )
    if apis & {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"}:
        return result(
            "environment", "Validate analysis environment",
            "Inspect debugger/process state and branch on the result.",
            "Verify that the API result actually controls a reachable malware branch before treating it as anti-analysis.",
            ["May redirect or terminate execution under analysis"],
        )
    return result(
        "support", node.get("role") or "Inspect helper",
        node.get("why_start_here") or "A user-code helper is called from the primary execution route.",
        node.get("recommendation") or "Inspect inputs, outputs, side effects, and the return-value branch in the caller.",
        [],
    )

def _v5_build_analysis_call_topology(
    raw: Dict[str, Any],
    nodes: Dict[str, Dict[str, Any]],
    edge_list: List[Dict[str, Any]],
    route_functions: List[str],
    max_extra_depth: int = 2,
    max_children_per_function: int = 12,
    max_nodes: int = 96,
) -> Dict[str, Any]:
    """Build a bounded, verifiable caller -> callee view around the itinerary.

    The itinerary is intentionally ordered for analyst navigation.  Its sequence
    edges are not necessarily call-graph edges, so the graph UI must not use them
    as if execution simply moved from one sibling Main callee to the next.  This
    topology keeps every itinerary function, then expands meaningful user-code
    callees for two additional levels while retaining the real CALL/JMP sites.
    """
    function_edges = [
        edge for edge in edge_list
        if edge.get("kind") in {"call_function", "tail_jump"}
        and (nodes.get(edge.get("from")) or {}).get("kind") == "function"
        and (nodes.get(edge.get("to")) or {}).get("kind") == "function"
    ]
    outgoing: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for edge in function_edges:
        outgoing[edge.get("from")].append(edge)

    def edge_rank(edge: Dict[str, Any]) -> Tuple[int, int, int, str]:
        target = nodes.get(edge.get("to"), {})
        priority_rank = {"critical": 0, "high": 1, "medium": 2, "context": 3, "low": 4}
        addresses = edge.get("addresses") or []
        return (
            priority_rank.get(target.get("priority"), 5),
            -int(target.get("score") or 0),
            hex_int(addresses[0] if addresses else None),
            edge.get("to") or "",
        )

    route_ids = [name for name in route_functions if name in nodes]
    visible = set(route_ids)
    discovery_depth = {name: 0 for name in route_ids}
    frontier = list(route_ids)
    excluded_runtime = set()

    for depth in range(1, max_extra_depth + 1):
        next_frontier = []
        for source in frontier:
            candidates = []
            seen_targets = set()
            for edge in sorted(outgoing.get(source, []), key=edge_rank):
                target = edge.get("to")
                if not target or target in seen_targets:
                    continue
                seen_targets.add(target)
                noise, _ = _v5_itinerary_is_noise(raw, target, nodes.get(target))
                if noise:
                    excluded_runtime.add(target)
                    continue
                candidates.append(edge)
            for edge in candidates[:max_children_per_function]:
                target = edge.get("to")
                if target not in visible and len(visible) < max_nodes:
                    visible.add(target)
                    discovery_depth[target] = depth
                    next_frontier.append(target)
        if not next_frontier or len(visible) >= max_nodes:
            break
        frontier = next_frontier

    topology_edges = []
    for edge in sorted(function_edges, key=lambda item: (
        hex_int((nodes.get(item.get("from")) or {}).get("entry")),
        hex_int((item.get("addresses") or [None])[0]),
        item.get("to") or "",
    )):
        if edge.get("from") not in visible or edge.get("to") not in visible:
            continue
        addresses = list(edge.get("addresses") or [])
        topology_edges.append({
            "from": edge.get("from"),
            "to": edge.get("to"),
            "kind": edge.get("kind"),
            "call_count": int(edge.get("call_count") or max(1, len(addresses))),
            "call_sites": addresses,
            "label": (
                ("JMP " if edge.get("kind") == "tail_jump" else "CALL ") + addresses[0]
                if addresses else
                ("tail jump" if edge.get("kind") == "tail_jump" else "resolved call")
            ),
        })

    hidden_callees = []
    for source in sorted(visible, key=lambda name: hex_int((nodes.get(name) or {}).get("entry"))):
        hidden = []
        for edge in sorted(outgoing.get(source, []), key=edge_rank):
            target = edge.get("to")
            if target in visible:
                continue
            noise, _ = _v5_itinerary_is_noise(raw, target, nodes.get(target))
            if not noise and target not in hidden:
                hidden.append(target)
        if hidden:
            hidden_callees.append({
                "function": source,
                "count": len(hidden),
                "examples": hidden[:8],
            })

    route_order = {name: index for index, name in enumerate(route_ids)}
    node_ids = sorted(visible, key=lambda name: (
        0 if name in route_order else 1,
        route_order.get(name, discovery_depth.get(name, max_extra_depth + 1)),
        hex_int((nodes.get(name) or {}).get("entry")),
        name,
    ))
    return {
        "schema": "analysis_call_topology.v1",
        "root": route_ids[0] if route_ids else None,
        "node_ids": node_ids,
        "route_node_ids": route_ids,
        "edges": topology_edges,
        "discovery_depth": discovery_depth,
        "hidden_callees": hidden_callees,
        "limits": {
            "extra_descendant_depth": max_extra_depth,
            "children_per_function": max_children_per_function,
            "node_cap": max_nodes,
        },
        "excluded_runtime_function_count": len(excluded_runtime),
        "summary": (
            "Actual caller-to-callee topology around the ordered itinerary. "
            "A numbered route node may branch to multiple callees; edge labels preserve exported CALL/JMP sites."
        ),
    }

def _v5_build_analysis_itinerary(
    raw: Dict[str, Any],
    nodes: Dict[str, Dict[str, Any]],
    edge_list: List[Dict[str, Any]],
    direct_edges: Dict[str, List[Dict[str, Any]]],
    callers: Dict[str, Set[str]],
    callees: Dict[str, Set[str]],
) -> Dict[str, Any]:
    entry_address = _v5_entry_addr(raw)
    entry_function = _v5_function_at_address(raw, entry_address) if entry_address else None
    filtered_helpers = []

    for name, node in nodes.items():
        if node.get("kind") != "function":
            continue
        is_noise, reason = _v5_itinerary_is_noise(raw, name, node)
        if not is_noise:
            continue
        node["suppressed_from_itinerary"] = True
        node["suppression_reason"] = reason
        if _v5_function_is_compiler_security(raw, name):
            node["role"] = "Compiler security failure handler"
            node["priority"] = "context"
            node["warnings"] = [reason] + [x for x in (node.get("warnings") or []) if x != reason]
        filtered_helpers.append({"function": name, "entry": node.get("entry"), "reason": reason})

    candidates = []
    seen_candidates = set()
    for edge in direct_edges.get(entry_function, []) if entry_function else []:
        name = edge.get("to")
        if not name or name in seen_candidates or name not in nodes:
            continue
        seen_candidates.add(name)
        node = nodes[name]
        is_noise, reason = _v5_itinerary_is_noise(raw, name, node)
        score = 0
        evidence = []
        if _v5_is_user_main(name):
            score += 120; evidence.append("Function name matches a conventional main/WinMain symbol.")
        if node.get("code_class") == "user_code":
            score += 30; evidence.append("Direct Entry child is classified as user code.")
        if is_noise:
            score -= 180; evidence.append(reason or "Filtered support helper.")
        internal_count = len([item for item in callees.get(name, set()) if item in nodes and nodes[item].get("kind") == "function"])
        score += min(72, internal_count * 6)
        if internal_count >= 3:
            evidence.append("Dispatches to %d internal function(s)." % internal_count)
        score += min(24, int(node.get("finding_count") or 0) * 8 + int(node.get("score") or 0) // 40)
        if callers.get(name, set()) == {entry_function}:
            score += 12; evidence.append("Reached directly from Entry and has no other internal caller.")
        if edge.get("address"):
            score += 4; evidence.append("Direct CALL/JMP observed at %s." % edge.get("address"))
        candidates.append({"function": name, "score": score, "edge": edge, "evidence": evidence})

    candidates.sort(key=lambda item: (-item["score"], hex_int((nodes.get(item["function"]) or {}).get("entry"))))
    winner = candidates[0] if candidates and candidates[0]["score"] > 0 else None
    main_function = winner.get("function") if winner else None
    runner_up = candidates[1]["score"] if len(candidates) > 1 else 0
    gap = (winner["score"] - runner_up) if winner else 0
    confidence = min(96, max(45, 62 + gap // 3)) if winner else 0

    steps = []
    edges = []
    order = 0

    def add_step(function: str, kind: str, phase: str, title: str, purpose: str, caller: Optional[str] = None,
                 call_site: Optional[str] = None, confidence_value: int = 0, evidence: Optional[List[str]] = None,
                 analyst_action: Optional[str] = None, side_effects: Optional[List[str]] = None,
                 condition: Optional[str] = None) -> Dict[str, Any]:
        nonlocal order
        node = nodes.get(function, {})
        step = {
            "id": "itinerary:%02d:%s" % (order, function),
            "order": order,
            "function": function,
            "entry": node.get("entry"),
            "caller": caller,
            "call_site": call_site,
            "kind": kind,
            "phase": phase,
            "title": title,
            "purpose": purpose,
            "summary": purpose,
            "condition": condition,
            "confidence": confidence_value,
            "evidence": (evidence or [])[:12],
            "analyst_action": analyst_action or "Inspect this function's arguments, return value, branches, and side effects.",
            "side_effects": side_effects or [],
        }
        steps.append(step); order += 1
        return step

    if entry_function:
        add_step(
            entry_function, "entry", "startup", "Entry Point / CRT bootstrap",
            "Initialize the runtime and locate the transition from startup code into user-controlled behavior.",
            confidence_value=100,
            evidence=["PE entry point %s resolves to %s." % (entry_address, entry_function)],
            analyst_action="Start here, skip routine CRT initialization, and follow the proposed Main transition.",
        )
    if main_function:
        main_node = nodes[main_function]
        main_node["role"] = "Main / behavior orchestrator"
        main_node["path_role"] = "Main / behavior orchestrator"
        main_node["priority"] = "critical"
        main_node["reasons"] = ["Highest-ranked direct Entry child after compiler/runtime filtering."] + list(main_node.get("reasons") or [])
        main_step = add_step(
            main_function, "main", "orchestration", "Main / behavior orchestrator",
            "Coordinate the statically reachable setup and worker calls. Assign concrete behavior only where the listed call/API evidence supports it.",
            caller=entry_function, call_site=(winner.get("edge") or {}).get("address"), confidence_value=confidence,
            evidence=winner.get("evidence") or [],
            analyst_action="Treat this function as the primary navigation hub; inspect its significant internal calls in the listed order.",
        )
        if entry_function:
            edges.append({"from": entry_function, "to": main_function, "kind": "call", "label": "enter Main", "call_site": main_step.get("call_site")})

        child_edges = sorted(direct_edges.get(main_function, []), key=lambda item: hex_int(item.get("address")))
        seen_children = set()
        child_steps = []
        for edge in child_edges:
            child = edge.get("to")
            if not child or child in seen_children or child not in nodes:
                continue
            seen_children.add(child)
            noise, reason = _v5_itinerary_is_noise(raw, child, nodes[child])
            if noise:
                if not any(item.get("function") == child for item in filtered_helpers):
                    filtered_helpers.append({"function": child, "entry": nodes[child].get("entry"), "reason": reason})
                continue
            behavior = _v5_itinerary_behavior(raw, child, nodes[child])
            condition = "Follow the caller's return-value branch before advancing to the next stage."
            if behavior["phase"] == "command_loop":
                condition = "This step belongs to the repeatable command-and-control loop; verify success/error branches in Main."
            step = add_step(
                child, "function", behavior["phase"], behavior["title"], behavior["purpose"],
                caller=main_function, call_site=edge.get("address"),
                confidence_value=max(55, int(nodes[child].get("confidence") or 0)),
                evidence=behavior["evidence"], analyst_action=behavior["analyst_action"],
                side_effects=behavior["side_effects"], condition=condition,
            )
            child_steps.append(step)

        previous = main_function
        for step in child_steps:
            label = "first significant CALL" if previous == main_function else "next CALL"
            if step.get("phase") == "command_loop" and previous != main_function:
                label = "success / continue"
            if step.get("phase") == "cleanup":
                label = "exit or failure"
            edges.append({"from": previous, "to": step["function"], "kind": "sequence", "label": label, "call_site": step.get("call_site")})
            previous = step["function"]

        loop_steps = [step for step in child_steps if step.get("phase") == "command_loop"]
        cleanup_step = next((step for step in child_steps if step.get("phase") == "cleanup"), None)
        main_apis = _v5_itinerary_api_names(raw, main_function, main_node)
        if len(loop_steps) >= 2 and (main_apis & {"WaitForSingleObject", "Sleep", "SleepEx"}):
            edges.append({
                "from": loop_steps[-1]["function"], "to": loop_steps[0]["function"],
                "kind": "repeat", "label": "wait / repeat", "call_site": None,
            })
            if cleanup_step:
                existing_exit = next((edge for edge in edges if edge.get("from") == loop_steps[-1]["function"] and edge.get("to") == cleanup_step["function"]), None)
                if existing_exit:
                    existing_exit["kind"] = "exit"
                    existing_exit["label"] = "exit event / failure"
                else:
                    edges.append({
                        "from": loop_steps[-1]["function"], "to": cleanup_step["function"],
                        "kind": "exit", "label": "exit event / failure", "call_site": cleanup_step.get("call_site"),
                    })

    stage_titles = {
        "startup": "Startup", "orchestration": "Main", "setup": "Setup and persistence",
        "configuration": "Configuration", "environment": "Environment checks",
        "command_loop": "C2 and command loop", "cleanup": "Cleanup", "support": "Supporting context",
    }
    phase_counts = Counter(step.get("phase") for step in steps)
    stage_summary = [
        {"id": phase, "title": stage_titles.get(phase, phase.replace("_", " ").title()), "function_count": count}
        for phase, count in phase_counts.items()
    ]
    itinerary_functions = [step["function"] for step in steps]
    call_topology = _v5_build_analysis_call_topology(raw, nodes, edge_list, itinerary_functions)
    return {
        "schema": "analysis_itinerary.v1",
        "status": "ready" if main_function and len(steps) > 2 else "partial",
        "entry": {"address": entry_address, "function": entry_function},
        "main_candidate": {
            "function": main_function,
            "entry": (nodes.get(main_function) or {}).get("entry") if main_function else None,
            "confidence": confidence,
            "call_site": (winner.get("edge") or {}).get("address") if winner else None,
            "evidence": (winner.get("evidence") or []) if winner else [],
            "alternatives": [
                {"function": item["function"], "score": item["score"]}
                for item in candidates[1:4] if item["score"] > 0
            ],
        },
        "steps": steps,
        "edges": edges,
        "call_topology": call_topology,
        "function_ids": itinerary_functions,
        "reviewable_function_ids": [step["function"] for step in steps if step.get("kind") != "entry"],
        "stage_summary": stage_summary,
        "filtered_helpers": sorted(filtered_helpers, key=lambda item: (hex_int(item.get("entry")), item.get("function") or "")),
        "summary": (
            "Follow the numbered static route from Entry into the proposed Main, then inspect significant user-code calls in caller order. Branch and loop labels describe static possibilities, not a captured runtime trace."
            if main_function else
            "Entry was resolved, but no defensible Main candidate was found after compiler/runtime filtering."
        ),
    }

def _v5_find_entry_main_route(raw: Dict[str, Any], nodes: Dict[str, Dict[str, Any]], edge_list: List[Dict[str, Any]]) -> Dict[str, Any]:
    entry_addr = _v5_entry_addr(raw)
    entry_fn = _v5_function_at_address(raw, entry_addr) if entry_addr else None
    funcs = [n for n in nodes.values() if n.get("kind") == "function"]
    startup = next((n["id"] for n in funcs if _v5_is_runtime_startup(n.get("id"))), None)
    user_main = next((n["id"] for n in funcs if _v5_is_user_main(n.get("id")) and not _v5_is_runtime_startup(n.get("id"))), None)
    # Prefer actual outgoing relationship from entry if available.
    adj = defaultdict(list)
    for e in edge_list:
        adj[e.get("from")].append(e)
    if entry_fn and not startup:
        for e in adj.get(entry_fn, []):
            if _v5_is_runtime_startup(e.get("to")):
                startup = e.get("to"); break
    if startup and not user_main:
        candidates = [e.get("to") for e in adj.get(startup, []) if e.get("to") in nodes]
        for c in candidates:
            if _v5_is_user_main(c):
                user_main = c; break
        if not user_main:
            # Common CRT pattern: startup calls many helpers, then the user entry has higher suspicious/context signal.
            ranked = sorted([nodes[c] for c in candidates if nodes[c].get("kind") == "function"], key=lambda n: (-int(n.get("score") or 0), -int(n.get("callee_count") or 0), n.get("id")))
            if ranked:
                user_main = ranked[0].get("id")
    route = []
    seen = set()
    for fn, role, why in [
        (entry_fn, "Entry Point", f"Loaded from PE entry point {entry_addr or 'unknown'}. This is where initial control begins."),
        (startup, "CRT Startup / possible Main Function bridge", "Startup thunk/runtime bridge. Follow its jump/call chain; it usually transfers control to the real user main/WinMain."),
        (user_main, "Possible Main Function", "Likely user-code main/WinMain candidate. Malware triage should start from its direct calls and branch gates."),
    ]:
        if fn and fn in nodes and fn not in seen:
            route.append({"function": fn, "role": role, "entry": nodes[fn].get("entry"), "why": why, "next": nodes[fn].get("next", [])[:5]})
            seen.add(fn)
            nodes[fn]["role"] = role if role != "CRT Startup / possible Main Function bridge" else nodes[fn].get("role") or role
            nodes[fn]["path_role"] = role
            nodes[fn]["reasons"] = [why] + [x for x in (nodes[fn].get("reasons") or []) if x != why]
            nodes[fn]["priority"] = "high" if role != "Entry Point" else "critical"
    route_ids = [x["function"] for x in route]
    route_edges = set()
    for a,b in zip(route_ids, route_ids[1:]):
        found = False
        for e in edge_list:
            if e.get("from") == a and e.get("to") == b:
                route_edges.add((e.get("from"), e.get("to"), e.get("kind"))); found = True
        if not found:
            route_edges.add((a,b,"inferred_entry_main"))
    return {"entry_address": entry_addr, "entry_function": entry_fn, "startup_function": startup, "main_candidate": user_main, "steps": route, "route_ids": route_ids, "route_edges": route_edges}

def _v5_analysis_phase(node: Dict[str, Any], route_ids: Set[str]) -> str:
    if node.get("id") in route_ids:
        return "entry_to_main"
    text = " ".join([
        str(node.get("role") or ""),
        " ".join(str(x) for x in (node.get("behavior_tags") or [])),
        " ".join(str(x) for x in (node.get("direct_api_names") or [])),
    ]).lower()
    if any(token in text for token in ("anti", "debug", "sandbox", "environment", "system check", "virtualization")):
        return "environment_checks"
    if node.get("priority") in {"critical", "high"} or node.get("finding_count", 0):
        return "core_behavior"
    return "supporting_context"

def _v5_unresolved_calls(raw: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    function_index = FunctionTargetIndex(raw)
    for ins in raw.get("instructions", []) or []:
        mnemonic = _norm_mnemonic(ins.get("mnemonic"))
        if not (mnemonic.startswith("call") or mnemonic == "jmp"):
            continue
        target = ins.get("resolved_target") or ins.get("target") or ins.get("operands") or ins.get("text")
        if instruction_api(ins) or _v5_resolve_function_name(raw, target, function_index):
            continue
        rows.append({
            "function": ins.get("function"),
            "address": ins.get("address"),
            "mnemonic": mnemonic,
            "target": str(target or "unknown"),
        })
    return rows

def _v5_decode_immediate(v: str) -> str:
    s = str(v or "")
    h = _hex_in_text(s)
    if not h:
        return ""
    try:
        n = int(h, 16)
        bs=[]; x=n
        while x:
            bs.append(x & 0xff); x >>= 8
        txt = ''.join(chr(b) if 32 <= b < 127 else '.' for b in bs)
        if txt and any(c.isalnum() for c in txt):
            return f" ({txt!r} little-endian immediate)"
    except Exception:
        pass
    return ""

def explain_basic_block_branch(fname: str, node: Dict[str, Any], edges: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    instrs = node.get("instructions") or []
    if not instrs:
        return None
    jcc_idx = None
    for i in range(len(instrs) - 1, -1, -1):
        m = _norm_mnemonic(instrs[i].get("mnemonic"))
        if m.startswith("j") and m != "jmp":
            jcc_idx = i; break
    if jcc_idx is None:
        return None
    jcc = instrs[jcc_idx]
    test_ins = None
    for i in range(jcc_idx - 1, max(-1, jcc_idx - 7), -1):
        m = _norm_mnemonic(instrs[i].get("mnemonic"))
        if m in {"test", "cmp", "or", "and"}:
            test_ins = instrs[i]; break
    call_ins = None; api = None
    search_start = (instrs.index(test_ins) if test_ins in instrs else jcc_idx) - 1
    for i in range(search_start, max(-1, jcc_idx - 12), -1):
        cand_api = _api_call_in_instruction(instrs[i])
        if _norm_mnemonic(instrs[i].get("mnemonic")).startswith("call") or cand_api:
            call_ins = instrs[i]; api = cand_api; break
    bid = _block_id(node)
    outgoing = [e for e in edges if _edge_from(e) == bid]
    taken = _hex_in_text(jcc.get("operands"))
    true_target = None; false_target = None
    for e in outgoing:
        et = _edge_type(e); to = _edge_to(e)
        if et in {"true", "taken", "conditional_taken"}: true_target = to
        elif et in {"false", "fallthrough", "not_taken", "conditional_not_taken"}: false_target = to
    if not true_target:
        true_target = taken or (outgoing[0] and _edge_to(outgoing[0]) if outgoing else None)
    if not false_target and len(outgoing) > 1:
        false_target = next((_edge_to(e) for e in outgoing if _edge_to(e) != true_target), None)
    cond = _condition_explanation(test_ins, jcc)
    api_meta = _branch_api_meaning(api or "")
    anti = api in ANTI_ANALYSIS_APIS
    category = api_meta["category"] if api else "Conditional branch / decision point"
    compare_note = None
    if test_ins and _norm_mnemonic(test_ins.get("mnemonic")) == "cmp":
        ops = str(test_ins.get("operands") or "")
        compare_note = f"CMP compares: {ops}. If the comparison satisfies {cond['flag_condition']}, the jump target is selected."
        # Add common PE MZ hint if 5A4D appears in current or previous constants.
        nearby = " ".join(str(x.get("operands") or "") for x in instrs[max(0, (instrs.index(test_ins) if test_ins in instrs else 0)-4):jcc_idx+1])
        if "5A4D" in nearby.upper() or "0X5A4D" in nearby.upper():
            compare_note += " 0x5A4D is the little-endian form of 'MZ', so this looks like a PE header/image-base validation gate."
    elif test_ins and _norm_mnemonic(test_ins.get("mnemonic")) == "test":
        compare_note = f"TEST checks whether the tested value is zero/non-zero: {test_ins.get('operands')}."
    if api == "IsDebuggerPresent":
        meaning = [
            "IsDebuggerPresent returns non-zero in EAX/RAX when a debugger is attached.",
            f"{cond['test_instruction'] or 'test/cmp on return value'} feeds {cond['jump_mnemonic'].upper()}.",
            f"If EAX/RAX is non-zero, debugger is considered present; taken path likely goes to {true_target or 'unknown target'}.",
            f"If EAX/RAX is zero, normal execution likely continues to {false_target or 'fallthrough/unknown'}.",
        ]
    else:
        meaning = [
            compare_note or f"{api or 'A runtime value'} is checked before a conditional branch.",
            f"{cond['jump_mnemonic'].upper()} is taken when {cond['flag_condition']}.",
            f"Condition satisfied / jump taken → {true_target or 'unknown target'}.",
            f"Condition not satisfied / fallthrough → {false_target or 'unknown/fallthrough'}.",
        ]
    if api:
        meaning.insert(0, f"API/Call context: {api}. Return/output is consumed by the following branch.")
    guidance = api_meta["analyst_guidance"] if api else "Use this as a decision checkpoint. In debugger, record the compared values/flags, then follow both taken and fallthrough targets to label error/exit versus real payload path."
    if compare_note and "MZ" in compare_note:
        guidance = "This is likely PE image-base/header validation inside CRT startup. If the comparison fails, execution follows an error/failure path; if it matches, execution continues toward runtime initialization/main dispatch."
    return {
        "id": f"branch:{fname}:{node.get('start') or bid}", "function": fname, "block_id": bid, "block_start": node.get("start"),
        "category": category, "api": api, "api_call_address": call_ins.get("address") if call_ins else None,
        "condition_address": test_ins.get("address") if test_ins else None, "jump_address": jcc.get("address"),
        "jump_mnemonic": cond["jump_mnemonic"], "condition": cond,
        "true_target": true_target, "false_target": false_target, "risk": "high" if anti else "medium",
        "tags": ["anti_analysis", "branch_explanation"] if anti else ["branch_explanation"],
        "meaning": meaning, "analyst_guidance": guidance,
        "debugger_note": "Controlled debugging: after the API returns, force EAX/RAX or the checked output value to the non-debug value to continue the normal path." if anti else None,
    }

def build_interprocedural_graph(raw: Dict[str, Any], ctx: Dict[str, Dict[str, Any]], function_summaries: List[Dict[str, Any]], findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    summary_by_name = {s["name"]: s for s in function_summaries}
    finding_count_by_fn: Dict[str, int] = Counter(f.get("function") for f in findings if f.get("function"))
    finding_by_fn: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for f in findings:
        if f.get("function"): finding_by_fn[f.get("function")].append(f)
    fn_names = {fn.get("name") for fn in raw.get("functions", []) if fn.get("name")}
    callers, callees = build_call_graph(raw)
    direct_edges = _v5_direct_function_edges_from_instructions(raw)
    nodes: Dict[str, Dict[str, Any]] = {}; edges: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    def add_edge(src, dst, kind, address=None):
        if not src or not dst: return
        key=(src,dst,kind); edge=edges.get(key)
        if edge is None:
            edge={"from":src,"to":dst,"kind":kind,"call_count":0,"addresses":[]}; edges[key]=edge
        edge["call_count"] += 1
        if address and address not in edge["addresses"] and len(edge["addresses"])<25: edge["addresses"].append(address)
    def ensure_function_node(name: str) -> Dict[str, Any]:
        if name in nodes: return nodes[name]
        c=ctx.get(name,{}) or {}; fn=c.get("function") or {}; summ=summary_by_name.get(name); fnds=finding_by_fn.get(name,[]); top=fnds[0] if fnds else None
        interest=compute_function_interest(c,summ,callers.get(name,set()),callees.get(name,set())); role=infer_analyst_role(c,summ,callers.get(name,set()),callees.get(name,set()))
        node={"id":name,"kind":"function","label":name,"entry":fn.get("entry"),"end":fn.get("end"),"size":fn.get("size"),"section":fn.get("section"),"code_class":fn.get("code_class") or classify_code_object(fn),"severity":summ.get("severity") if summ else "info","score":summ.get("score") if summ else 0,"behavior_tags":sorted(set((summ.get("behavior_tags") if summ else []) or [])|set(interest.get("behavior_tags") or [])),"finding_count":finding_count_by_fn.get(name,0),"role":role,"priority":interest["priority"],"reasons":interest["reasons"],"warnings":interest["warnings"],"recommendation":(top or {}).get("analyst_guidance",{}).get("what_to_verify") or "Follow suspicious callees/APIs first; use low-priority/runtime warnings only as guidance, not as hiding.","why_start_here":(summ or {}).get("summary") or (interest["reasons"][0] if interest["reasons"] else "Function participates in the exported call graph."),"direct_api_names":sorted(c.get("apis") or []),"string_count":len(c.get("strings") or []),"caller_count":len(callers.get(name,set())),"callee_count":len(callees.get(name,set()))}
        guidance=(top or {}).get("analyst_guidance",{})
        node["confidence"]=(top or {}).get("confidence") or (summ or {}).get("confidence") or 0
        node["confidence_reason"]=(top or {}).get("confidence_reason") or "Ranked from static call, API, string, and code-class evidence."
        node["analysis_questions"]=[x for x in [
            guidance.get("what_to_verify"),
            *((guidance.get("next_actions") or [])[:2]),
        ] if x]
        node["evidence_summary"]=(interest.get("reasons") or [])[:4]
        if _v5_is_runtime_startup(name):
            node["role"]="CRT Startup / Main bridge"; node["priority"]="medium"; node["warnings"]=["Runtime startup bridge. Do not analyze it as payload logic; follow the call/jump that reaches user main/WinMain."]+node.get("warnings",[])
        if _v5_is_user_main(name):
            node["role"]="Possible Main Function"; node["priority"]="high"; node["reasons"]=["Likely user entry function. Start malware logic triage from this function's direct calls and branch decisions."]+node.get("reasons",[])
        nodes[name]=node; return node
    def ensure_api_node(api: str) -> Dict[str, Any]:
        if api in nodes: return nodes[api]
        kb=get_api_knowledge(api) or {}; role=classify_api_role(api); sev="high" if api in ANTI_ANALYSIS_APIS or api in {"WriteProcessMemory","CreateRemoteThread","NtCreateThreadEx","VirtualAllocEx"} else "info"
        node={"id":api,"kind":"api","label":api,"code_class":"system_api","severity":sev,"score":0,"behavior_tags":[role] if role!="unknown" else [],"finding_count":0,"role":kb.get("category") or role.replace("_"," ").title(),"priority":"high" if sev=="high" else "context","reasons":[kb.get("purpose") or f"Resolved external API categorized as {role}."],"warnings":[],"recommendation":kb.get("analyst_question") or action_for_api(api) or "Inspect caller, parameters and return value at the call site.","return_tracking":return_tracking_for_api(api),"parameter_tracking":parameter_tracking_for_api(api)}
        nodes[api]=node; return node
    for fname,c in ctx.items():
        if not c.get("function"): continue
        ensure_function_node(fname)
        for call in c.get("api_calls",[]) or []:
            api=call.get("api")
            if api: ensure_api_node(api); add_edge(fname,api,"call_api",call.get("address"))
    for fname, callee_set in callees.items():
        if fname not in ctx: continue
        ensure_function_node(fname)
        for callee in callee_set:
            if callee in fn_names: ensure_function_node(callee); add_edge(fname,callee,"call_function",None)
    for fname, arr in direct_edges.items():
        if fname not in ctx: continue
        ensure_function_node(fname)
        for e in arr:
            dst=e.get("to")
            if dst in fn_names: ensure_function_node(dst); add_edge(fname,dst,e.get("kind") or "call_function",e.get("address"))
    edge_list=sorted(edges.values(), key=lambda e:(e["from"],e["to"],e["kind"]))
    out_degree=Counter(e["from"] for e in edge_list); in_degree=Counter(e["to"] for e in edge_list); outgoing=defaultdict(list)
    for e in edge_list: outgoing[e["from"]].append(e)
    for nid,node in nodes.items():
        node["out_degree"]=out_degree.get(nid,0); node["in_degree"]=in_degree.get(nid,0); node["is_root"]=node["kind"]=="function" and in_degree.get(nid,0)==0 and out_degree.get(nid,0)>0; node["is_leaf"]=out_degree.get(nid,0)==0
    for nid,node in list(nodes.items()):
        if node.get("kind")!="function": continue
        nxt=[]
        for e in sorted(outgoing.get(nid,[]), key=lambda e:(0 if nodes.get(e["to"],{}).get("priority") in {"critical","high"} else 1, 0 if e.get("kind") in {"tail_jump","call_function"} else 1, e["to"]))[:12]:
            dst=nodes.get(e["to"],{}); nxt.append({"target":e["to"],"kind":e.get("kind"),"role":dst.get("role") or classify_api_role(e["to"]),"priority":dst.get("priority") or "context","call_sites":e.get("addresses",[]),"why":(dst.get("reasons") or ["Follow this edge to continue the reachable call path."])[0]})
        node["next"]=nxt
    itinerary=_v5_build_analysis_itinerary(raw,nodes,edge_list,direct_edges,callers,callees)
    route=_v5_find_entry_main_route(raw,nodes,edge_list)
    proposed_main=(itinerary.get("main_candidate") or {}).get("function")
    if proposed_main:
        route["main_candidate"]=proposed_main
        route["startup_function"]=None
        route["route_ids"]=[x for x in [itinerary.get("entry",{}).get("function"),proposed_main] if x]
        route["steps"]=[{
            "function":step.get("function"), "role":step.get("title"), "entry":step.get("entry"),
            "why":step.get("purpose"), "next":[],
        } for step in (itinerary.get("steps") or [])[:2]]
        route["route_edges"]=set()
        if len(route["route_ids"]) == 2:
            route["route_edges"].add((route["route_ids"][0],route["route_ids"][1],"call_function"))

    if itinerary.get("status") == "ready":
        path_nodes=set(itinerary.get("function_ids") or [])
        path_edges=set()
        for e in edge_list:
            if e.get("from") in path_nodes and e.get("to") in path_nodes and e.get("kind") in {"call_function","tail_jump"}:
                path_edges.add((e.get("from"),e.get("to"),e.get("kind")))
    else:
        path_nodes=set(route.get("route_ids") or [])
        path_edges=set(route.get("route_edges") or [])
        # Compatibility fallback when a structural Main cannot be proposed.
        q=[(route.get("main_candidate") or route.get("startup_function") or route.get("entry_function"),0)]
        seen=set(x for x,_ in q if x)
        while q and len(path_nodes)<32:
            src,depth=q.pop(0)
            if not src: continue
            for e in sorted(outgoing.get(src,[]), key=lambda e:(0 if nodes.get(e["to"],{}).get("priority") in {"critical","high"} else 1, 0 if e.get("kind")=="call_api" else 1, -int(nodes.get(e["to"],{}).get("score") or 0), e["to"]))[:5]:
                dst=e["to"]; dn=nodes.get(dst,{})
                keep = depth < 2 or dn.get("priority") in {"critical","high"} or dn.get("kind")=="api"
                if not keep: continue
                path_nodes.add(dst); path_edges.add((e["from"],e["to"],e["kind"]))
                if dn.get("kind")=="function" and dst not in seen:
                    seen.add(dst); q.append((dst,depth+1))
    # Add synthetic edge objects for inferred route if missing.
    for a,b,k in list(path_edges):
        if not any(e["from"]==a and e["to"]==b and e["kind"]==k for e in edge_list):
            edge_list.append({"from":a,"to":b,"kind":k,"call_count":1,"addresses":[],"inferred":True})
    route_ids=set(route.get("route_ids") or [])
    itinerary_phase_by_function={step.get("function"):step.get("phase") for step in itinerary.get("steps",[]) if step.get("function")}
    incoming_sites: Dict[str, List[str]] = defaultdict(list)
    for edge in edge_list:
        for address in edge.get("addresses") or []:
            if address not in incoming_sites[edge.get("to")]:
                incoming_sites[edge.get("to")].append(address)
    for node in nodes.values():
        if node.get("kind") == "function":
            node["analysis_phase"]=itinerary_phase_by_function.get(node.get("id")) or _v5_analysis_phase(node, route_ids)
            node["incoming_call_sites"]=incoming_sites.get(node.get("id"),[])[:12]

    reviewable_ids=(
        list(itinerary.get("reviewable_function_ids") or [])
        if itinerary.get("status") == "ready" else
        sorted(node_id for node_id in path_nodes if nodes.get(node_id,{}).get("kind") == "function")
    )
    priority_rank={"critical":0,"high":1,"medium":2,"context":3,"low":4}
    queue_nodes=[
        nodes[node_id] for node_id in reviewable_ids
        if node_id not in route_ids and nodes[node_id].get("code_class") not in {"compiler_runtime","import_thunk"}
    ]
    queue_nodes.sort(key=lambda node:(
        priority_rank.get(node.get("priority"),5),
        -SEVERITY_ORDER.get(node.get("severity"),0),
        -int(node.get("score") or 0),
        node.get("id") or "",
    ))
    priority_queue=[{
        "function":node.get("id"),
        "entry":node.get("entry"),
        "role":node.get("role"),
        "phase":node.get("analysis_phase"),
        "priority":node.get("priority"),
        "confidence":node.get("confidence"),
        "why":node.get("why_start_here"),
        "objective":node.get("recommendation"),
        "evidence":(node.get("evidence_summary") or node.get("reasons") or [])[:4],
        "call_sites":node.get("incoming_call_sites") or [],
    } for node in queue_nodes[:20]]
    phase_counts=Counter(
        nodes[node_id].get("analysis_phase") for node_id in reviewable_ids
        if node_id in nodes
    )
    unresolved=_v5_unresolved_calls(raw)
    methodology=[
        {"id":"entry_to_main","order":1,"title":"Entry Point → Main","objective":"Follow startup CALL/JMP transitions until the first likely user-code main function is identified.","function_count":phase_counts.get("entry_to_main",0)},
        {"id":"environment_checks","order":2,"title":"Environment and anti-analysis gates","objective":"Review early calls that can stop, delay, redirect, or condition execution based on the host environment.","function_count":phase_counts.get("environment_checks",0)},
        {"id":"core_behavior","order":3,"title":"Core behavior branches","objective":"Expand Main's suspicious callees and identify the file's intended actions, data flow, and side effects.","function_count":phase_counts.get("core_behavior",0)},
        {"id":"supporting_context","order":4,"title":"Supporting and unresolved context","objective":"Close remaining helper branches and unresolved indirect calls without hiding them from coverage.","function_count":phase_counts.get("supporting_context",0),"unresolved_call_count":len(unresolved)},
    ]
    node_list=sorted(nodes.values(), key=lambda n:(0 if n.get("id") in path_nodes else 1, -SEVERITY_ORDER.get(n.get("severity"),0), -int(n.get("score") or 0), n["id"]))
    main_candidate=route.get("main_candidate")
    summary=(
        "Static map starts at the PE entry point, crosses startup code into the proposed Main function, then expands nearby suspicious callees and APIs. Opening nodes never changes this map."
        if main_candidate else
        "Static map starts at the PE entry point, but no Main function was proven. Review the startup bridge and confirm a Main candidate before treating downstream calls as the primary behavior route."
    )
    return {
        "nodes":node_list,
        "edges":edge_list,
        "analysis_itinerary":itinerary,
        "analyst_path":{
            "purpose":"Guide the analyst's Entry Point → Main → environment checks → core behavior methodology over a precomputed static call graph.",
            "node_ids":sorted(path_nodes),
            "edge_keys":[list(x) for x in sorted(path_edges)],
            "reviewable_node_ids":reviewable_ids,
            "roots":[x["function"] for x in route.get("steps",[])[:1]],
            "entry_address":route.get("entry_address"),
            "entry_function":route.get("entry_function"),
            "startup_function":route.get("startup_function"),
            "main_candidate":main_candidate,
            "main_candidate_status":"proposed" if main_candidate else "unresolved",
            "steps":route.get("steps",[]),
            "methodology":methodology,
            "priority_queue":priority_queue,
            "unresolved_calls":unresolved[:50],
            "summary":summary,
        },
        "stats":{
            "node_count":len(node_list),
            "edge_count":len(edge_list),
            "function_node_count":sum(1 for n in node_list if n["kind"]=="function"),
            "api_node_count":sum(1 for n in node_list if n["kind"]=="api"),
            "root_function_count":sum(1 for n in node_list if n.get("is_root")),
            "analyst_path_node_count":len(path_nodes),
            "analyst_reviewable_function_count":len(reviewable_ids),
            "unresolved_call_count":len(unresolved),
        },
    }

def main() -> int:
    ap = argparse.ArgumentParser(description="Enrich Ghidra semantic disassembly JSON")
    ap.add_argument("--input", required=True, help="Raw Ghidra JSON from ExportSemanticDisasm.py")
    ap.add_argument("--out", required=True, help="Enriched semantic JSON output")
    ap.add_argument("--pe-metadata", default="", help="Optional bounded PE metadata sidecar")
    args = ap.parse_args()
    raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
    if args.pe_metadata:
        raw["pe_metadata"] = json.loads(Path(args.pe_metadata).read_text(encoding="utf-8"))
    enriched = enrich(raw)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(enriched, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
