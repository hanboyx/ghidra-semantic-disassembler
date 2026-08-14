# ExportSemanticDisasm.py
# Ghidra 10.x compatible headless postScript for exporting malware-analysis oriented primitives.
# Usage:
#   analyzeHeadless <proj_dir> <proj_name> -import sample.exe \
#     -scriptPath ghidra_scripts -postScript ExportSemanticDisasm.py /tmp/ghidra_raw.json -deleteProject

from ghidra.app.decompiler import DecompInterface
from ghidra.program.model.block import BasicBlockModel
from ghidra.program.model.address import Address
import json
import os
import hashlib
import re
import time
from deep_budget import allocate_operation_quotas

RAW_SCHEMA_VERSION = "ghidra.raw_semantic_export.v4"

# One predictable export mode.  Function pseudocode, disassembly, CFG, calls,
# imports, and strings remain enabled. Exhaustive Raw P-code collection is
# disabled. High P-code is recovered only for a broad, evidence-derived set of
# Entry/API/indirect-call/data-transform functions and their call-path context.
EXPORT_LIMITS = {
    "max_body": 32768,
    "max_instructions": 12000,
    "c_chars": 12000,
    "decompile_timeout": 10,
    "decompile_wall_seconds": 300,
    "raw_pcode_enabled": False,
    "high_pcode_enabled": True,
    "deep_max_body": 8192,
    "deep_max_instructions": 4000,
    "deep_min_functions": 96,
    "deep_max_functions": 256,
    "deep_functions_per_100": 48,
    "deep_per_function_ops": 4000,
    "deep_total_ops": 50000,
    "deep_function_timeout": 6,
    "deep_wall_seconds": 60,
}
EXPORT_BUDGET = {
    "high_pcode_ops": 0,
    "raw_pcode_ops": 0,
    "decompiled_functions": 0,
    "skipped_functions": 0,
    "skip_reasons": {},
    "high_pcode_truncated_functions": 0,
    "raw_pcode_truncated": False,
    "decompile_time_budget_exhausted": False,
    "deep_candidates": 0,
    "deep_candidates_before_runtime_filter": 0,
    "deep_runtime_excluded_candidates": 0,
    "runtime_support_function_count": 0,
    "deep_selected": 0,
    "deep_analyzed": 0,
    "deep_failed": 0,
    "deep_skipped_budget": 0,
    "deep_skipped_complexity": 0,
    "deep_function_limit": 0,
}
DECOMPILE_STARTED_AT = None
INTERNAL_FUNCTION_NAMES = None


def export_analysis_environment():
    """Record configuration facts without claiming that an analyzer executed.

    Ghidra's Analysis options describe the configured post-import analysis
    surface.  They are not an execution trace, so the distinction is explicit
    in the schema and paired with evidence-derived observations below.
    """
    environment = {
        "ghidra": {"version": None},
        "java": {"version": None, "vendor": None, "vm_name": None},
        "configured_analyzers": {
            "source": "program_analysis_options_after_auto_analysis",
            "does_not_prove_execution": True,
            "options": [],
        },
    }
    try:
        from ghidra.framework import Application
        environment["ghidra"]["version"] = safe(Application.getApplicationVersion())
        environment["ghidra"]["release_name"] = safe(Application.getApplicationReleaseName())
    except Exception as exc:
        environment["ghidra"]["error"] = safe(exc)
    try:
        from java.lang import System
        environment["java"].update({
            "version": safe(System.getProperty("java.version")),
            "vendor": safe(System.getProperty("java.vendor")),
            "vm_name": safe(System.getProperty("java.vm.name")),
        })
    except Exception as exc:
        environment["java"]["error"] = safe(exc)
    try:
        options = currentProgram.getOptions("Analysis")
        names = list(options.getOptionNames())
        rows = []
        for name in sorted([safe(item) for item in names])[:512]:
            try:
                value = safe(options.getValueAsString(name))
            except Exception:
                value = None
            rows.append({"name": name, "value": value})
        environment["configured_analyzers"]["options"] = rows
        environment["configured_analyzers"]["truncated"] = len(names) > len(rows)
    except Exception as exc:
        environment["configured_analyzers"]["error"] = safe(exc)
    return environment


def build_analyzer_observations(root):
    """Expose observable analyzer outcomes, not inferred execution claims."""
    names = [safe(fn.get("name") or "") for fn in root.get("functions", []) or []]
    lower_names = [name.lower() for name in names]
    go_runtime = [name for name in lower_names if name.startswith(("runtime.", "runtime/"))]
    go_user = [name for name in lower_names if name.startswith(("main.", "command-line-arguments."))]
    go_named = len(go_runtime) >= 8 and len(go_user) >= 1
    return {
        "golang_symbols": {
            "status": "observed" if go_named else "not_observed",
            "evidence_only": True,
            "does_not_prove_specific_analyzer_execution": True,
            "runtime_symbol_count": len(go_runtime),
            "user_symbol_count": len(go_user),
            "sample_user_symbols": sorted(go_user)[:16],
        },
        "function_naming": {
            "total_named_functions": len([name for name in names if name]),
            "default_FUN_name_count": len([name for name in names if name.startswith("FUN_")]),
        },
    }


def record_skip(reason):
    EXPORT_BUDGET["skipped_functions"] += 1
    reasons = EXPORT_BUDGET["skip_reasons"]
    reasons[reason] = int(reasons.get(reason, 0)) + 1

BAD_LABEL_PREFIXES = ("DAT_", "LAB_", "UNK_", "PTR_", "OFF_", "BYTE_", "WORD_", "DWORD_", "QWORD_")
ENTRY_NAME_HINTS = ("entry", "start", "main", "winmain", "wmain", "dllmain", "driverentry")
SUSPICIOUS_API_HINTS = (
    "virtualalloc", "virtualprotect", "writeprocessmemory", "createremotethread",
    "ntwritevirtualmemory", "ntmapviewofsection", "loadlibrary", "getprocaddress",
    "winhttp", "internetopen", "internetconnect", "httpsendrequest", "urldownload",
    "socket", "connect", "recv", "send", "crypt", "bcrypt", "createprocess",
    "shellexecute", "winexec", "regsetvalue", "createservice", "isdebuggerpresent",
    "checkremotedebuggerpresent", "ntqueryinformationprocess", "gettickcount",
    "queryperformancecounter", "sleep", "findwindow", "writefile", "createmutex",
)
TRANSFORM_MNEMONICS = ("XOR", "ROL", "ROR", "SHL", "SHR", "SAR", "IMUL", "NOT", "BSWAP")
DATA_STRING_HINTS = ("http", "https", "user-agent", "cmd.exe", "powershell", "currentversion\\run", "mutex", "mz", "this program")


def addr(a):
    if a is None:
        return None
    try:
        return "0x" + a.toString(False)
    except Exception:
        return "0x" + str(a)


def safe(x):
    if x is None:
        return None
    try:
        return str(x)
    except Exception:
        return repr(x)


def function_id(f):
    if f is None:
        return None
    return "%s@%s" % (safe(f.getName()), addr(f.getEntryPoint()))


def is_bad_label(name):
    if not name:
        return True
    n = str(name)
    up = n.upper()
    if up.startswith(BAD_LABEL_PREFIXES):
        return True
    return bool(re.match(r"^(?:S|U|US|W|STR|STRING|IMAGE|RESOURCE|GUID|CLSID|IID|RDATA|CONST)_.+_(?:0X)?[0-9A-F]{5,16}$", up))


def is_internal_function_name(name):
    global INTERNAL_FUNCTION_NAMES
    if INTERNAL_FUNCTION_NAMES is None:
        INTERNAL_FUNCTION_NAMES = set()
        try:
            fit = currentProgram.getFunctionManager().getFunctions(True)
            while fit.hasNext() and not monitor.isCancelled():
                function = fit.next()
                if not function.isExternal():
                    INTERNAL_FUNCTION_NAMES.add(safe(function.getName()))
        except Exception:
            pass
    return safe(name) in INTERNAL_FUNCTION_NAMES


def clean_external_name(name):
    if not name:
        return None
    n = str(name).replace("::", "!")
    n = n.replace("_imp__", "").replace("__imp_", "").replace("__imp__", "")
    n = re.sub(r"^_+", "", n)
    n = re.sub(r"@[0-9]+$", "", n)
    n = n.replace("thunk_FUN_", "")
    return n


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def body_ranges(body):
    out = []
    try:
        it = body.getAddressRanges()
        while it.hasNext():
            r = it.next()
            out.append({"start": addr(r.getMinAddress()), "end": addr(r.getMaxAddress())})
    except Exception:
        pass
    return out


def body_size(body):
    try:
        return int(body.getNumAddresses())
    except Exception:
        return 0


def function_end(f):
    max_addr = None
    try:
        it = f.getBody().getAddressRanges()
        while it.hasNext():
            r = it.next()
            a = r.getMaxAddress()
            if max_addr is None or a.compareTo(max_addr) > 0:
                max_addr = a
    except Exception:
        pass
    return addr(max_addr)


def bytes_hex(ins):
    try:
        bs = ins.getBytes()
        return "".join(["%02x" % (b & 0xff) for b in bs])
    except Exception:
        return ""


def operand_text(ins):
    ops = []
    try:
        for i in range(ins.getNumOperands()):
            op = ins.getDefaultOperandRepresentation(i)
            if op is not None:
                ops.append(str(op))
    except Exception:
        pass
    return ", ".join(ops)



def section_name(address):
    if address is None:
        return "unknown"
    try:
        block = currentProgram.getMemory().getBlock(address)
        if block is not None:
            return safe(block.getName()) or "unknown"
    except Exception:
        pass
    return "unknown"


def section_info_for_address(address):
    if address is None:
        return {"name": "unknown"}
    try:
        block = currentProgram.getMemory().getBlock(address)
        if block is not None:
            return {
                "name": safe(block.getName()) or "unknown",
                "start": addr(block.getStart()),
                "end": addr(block.getEnd()),
                "read": bool(block.isRead()),
                "write": bool(block.isWrite()),
                "execute": bool(block.isExecute()),
                "initialized": bool(block.isInitialized()),
            }
    except Exception:
        pass
    return {"name": "unknown"}


def export_sections():
    out = []
    try:
        blocks = currentProgram.getMemory().getBlocks()
        for b in blocks:
            try:
                size = int(b.getSize())
            except Exception:
                size = 0
            out.append({
                "name": safe(b.getName()),
                "start": addr(b.getStart()),
                "end": addr(b.getEnd()),
                "size": size,
                "read": bool(b.isRead()),
                "write": bool(b.isWrite()),
                "execute": bool(b.isExecute()),
                "initialized": bool(b.isInitialized()),
                "volatile": bool(b.isVolatile()),
                "overlay": bool(b.isOverlay()),
            })
    except Exception as e:
        println("WARN export_sections failed: %s" % e)
    return out


def classify_section(address):
    name = section_name(address).lower()
    info = section_info_for_address(address)
    if name in (".idata", "idata", "external") or "import" in name:
        return "import"
    if name in (".rdata", "rdata", ".rodata", "rodata"):
        return "readonly_data"
    if name in (".data", "data", ".bss", "bss"):
        return "data"
    if name in (".rsrc", "rsrc"):
        return "resource"
    if name in (".reloc", "reloc"):
        return "relocation"
    if info.get("execute"):
        return "code"
    return "unknown"

def symbol_name_at(address, allow_bad=False):
    if address is None:
        return None
    # External location at exact address.
    try:
        loc = currentProgram.getExternalManager().getExternalLocation(address)
        if loc is not None:
            lib = loc.getLibraryName()
            label = clean_external_name(loc.getLabel())
            if label and lib:
                return "%s!%s" % (lib, label)
            if label:
                return label
    except Exception:
        pass
    # Function symbol / thunk.
    try:
        f = currentProgram.getFunctionManager().getFunctionAt(address)
        if f is not None:
            try:
                if f.isThunk() and f.getThunkedFunction(True) is not None:
                    tf = f.getThunkedFunction(True)
                    parent = tf.getParentNamespace()
                    lib = safe(parent.getName() if parent is not None else "")
                    name = clean_external_name(tf.getName())
                    if name and lib and lib.lower() not in ("global", ""):
                        return "%s!%s" % (lib, name)
                    if name:
                        return name
            except Exception:
                pass
            name = clean_external_name(f.getName())
            if name and (allow_bad or not is_bad_label(name)):
                return name
    except Exception:
        pass
    # Primary symbol.
    try:
        s = currentProgram.getSymbolTable().getPrimarySymbol(address)
        if s is not None:
            name = clean_external_name(s.getName(True))
            if name and (allow_bad or not is_bad_label(name)):
                return name
    except Exception:
        pass
    # Any non-generic symbol.
    try:
        syms = currentProgram.getSymbolTable().getSymbols(address)
        for s in syms:
            name = clean_external_name(s.getName(True))
            if name and (allow_bad or not is_bad_label(name)):
                return name
    except Exception:
        pass
    return None


def follow_data_to_symbol(address, depth=0):
    if address is None or depth > 3:
        return None
    direct = symbol_name_at(address, allow_bad=False)
    if direct:
        return direct
    # If address points at IAT/data, references from that slot may lead to external API.
    try:
        refs = currentProgram.getReferenceManager().getReferencesFrom(address)
        for r in refs:
            target = r.getToAddress()
            name = symbol_name_at(target, allow_bad=False)
            if name:
                return name
            deeper = follow_data_to_symbol(target, depth + 1)
            if deeper:
                return deeper
    except Exception:
        pass
    # Defined data value can be an Address for pointer/IAT entries.
    try:
        d = currentProgram.getListing().getDefinedDataAt(address)
        if d is None:
            d = currentProgram.getListing().getDataAt(address)
        if d is not None:
            v = d.getValue()
            if isinstance(v, Address):
                name = symbol_name_at(v, allow_bad=False)
                if name:
                    return name
                deeper = follow_data_to_symbol(v, depth + 1)
                if deeper:
                    return deeper
            else:
                # Some pointer values stringify to addresses.
                vs = str(v)
                if vs.startswith("0x"):
                    try:
                        a = currentProgram.getAddressFactory().getAddress(vs)
                        if a is not None:
                            deeper = follow_data_to_symbol(a, depth + 1)
                            if deeper:
                                return deeper
                    except Exception:
                        pass
    except Exception:
        pass
    return None


def resolve_reference_target(r):
    try:
        target = r.getToAddress()
        name = symbol_name_at(target, allow_bad=False)
        if name:
            return name
        return follow_data_to_symbol(target)
    except Exception:
        return None


def is_call_or_unconditional_jump(ins):
    """Return whether an instruction can transfer control to a call target.

    Conditional branches may carry references to blocks that eventually call an
    API.  Those references are navigation data, not API invocation evidence.
    Prefer Ghidra's flow semantics and use the mnemonic only as a compatibility
    fallback for unusual processor modules.
    """
    try:
        flow = ins.getFlowType()
        if flow.isCall():
            return True
        if flow.isJump():
            try:
                return not flow.isConditional()
            except Exception:
                return safe(ins.getMnemonicString()).strip().upper() == "JMP"
        return False
    except Exception:
        mnemonic = safe(ins.getMnemonicString()).strip().upper()
        return mnemonic.startswith("CALL") or mnemonic == "JMP"


def resolve_instruction_target(ins):
    """Resolve only a CALL or unconditional tail-JMP target.

    Kept as the compatibility entry point for internal exporter callers.  Data
    references are exported separately by instruction_data_reference_targets.
    """
    if not is_call_or_unconditional_jump(ins):
        return None
    # First, use Ghidra references. This handles direct calls and many IAT references.
    try:
        refs = ins.getReferencesFrom()
        for r in refs:
            resolved = resolve_reference_target(r)
            if resolved:
                return resolved
    except Exception:
        pass
    # Fall back to flow target function/symbol.
    try:
        flows = ins.getFlows()
        if flows is not None and len(flows) > 0:
            resolved = symbol_name_at(flows[0], allow_bad=False)
            if resolved:
                return resolved
            f = currentProgram.getFunctionManager().getFunctionAt(flows[0])
            if f is not None:
                return safe(f.getName())
    except Exception:
        pass
    return None


def instruction_data_reference_targets(ins):
    """Return non-flow symbol/data references without promoting them to calls."""
    out = []
    seen = set()
    try:
        refs = ins.getReferencesFrom()
        for r in refs:
            try:
                reference_type = r.getReferenceType()
                if reference_type is not None and (
                    reference_type.isCall() or reference_type.isJump()
                ):
                    continue
            except Exception:
                pass
            resolved = resolve_reference_target(r)
            target = addr(r.getToAddress())
            key = (target, resolved)
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "address": target,
                "symbol": resolved,
                "reference_type": safe(r.getReferenceType()),
                "operand_index": int(r.getOperandIndex()),
            })
    except Exception:
        pass
    return out


def raw_reference_target(ins):
    try:
        refs = ins.getReferencesFrom()
        for r in refs:
            return addr(r.getToAddress())
    except Exception:
        pass
    try:
        flows = ins.getFlows()
        if flows is not None and len(flows) > 0:
            return addr(flows[0])
    except Exception:
        pass
    return None


def refs_from(address):
    out = []
    try:
        refs = currentProgram.getReferenceManager().getReferencesFrom(address)
        for r in refs:
            out.append({"to": addr(r.getToAddress()), "type": safe(r.getReferenceType()), "from_section": section_name(address), "to_section": section_name(r.getToAddress()), "resolved": resolve_reference_target(r)})
    except Exception:
        pass
    return out


def refs_to(address):
    out = []
    try:
        it = currentProgram.getReferenceManager().getReferencesTo(address)
        while it.hasNext():
            r = it.next()
            out.append({"from": addr(r.getFromAddress()), "type": safe(r.getReferenceType()), "from_section": section_name(r.getFromAddress()), "to_section": section_name(address)})
    except Exception:
        pass
    return out


def callers_of(f):
    callers = set()
    try:
        it = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint())
        while it.hasNext():
            r = it.next()
            cf = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress())
            if cf is not None and cf.getEntryPoint() != f.getEntryPoint():
                callers.add(safe(cf.getName()))
    except Exception:
        pass
    return sorted(list(callers))


def callees_of(f):
    callees = set()
    try:
        it = currentProgram.getListing().getInstructions(f.getBody(), True)
        while it.hasNext() and not monitor.isCancelled():
            ins = it.next()
            try:
                if not ins.getFlowType().isCall():
                    continue
            except Exception:
                continue
            target = resolve_instruction_target(ins)
            if target:
                callees.add(target)
                continue
            for r in ins.getReferencesFrom():
                tf = currentProgram.getFunctionManager().getFunctionAt(r.getToAddress())
                if tf is not None:
                    callees.add(tf.getName())
    except Exception:
        pass
    return sorted(list(callees))


def string_value_from_data(d):
    try:
        v = d.getValue()
        if isinstance(v, basestring):
            s = str(v)
            return s if len(s) >= 3 else None
    except Exception:
        pass
    return None


def strings_in_function(f):
    strings = set()
    try:
        it = currentProgram.getListing().getInstructions(f.getBody(), True)
        while it.hasNext() and not monitor.isCancelled():
            ins = it.next()
            for r in ins.getReferencesFrom():
                d = currentProgram.getListing().getDefinedDataAt(r.getToAddress())
                if d is None:
                    continue
                s = string_value_from_data(d)
                if s:
                    strings.add(s)
    except Exception:
        pass
    return sorted(list(strings))


def imported_apis_in_function(f):
    apis = set()
    try:
        it = currentProgram.getListing().getInstructions(f.getBody(), True)
        while it.hasNext() and not monitor.isCancelled():
            ins = it.next()
            try:
                flow = ins.getFlowType()
                if not is_call_or_unconditional_jump(ins):
                    continue
            except Exception:
                mnemonic = safe(ins.getMnemonicString()).lower()
                if not (mnemonic.startswith("call") or mnemonic.startswith("jmp")):
                    continue
            target = resolve_instruction_target(ins)
            if target and not is_internal_function_name(target) and not re.match(r"^(?:FUN|SUB|LAB|DAT|UNK|PTR|OFF)_[0-9A-F]+$", str(target), re.I) and ("!" in target or not is_bad_label(target)):
                apis.add(target)
    except Exception:
        pass
    return sorted(list(apis))


def varnode_kind(v):
    try:
        if v.isConstant():
            return "constant"
        if v.isRegister():
            return "register"
        if v.isUnique():
            return "unique"
        if v.isAddress():
            return "memory"
    except Exception:
        pass
    return "unknown"


def pcode_seq_id(op):
    if op is None:
        return None
    try:
        seq = op.getSeqnum()
        if seq is None:
            return None
        return "%s:%s" % (addr(seq.getTarget()) or "unknown", int(seq.getTime()))
    except Exception:
        return None


def export_varnode(v, use_site=None, input_index=None, function_scope=None):
    if v is None:
        return None
    try:
        a = v.getAddress()
        space = safe(a.getAddressSpace().getName()) if a is not None else "unknown"
        base_id = "%s:%s:%s" % (space, int(v.getOffset()), int(v.getSize()))
        unique_id = None
        try:
            unique_id = int(v.getUniqueId())
        except Exception:
            pass
        try:
            def_site = pcode_seq_id(v.getDef())
        except Exception:
            def_site = None
        high_symbol_id = None
        try:
            high = v.getHigh()
            symbol = high.getSymbol() if high is not None else None
            if symbol is not None:
                high_symbol_id = int(symbol.getId())
        except Exception:
            pass
        scope = safe(function_scope or "unknown-function")
        is_input = bool(v.isInput())
        if bool(v.isConstant()):
            identity = "const-use:%s:%s:%s:%s" % (scope, use_site or "unknown", input_index if input_index is not None else "out", base_id)
            identity_quality = "use_site_constant"
        elif def_site:
            identity = "def:%s:%s:%s" % (scope, def_site, base_id)
            identity_quality = "definition_site"
        elif is_input and high_symbol_id is not None:
            identity = "input-symbol:%s:%s:%s" % (scope, high_symbol_id, base_id)
            identity_quality = "high_symbol"
        elif unique_id is not None and unique_id >= 0:
            identity = "ast:%s:%s:%s" % (scope, unique_id, base_id)
            identity_quality = "ssa_unique"
        elif high_symbol_id is not None:
            identity = "high:%s:%s:%s" % (scope, high_symbol_id, base_id)
            identity_quality = "high_symbol"
        else:
            identity = "unversioned:%s:%s" % (scope, base_id)
            identity_quality = "unversioned"
        out = {
            "id": identity,
            "storage_id": base_id,
            "identity_quality": identity_quality,
            "ssa_unique_id": unique_id,
            "def_pcode_op": def_site,
            "high_symbol_id": high_symbol_id,
            "function_scope": scope,
            "space": space,
            "offset": "0x%x" % int(v.getOffset()),
            "address": safe(a),
            "size": int(v.getSize()),
            "kind": varnode_kind(v),
            "is_address": bool(v.isAddress()),
            "is_constant": bool(v.isConstant()),
            "is_register": bool(v.isRegister()),
            "is_unique": bool(v.isUnique()),
            "is_input": bool(v.isInput()),
            "is_persistent": bool(v.isPersistent()),
        }
        if bool(v.isRegister()):
            register = None
            try:
                register = currentProgram.getLanguage().getRegister(a, int(v.getSize()))
            except Exception:
                pass
            if register is None:
                try:
                    register = currentProgram.getRegister(a)
                except Exception:
                    pass
            try:
                if register is not None:
                    out["register_name"] = safe(register.getName())
                    out["is_stack_or_frame_pointer"] = str(out["register_name"]).lower() in (
                        "sp", "esp", "rsp", "spl", "bp", "ebp", "rbp", "bpl"
                    )
            except Exception:
                pass
        try:
            high = v.getHigh()
            if high is not None:
                out["high_name"] = safe(high.getName())
                out["data_type"] = safe(high.getDataType())
        except Exception:
            pass
        return out
    except Exception:
        return {"id": safe(v), "kind": "unknown", "text": safe(v)}


def export_pcode_op(op, function_scope=None):
    try:
        seq = op.getSeqnum()
        target = addr(seq.getTarget()) if seq is not None else None
        order = int(seq.getTime()) if seq is not None else 0
        op_id = "%s:%s" % (target or "unknown", order)
        inputs = []
        for i in range(int(op.getNumInputs())):
            inputs.append(export_varnode(op.getInput(i), op_id, i, function_scope))
        return {
            "id": op_id,
            "address": target,
            "order": order,
            "opcode": int(op.getOpcode()),
            "mnemonic": safe(op.getMnemonic()),
            "representation": "high",
            "output": export_varnode(op.getOutput(), op_id, None, function_scope),
            "inputs": inputs,
        }
    except Exception:
        return {"id": safe(op), "mnemonic": safe(op), "representation": "high"}


def normalized_name(value):
    return safe(value or "").lower().replace("_", "").replace("@", "")


def runtime_support_reasons(function_item):
    """Cheap classification must run before the 96-function deep budget."""
    reasons = []
    if function_item.get("is_library"):
        reasons.append("ghidra_library_function")
    name = normalized_name(function_item.get("name"))
    runtime_tokens = (
        "securitycookie", "securitycheckcookie", "reportgsfailure", "gshandler",
        "scrt", "crtstartup", "initterm", "cxx", "chkstk", "except_handler",
        "sehhandler", "sehprolog", "sehepilog", "guardcheck", "callreport", "raise",
        "invokewatson", "getptd", "localeupdate", "doserrno", "fileno", "unlockfhandle",
        "initmultiplemonitorstubs", "islfhenabled", "encodepointer", "decodepointer",
        "initptd", "mtinit", "msp5mptestfdiv", "crtmessagebox", "lockfhandle", "sehfilterexe", "eh4",
        "memcpy", "memmove", "memset", "strlen", "strcmp",
    )
    if any(token in name for token in runtime_tokens):
        reasons.append("known_compiler_runtime_name")
    return reasons


GO_RUNTIME_PREFIXES = (
    "runtime.", "runtime/", "internal/", "internal.", "syscall.", "syscall/",
    "vendor/", "vendor.", "type:", "go:",
)
GO_STDLIB_PREFIXES = (
    "archive/", "bufio.", "bytes.", "compress/", "container/", "context.",
    "crypto/", "database/", "debug/", "encoding/", "errors.", "expvar.",
    "flag.", "fmt.", "hash/", "html/", "image/", "io.", "io/", "log.",
    "log/", "math.", "math/", "mime/", "net.", "net/", "os.", "os/",
    "path.", "path/", "plugin.", "reflect.", "regexp.", "regexp/", "sort.",
    "strconv.", "strings.", "sync.", "sync/", "text/", "time.", "unicode/",
    "unsafe.",
)
GO_USER_MARKERS = ("main.", "command-line-arguments.", "github.com/", "gitlab.com/", "bitbucket.org/")


def apply_go_runtime_classification(root):
    """Use recovered Go package names before ranking deep-analysis candidates."""
    functions = root.get("functions", []) or []
    names = [safe(fn.get("name") or "").lower() for fn in functions if fn.get("name")]
    runtime_count = len([name for name in names if name.startswith(GO_RUNTIME_PREFIXES)])
    user_count = len([name for name in names if name.startswith(GO_USER_MARKERS[:2]) or any(marker in name for marker in GO_USER_MARKERS[2:])])
    detected = runtime_count >= 8 and user_count >= 1
    root["toolchain_hints"] = {
        "go_symbol_names": {
            "status": "detected" if detected else "not_detected",
            "runtime_symbol_count": runtime_count,
            "user_package_symbol_count": user_count,
        }
    }
    if not detected:
        return
    for fn in functions:
        name = safe(fn.get("name") or "").lower()
        reason = None
        if name.startswith(GO_RUNTIME_PREFIXES) or "/vendor/" in name:
            reason = "go_runtime_symbol"
        elif name.startswith(GO_STDLIB_PREFIXES):
            reason = "go_standard_library_symbol"
        classification = fn.get("runtime_classification") or {
            "is_runtime_support": False, "reasons": [], "stage": "pre_deep_candidate_selection",
        }
        if reason:
            reasons = list(classification.get("reasons") or [])
            if reason not in reasons:
                reasons.append(reason)
            classification.update({"is_runtime_support": True, "reasons": reasons})
        fn["runtime_classification"] = classification


def add_deep_candidate(candidates, name, reason, score):
    if not name:
        return
    item = candidates.setdefault(safe(name), {"score": 0, "reasons": []})
    item["score"] += int(score)
    if reason not in item["reasons"]:
        item["reasons"].append(reason)


def adaptive_deep_function_limit(function_count):
    """Scale candidate count while preserving hard time, op and complexity budgets."""
    units = max(1, (int(function_count) + 99) // 100)
    scaled = units * int(EXPORT_LIMITS["deep_functions_per_100"])
    return min(
        int(EXPORT_LIMITS["deep_max_functions"]),
        max(int(EXPORT_LIMITS["deep_min_functions"]), scaled),
    )


def select_deep_analysis_candidates(root):
    """Build a recall-first deep-analysis set from cheap whole-program facts."""
    functions = root.get("functions", []) or []
    instructions = root.get("instructions", []) or []
    by_id = dict((safe(fn.get("id") or "%s@%s" % (fn.get("name"), fn.get("entry"))), fn) for fn in functions if fn.get("name") and not fn.get("is_external"))
    ids_by_name = {}
    for function_key, fn in by_id.items():
        ids_by_name.setdefault(safe(fn.get("name")), []).append(function_key)
    runtime_ids = set(
        function_key for function_key, fn in by_id.items()
        if (fn.get("runtime_classification") or {}).get("is_runtime_support")
    )
    adjacency = {}
    reverse = {}
    for function_key, fn in by_id.items():
        internal = []
        for callee_name in fn.get("callees") or []:
            internal.extend(ids_by_name.get(safe(callee_name), []))
        adjacency[function_key] = internal
        for callee in internal:
            reverse.setdefault(callee, []).append(function_key)

    candidates = {}
    roots = []
    sample = root.get("sample", {}) or {}
    entry_address = safe(sample.get("entry_point"))
    entry_name = safe(sample.get("entry_function"))
    for function_key, fn in by_id.items():
        name = safe(fn.get("name"))
        norm = normalized_name(name)
        is_named_root = any(norm == hint or norm.startswith(hint) for hint in ENTRY_NAME_HINTS)
        if safe(fn.get("entry")) == entry_address or name == entry_name or is_named_root:
            roots.append(function_key)
            if function_key not in runtime_ids:
                add_deep_candidate(candidates, function_key, "entry_or_main_root", 1200)
    for exported in root.get("exports", []) or []:
        export_address = safe(exported.get("address"))
        for function_key, fn in by_id.items():
            if safe(fn.get("entry")) == export_address:
                roots.append(function_key)
                add_deep_candidate(candidates, function_key, "exported_entry", 1000)

    # Ghidra import call sites are authoritative and avoid guessing from names.
    for imported in root.get("imports", []) or []:
        api = safe(imported.get("full_name") or imported.get("name") or "")
        api_lower = api.lower()
        suspicious = any(hint in api_lower for hint in SUSPICIOUS_API_HINTS)
        for call_site in imported.get("call_sites", []) or []:
            call_ids = [safe(call_site.get("function_id"))] if call_site.get("function_id") else ids_by_name.get(safe(call_site.get("function")), [])
            for function_key in call_ids:
                if function_key not in by_id or function_key in runtime_ids:
                    continue
                add_deep_candidate(candidates, function_key, "direct_external_api_call:%s" % api, 650)
                if suspicious:
                    add_deep_candidate(candidates, function_key, "behavior_api:%s" % api, 450)

    by_function_instructions = {}
    for ins in instructions:
        function_key = safe(ins.get("function_id"))
        if function_key in by_id:
            by_function_instructions.setdefault(function_key, []).append(ins)
    for function_key, rows in by_function_instructions.items():
        transform_count = 0
        memory_write_count = 0
        for ins in rows:
            mnemonic = safe(ins.get("mnemonic") or "").upper()
            operands = safe(ins.get("operands") or "")
            if mnemonic in TRANSFORM_MNEMONICS:
                transform_count += 1
            if mnemonic.startswith(("MOV", "STOS", "XOR", "ADD", "SUB")) and "[" in operands:
                memory_write_count += 1
            if mnemonic.startswith("CALL") or mnemonic == "JMP":
                if not ins.get("resolved_target"):
                    add_deep_candidate(candidates, function_key, "unresolved_or_indirect_control_transfer", 700)
        if transform_count >= 8 and memory_write_count >= 3:
            add_deep_candidate(candidates, function_key, "data_transform_loop_candidate", 500)
        strings = [safe(value).lower() for value in (by_id[function_key].get("strings") or [])]
        if any(hint in value for value in strings for hint in DATA_STRING_HINTS):
            add_deep_candidate(candidates, function_key, "behavior_or_payload_string_reference", 260)

    seed_names = list(candidates.keys())
    # Preserve local caller/callee context around every semantic boundary.
    for name in seed_names:
        for caller in reverse.get(name, []):
            add_deep_candidate(candidates, caller, "caller_context:%s" % name, 260)
        for callee in adjacency.get(name, []):
            add_deep_candidate(candidates, callee, "callee_context:%s" % name, 220)

    # Add one shortest Entry/Main path to every reachable seed so intermediate
    # startup/dispatcher/parser functions are not silently omitted.
    parent = {}
    queue = []
    seen = set()
    for root_name in roots:
        if root_name in by_id and root_name not in seen:
            seen.add(root_name)
            queue.append(root_name)
    queue_index = 0
    while queue_index < len(queue):
        current = queue[queue_index]
        queue_index += 1
        for child in adjacency.get(current, []):
            if child in seen:
                continue
            seen.add(child)
            parent[child] = current
            queue.append(child)
    for seed in list(candidates.keys()):
        current = seed
        while current in parent:
            current = parent[current]
            add_deep_candidate(candidates, current, "entry_to_candidate_path:%s" % seed, 320)

    pre_runtime_candidates = [
        function_key for function_key in candidates
        if by_id.get(function_key) is not None and not by_id[function_key].get("is_thunk")
    ]
    runtime_excluded_candidates = [
        function_key for function_key in pre_runtime_candidates if function_key in runtime_ids
    ]
    EXPORT_BUDGET["deep_candidates_before_runtime_filter"] = len(pre_runtime_candidates)
    EXPORT_BUDGET["deep_runtime_excluded_candidates"] = len(runtime_excluded_candidates)
    EXPORT_BUDGET["runtime_support_function_count"] = len(runtime_ids)
    ranked = []
    for function_key, evidence in candidates.items():
        fn = by_id.get(function_key)
        if fn is None or fn.get("is_thunk") or function_key in runtime_ids:
            continue
        ranked.append((int(evidence["score"]), safe(fn.get("entry") or ""), function_key, evidence))
    ranked.sort(key=lambda row: (-row[0], row[1]))
    limit = adaptive_deep_function_limit(len(by_id))
    EXPORT_BUDGET["deep_function_limit"] = limit
    selected = ranked[:limit]
    selected_names = set(row[2] for row in selected)
    for fn in functions:
        function_key = safe(fn.get("id") or "%s@%s" % (fn.get("name"), fn.get("entry")))
        evidence = candidates.get(function_key)
        if function_key in runtime_ids:
            fn["deep_analysis"] = {
                "candidate": False, "status": "excluded_runtime_support",
                "reasons": (fn.get("runtime_classification") or {}).get("reasons") or [],
            }
        elif evidence is None:
            fn["deep_analysis"] = {"candidate": False, "status": "not_candidate", "reasons": []}
        elif function_key in selected_names:
            fn["deep_analysis"] = {"candidate": True, "status": "selected", "score": evidence["score"], "reasons": evidence["reasons"]}
        else:
            fn["deep_analysis"] = {"candidate": True, "status": "skipped_candidate_limit", "score": evidence["score"], "reasons": evidence["reasons"]}
    EXPORT_BUDGET["deep_candidates"] = len(ranked)
    EXPORT_BUDGET["deep_selected"] = len(selected)
    return [row[2] for row in selected]


def export_targeted_high_pcode(decompiler, root, selected_names=None):
    if selected_names is None:
        selected_names = select_deep_analysis_candidates(root)
    items = dict((safe(fn.get("id") or "%s@%s" % (fn.get("name"), fn.get("entry"))), fn) for fn in root.get("functions", []) or [] if fn.get("name"))
    ghidra_functions = {}
    fit = currentProgram.getFunctionManager().getFunctions(True)
    while fit.hasNext() and not monitor.isCancelled():
        function = fit.next()
        if not function.isExternal():
            ghidra_functions[function_id(function)] = function
    started = time.time()
    quota_plan = allocate_operation_quotas(
        [(name, ((items.get(name) or {}).get("deep_analysis") or {}).get("score") or 0) for name in selected_names],
        EXPORT_LIMITS["deep_total_ops"], EXPORT_LIMITS["deep_per_function_ops"], 128,
    )
    carry_ops = 0
    for selected_index, name in enumerate(selected_names):
        planned_quota = int(quota_plan.get(name, 0))
        item = items.get(name)
        function = ghidra_functions.get(name)
        if item is None or function is None:
            carry_ops += planned_quota
            continue
        deep = item.get("deep_analysis") or {}
        remaining_planned = sum(int(quota_plan.get(later, 0)) for later in selected_names[selected_index + 1:])
        remaining_global = max(0, EXPORT_LIMITS["deep_total_ops"] - EXPORT_BUDGET["high_pcode_ops"])
        function_quota = min(
            EXPORT_LIMITS["deep_per_function_ops"], planned_quota + carry_ops,
            max(0, remaining_global - remaining_planned),
        )
        deep["planned_operation_quota"] = planned_quota
        deep["operation_quota"] = function_quota
        carry_ops = max(0, planned_quota + carry_ops - function_quota)
        if time.time() - started >= EXPORT_LIMITS["deep_wall_seconds"]:
            deep["status"] = "skipped_time_budget"
            EXPORT_BUDGET["deep_skipped_budget"] += 1
            carry_ops += function_quota
            continue
        size = body_size(function.getBody())
        instruction_count, within_limit = function_instruction_preflight(function, EXPORT_LIMITS["deep_max_instructions"])
        if size > EXPORT_LIMITS["deep_max_body"] or not within_limit:
            deep["status"] = "skipped_complexity_guard"
            deep["body_size"] = size
            deep["instruction_count"] = instruction_count
            EXPORT_BUDGET["deep_skipped_complexity"] += 1
            carry_ops += function_quota
            continue
        if function_quota <= 0:
            deep["status"] = "skipped_operation_budget"
            EXPORT_BUDGET["deep_skipped_budget"] += 1
            continue
        operations = []
        try:
            decompiler.toggleSyntaxTree(True)
            result = decompiler.decompileFunction(function, EXPORT_LIMITS["deep_function_timeout"], monitor)
            high = result.getHighFunction() if result is not None and result.decompileCompleted() else None
            if high is None:
                deep["status"] = "decompiler_unavailable"
                EXPORT_BUDGET["deep_failed"] += 1
                carry_ops += function_quota
                continue
            iterator = high.getPcodeOps()
            while iterator.hasNext() and not monitor.isCancelled():
                if len(operations) >= function_quota or EXPORT_BUDGET["high_pcode_ops"] >= EXPORT_LIMITS["deep_total_ops"]:
                    break
                function_scope = name
                operations.append(export_pcode_op(iterator.next(), function_scope))
                EXPORT_BUDGET["high_pcode_ops"] += 1
            item["high_pcode"] = operations
            item["high_pcode_complete"] = not iterator.hasNext()
            deep["status"] = "analyzed" if item["high_pcode_complete"] else "analyzed_truncated"
            deep["high_pcode_op_count"] = len(operations)
            carry_ops += max(0, function_quota - len(operations))
            EXPORT_BUDGET["deep_analyzed"] += 1
            if not item["high_pcode_complete"]:
                EXPORT_BUDGET["high_pcode_truncated_functions"] += 1
        except Exception as exc:
            deep["status"] = "failed"
            deep["error"] = safe(exc)
            EXPORT_BUDGET["deep_failed"] += 1
            carry_ops += max(0, function_quota - len(operations))
        finally:
            try:
                decompiler.flushCache()
            except Exception:
                pass
    try:
        decompiler.toggleSyntaxTree(False)
    except Exception:
        pass
    EXPORT_BUDGET["deep_elapsed_seconds"] = int(time.time() - started)
    status = "completed"
    if EXPORT_BUDGET["deep_failed"] or EXPORT_BUDGET["deep_skipped_budget"] or EXPORT_BUDGET["deep_skipped_complexity"] or EXPORT_BUDGET["deep_selected"] < EXPORT_BUDGET["deep_candidates"]:
        status = "partial"
    all_function_count = len([
        fn for fn in root.get("functions", []) or [] if not fn.get("is_external")
    ])
    skipped_priority = []
    for fn in root.get("functions", []) or []:
        deep = fn.get("deep_analysis") or {}
        if deep.get("candidate") and deep.get("status") not in {"analyzed", "analyzed_truncated"}:
            skipped_priority.append({
                "function": safe(fn.get("name")), "entry": safe(fn.get("entry")),
                "score": int(deep.get("score") or 0), "status": deep.get("status"),
                "reasons": deep.get("reasons") or [],
            })
    skipped_priority.sort(key=lambda row: (-row["score"], row["entry"], row["function"]))
    high_signal_threshold = 900
    prioritized_coverage = round(100.0 * EXPORT_BUDGET["deep_analyzed"] / EXPORT_BUDGET["deep_candidates"], 2) if EXPORT_BUDGET["deep_candidates"] else 100.0
    return {
        "status": status,
        "candidate_count": EXPORT_BUDGET["deep_candidates"],
        "selected_count": EXPORT_BUDGET["deep_selected"],
        "analyzed_count": EXPORT_BUDGET["deep_analyzed"],
        "failed_count": EXPORT_BUDGET["deep_failed"],
        "skipped_budget_count": EXPORT_BUDGET["deep_skipped_budget"],
        "skipped_complexity_count": EXPORT_BUDGET["deep_skipped_complexity"],
        "adaptive_function_limit": EXPORT_BUDGET["deep_function_limit"],
        "coverage_of_all_functions_percent": round(100.0 * EXPORT_BUDGET["deep_analyzed"] / all_function_count, 2) if all_function_count else 100.0,
        "coverage_of_prioritized_candidates_percent": prioritized_coverage,
        "coverage_percent": prioritized_coverage,
        "coverage_percent_deprecated": True,
        "skipped_priority_functions": skipped_priority[:32],
        "skipped_high_signal_function_count": sum(1 for row in skipped_priority if row["score"] >= high_signal_threshold),
        "operation_quota_strategy": "base_plus_rank_weight_with_carry",
        "operation_quota_minimum": 128,
    }


def export_function_parameters(f):
    out = []
    try:
        for p in f.getParameters():
            out.append({
                "ordinal": int(p.getOrdinal()),
                "name": safe(p.getName()),
                "data_type": safe(p.getDataType()),
                "storage": safe(p.getVariableStorage()),
            })
    except Exception:
        pass
    return out


def function_instruction_preflight(f, limit):
    count = 0
    try:
        it = currentProgram.getListing().getInstructions(f.getBody(), True)
        while it.hasNext() and not monitor.isCancelled():
            it.next()
            count += 1
            if count > limit:
                return count, False
    except Exception:
        return count, True
    return count, True


def decompile_function(decompiler, f):
    artifacts = {
        "decompiled": None,
        "high_pcode": [],
        "high_pcode_complete": False,
        "decompile_completed": False,
        "decompile_skipped": False,
    }
    try:
        if f.isExternal():
            return artifacts
        if DECOMPILE_STARTED_AT is not None and time.time() - DECOMPILE_STARTED_AT >= EXPORT_LIMITS["decompile_wall_seconds"]:
            reason = "global_decompile_time_budget_exhausted"
            artifacts["decompile_skipped"] = True
            artifacts["decompile_skip_reason"] = reason
            EXPORT_BUDGET["decompile_time_budget_exhausted"] = True
            record_skip(reason)
            return artifacts
        size = body_size(f.getBody())
        if size > EXPORT_LIMITS["max_body"]:
            reason = "body_size_exceeds_standard_limit"
            artifacts["decompile_skipped"] = True
            artifacts["decompile_skip_reason"] = reason
            artifacts["decompile_body_size"] = size
            record_skip(reason)
            println("ExportSemanticDisasm.py> SKIP decompile %s entry=%s body=%d limit=%d" % (safe(f.getName()), addr(f.getEntryPoint()), size, EXPORT_LIMITS["max_body"]))
            return artifacts
        instruction_count, within_limit = function_instruction_preflight(f, EXPORT_LIMITS["max_instructions"])
        artifacts["decompile_instruction_count"] = instruction_count
        if not within_limit:
            reason = "instruction_count_exceeds_standard_limit"
            artifacts["decompile_skipped"] = True
            artifacts["decompile_skip_reason"] = reason
            record_skip(reason)
            println("ExportSemanticDisasm.py> SKIP decompile %s entry=%s instructions>%d" % (safe(f.getName()), addr(f.getEntryPoint()), EXPORT_LIMITS["max_instructions"]))
            return artifacts
        println("ExportSemanticDisasm.py> decompile %s entry=%s body=%d instructions=%d" % (safe(f.getName()), addr(f.getEntryPoint()), size, instruction_count))
        artifacts["high_pcode_disabled"] = True
        res = decompiler.decompileFunction(f, EXPORT_LIMITS["decompile_timeout"], monitor)
        if res is None:
            return artifacts
        artifacts["decompile_completed"] = bool(res.decompileCompleted())
        if artifacts["decompile_completed"]:
            EXPORT_BUDGET["decompiled_functions"] += 1
        if res.decompileCompleted() and res.getDecompiledFunction() is not None:
            code = res.getDecompiledFunction().getC()
            if code is not None:
                code = str(code)
                if len(code) > EXPORT_LIMITS["c_chars"]:
                    code = code[:EXPORT_LIMITS["c_chars"]] + "\n/* truncated by standard export limit */"
                artifacts["decompiled"] = code
        try:
            error_message = safe(res.getErrorMessage())
            if error_message:
                artifacts["decompile_error"] = error_message
        except Exception:
            pass
    except Exception as e:
        artifacts["decompile_error"] = safe(e)
    return artifacts


def nearest_referencing_function(target):
    try:
        it = currentProgram.getReferenceManager().getReferencesTo(target)
        while it.hasNext():
            r = it.next()
            f = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress())
            if f is not None:
                return f
    except Exception:
        pass
    return None


def export_sample():
    m = {}
    m["filename"] = currentProgram.getName()
    m["executable_path"] = currentProgram.getExecutablePath()
    m["executable_format"] = currentProgram.getExecutableFormat()
    m["language"] = str(currentProgram.getLanguageID())
    m["compiler"] = str(currentProgram.getCompilerSpec().getCompilerSpecID())
    m["image_base"] = addr(currentProgram.getImageBase())
    m["min_address"] = addr(currentProgram.getMinAddress())
    m["max_address"] = addr(currentProgram.getMaxAddress())
    # The enricher's entry-route builder (_v5_entry_addr) reads sample.entry_point
    # first and only falls back to guessing from function names. Without this the
    # Entry -> CRT startup -> main route is heuristic instead of authoritative.
    try:
        eit = currentProgram.getSymbolTable().getExternalEntryPointIterator()
        if eit.hasNext():
            ep = eit.next()
            m["entry_point"] = addr(ep)
            f = currentProgram.getFunctionManager().getFunctionContaining(ep)
            m["entry_function"] = safe(f.getName()) if f is not None else None
    except Exception:
        pass
    try:
        p = currentProgram.getExecutablePath()
        if p and os.path.exists(p):
            m["sha256"] = sha256_file(p)
            m["size"] = os.path.getsize(p)
    except Exception:
        pass
    return m


def export_imports():
    out = []
    seen = set()
    try:
        it = currentProgram.getSymbolTable().getExternalSymbols()
        while it.hasNext() and not monitor.isCancelled():
            s = it.next()
            parent = s.getParentNamespace()
            lib = safe(parent.getName() if parent is not None else "")
            name = clean_external_name(s.getName())
            if not name or is_bad_label(name):
                continue
            full = "%s!%s" % (lib, name) if lib and lib.lower() != "global" else name
            key = (full, addr(s.getAddress()))
            if key in seen:
                continue
            seen.add(key)
            call_sites = []
            try:
                rit = currentProgram.getReferenceManager().getReferencesTo(s.getAddress())
                while rit.hasNext() and len(call_sites) < 200:
                    rr = rit.next()
                    ff = currentProgram.getFunctionManager().getFunctionContaining(rr.getFromAddress())
                    call_sites.append({
                        "address": addr(rr.getFromAddress()),
                        "function": safe(ff.getName()) if ff is not None else None,
                        "function_id": function_id(ff), "type": safe(rr.getReferenceType()),
                    })
            except Exception:
                pass
            out.append({
                "name": name,
                "library": lib,
                "address": addr(s.getAddress()),
                "symbol_type": safe(s.getSymbolType()),
                "full_name": full,
                "call_sites": call_sites,
            })
    except Exception as e:
        println("WARN export_imports failed: %s" % e)
    return out



def export_exports():
    """Export real PE/DLL exports as marked by Ghidra external entry points.

    For ordinary EXE files this usually returns an empty list. Do not synthesize
    exports from ordinary functions; that would mislead the analyst.
    """
    out = []
    seen = set()
    try:
        st = currentProgram.getSymbolTable()
        it = st.getExternalEntryPointIterator()
        while it.hasNext() and not monitor.isCancelled():
            a = it.next()
            f = currentProgram.getFunctionManager().getFunctionAt(a)
            sym = st.getPrimarySymbol(a)
            name = safe(f.getName()) if f is not None else (safe(sym.getName(True)) if sym is not None else addr(a))
            key = addr(a)
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "address": addr(a),
                "name": clean_external_name(name) or name,
                "signature": safe(f.getSignature()) if f is not None else None,
                "is_function": f is not None,
                "symbol_type": safe(sym.getSymbolType()) if sym is not None else None,
            })
    except Exception as e:
        println("WARN export_exports failed: %s" % e)
    return out


def export_basic_blocks():
    """Export Ghidra BasicBlockModel graph per function.

    Nodes are real Ghidra basic blocks; edges are destination references emitted
    by the block model. This intentionally avoids guessed/synthetic CFG data.
    """
    graphs = {}
    try:
        model = BasicBlockModel(currentProgram)
        fm = currentProgram.getFunctionManager()
        fit = fm.getFunctions(True)
        while fit.hasNext() and not monitor.isCancelled():
            f = fit.next()
            if f.isExternal():
                continue
            nodes = []
            edges = []
            seen_nodes = set()
            try:
                bit = model.getCodeBlocksContaining(f.getBody(), monitor)
                while bit.hasNext() and not monitor.isCancelled():
                    b = bit.next()
                    start = addr(b.getFirstStartAddress())
                    end = addr(b.getMaxAddress())
                    if not start or start in seen_nodes:
                        continue
                    seen_nodes.add(start)
                    text_lines = []
                    try:
                        iit = currentProgram.getListing().getInstructions(b, True)
                        while iit.hasNext() and len(text_lines) < 18:
                            ins = iit.next()
                            text_lines.append({
                                "address": addr(ins.getAddress()),
                                "section": section_name(ins.getAddress()),
                                "section_class": classify_section(ins.getAddress()),
                                "mnemonic": safe(ins.getMnemonicString()),
                                "operands": operand_text(ins),
                            })
                    except Exception:
                        pass
                    nodes.append({"id": start, "start": start, "end": end, "section": section_name(b.getFirstStartAddress()), "section_class": classify_section(b.getFirstStartAddress()), "instructions": text_lines})
                    try:
                        dit = b.getDestinations(monitor)
                        while dit.hasNext() and not monitor.isCancelled():
                            ref = dit.next()
                            dst = addr(ref.getDestinationAddress())
                            if dst:
                                edges.append({"from": start, "to": dst, "type": safe(ref.getFlowType())})
                    except Exception:
                        pass
            except Exception:
                pass
            if nodes:
                # Ghidra represents a conditional decision as a
                # CONDITIONAL_JUMP destination plus a FALL_THROUGH destination.
                # Preserve the raw FlowType in ``type`` and add the analyst/UI
                # role explicitly so consumers do not have to guess both edges
                # as ordinary jumps.
                conditional_sources = set()
                for edge in edges:
                    flow_name = safe(edge.get("type", "")).lower()
                    if "conditional" in flow_name and "unconditional" not in flow_name:
                        conditional_sources.add(edge.get("from"))
                for edge in edges:
                    flow_name = safe(edge.get("type", "")).lower()
                    if "conditional" in flow_name and "unconditional" not in flow_name:
                        edge["branch_role"] = "taken"
                    elif edge.get("from") in conditional_sources and "fall" in flow_name:
                        edge["branch_role"] = "not_taken"
                    else:
                        edge["branch_role"] = "normal"
                graphs[function_id(f)] = {
                    "function": safe(f.getName()), "function_id": function_id(f),
                    "entry": addr(f.getEntryPoint()), "nodes": nodes, "edges": edges,
                }
    except Exception as e:
        println("WARN export_basic_blocks failed: %s" % e)
    return graphs

def export_functions(decompiler):
    global DECOMPILE_STARTED_AT
    out = []
    DECOMPILE_STARTED_AT = time.time()
    try:
        fit = currentProgram.getFunctionManager().getFunctions(True)
        while fit.hasNext() and not monitor.isCancelled():
            f = fit.next()
            artifacts = decompile_function(decompiler, f)
            try:
                is_library = bool(f.isLibrary())
            except Exception:
                is_library = False
            try:
                symbol_source = safe(f.getSymbol().getSource())
            except Exception:
                symbol_source = None
            item = {
                "id": function_id(f),
                "name": safe(f.getName()),
                "signature": safe(f.getSignature()),
                "entry": addr(f.getEntryPoint()),
                "section": section_name(f.getEntryPoint()),
                "section_info": section_info_for_address(f.getEntryPoint()),
                "section_class": classify_section(f.getEntryPoint()),
                "signature": safe(f.getSignature()),
                "is_thunk": bool(f.isThunk()),
                "is_external": bool(f.isExternal()),
                "is_library": is_library,
                "symbol_source": symbol_source,
                "body_ranges": body_ranges(f.getBody()),
                "size": body_size(f.getBody()),
                "end": function_end(f),
                "callers": callers_of(f),
                "callees": callees_of(f),
                "imports": imported_apis_in_function(f),
                "strings": strings_in_function(f),
                "parameters": export_function_parameters(f),
            }
            runtime_reasons = runtime_support_reasons(item)
            item["runtime_classification"] = {
                "is_runtime_support": bool(runtime_reasons),
                "reasons": runtime_reasons,
                "stage": "pre_deep_candidate_selection",
            }
            item.update(artifacts)
            out.append(item)
            try:
                decompiler.flushCache()
            except Exception:
                pass
    except Exception as e:
        println("WARN export_functions failed: %s" % e)
    EXPORT_BUDGET["decompile_elapsed_seconds"] = int(time.time() - DECOMPILE_STARTED_AT)
    return out


def export_instructions(function_entries):
    out = []
    listing = currentProgram.getListing()
    try:
        it = listing.getInstructions(True)
        while it.hasNext() and not monitor.isCancelled():
            ins = it.next()
            f = currentProgram.getFunctionManager().getFunctionContaining(ins.getAddress())
            a = addr(ins.getAddress())
            resolved = resolve_instruction_target(ins)
            data_targets = instruction_data_reference_targets(ins)
            out.append({
                "address": a,
                "section": section_name(ins.getAddress()),
                "section_info": section_info_for_address(ins.getAddress()),
                "section_class": classify_section(ins.getAddress()),
                "bytes": bytes_hex(ins),
                "mnemonic": safe(ins.getMnemonicString()),
                "operands": operand_text(ins),
                "text": safe(ins),
                "size": int(ins.getLength()),
                "flow_type": safe(ins.getFlowType()),
                "function": safe(f.getName()) if f is not None else None,
                "function_id": function_id(f),
                "is_function_entry": a in function_entries,
                "refs_from": refs_from(ins.getAddress()),
                "refs_to": refs_to(ins.getAddress()),
                "raw_target": raw_reference_target(ins),
                "control_transfer_target": resolved,
                "data_reference_targets": data_targets,
                # Deprecated compatibility alias.  Unlike earlier v4 exports,
                # this can no longer contain a conditional-branch/data target.
                "resolved_target": resolved,
                # Kept for schema compatibility. Automatic per-instruction
                # Raw P-code collection is disabled in the standard mode.
                "raw_pcode": [],
                "semantic_tags": [],
            })
    except Exception as e:
        println("WARN export_instructions failed: %s" % e)
    return out


def export_xrefs():
    out = []
    try:
        it = currentProgram.getReferenceManager().getReferenceIterator(currentProgram.getMinAddress())
        while it.hasNext() and not monitor.isCancelled():
            r = it.next()
            from_fn = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress())
            to_fn = currentProgram.getFunctionManager().getFunctionContaining(r.getToAddress())
            out.append({
                "from": addr(r.getFromAddress()),
                "to": addr(r.getToAddress()),
                "from_section": section_name(r.getFromAddress()),
                "to_section": section_name(r.getToAddress()),
                "type": safe(r.getReferenceType()),
                "operand_index": int(r.getOperandIndex()),
                "from_function": safe(from_fn.getName()) if from_fn is not None else None,
                "from_function_id": function_id(from_fn),
                "to_function": safe(to_fn.getName()) if to_fn is not None else None,
                "to_function_id": function_id(to_fn),
                "resolved_target": resolve_reference_target(r),
            })
    except Exception as e:
        println("WARN export_xrefs failed: %s" % e)
    return out


def export_strings():
    out = []
    try:
        it = currentProgram.getListing().getDefinedData(True)
        while it.hasNext() and not monitor.isCancelled():
            d = it.next()
            s = string_value_from_data(d)
            if not s:
                continue
            f = nearest_referencing_function(d.getAddress())
            xrefs = []
            try:
                rit = currentProgram.getReferenceManager().getReferencesTo(d.getAddress())
                while rit.hasNext() and len(xrefs) < 80:
                    rr = rit.next()
                    ff = currentProgram.getFunctionManager().getFunctionContaining(rr.getFromAddress())
                    xrefs.append({
                        "from": addr(rr.getFromAddress()),
                        "function": safe(ff.getName()) if ff is not None else None,
                        "function_id": function_id(ff), "type": safe(rr.getReferenceType()),
                    })
            except Exception:
                pass
            out.append({
                "address": addr(d.getAddress()),
                "section": section_name(d.getAddress()),
                "section_info": section_info_for_address(d.getAddress()),
                "section_class": classify_section(d.getAddress()),
                "value": s,
                "length": len(s),
                "data_type": safe(d.getDataType()),
                "function": safe(f.getName()) if f is not None else None,
                "function_id": function_id(f),
                "xrefs": xrefs,
            })
    except Exception as e:
        println("WARN export_strings failed: %s" % e)
    return out


def refresh_stats(root):
    root["stats"] = {
        "function_count": len(root.get("functions", [])),
        "instruction_count": len(root.get("instructions", [])),
        "section_count": len(root.get("sections", [])),
        "import_count": len(root.get("imports", [])),
        "export_count": len(root.get("exports", [])),
        "basic_block_function_count": len(root.get("basic_blocks", {})),
        "xref_count": len(root.get("xrefs", [])),
        "string_count": len(root.get("strings", [])),
        "raw_pcode_op_count": 0,
        "high_pcode_op_count": sum(len(f.get("high_pcode", [])) for f in root.get("functions", [])),
        "function_with_high_pcode_count": sum(1 for f in root.get("functions", []) if f.get("high_pcode")),
        "decompile_skipped_count": EXPORT_BUDGET["skipped_functions"],
        "decompiled_function_count": EXPORT_BUDGET["decompiled_functions"],
        "deep_candidate_count": EXPORT_BUDGET["deep_candidates"],
        "deep_analyzed_count": EXPORT_BUDGET["deep_analyzed"],
    }
    root["export_budget"] = dict(EXPORT_BUDGET)


def write_json_atomic(path, payload):
    parent = os.path.dirname(path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent)
    temporary = path + ".tmp"
    with open(temporary, "w") as handle:
        json.dump(payload, handle, indent=2, sort_keys=False)
        handle.flush()
        try:
            os.fsync(handle.fileno())
        except Exception:
            pass
    try:
        os.rename(temporary, path)
    except Exception:
        if os.path.exists(path):
            os.remove(path)
        os.rename(temporary, path)


args = getScriptArgs()
if len(args) < 1:
    raise Exception("Missing output JSON path argument")
output_path = args[0]

println("ExportSemanticDisasm.py started, output=%s mode=standard limits=%s" % (output_path, safe(EXPORT_LIMITS)))

decompiler = DecompInterface()
try:
    decompiler.toggleCCode(True)
    # C pseudocode does not require HighFunction XML. Avoiding the syntax tree
    # removes the schema-v9 performance regression and the HighFunction.readXML
    # heap failures seen on packed/obfuscated samples.
    decompiler.toggleSyntaxTree(False)
except Exception:
    pass
decompiler.openProgram(currentProgram)

function_entries = set()
try:
    fit = currentProgram.getFunctionManager().getFunctions(True)
    while fit.hasNext():
        f = fit.next()
        function_entries.add(addr(f.getEntryPoint()))
except Exception:
    pass

root = {
    "schema_version": RAW_SCHEMA_VERSION,
    "exporter": "ExportSemanticDisasm.py",
    "export_mode": "standard",
    "export_limits": dict(EXPORT_LIMITS),
    "sample": export_sample(),
    "analysis_environment": export_analysis_environment(),
}
root["sections"] = export_sections()
root["imports"] = export_imports()
root["exports"] = export_exports()
root["basic_blocks"] = export_basic_blocks()
root["functions"] = export_functions(decompiler)
apply_go_runtime_classification(root)
root["instructions"] = export_instructions(function_entries)
root["xrefs"] = export_xrefs()
root["strings"] = export_strings()
root["analyzer_observations"] = build_analyzer_observations(root)
selected_deep_functions = select_deep_analysis_candidates(root)
root["deep_analysis"] = {
    "status": "pending",
    "candidate_count": EXPORT_BUDGET["deep_candidates"],
    "selected_count": EXPORT_BUDGET["deep_selected"],
    "analyzed_count": 0,
    "adaptive_function_limit": EXPORT_BUDGET["deep_function_limit"],
    "coverage_of_all_functions_percent": 0.0 if root.get("functions") else 100.0,
    "coverage_of_prioritized_candidates_percent": 0.0 if EXPORT_BUDGET["deep_candidates"] else 100.0,
    "coverage_percent": 0.0 if EXPORT_BUDGET["deep_candidates"] else 100.0,
    "coverage_percent_deprecated": True,
    "skipped_priority_functions": [
        {"function": safe(fn.get("name")), "entry": safe(fn.get("entry")),
         "score": int((fn.get("deep_analysis") or {}).get("score") or 0),
         "status": (fn.get("deep_analysis") or {}).get("status"),
         "reasons": (fn.get("deep_analysis") or {}).get("reasons") or []}
        for fn in root.get("functions", []) or []
        if (fn.get("deep_analysis") or {}).get("candidate")
        and (fn.get("deep_analysis") or {}).get("status") != "selected"
    ][:32],
    "guidance": "Core analysis is complete. Targeted High P-code enrichment is bounded and may finish partially.",
}
refresh_stats(root)
# Durable core checkpoint: if the optional internal deep pass exhausts the JVM,
# the runner can still enrich and return this complete graph/pseudocode result.
write_json_atomic(output_path, root)
println("ExportSemanticDisasm.py> core checkpoint written; targeted deep candidates=%d selected=%d" % (EXPORT_BUDGET["deep_candidates"], EXPORT_BUDGET["deep_selected"]))

try:
    root["deep_analysis"] = export_targeted_high_pcode(decompiler, root, selected_deep_functions)
except Exception as exc:
    all_function_count = len([fn for fn in root.get("functions", []) or [] if not fn.get("is_external")])
    prioritized_coverage = round(100.0 * EXPORT_BUDGET["deep_analyzed"] / EXPORT_BUDGET["deep_candidates"], 2) if EXPORT_BUDGET["deep_candidates"] else 100.0
    for fn in root.get("functions", []) or []:
        deep = fn.get("deep_analysis") or {}
        if deep.get("candidate") and deep.get("status") == "selected":
            deep["status"] = "skipped_deep_pass_failure"
            deep["error"] = safe(exc)
    root["deep_analysis"] = {
        "status": "failed",
        "candidate_count": EXPORT_BUDGET["deep_candidates"],
        "selected_count": EXPORT_BUDGET["deep_selected"],
        "analyzed_count": EXPORT_BUDGET["deep_analyzed"],
        "adaptive_function_limit": EXPORT_BUDGET["deep_function_limit"],
        "coverage_of_all_functions_percent": round(100.0 * EXPORT_BUDGET["deep_analyzed"] / all_function_count, 2) if all_function_count else 100.0,
        "coverage_of_prioritized_candidates_percent": prioritized_coverage,
        "coverage_percent": prioritized_coverage,
        "coverage_percent_deprecated": True,
        "skipped_priority_functions": [
            {"function": safe(fn.get("name")), "entry": safe(fn.get("entry")),
             "score": int((fn.get("deep_analysis") or {}).get("score") or 0),
             "status": (fn.get("deep_analysis") or {}).get("status"),
             "reasons": (fn.get("deep_analysis") or {}).get("reasons") or []}
            for fn in root.get("functions", []) or []
            if (fn.get("deep_analysis") or {}).get("candidate")
            and (fn.get("deep_analysis") or {}).get("status") not in {"analyzed", "analyzed_truncated"}
        ][:32],
        "error": safe(exc),
    }
finally:
    try:
        decompiler.dispose()
    except Exception:
        pass

refresh_stats(root)
write_json_atomic(output_path, root)
println("Exported semantic disassembly JSON: %s" % output_path)
