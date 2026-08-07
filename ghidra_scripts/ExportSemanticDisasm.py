# ExportSemanticDisasm.py
# Ghidra 10.x compatible headless postScript for exporting malware-analysis oriented primitives.
# Usage:
#   analyzeHeadless <proj_dir> <proj_name> -import sample.exe \
#     -scriptPath ghidra_scripts -postScript ExportSemanticDisasm.py /tmp/ghidra_raw.json -deleteProject

from ghidra.app.decompiler import DecompInterface
from ghidra.program.model.address import Address
import json
import os
import hashlib
import re

BAD_LABEL_PREFIXES = ("DAT_", "LAB_", "UNK_", "PTR_", "OFF_", "BYTE_", "WORD_", "DWORD_", "QWORD_")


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


def is_bad_label(name):
    if not name:
        return True
    n = str(name)
    up = n.upper()
    return up.startswith(BAD_LABEL_PREFIXES)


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


def resolve_instruction_target(ins):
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
            out.append({"to": addr(r.getToAddress()), "type": safe(r.getReferenceType()), "resolved": resolve_reference_target(r)})
    except Exception:
        pass
    return out


def refs_to(address):
    out = []
    try:
        it = currentProgram.getReferenceManager().getReferencesTo(address)
        while it.hasNext():
            r = it.next()
            out.append({"from": addr(r.getFromAddress()), "type": safe(r.getReferenceType())})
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
            target = resolve_instruction_target(ins)
            if target and ("!" in target or not is_bad_label(target)):
                apis.add(target)
    except Exception:
        pass
    return sorted(list(apis))


def decompile_function(decompiler, f):
    try:
        if f.isExternal():
            return None
        res = decompiler.decompileFunction(f, 15, monitor)
        if res is not None and res.decompileCompleted() and res.getDecompiledFunction() is not None:
            code = res.getDecompiledFunction().getC()
            if code is not None:
                code = str(code)
                if len(code) > 12000:
                    code = code[:12000] + "\n/* truncated */"
                return code
    except Exception:
        pass
    return None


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
            out.append({
                "name": name,
                "library": lib,
                "address": addr(s.getAddress()),
                "symbol_type": safe(s.getSymbolType()),
                "full_name": full,
            })
    except Exception as e:
        println("WARN export_imports failed: %s" % e)
    return out


def export_functions(decompiler):
    out = []
    try:
        fit = currentProgram.getFunctionManager().getFunctions(True)
        while fit.hasNext() and not monitor.isCancelled():
            f = fit.next()
            out.append({
                "name": safe(f.getName()),
                "entry": addr(f.getEntryPoint()),
                "signature": safe(f.getSignature()),
                "is_thunk": bool(f.isThunk()),
                "is_external": bool(f.isExternal()),
                "body_ranges": body_ranges(f.getBody()),
                "size": body_size(f.getBody()),
                "end": function_end(f),
                "callers": callers_of(f),
                "callees": callees_of(f),
                "imports": imported_apis_in_function(f),
                "strings": strings_in_function(f),
                "decompiled": decompile_function(decompiler, f),
            })
    except Exception as e:
        println("WARN export_functions failed: %s" % e)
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
            out.append({
                "address": a,
                "bytes": bytes_hex(ins),
                "mnemonic": safe(ins.getMnemonicString()),
                "operands": operand_text(ins),
                "text": safe(ins),
                "size": int(ins.getLength()),
                "flow_type": safe(ins.getFlowType()),
                "function": safe(f.getName()) if f is not None else None,
                "is_function_entry": a in function_entries,
                "refs_from": refs_from(ins.getAddress()),
                "refs_to": refs_to(ins.getAddress()),
                "raw_target": raw_reference_target(ins),
                "resolved_target": resolved,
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
                "type": safe(r.getReferenceType()),
                "operand_index": int(r.getOperandIndex()),
                "from_function": safe(from_fn.getName()) if from_fn is not None else None,
                "to_function": safe(to_fn.getName()) if to_fn is not None else None,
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
            out.append({
                "address": addr(d.getAddress()),
                "value": s,
                "length": len(s),
                "function": safe(f.getName()) if f is not None else None,
            })
    except Exception as e:
        println("WARN export_strings failed: %s" % e)
    return out


args = getScriptArgs()
if len(args) < 1:
    raise Exception("Missing output JSON path argument")
output_path = args[0]

println("ExportSemanticDisasm.py started, output=%s" % output_path)

decompiler = DecompInterface()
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
    "schema_version": "ghidra.raw_semantic_export.v2",
    "exporter": "ExportSemanticDisasm.py",
    "sample": export_sample(),
}
root["imports"] = export_imports()
root["functions"] = export_functions(decompiler)
root["instructions"] = export_instructions(function_entries)
root["xrefs"] = export_xrefs()
root["strings"] = export_strings()
root["stats"] = {
    "function_count": len(root["functions"]),
    "instruction_count": len(root["instructions"]),
    "import_count": len(root["imports"]),
    "xref_count": len(root["xrefs"]),
    "string_count": len(root["strings"]),
}

parent = os.path.dirname(output_path)
if parent and not os.path.isdir(parent):
    os.makedirs(parent)
with open(output_path, "w") as f:
    json.dump(root, f, indent=2, sort_keys=False)
println("Exported semantic disassembly JSON: %s" % output_path)
