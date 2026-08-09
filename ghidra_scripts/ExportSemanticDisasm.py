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

RAW_SCHEMA_VERSION = "ghidra.raw_semantic_export.v3"
MAX_HIGH_PCODE_OPS_PER_FUNCTION = 25000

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
            target = resolve_instruction_target(ins)
            if target and ("!" in target or not is_bad_label(target)):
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


def export_varnode(v):
    if v is None:
        return None
    try:
        a = v.getAddress()
        space = safe(a.getAddressSpace().getName()) if a is not None else "unknown"
        offset = int(v.getOffset())
        size = int(v.getSize())
        out = {
            "id": "%s:%s:%s" % (space, offset, size),
            "space": space,
            "offset": "0x%x" % offset,
            "address": safe(a),
            "size": size,
            "kind": varnode_kind(v),
            "is_address": bool(v.isAddress()),
            "is_constant": bool(v.isConstant()),
            "is_register": bool(v.isRegister()),
            "is_unique": bool(v.isUnique()),
            "is_input": bool(v.isInput()),
            "is_persistent": bool(v.isPersistent()),
        }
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


def export_pcode_op(op, representation):
    try:
        seq = op.getSeqnum()
        target = addr(seq.getTarget()) if seq is not None else None
        order = int(seq.getTime()) if seq is not None else 0
        inputs = []
        for i in range(int(op.getNumInputs())):
            inputs.append(export_varnode(op.getInput(i)))
        return {
            "id": "%s:%s" % (target or "unknown", order),
            "address": target,
            "order": order,
            "opcode": int(op.getOpcode()),
            "mnemonic": safe(op.getMnemonic()),
            "representation": representation,
            "output": export_varnode(op.getOutput()),
            "inputs": inputs,
        }
    except Exception:
        return {"id": safe(op), "mnemonic": safe(op), "representation": representation}


def raw_pcode_for_instruction(ins):
    out = []
    try:
        for op in ins.getPcode():
            out.append(export_pcode_op(op, "raw"))
    except Exception:
        pass
    return out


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


def decompile_function(decompiler, f):
    artifacts = {
        "decompiled": None,
        "high_pcode": [],
        "high_pcode_complete": False,
        "decompile_completed": False,
    }
    try:
        if f.isExternal():
            return artifacts
        res = decompiler.decompileFunction(f, 15, monitor)
        if res is None:
            return artifacts
        artifacts["decompile_completed"] = bool(res.decompileCompleted())
        if res.decompileCompleted() and res.getDecompiledFunction() is not None:
            code = res.getDecompiledFunction().getC()
            if code is not None:
                code = str(code)
                if len(code) > 12000:
                    code = code[:12000] + "\n/* truncated */"
                artifacts["decompiled"] = code
        high = res.getHighFunction()
        if high is not None:
            it = high.getPcodeOps()
            while it.hasNext() and not monitor.isCancelled():
                if len(artifacts["high_pcode"]) >= MAX_HIGH_PCODE_OPS_PER_FUNCTION:
                    break
                artifacts["high_pcode"].append(export_pcode_op(it.next(), "high"))
            artifacts["high_pcode_complete"] = not it.hasNext()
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
                    call_sites.append({"address": addr(rr.getFromAddress()), "function": safe(ff.getName()) if ff is not None else None, "type": safe(rr.getReferenceType())})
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
                graphs[safe(f.getName())] = {"function": safe(f.getName()), "entry": addr(f.getEntryPoint()), "nodes": nodes, "edges": edges}
    except Exception as e:
        println("WARN export_basic_blocks failed: %s" % e)
    return graphs

def export_functions(decompiler):
    out = []
    try:
        fit = currentProgram.getFunctionManager().getFunctions(True)
        while fit.hasNext() and not monitor.isCancelled():
            f = fit.next()
            artifacts = decompile_function(decompiler, f)
            item = {
                "name": safe(f.getName()),
                "signature": safe(f.getSignature()),
                "entry": addr(f.getEntryPoint()),
                "section": section_name(f.getEntryPoint()),
                "section_info": section_info_for_address(f.getEntryPoint()),
                "section_class": classify_section(f.getEntryPoint()),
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
                "parameters": export_function_parameters(f),
            }
            item.update(artifacts)
            out.append(item)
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
                "is_function_entry": a in function_entries,
                "refs_from": refs_from(ins.getAddress()),
                "refs_to": refs_to(ins.getAddress()),
                "raw_target": raw_reference_target(ins),
                "resolved_target": resolved,
                "raw_pcode": raw_pcode_for_instruction(ins),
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
            xrefs = []
            try:
                rit = currentProgram.getReferenceManager().getReferencesTo(d.getAddress())
                while rit.hasNext() and len(xrefs) < 80:
                    rr = rit.next()
                    ff = currentProgram.getFunctionManager().getFunctionContaining(rr.getFromAddress())
                    xrefs.append({"from": addr(rr.getFromAddress()), "function": safe(ff.getName()) if ff is not None else None, "type": safe(rr.getReferenceType())})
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
                "xrefs": xrefs,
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
    "schema_version": RAW_SCHEMA_VERSION,
    "exporter": "ExportSemanticDisasm.py",
    "sample": export_sample(),
}
root["sections"] = export_sections()
root["imports"] = export_imports()
root["exports"] = export_exports()
root["basic_blocks"] = export_basic_blocks()
root["functions"] = export_functions(decompiler)
try:
    decompiler.dispose()
except Exception:
    pass
root["instructions"] = export_instructions(function_entries)
root["xrefs"] = export_xrefs()
root["strings"] = export_strings()
root["stats"] = {
    "function_count": len(root["functions"]),
    "instruction_count": len(root["instructions"]),
    "section_count": len(root.get("sections", [])),
    "import_count": len(root["imports"]),
    "export_count": len(root.get("exports", [])),
    "basic_block_function_count": len(root.get("basic_blocks", {})),
    "xref_count": len(root["xrefs"]),
    "string_count": len(root["strings"]),
    "raw_pcode_op_count": sum(len(i.get("raw_pcode", [])) for i in root["instructions"]),
    "high_pcode_op_count": sum(len(f.get("high_pcode", [])) for f in root["functions"]),
    "function_with_high_pcode_count": sum(1 for f in root["functions"] if f.get("high_pcode")),
}

parent = os.path.dirname(output_path)
if parent and not os.path.isdir(parent):
    os.makedirs(parent)
with open(output_path, "w") as f:
    json.dump(root, f, indent=2, sort_keys=False)
println("Exported semantic disassembly JSON: %s" % output_path)
