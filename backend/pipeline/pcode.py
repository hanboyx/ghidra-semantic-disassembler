"""Normalize exported Ghidra P-code and build compact evidence primitives.

This module intentionally does not attempt whole-program symbolic execution. It
extracts direct call arguments, follows local SSA definitions backwards through
transparent P-code operations, and records the evidence needed for later
interprocedural analysis without turning inference into a confirmed claim.
"""
from __future__ import annotations

from collections import defaultdict
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple


TRANSPARENT_OPS = {
    "COPY", "CAST", "INT_ZEXT", "INT_SEXT", "SUBPIECE", "PIECE",
    "PTRADD", "PTRSUB", "MULTIEQUAL", "INDIRECT", "LOAD",
}
CALL_OPS = {"CALL", "CALLIND"}
STACK_FRAME_REGISTER_NAMES = {
    "sp", "esp", "rsp", "spl", "bp", "ebp", "rbp", "bpl",
}


def _hex_int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        text = str(value).strip()
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except (TypeError, ValueError):
        return None


def _norm_addr(value: Any) -> str:
    number = _hex_int(value)
    return "0x%x" % number if number is not None else str(value or "").lower()


def _op_name(op: Dict[str, Any]) -> str:
    return str(op.get("mnemonic") or op.get("opcode_name") or op.get("opcode") or "").upper()


def _varnode_id(varnode: Optional[Dict[str, Any]]) -> Optional[str]:
    if not varnode:
        return None
    if varnode.get("id"):
        return str(varnode["id"])
    space = str(varnode.get("space") or "unknown")
    offset = str(varnode.get("offset") or varnode.get("address") or "unknown")
    size = str(varnode.get("size") or 0)
    return "%s:%s:%s" % (space, offset, size)


def _classify_origin(varnode: Dict[str, Any], strings_by_address: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    item = dict(varnode)
    item["id"] = _varnode_id(varnode)
    address = _norm_addr(varnode.get("offset") or varnode.get("address"))
    string = strings_by_address.get(address)
    if string:
        item["origin_kind"] = "string"
        item["string"] = string.get("value")
        item["string_address"] = string.get("address")
    elif varnode.get("is_constant") or str(varnode.get("kind") or "").lower() == "constant":
        item["origin_kind"] = "constant"
    elif varnode.get("is_input"):
        item["origin_kind"] = "function_input"
    elif str(varnode.get("space") or "").lower() == "stack":
        item["origin_kind"] = "stack_local"
    elif str(varnode.get("space") or "").lower() in {"ram", "memory"}:
        item["origin_kind"] = "global_data"
    elif varnode.get("is_register") or str(varnode.get("kind") or "").lower() == "register":
        item["origin_kind"] = "register"
    elif varnode.get("def_pcode_op") and str(varnode.get("identity_quality") or "") in {"ssa_unique", "definition_site"}:
        item["origin_kind"] = "ssa_value"
    else:
        item["origin_kind"] = "unresolved"
    return item


def _is_stack_or_frame_pointer(origin: Dict[str, Any]) -> bool:
    """Reject architecture stack/frame registers as semantic value origins.

    Storage offsets are language-specific, so they must not be guessed here.
    The v4 exporter emits ``register_name``; the high-variable name is retained
    as a compatibility fallback for fixtures and older producers.
    """
    names = {
        str(origin.get("register_name") or "").lower().lstrip("$%"),
        str(origin.get("high_name") or "").lower().lstrip("$%"),
    }
    return bool(names & STACK_FRAME_REGISTER_NAMES) or bool(origin.get("is_stack_or_frame_pointer"))


def _is_nontrivial_origin(origin: Dict[str, Any]) -> bool:
    """Return whether an origin can safely support shared-value inference.

    Numeric constants and unversioned register storage are ubiquitous calling
    convention artifacts.  They remain visible as argument context, but cannot
    prove that the same semantic value reached two calls.
    """
    kind = str(origin.get("origin_kind") or "unresolved")
    quality = str(origin.get("identity_quality") or "")
    if origin.get("identity_collision") or _is_stack_or_frame_pointer(origin):
        return False
    if kind == "string":
        return bool(origin.get("string_address") or origin.get("string"))
    if kind == "call_result":
        return bool(origin.get("producer_pcode_op") and origin.get("producer_address"))
    if kind == "function_input":
        # An input register without a HighSymbol is commonly the architecture
        # stack/frame pointer.  SSA uniqueness distinguishes uses, not semantic
        # parameters, so only an identified input symbol is admissible.
        return (
            quality == "high_symbol"
            and origin.get("high_symbol_id") is not None
            and str(origin.get("high_name") or "").upper() not in {"", "UNNAMED"}
        )
    if kind == "global_data":
        return bool(origin.get("storage_id") or origin.get("address") or origin.get("offset"))
    if kind in {"stack_local", "ssa_value"}:
        return quality in {"ssa_unique", "definition_site"} and bool(origin.get("def_pcode_op"))
    if kind == "register":
        return quality in {"ssa_unique", "definition_site", "high_symbol"} and bool(origin.get("def_pcode_op"))
    return False


def _parameter_ordinal(function: Dict[str, Any], origin: Dict[str, Any]) -> Optional[int]:
    """Map a recovered function-input origin to an exported parameter ordinal."""
    if str(origin.get("origin_kind") or "") != "function_input" or not _is_nontrivial_origin(origin):
        return None
    parameters = function.get("parameters") or []
    high_name = str(origin.get("high_name") or "")
    for index, parameter in enumerate(parameters):
        if high_name and high_name == str(parameter.get("name") or ""):
            return int(parameter.get("ordinal", index))
    match = re.match(r"(?i)^param_(\d+)$", high_name)
    if match:
        ordinal = int(match.group(1)) - 1
        if 0 <= ordinal < len(parameters):
            return int(parameters[ordinal].get("ordinal", ordinal))
    register_name = str(origin.get("register_name") or "").upper()
    if register_name:
        for index, parameter in enumerate(parameters):
            storage = str(parameter.get("storage") or "").upper()
            if storage == register_name or storage.startswith(register_name + ":"):
                return int(parameter.get("ordinal", index))
    return None


def _storage_identity(origin: Dict[str, Any]) -> Optional[str]:
    """Return a conservative identity for a concrete stack/global carrier.

    This deliberately excludes generic registers and SSA temporaries.  A
    memory carrier is usable only when Ghidra exposes an exact stack offset or
    RAM address; anything alias-like remains visible in the raw trace but does
    not support interprocedural evidence.
    """
    kind = str(origin.get("origin_kind") or "")
    if kind not in {"stack_local", "global_data"} or origin.get("identity_collision"):
        return None
    space = str(origin.get("space") or ("stack" if kind == "stack_local" else "ram")).lower()
    value = origin.get("offset") or origin.get("address")
    if value is None or value == "":
        return None
    normalized = _norm_addr(value)
    if not normalized or normalized == "0x0":
        return None
    return "%s:%s:%s" % (space, normalized, str(origin.get("size") or 0))


def _identity_signature(varnode: Dict[str, Any]) -> Tuple[str, str]:
    """Describe the recovered semantic identity independently from its public ID."""
    parts = [
        "def=%s" % str(varnode.get("def_pcode_op") or ""),
        "symbol=%s" % str(varnode.get("high_symbol_id") if varnode.get("high_symbol_id") is not None else ""),
        "ast=%s" % str(varnode.get("ssa_unique_id") if varnode.get("ssa_unique_id") is not None else ""),
        "name=%s" % str(varnode.get("high_name") or ""),
        "storage=%s" % str(varnode.get("storage_id") or ""),
    ]
    return "semantic_identity", "|".join(parts)


def _identity_collisions(operations: Iterable[Dict[str, Any]]) -> Dict[str, List[Dict[str, str]]]:
    signatures: Dict[str, Set[Tuple[str, str]]] = defaultdict(set)
    for operation in operations:
        varnodes = [operation.get("output"), *(operation.get("inputs") or [])]
        for varnode in varnodes:
            var_id = _varnode_id(varnode)
            if var_id and varnode:
                signatures[var_id].add(_identity_signature(varnode))
    return {
        var_id: [{"kind": kind, "value": value} for kind, value in sorted(values)]
        for var_id, values in signatures.items() if len(values) > 1
    }


def _trace_origins(
    varnode: Dict[str, Any],
    definitions: Dict[str, Dict[str, Any]],
    strings_by_address: Dict[str, Dict[str, Any]],
    call_index: Dict[str, Dict[str, Any]],
    depth: int = 0,
    seen: Optional[Set[str]] = None,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    var_id = _varnode_id(varnode)
    seen = set(seen or set())
    if not var_id or var_id in seen or depth >= 12:
        return [_classify_origin(varnode, strings_by_address)], []
    seen.add(var_id)
    producer = definitions.get(var_id)
    if producer and _op_name(producer) in CALL_OPS:
        origin = _classify_origin(varnode, strings_by_address)
        call = call_index.get(_norm_addr(producer.get("address"))) or {}
        origin.update({
            "origin_kind": "call_result",
            "producer_pcode_op": producer.get("id"),
            "producer_address": producer.get("address"),
            "producer_api": call.get("api"),
            "producer_function": call.get("callee"),
        })
        return [origin], [str(producer.get("id") or "")]
    if not producer or _op_name(producer) not in TRANSPARENT_OPS:
        return [_classify_origin(varnode, strings_by_address)], []

    origins: List[Dict[str, Any]] = []
    trace = [str(producer.get("id") or "")]
    inputs = producer.get("inputs") or []
    # LOAD input 0 is the address-space identifier, not the pointer value.
    if _op_name(producer) == "LOAD" and len(inputs) > 1:
        inputs = inputs[1:]
    for item in inputs:
        child_origins, child_trace = _trace_origins(
            item, definitions, strings_by_address, call_index, depth + 1, seen
        )
        origins.extend(child_origins)
        trace.extend(child_trace)
    deduped = []
    known = set()
    for origin in origins:
        key = origin.get("id") or repr(origin)
        if key not in known:
            known.add(key)
            deduped.append(origin)
    return deduped, [x for x in trace if x]


def _instruction_calls(
    instructions: Iterable[Dict[str, Any]],
    api_resolver: Optional[Callable[[Dict[str, Any]], Optional[str]]],
) -> Dict[str, Dict[str, Any]]:
    calls: Dict[str, Dict[str, Any]] = {}
    for instruction in instructions:
        mnemonic = str(instruction.get("mnemonic") or "").lower()
        if not (mnemonic.startswith("call") or mnemonic == "jmp"):
            continue
        api = instruction.get("resolved_api")
        if not api and api_resolver:
            api = api_resolver(instruction)
        if not api:
            continue
        calls[_norm_addr(instruction.get("address"))] = {
            "api": api,
            "address": instruction.get("address"),
            "function": instruction.get("function"),
        }
    return calls


def _internal_instruction_calls(
    instructions: Iterable[Dict[str, Any]], function_names: Set[str], function_entries: Dict[str, str],
) -> Dict[str, Dict[str, Any]]:
    calls: Dict[str, Dict[str, Any]] = {}
    for instruction in instructions:
        mnemonic = str(instruction.get("mnemonic") or "").lower()
        if not (mnemonic.startswith("call") or mnemonic == "jmp"):
            continue
        transition = instruction.get("call_transition") or {}
        callee = transition.get("callee") or instruction.get("resolved_function") or instruction.get("resolved_target")
        if callee not in function_names:
            callee = function_entries.get(_norm_addr(instruction.get("raw_target")))
        if callee not in function_names:
            continue
        calls[_norm_addr(instruction.get("address"))] = {
            "callee": callee,
            "caller": instruction.get("function"),
            "address": instruction.get("address"),
            "kind": transition.get("kind") or ("tail_jump" if mnemonic == "jmp" else "call"),
        }
    return calls


def analyze_pcode(
    raw: Dict[str, Any],
    instructions: List[Dict[str, Any]],
    api_resolver: Optional[Callable[[Dict[str, Any]], Optional[str]]] = None,
) -> Dict[str, Any]:
    strings_by_address = {
        _norm_addr(item.get("address")): item
        for item in raw.get("strings", []) or []
        if item.get("address")
    }
    call_index = _instruction_calls(instructions, api_resolver)
    function_names = {str(item.get("name")) for item in raw.get("functions", []) or [] if item.get("name")}
    function_entries = {
        _norm_addr(item.get("entry")): str(item.get("name"))
        for item in raw.get("functions", []) or [] if item.get("name") and item.get("entry")
    }
    internal_call_index = _internal_instruction_calls(instructions, function_names, function_entries)
    for internal_site in internal_call_index:
        call_index.pop(internal_site, None)
    producer_index = dict(call_index)
    producer_index.update(internal_call_index)
    all_api_calls: List[Dict[str, Any]] = []
    internal_calls: List[Dict[str, Any]] = []
    internal_return_argument_uses: List[Dict[str, Any]] = []
    function_parameter_uses: List[Dict[str, Any]] = []
    function_rows: List[Dict[str, Any]] = []
    origin_uses: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    raw_op_count = sum(len(item.get("raw_pcode") or []) for item in raw.get("instructions", []) or [])
    high_op_count = 0
    functions_with_high = 0
    traced_argument_count = 0
    origin_kind_counts: Dict[str, int] = defaultdict(int)
    identity_collisions: List[Dict[str, Any]] = []
    origin_catalog: Dict[str, Dict[str, Any]] = {}

    for function in raw.get("functions", []) or []:
        fname = function.get("name") or function.get("entry") or "unknown"
        operations = function.get("high_pcode") or []
        high_op_count += len(operations)
        if operations:
            functions_with_high += 1
        function_collisions = _identity_collisions(operations)
        identity_collisions.extend({"function": fname, "origin_varnode": var_id, "signatures": signatures} for var_id, signatures in sorted(function_collisions.items()))
        definitions = {
            _varnode_id(op.get("output")): op
            for op in operations
            if _varnode_id(op.get("output")) and _varnode_id(op.get("output")) not in function_collisions
        }
        operation_order = {str(op.get("id") or ""): index for index, op in enumerate(operations)}
        memory_writes: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for op_index, op in enumerate(operations):
            if _op_name(op) != "STORE":
                continue
            inputs = op.get("inputs") or []
            if len(inputs) < 3:
                continue
            pointer_origins, _ = _trace_origins(
                inputs[1], definitions, strings_by_address, producer_index
            )
            value_origins, value_trace = _trace_origins(
                inputs[2], definitions, strings_by_address, producer_index
            )
            storage_ids = {
                storage_id for storage_id in (_storage_identity(origin) for origin in pointer_origins)
                if storage_id
            }
            call_results = [
                origin for origin in value_origins
                if origin.get("origin_kind") == "call_result"
                and origin.get("producer_function") and _is_nontrivial_origin(origin)
            ]
            if len(storage_ids) != 1:
                continue
            storage_id = next(iter(storage_ids))
            memory_writes[storage_id].append({
                "storage_id": storage_id,
                "carrier_kind": "stack_local" if storage_id.startswith("stack:") else "global_data",
                "store_address": op.get("address"),
                "store_pcode_op": op.get("id"),
                "operation_index": op_index,
                "value_origin": call_results[0] if len(call_results) == 1 else None,
                "definition_trace": value_trace,
            })
        fn_calls = []
        for op in operations:
            if _op_name(op) not in CALL_OPS:
                continue
            address_key = _norm_addr(op.get("address"))
            call = call_index.get(address_key)
            internal_call = internal_call_index.get(address_key)
            if not call and not internal_call:
                continue
            arguments = []
            # High P-code CALL input 0 is the call target; remaining inputs are arguments.
            for index, varnode in enumerate((op.get("inputs") or [])[1:]):
                origins, trace = _trace_origins(varnode, definitions, strings_by_address, producer_index)
                for origin in origins:
                    if origin.get("id") in function_collisions:
                        origin["identity_collision"] = True
                        origin["identity_collision_signatures"] = function_collisions[str(origin.get("id"))]
                argument = {
                    "index": index,
                    "varnode": varnode,
                    "origins": origins,
                    "definition_trace": trace,
                }
                current_index = operation_order.get(str(op.get("id") or ""), len(operations))
                carrier_candidates = []
                for origin in origins:
                    storage_id = _storage_identity(origin)
                    if not storage_id:
                        continue
                    writes = memory_writes.get(storage_id, [])
                    # Exactly one write in the whole function is required, it
                    # must precede the read and carry one proven call result.
                    # Any other write implies unresolved control-flow/alias
                    # state and invalidates this carrier as evidence.
                    if (
                        len(writes) == 1
                        and int(writes[0].get("operation_index", -1)) < current_index
                        and writes[0].get("value_origin")
                    ):
                        carrier_candidates.append(writes[0])
                if len(carrier_candidates) == 1:
                    argument["carried_call_result"] = carrier_candidates[0]
                arguments.append(argument)
                traced_argument_count += 1
                for origin in origins:
                    origin_kind_counts[str(origin.get("origin_kind") or "unresolved")] += 1
                    origin_id = origin.get("id")
                    if origin_id and call and _is_nontrivial_origin(origin):
                        qualified_origin = "%s:%s" % (fname, origin_id)
                        origin_catalog[qualified_origin] = dict(origin)
                        origin_uses[qualified_origin].append({
                            "function": fname,
                            "api": call["api"],
                            "address": call["address"],
                            "argument_index": index,
                        })
            if call:
                row = {
                    "id": "api_call:%s:%s:%s" % (fname, address_key, call["api"]),
                    "function": fname, "address": call["address"], "api": call["api"],
                    "pcode_op": op.get("id"), "arguments": arguments,
                    "evidence_strength": "direct_high_pcode",
                }
                fn_calls.append(row); all_api_calls.append(row)
                for argument in arguments:
                    for origin in argument.get("origins", []) or []:
                        ordinal = _parameter_ordinal(function, origin)
                        if ordinal is None:
                            continue
                        parameter = next(
                            (
                                item for index, item in enumerate(function.get("parameters") or [])
                                if int(item.get("ordinal", index)) == ordinal
                            ),
                            {"ordinal": ordinal, "name": "param_%d" % ordinal},
                        )
                        function_parameter_uses.append({
                            "function": fname,
                            "parameter_ordinal": ordinal,
                            "parameter": parameter,
                            "consumer_api": call.get("api"),
                            "consumer_address": call.get("address"),
                            "argument_index": argument.get("index"),
                            "origin": origin,
                            "evidence_strength": "direct_parameter_to_api_argument",
                        })
            else:
                internal_calls.append({
                    "id": "internal_call:%s:%s:%s" % (fname, address_key, internal_call["callee"]),
                    "caller": fname, "callee": internal_call["callee"], "address": internal_call["address"],
                    "kind": internal_call["kind"], "pcode_op": op.get("id"), "arguments": arguments,
                    "return_varnode": op.get("output"), "evidence_strength": "direct_high_pcode_call_site",
                })
        function_rows.append({
            "function": fname,
            "entry": function.get("entry"),
            "high_pcode_op_count": len(operations),
            "high_pcode_complete": function.get("high_pcode_complete", bool(operations)),
            "api_calls": fn_calls,
            "memory_op_count": sum(1 for op in operations if _op_name(op) in {"LOAD", "STORE"}),
        })

    function_map = {str(item.get("name")): item for item in raw.get("functions", []) or [] if item.get("name")}
    parameter_bindings = []
    for call in internal_calls:
        parameters = (function_map.get(call.get("callee")) or {}).get("parameters") or []
        for argument in call.get("arguments", []) or []:
            index = int(argument.get("index") or 0)
            parameter = parameters[index] if index < len(parameters) else {"ordinal": index, "name": "param_%d" % index}
            caller_parameters = []
            for origin in argument.get("origins") or []:
                ordinal = _parameter_ordinal(function_map.get(call.get("caller")) or {}, origin)
                if ordinal is not None and ordinal not in caller_parameters:
                    caller_parameters.append(ordinal)
            parameter_bindings.append({
                "caller": call.get("caller"), "callee": call.get("callee"), "call_site": call.get("address"),
                "argument_index": index, "callee_parameter": parameter,
                "caller_parameter_ordinals": sorted(caller_parameters),
                "origins": argument.get("origins") or [], "definition_trace": argument.get("definition_trace") or [],
                "nontrivial_origins": [
                    origin for origin in (argument.get("origins") or []) if _is_nontrivial_origin(origin)
                ],
                "has_nontrivial_origin": any(
                    _is_nontrivial_origin(origin) for origin in (argument.get("origins") or [])
                ),
                "evidence_strength": "bounded_caller_argument_binding",
                "limitations": "Maps a caller argument to a callee parameter ordinal; it does not prove how the callee uses or mutates the value.",
            })
            binding = parameter_bindings[-1]
            carried = argument.get("carried_call_result") or {}
            direct_results = [
                origin for origin in binding.get("nontrivial_origins", [])
                if origin.get("origin_kind") == "call_result" and origin.get("producer_function")
            ]
            carried_result = carried.get("value_origin") if carried else None
            candidates = [
                (origin, "direct_ssa", None) for origin in direct_results
            ]
            if carried_result:
                candidates.append((carried_result, carried.get("carrier_kind"), carried))
            unique_candidates = {
                (
                    str(origin.get("producer_function")), _norm_addr(origin.get("producer_address")),
                    str(carrier_kind), str((carrier or {}).get("storage_id") or ""),
                ): (origin, carrier_kind, carrier)
                for origin, carrier_kind, carrier in candidates
            }
            if len(unique_candidates) == 1:
                origin, carrier_kind, carrier = next(iter(unique_candidates.values()))
                internal_return_argument_uses.append({
                    "producer_function": origin.get("producer_function"),
                    "producer_address": origin.get("producer_address"),
                    "carrier_function": call.get("caller"),
                    "carrier_kind": carrier_kind,
                    "carrier_id": (carrier or {}).get("storage_id") or origin.get("id"),
                    "store_address": (carrier or {}).get("store_address"),
                    "consumer_function": call.get("callee"),
                    "consumer_call_site": call.get("address"),
                    "consumer_parameter_ordinal": parameter.get("ordinal", index),
                    "argument_index": index,
                    "origin": origin,
                    "evidence_strength": "bounded_internal_return_to_argument",
                    "chain_depth": 2,
                    "limitations": "One exact helper return reaches one later helper argument through SSA or a single exact stack/global carrier; runtime reachability and mutation are not proven.",
                })

    internal_return_uses = []
    for call in all_api_calls:
        for argument in call.get("arguments", []) or []:
            for origin in argument.get("origins", []) or []:
                if origin.get("origin_kind") == "call_result" and origin.get("producer_function"):
                    internal_return_uses.append({
                        "producer_function": origin.get("producer_function"),
                        "producer_address": origin.get("producer_address"),
                        "consumer_function": call.get("function"), "consumer_api": call.get("api"),
                        "consumer_address": call.get("address"), "argument_index": argument.get("index"),
                        "evidence_strength": "bounded_internal_return_use",
                    })

    shared = []
    for qualified_origin, uses in sorted(origin_uses.items()):
        unique_calls = {(x["api"], _norm_addr(x["address"])) for x in uses}
        if len(unique_calls) < 2:
            continue
        function, origin_id = qualified_origin.split(":", 1)
        shared.append({
            "function": function,
            "origin_varnode": origin_id,
            "origin": origin_catalog.get(qualified_origin) or {},
            "uses": uses,
            "eligible_for_value_link": True,
            "evidence_status": "experimental_bounded_static",
            "assessment": "The same locally traced origin reaches multiple API arguments. This is shared-value evidence, not yet a proven mutation or interprocedural flow.",
        })

    total_origins = sum(origin_kind_counts.values())
    constant_count = int(origin_kind_counts.get("constant") or 0)
    constant_percent = round(100.0 * constant_count / total_origins, 2) if total_origins else 0.0
    if not total_origins:
        constant_interpretation = "unavailable"
    elif constant_percent > 50.0:
        constant_interpretation = "majority; inspect the full origin distribution before describing dominance"
    else:
        constant_interpretation = "not a majority"
    limitations = []
    if high_op_count == 0:
        limitations.append("No High P-code was available. Re-run analysis with the v4 Ghidra exporter.")
    limitations.extend([
        "Origin tracing inside a function follows only transparent SSA operations.",
        "Interprocedural evidence is bounded to caller argument -> callee parameter ordinal, internal return -> caller API use, and one exact helper return -> stack/global/SSA carrier -> later helper argument; it is not whole-program symbolic execution.",
        "External API side effects and mutated buffers are not inferred until explicit API effect models are added.",
        "Shared origin evidence does not by itself prove execution order, reachability, or buffer mutation.",
        "Pure numeric constants, stack/frame pointers, anonymous input registers, and unversioned register storage are excluded from shared-value and parameter-link evidence.",
        "Identity collisions within one function are reported and excluded from shared-value and parameter-link evidence.",
    ])
    return {
        "functions": function_rows,
        "api_calls": all_api_calls,
        "internal_calls": internal_calls,
        "interprocedural_parameter_bindings": parameter_bindings,
        "function_parameter_uses": function_parameter_uses,
        "internal_return_uses": internal_return_uses,
        "internal_return_argument_uses": internal_return_argument_uses,
        "shared_value_evidence": shared,
        "identity_collisions": identity_collisions,
        "stats": {
            "function_count": len(function_rows),
            "function_with_high_pcode_count": functions_with_high,
            "raw_op_count": raw_op_count,
            "high_op_count": high_op_count,
            "api_call_count": len(all_api_calls),
            "internal_call_count": len(internal_calls),
            "parameter_binding_count": len(parameter_bindings),
            "function_parameter_use_count": len(function_parameter_uses),
            "internal_return_use_count": len(internal_return_uses),
            "internal_return_argument_use_count": len(internal_return_argument_uses),
            "traced_argument_count": traced_argument_count,
            "origin_count": total_origins,
            "origin_kind_counts": dict(sorted(origin_kind_counts.items())),
            "constant_origin_percent": constant_percent,
            "constant_origin_interpretation": constant_interpretation,
            "identity_collision_count": len(identity_collisions),
        },
        "limitations": limitations,
    }


def build_evidence_graph(
    pcode_analysis: Dict[str, Any], findings: List[Dict[str, Any]]
) -> Dict[str, Any]:
    nodes: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []
    edge_keys = set()

    def add_node(node: Dict[str, Any]) -> None:
        nodes.setdefault(node["id"], node)

    def add_edge(source: str, target: str, kind: str, **extra: Any) -> None:
        key = (source, target, kind, extra.get("argument_index"))
        if key in edge_keys:
            return
        edge_keys.add(key)
        edges.append({"from": source, "to": target, "kind": kind, **extra})

    calls_by_function: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for call in pcode_analysis.get("api_calls", []) or []:
        fname = call.get("function") or "unknown"
        function_id = "function:%s" % fname
        add_node({"id": function_id, "kind": "function", "label": fname})
        add_node({
            "id": call["id"], "kind": "api_call", "label": call.get("api"),
            "function": fname, "address": call.get("address"),
            "provenance": {"source": "ghidra_high_pcode", "confidence": "direct"},
        })
        add_edge(function_id, call["id"], "contains")
        calls_by_function[fname].append(call)
        for argument in call.get("arguments", []) or []:
            for origin in argument.get("origins", []) or []:
                origin_id = "varnode:%s:%s" % (fname, origin.get("id"))
                add_node({
                    "id": origin_id, "kind": "value_origin",
                    "label": (
                        ("return of %s" % origin.get("producer_api"))
                        if origin.get("origin_kind") == "call_result" and origin.get("producer_api")
                        else origin.get("string") or origin.get("high_name") or origin.get("id")
                    ),
                    "function": fname, "origin_kind": origin.get("origin_kind"),
                    "string": origin.get("string"),
                    "producer_api": origin.get("producer_api"),
                    "producer_address": origin.get("producer_address"),
                    "provenance": {"source": "ghidra_high_pcode", "confidence": "direct"},
                })
                add_edge(
                    origin_id, call["id"], "passed_as_argument",
                    argument_index=argument.get("index"),
                    provenance={"source": "ghidra_high_pcode", "confidence": "direct"},
                )

    internal_by_site: Dict[Tuple[str, str], str] = {}
    for call in pcode_analysis.get("internal_calls", []) or []:
        caller = call.get("caller") or "unknown"
        callee = call.get("callee") or "unknown"
        caller_id = "function:%s" % caller
        callee_id = "function:%s" % callee
        add_node({"id": caller_id, "kind": "function", "label": caller})
        add_node({"id": callee_id, "kind": "function", "label": callee})
        add_node({
            "id": call["id"], "kind": "internal_call", "label": "%s -> %s" % (caller, callee),
            "function": caller, "callee": callee, "address": call.get("address"),
            "provenance": {"source": "ghidra_high_pcode", "confidence": "direct"},
        })
        add_edge(caller_id, call["id"], "contains")
        add_edge(call["id"], callee_id, "invokes", provenance={"source": "resolved_static_call", "confidence": "direct"})
        internal_by_site[(caller, _norm_addr(call.get("address")))] = call["id"]

    for binding in pcode_analysis.get("interprocedural_parameter_bindings", []) or []:
        caller = binding.get("caller") or "unknown"
        callee = binding.get("callee") or "unknown"
        call_id = internal_by_site.get((caller, _norm_addr(binding.get("call_site"))))
        if not call_id:
            continue
        parameter = binding.get("callee_parameter") or {}
        ordinal = parameter.get("ordinal", binding.get("argument_index"))
        parameter_id = "parameter:%s:%s" % (callee, ordinal)
        add_node({
            "id": parameter_id, "kind": "function_parameter",
            "label": parameter.get("name") or "param_%s" % ordinal,
            "function": callee, "ordinal": ordinal, "data_type": parameter.get("data_type"),
            "provenance": {"source": "ghidra_function_signature", "confidence": "direct"},
        })
        add_edge(
            call_id, parameter_id, "binds_parameter", argument_index=binding.get("argument_index"),
            provenance={"source": "ghidra_high_pcode", "confidence": "bounded"},
        )
        for caller_ordinal in binding.get("caller_parameter_ordinals") or []:
            caller_parameter_id = "parameter:%s:%s" % (caller, caller_ordinal)
            add_node({
                "id": caller_parameter_id, "kind": "function_parameter",
                "label": "param_%s" % caller_ordinal, "function": caller,
                "ordinal": caller_ordinal,
                "provenance": {"source": "ghidra_function_signature", "confidence": "direct"},
            })
            add_edge(
                caller_parameter_id, parameter_id, "parameter_flows_to_parameter",
                argument_index=binding.get("argument_index"),
                provenance={"source": "bounded_parameter_binding", "confidence": "bounded"},
            )
        for origin in binding.get("nontrivial_origins", []) or []:
            origin_id = "varnode:%s:%s" % (caller, origin.get("id"))
            add_node({
                "id": origin_id, "kind": "value_origin", "label": origin.get("string") or origin.get("high_name") or origin.get("id"),
                "function": caller, "origin_kind": origin.get("origin_kind"), "string": origin.get("string"),
                "provenance": {"source": "ghidra_high_pcode", "confidence": "direct"},
            })
            add_edge(
                origin_id, parameter_id, "flows_to_parameter", argument_index=binding.get("argument_index"),
                provenance={"source": "bounded_parameter_binding", "confidence": "bounded"},
            )

    api_call_index = {
        (str(call.get("function")), _norm_addr(call.get("address")), str(call.get("api"))): call.get("id")
        for call in pcode_analysis.get("api_calls", []) or []
    }
    for use in pcode_analysis.get("function_parameter_uses", []) or []:
        function = str(use.get("function") or "unknown")
        ordinal = use.get("parameter_ordinal")
        parameter = use.get("parameter") or {}
        parameter_id = "parameter:%s:%s" % (function, ordinal)
        add_node({
            "id": parameter_id, "kind": "function_parameter",
            "label": parameter.get("name") or "param_%s" % ordinal,
            "function": function, "ordinal": ordinal, "data_type": parameter.get("data_type"),
            "provenance": {"source": "ghidra_function_signature", "confidence": "direct"},
        })
        call_id = api_call_index.get((
            function, _norm_addr(use.get("consumer_address")), str(use.get("consumer_api")),
        ))
        if call_id:
            add_edge(
                parameter_id, call_id, "parameter_consumed_by_api",
                argument_index=use.get("argument_index"),
                provenance={"source": "ghidra_high_pcode", "confidence": "direct"},
            )

    for use in pcode_analysis.get("internal_return_argument_uses", []) or []:
        producer_call_id = internal_by_site.get((
            str(use.get("carrier_function") or "unknown"), _norm_addr(use.get("producer_address")),
        ))
        consumer_call_id = internal_by_site.get((
            str(use.get("carrier_function") or "unknown"), _norm_addr(use.get("consumer_call_site")),
        ))
        carrier_id = "carrier:%s:%s" % (
            str(use.get("carrier_function") or "unknown"), str(use.get("carrier_id") or "unknown"),
        )
        add_node({
            "id": carrier_id, "kind": "value_carrier",
            "label": str(use.get("carrier_id") or use.get("carrier_kind") or "value carrier"),
            "function": use.get("carrier_function"), "carrier_kind": use.get("carrier_kind"),
            "store_address": use.get("store_address"),
            "provenance": {"source": "ghidra_high_pcode", "confidence": "bounded"},
        })
        if producer_call_id:
            add_edge(
                producer_call_id, carrier_id, "return_stored_in_carrier",
                provenance={"source": "bounded_return_to_argument", "confidence": "bounded"},
            )
        if consumer_call_id:
            add_edge(
                carrier_id, consumer_call_id, "carrier_passed_to_internal_call",
                argument_index=use.get("argument_index"),
                provenance={"source": "bounded_return_to_argument", "confidence": "bounded"},
            )
        ordinal = use.get("consumer_parameter_ordinal", use.get("argument_index"))
        parameter_id = "parameter:%s:%s" % (str(use.get("consumer_function") or "unknown"), ordinal)
        add_node({
            "id": parameter_id, "kind": "function_parameter",
            "label": "param_%s" % ordinal, "function": use.get("consumer_function"),
            "ordinal": ordinal,
            "provenance": {"source": "ghidra_function_signature", "confidence": "direct"},
        })
        add_edge(
            carrier_id, parameter_id, "carrier_flows_to_parameter",
            argument_index=use.get("argument_index"),
            provenance={"source": "bounded_return_to_argument", "confidence": "bounded"},
        )

    for finding in findings:
        finding_id = "finding:%s" % finding.get("id")
        add_node({
            "id": finding_id, "kind": "finding", "label": finding.get("behavior"),
            "function": finding.get("function"), "severity": finding.get("severity"),
            "confidence": finding.get("confidence"),
            "provenance": {"source": "semantic_rule", "confidence": finding.get("confidence")},
        })
        addresses = {_norm_addr(x) for x in finding.get("addresses", []) or []}
        for call in calls_by_function.get(finding.get("function"), []):
            if not addresses or _norm_addr(call.get("address")) in addresses:
                add_edge(call["id"], finding_id, "supports")

    node_list = sorted(nodes.values(), key=lambda item: item["id"])
    edges.sort(key=lambda item: (item["from"], item["to"], item["kind"]))
    return {
        "nodes": node_list,
        "edges": edges,
        "stats": {
            "node_count": len(node_list),
            "edge_count": len(edges),
            "api_call_node_count": sum(1 for node in node_list if node["kind"] == "api_call"),
            "value_origin_node_count": sum(1 for node in node_list if node["kind"] == "value_origin"),
            "internal_call_node_count": sum(1 for node in node_list if node["kind"] == "internal_call"),
            "function_parameter_node_count": sum(1 for node in node_list if node["kind"] == "function_parameter"),
            "value_carrier_node_count": sum(1 for node in node_list if node["kind"] == "value_carrier"),
        },
    }
