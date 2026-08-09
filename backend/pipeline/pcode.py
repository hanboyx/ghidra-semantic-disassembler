"""Normalize exported Ghidra P-code and build compact evidence primitives.

This module intentionally does not attempt whole-program symbolic execution. It
extracts direct call arguments, follows local SSA definitions backwards through
transparent P-code operations, and records the evidence needed for later
interprocedural analysis without turning inference into a confirmed claim.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple


TRANSPARENT_OPS = {
    "COPY", "CAST", "INT_ZEXT", "INT_SEXT", "SUBPIECE", "PIECE",
    "PTRADD", "PTRSUB", "MULTIEQUAL", "INDIRECT", "LOAD",
}
CALL_OPS = {"CALL", "CALLIND"}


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
    elif varnode.get("is_register") or str(varnode.get("kind") or "").lower() == "register":
        item["origin_kind"] = "register"
    elif str(varnode.get("space") or "").lower() in {"ram", "memory"}:
        item["origin_kind"] = "memory"
    else:
        item["origin_kind"] = "unresolved"
    return item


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
    all_api_calls: List[Dict[str, Any]] = []
    function_rows: List[Dict[str, Any]] = []
    origin_uses: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    raw_op_count = sum(len(item.get("raw_pcode") or []) for item in raw.get("instructions", []) or [])
    high_op_count = 0
    functions_with_high = 0
    traced_argument_count = 0

    for function in raw.get("functions", []) or []:
        fname = function.get("name") or function.get("entry") or "unknown"
        operations = function.get("high_pcode") or []
        high_op_count += len(operations)
        if operations:
            functions_with_high += 1
        definitions = {
            _varnode_id(op.get("output")): op
            for op in operations
            if _varnode_id(op.get("output"))
        }
        fn_calls = []
        for op in operations:
            if _op_name(op) not in CALL_OPS:
                continue
            address_key = _norm_addr(op.get("address"))
            call = call_index.get(address_key)
            if not call:
                continue
            arguments = []
            # High P-code CALL input 0 is the call target; remaining inputs are arguments.
            for index, varnode in enumerate((op.get("inputs") or [])[1:]):
                origins, trace = _trace_origins(varnode, definitions, strings_by_address, call_index)
                argument = {
                    "index": index,
                    "varnode": varnode,
                    "origins": origins,
                    "definition_trace": trace,
                }
                arguments.append(argument)
                traced_argument_count += 1
                for origin in origins:
                    origin_id = origin.get("id")
                    if origin_id:
                        origin_uses["%s:%s" % (fname, origin_id)].append({
                            "function": fname,
                            "api": call["api"],
                            "address": call["address"],
                            "argument_index": index,
                        })
            row = {
                "id": "api_call:%s:%s:%s" % (fname, address_key, call["api"]),
                "function": fname,
                "address": call["address"],
                "api": call["api"],
                "pcode_op": op.get("id"),
                "arguments": arguments,
                "evidence_strength": "direct_high_pcode",
            }
            fn_calls.append(row)
            all_api_calls.append(row)
        function_rows.append({
            "function": fname,
            "entry": function.get("entry"),
            "high_pcode_op_count": len(operations),
            "high_pcode_complete": function.get("high_pcode_complete", bool(operations)),
            "api_calls": fn_calls,
            "memory_op_count": sum(1 for op in operations if _op_name(op) in {"LOAD", "STORE"}),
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
            "uses": uses,
            "assessment": "The same locally traced origin reaches multiple API arguments. This is shared-value evidence, not yet a proven mutation or interprocedural flow.",
        })

    limitations = []
    if high_op_count == 0:
        limitations.append("No High P-code was available. Re-run analysis with the v3 Ghidra exporter.")
    limitations.extend([
        "Origin tracing is currently intraprocedural and follows only transparent SSA operations.",
        "External API side effects and mutated buffers are not inferred until explicit API effect models are added.",
        "Shared origin evidence does not by itself prove execution order, reachability, or buffer mutation.",
    ])
    return {
        "functions": function_rows,
        "api_calls": all_api_calls,
        "shared_value_evidence": shared,
        "stats": {
            "function_count": len(function_rows),
            "function_with_high_pcode_count": functions_with_high,
            "raw_op_count": raw_op_count,
            "high_op_count": high_op_count,
            "api_call_count": len(all_api_calls),
            "traced_argument_count": traced_argument_count,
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
        },
    }
