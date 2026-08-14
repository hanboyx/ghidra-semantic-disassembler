"""Composable orchestration for the static-only semantic pipeline."""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from .contracts import (
    RAW_GHIDRA_SCHEMA_VERSION,
    STATIC_PIPELINE_VERSION,
    empty_evidence_graph,
    empty_pcode_analysis,
)
from .pcode import analyze_pcode, build_evidence_graph


def run_static_pipeline(
    raw: Dict[str, Any],
    instructions: List[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    api_resolver: Optional[Callable[[Dict[str, Any]], Optional[str]]] = None,
    precomputed_pcode: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    input_schema = raw.get("schema_version")
    input_status = "completed" if input_schema == RAW_GHIDRA_SCHEMA_VERSION else "degraded"
    identity_contract_current = input_schema == RAW_GHIDRA_SCHEMA_VERSION
    stages = [{
        "id": "input_contract",
        "status": input_status,
        "input_schema_version": input_schema,
        "expected_schema_version": RAW_GHIDRA_SCHEMA_VERSION,
    }]
    try:
        pcode = precomputed_pcode if precomputed_pcode is not None else analyze_pcode(raw, instructions, api_resolver)
        if not identity_contract_current:
            pcode["shared_value_evidence"] = []
            pcode["function_parameter_uses"] = []
            pcode.setdefault("stats", {})["function_parameter_use_count"] = 0
            for binding in pcode.get("interprocedural_parameter_bindings", []) or []:
                binding["nontrivial_origins"] = []
                binding["has_nontrivial_origin"] = False
            pcode.setdefault("limitations", []).append(
                "Legacy raw input lacks the v4 deterministic varnode identity contract; shared-value and parameter-origin proof is disabled."
            )
        pcode_status = "completed" if pcode["stats"]["high_op_count"] else "degraded"
        stages.append({
            "id": "pcode_normalization",
            "status": pcode_status,
            "metrics": pcode["stats"],
        })
        binding_status = "completed" if (
            pcode["stats"].get("parameter_binding_count") or not pcode["stats"].get("internal_call_count")
        ) else "degraded"
        stages.append({
            "id": "interprocedural_parameter_binding",
            "status": binding_status,
            "metrics": {
                "internal_call_count": pcode["stats"].get("internal_call_count", 0),
                "parameter_binding_count": pcode["stats"].get("parameter_binding_count", 0),
                "function_parameter_use_count": pcode["stats"].get("function_parameter_use_count", 0),
                "internal_return_use_count": pcode["stats"].get("internal_return_use_count", 0),
                "internal_return_argument_use_count": pcode["stats"].get("internal_return_argument_use_count", 0),
            },
        })
    except Exception as exc:
        pcode = empty_pcode_analysis()
        stages.append({
            "id": "pcode_normalization", "status": "failed",
            "error": {"type": type(exc).__name__, "message": str(exc)},
        })

    try:
        evidence_graph = build_evidence_graph(pcode, findings)
        stages.append({
            "id": "evidence_graph", "status": "completed",
            "metrics": evidence_graph["stats"],
        })
    except Exception as exc:
        evidence_graph = empty_evidence_graph()
        stages.append({
            "id": "evidence_graph", "status": "failed",
            "error": {"type": type(exc).__name__, "message": str(exc)},
        })

    return {
        "pipeline": {
            "version": STATIC_PIPELINE_VERSION,
            "mode": "static_only",
            "input_schema_version": input_schema,
            "expected_input_schema_version": RAW_GHIDRA_SCHEMA_VERSION,
            "stages": stages,
            "capabilities": {
                "raw_pcode": pcode["stats"]["raw_op_count"] > 0,
                "high_pcode": pcode["stats"]["high_op_count"] > 0,
                "intraprocedural_origin_tracing": pcode["stats"]["high_op_count"] > 0,
                "interprocedural_data_flow": identity_contract_current and pcode["stats"].get("parameter_binding_count", 0) > 0,
                "bounded_interprocedural_parameter_flow": identity_contract_current and pcode["stats"].get("parameter_binding_count", 0) > 0,
                "internal_return_flow": (
                    pcode["stats"].get("internal_return_use_count", 0) > 0
                    or pcode["stats"].get("internal_return_argument_use_count", 0) > 0
                ),
                "bounded_return_to_argument_flow": (
                    identity_contract_current
                    and pcode["stats"].get("internal_return_argument_use_count", 0) > 0
                ),
                "dynamic_evidence": False,
            },
        },
        "pcode_analysis": pcode,
        "evidence_graph": evidence_graph,
    }
