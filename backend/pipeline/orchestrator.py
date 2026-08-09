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
) -> Dict[str, Any]:
    input_schema = raw.get("schema_version")
    input_status = "completed" if input_schema == RAW_GHIDRA_SCHEMA_VERSION else "degraded"
    stages = [{
        "id": "input_contract",
        "status": input_status,
        "input_schema_version": input_schema,
        "expected_schema_version": RAW_GHIDRA_SCHEMA_VERSION,
    }]
    try:
        pcode = analyze_pcode(raw, instructions, api_resolver)
        pcode_status = "completed" if pcode["stats"]["high_op_count"] else "degraded"
        stages.append({
            "id": "pcode_normalization",
            "status": pcode_status,
            "metrics": pcode["stats"],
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
                "interprocedural_data_flow": False,
                "dynamic_evidence": False,
            },
        },
        "pcode_analysis": pcode,
        "evidence_graph": evidence_graph,
    }
