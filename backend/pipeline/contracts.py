"""Versioned contracts for the static semantic analysis pipeline."""
from __future__ import annotations

SEMANTIC_SCHEMA_VERSION = "fridascope.semantic_disasm.v9"
RAW_GHIDRA_SCHEMA_VERSION = "ghidra.raw_semantic_export.v3"
STATIC_PIPELINE_VERSION = "static-pcode-v1"


def empty_evidence_graph() -> dict:
    return {
        "nodes": [],
        "edges": [],
        "stats": {"node_count": 0, "edge_count": 0},
    }


def empty_pcode_analysis() -> dict:
    return {
        "functions": [],
        "api_calls": [],
        "shared_value_evidence": [],
        "stats": {
            "function_count": 0,
            "function_with_high_pcode_count": 0,
            "raw_op_count": 0,
            "high_op_count": 0,
            "api_call_count": 0,
            "traced_argument_count": 0,
        },
        "limitations": [
            "No High P-code was available. Re-run analysis with the v3 Ghidra exporter.",
        ],
    }
