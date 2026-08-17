"""Versioned contracts for the static semantic analysis pipeline."""
from __future__ import annotations

SEMANTIC_SCHEMA_VERSION = "fridascope.semantic_disasm.v12"
RAW_GHIDRA_SCHEMA_VERSION = "ghidra.raw_semantic_export.v4"
STATIC_PIPELINE_VERSION = "static-pcode-v5"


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
        "internal_calls": [],
        "interprocedural_parameter_bindings": [],
        "function_parameter_uses": [],
        "internal_return_uses": [],
        "internal_return_argument_uses": [],
        "shared_value_evidence": [],
        "identity_collisions": [],
        "stats": {
            "function_count": 0,
            "function_with_high_pcode_count": 0,
            "raw_op_count": 0,
            "high_op_count": 0,
            "api_call_count": 0,
            "traced_argument_count": 0,
            "internal_call_count": 0,
            "parameter_binding_count": 0,
            "function_parameter_use_count": 0,
            "internal_return_use_count": 0,
            "internal_return_argument_use_count": 0,
            "origin_count": 0,
            "origin_kind_counts": {},
            "constant_origin_percent": 0.0,
            "constant_origin_interpretation": "unavailable",
            "identity_collision_count": 0,
        },
        "limitations": [
            "No High P-code was available. Re-run analysis with the v4 Ghidra exporter.",
        ],
    }
