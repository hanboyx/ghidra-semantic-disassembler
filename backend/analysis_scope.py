"""Channel-aware static-analysis scope and assessability contracts.

This module deliberately separates parsing integrity from behavioral coverage.
An import table can be parsed perfectly while still being an incomplete view of
behavior because a sample resolves APIs dynamically.  The same distinction is
used by rule assessability and by the benchmark contract.
"""
from __future__ import annotations

import re
from collections import Counter
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Set


CHANNEL_IDS = (
    "code_visibility",
    "direct_api_calls",
    "go_named_library_calls",
    "dynamic_api_resolution",
    "dynamic_api_invocations",
    "plaintext_strings",
    "decoded_strings",
    "direct_cfg",
    "indirect_cfg",
    "instruction_semantics",
    "decompilation",
    "high_pcode",
)

BEHAVIORAL_COVERAGE_ORDER = {
    "unavailable": 0,
    "low": 1,
    "partial": 2,
    "high": 3,
}

PACKER_SECTION_RE = re.compile(
    r"(?i)^(?:upx\d*|npx\d*|\.aspack|aspack|\.themida|themida|\.vmp\d*|vmp\d*|petite|mpress\d*)$"
)
FORMAT_API_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,}$")
RUNTIME_SCOPE_NAME_RE = re.compile(
    r"(?i)^(?:__acrt.*|__vcrt.*|__dcrt.*|__crt.*|__scrt.*|_write_nolock|write_(?:double|text)_.*_nolock|"
    r"expand_argument_wildcards.*|capture_(?:current|previous)_context|try_get_function|"
    r"_?InitMultipleMonitorStubs|_+is_LFH_enabled|_+encode_pointer|_+decode_pointer|"
    r"_+initptd|_+mtinit|_+ms_p5_mp_test_fdiv|_+crtMessageBoxA|_?lock_fhandle|_?seh_filter_exe|_?EH4_.*)$"
)
GENERIC_BEHAVIOR_APIS = {
    "createfilea", "createfilew", "writefile", "readfile", "findfirstfilea", "findfirstfilew",
    "findnextfilea", "findnextfilew", "createprocessa", "createprocessw",
}


def _api_leaf(value: Any) -> str:
    text = str(value or "").replace("::", "!").split("!")[-1]
    for prefix in ("__imp_", "_imp__"):
        text = text.replace(prefix, "")
    return text.lstrip("_").split("@")[0]


def normalize_resolver_name(value: Any) -> bool:
    return _api_leaf(value) in {"GetProcAddress", "LdrGetProcedureAddress"}


def _section_flags(section: Mapping[str, Any]) -> Set[str]:
    values = section.get("characteristic_flags") or section.get("flags") or []
    if isinstance(values, str):
        values = re.split(r"[|,\s]+", values)
    return {str(item).lower() for item in values}


def _is_executable_writable(section: Mapping[str, Any]) -> bool:
    flags = _section_flags(section)
    text = " ".join(sorted(flags))
    return (
        ("execute" in text or bool(section.get("executable")))
        and ("write" in text or bool(section.get("writable")))
    )


def _function_imports(function: Mapping[str, Any]) -> Set[str]:
    output = set()
    for item in function.get("imports") or []:
        if isinstance(item, Mapping):
            output.add(_api_leaf(item.get("api") or item.get("name") or item.get("full_name")))
        else:
            output.add(_api_leaf(item))
    return {item for item in output if item}


def _channel(
    channel_id: str,
    behavioral_coverage: str,
    *,
    parse_integrity: str = "reliable",
    reason_codes: Sequence[str] = (),
    metrics: Mapping[str, Any] | None = None,
) -> Dict[str, Any]:
    if behavioral_coverage not in BEHAVIORAL_COVERAGE_ORDER:
        raise ValueError("invalid behavioral coverage %s" % behavioral_coverage)
    return {
        "id": channel_id,
        "parse_integrity": parse_integrity,
        "behavioral_coverage": behavioral_coverage,
        "reason_codes": sorted(set(str(item) for item in reason_codes if item)),
        "metrics": dict(metrics or {}),
    }


def _packing_assessment(raw: Mapping[str, Any]) -> Dict[str, Any]:
    sections = list(raw.get("sections") or (raw.get("pe_metadata") or {}).get("sections") or [])
    imports = list(raw.get("imports") or [])
    functions = [item for item in raw.get("functions") or [] if not item.get("is_external")]
    evidence: List[Dict[str, Any]] = []
    score = 0
    upx_like = False
    for section in sections:
        name = str(section.get("name") or "").strip()
        entropy = float(section.get("entropy") or 0.0)
        flags = _section_flags(section)
        raw_size = section.get("raw_size")
        if raw_size is None:
            raw_size = section.get("size_of_raw_data")
        if PACKER_SECTION_RE.match(name):
            upx_like = upx_like or name.lower().startswith(("upx", "npx"))
            score += 35
            evidence.append({"kind": "packer_section_name", "section": name, "weight": 35})
        # Read-only discardable sections commonly hold compressed debug/DWARF
        # data (not executable packed payloads). Go's PE linker emits several
        # high-entropy /NN COFF sections of exactly this form.
        read_only_discardable = (
            "discardable" in flags and "read" in flags
            and "execute" not in flags and "write" not in flags
        )
        if entropy >= 7.2 and not read_only_discardable:
            score += 25
            evidence.append({"kind": "high_section_entropy", "section": name, "entropy": entropy, "weight": 25})
        try:
            zero_raw = int(raw_size or 0) == 0
        except (TypeError, ValueError):
            zero_raw = False
        if zero_raw and _is_executable_writable(section):
            score += 25
            evidence.append({"kind": "zero_raw_executable_writable_section", "section": name, "weight": 25})
    if imports and len(imports) < 25:
        score += 10
        evidence.append({"kind": "sparse_import_table", "count": len(imports), "weight": 10})
    if functions and len(functions) <= 5:
        score += 10
        evidence.append({"kind": "sparse_function_recovery", "count": len(functions), "weight": 10})
    # Static signatures are strong but section names/flags can be forged.
    confidence = min(95, score)
    status = "likely_packed" if score >= 60 else "possible_packing" if score >= 35 else "not_detected"
    return {
        "status": status,
        "confidence": confidence if status != "not_detected" else max(0, min(30, score)),
        "packer_hint": "upx_like" if upx_like else None,
        "evidence": evidence,
    }


def _instruction_metrics(raw: Mapping[str, Any]) -> Dict[str, int]:
    direct = 0
    unresolved_indirect = 0
    for instruction in raw.get("instructions") or []:
        mnemonic = str(instruction.get("mnemonic") or "").lower()
        flow_type = str(instruction.get("flow_type") or "").lower()
        if not (mnemonic.startswith("call") or "call" in flow_type):
            continue
        target = instruction.get("resolved_api") or instruction.get("resolved_target")
        if target:
            direct += 1
        else:
            operands = str(instruction.get("operands") or "").lower()
            if "ptr [" in operands or re.search(r"\b(?:e?[abcd]x|e?[sd]i|r\d+|r(?:ax|bx|cx|dx|si|di|8|9))\b", operands):
                unresolved_indirect += 1
    return {"resolved_call_count": direct, "unresolved_indirect_call_count": unresolved_indirect}


def build_scope_assessment(
    raw: Mapping[str, Any],
    functions: Sequence[Mapping[str, Any]],
    pcode_analysis: Mapping[str, Any],
    rules: Sequence[Mapping[str, Any]],
    dynamic_resolutions: Sequence[Mapping[str, Any]] = (),
    toolchain: Mapping[str, Any] | None = None,
) -> Dict[str, Any]:
    toolchain = dict(toolchain or {})
    is_go = toolchain.get("name") == "go" and toolchain.get("status") in {"likely", "detected"}
    analyzer_outcomes = raw.get("analyzer_outcomes") or {}
    golang_outcome = analyzer_outcomes.get("golang") or {}
    failed_other_analyzers = [
        item for item in analyzer_outcomes.get("other_analyzers") or []
        if item.get("status") == "failed"
    ]
    golang_status = str(golang_outcome.get("status") or "not_observed")
    symbol_recovery = raw.get("symbol_recovery") or {}
    packing = _packing_assessment({**raw, "functions": list(functions)})
    rule_api_names = {
        _api_leaf(api).lower()
        for rule in rules
        if rule.get("id") != "dynamic_api_resolution"
        for group in rule.get("groups") or []
        for api in group
    }
    strong_rule_api_names = {
        _api_leaf(api).lower()
        for rule in rules
        if rule.get("kind") != "composite" and str(rule.get("severity")) in {"high", "critical"}
        for group in rule.get("groups") or []
        for api in group
    } - GENERIC_BEHAVIOR_APIS
    imported_names = {
        _api_leaf(item.get("full_name") or item.get("name") or item.get("api")).lower()
        for item in raw.get("imports") or []
        if isinstance(item, Mapping)
    }
    behavior_imports = sorted(imported_names & rule_api_names)
    user_functions = [
        item for item in functions
        if item.get("code_class") == "user_code" and not RUNTIME_SCOPE_NAME_RE.match(str(item.get("name") or ""))
    ]
    runtime_functions = [item for item in functions if item.get("code_class") == "compiler_runtime"]
    instruction_metrics = _instruction_metrics(raw)
    user_function_names = {str(item.get("name")) for item in user_functions if item.get("name")}
    user_behavior_calls = [
        instruction for instruction in raw.get("instructions") or []
        if str(instruction.get("function") or "") in user_function_names
        and _api_leaf(instruction.get("resolved_api") or instruction.get("resolved_target")).lower() in rule_api_names
    ]
    user_behavior_api_names = sorted({
        _api_leaf(item.get("resolved_api") or item.get("resolved_target")) for item in user_behavior_calls
    })
    user_strong_behavior_calls = [
        item for item in user_behavior_calls
        if _api_leaf(item.get("resolved_api") or item.get("resolved_target")).lower() in strong_rule_api_names
    ]
    resolver_function_names = {
        str(instruction.get("function"))
        for instruction in raw.get("instructions") or []
        if normalize_resolver_name(instruction.get("resolved_api") or instruction.get("resolved_target"))
        and str(instruction.get("function") or "") in user_function_names
    }
    resolver_function_names.update(
        str(item.get("name")) for item in user_functions
        if _function_imports(item) & {"GetProcAddress", "LdrGetProcedureAddress"}
    )
    resolver_functions = [item for item in user_functions if str(item.get("name")) in resolver_function_names]
    unresolved_indirect = instruction_metrics["unresolved_indirect_call_count"]
    string_values = [str(item.get("value") or "") for item in raw.get("strings") or []]
    plaintext_api_names = {
        name for value in string_values for name in rule_api_names
        if name and len(name) >= 5 and re.search(r"(?i)(?:^|[^A-Za-z0-9_])%s(?:$|[^A-Za-z0-9_])" % re.escape(name), value)
    }
    plaintext_strong_api_names = plaintext_api_names & strong_rule_api_names
    deep = raw.get("deep_analysis") or {}
    high_pcode_percent = float(
        deep.get("coverage_of_all_functions_percent")
        if deep.get("coverage_of_all_functions_percent") is not None
        else deep.get("coverage_percent") or 0.0
    )
    total_functions = len([item for item in functions if not item.get("is_external")])
    decompiled = sum(1 for item in functions if item.get("decompiled") or item.get("pseudocode"))
    decompile_percent = round(100.0 * decompiled / total_functions, 2) if total_functions else 0.0

    packed = packing["status"] == "likely_packed"
    api_obfuscated = (
        len(user_strong_behavior_calls) <= 1
        and len(resolver_functions) >= 2
        and unresolved_indirect >= 3
        and len(plaintext_strong_api_names) <= 1
    )
    direct_api_coverage = "low" if packed or api_obfuscated or is_go else "high" if user_behavior_calls else "partial"
    code_coverage = "low" if packed else "partial" if total_functions and high_pcode_percent < 25.0 else "high"
    plaintext_coverage = "low" if packed or api_obfuscated or is_go else "partial" if not string_values else "high"
    direct_cfg_coverage = "low" if packed else "high"
    indirect_cfg_coverage = "partial" if unresolved_indirect else "high"
    decomp_coverage = "low" if packed else "high" if decompile_percent >= 95.0 else "partial" if decompile_percent else "unavailable"
    pcode_coverage = "high" if high_pcode_percent >= 80.0 else "partial" if high_pcode_percent > 0.0 else "unavailable"
    resolver_coverage = "high" if dynamic_resolutions else "partial" if resolver_functions else "unavailable"
    go_language_calls = [
        instruction.get("language_api") or {}
        for instruction in raw.get("instructions") or []
        if instruction.get("language_api")
    ]
    go_effect_calls = [item for item in go_language_calls if item.get("behavior_trigger")]
    recovered_go_names = int((toolchain.get("function_naming") or {}).get("recovered_function_count") or 0)
    if not is_go:
        go_language_coverage = "unavailable"
    elif golang_status in {"unsupported_version", "failed"} or recovered_go_names <= 0:
        go_language_coverage = "low"
    else:
        # Named stdlib boundaries materially improve visibility, but inlining,
        # stripped names and unresolved interfaces keep static recall partial.
        go_language_coverage = "partial"

    channels = {
        "code_visibility": _channel(
            "code_visibility", code_coverage,
            reason_codes=[packing["status"], "low_high_pcode_coverage" if high_pcode_percent < 25.0 else ""],
            metrics={"function_count": total_functions, "packing_confidence": packing["confidence"]},
        ),
        "function_identity_visibility": _channel(
            "function_identity_visibility",
            str(symbol_recovery.get("function_identity_visibility") or "unavailable"),
            parse_integrity="reliable" if symbol_recovery.get("function_identity_visibility") in {"high", "partial"} else "limited",
            reason_codes=[
                "default_function_names_present" if int(symbol_recovery.get("default_function_name_count") or 0) else "",
                "go_analyzer_unsupported_version" if is_go and golang_status == "unsupported_version" else "",
                "go_analyzer_failed" if is_go and golang_status == "failed" else "",
            ],
            metrics={
                "named_function_count": int(symbol_recovery.get("named_function_count") or 0),
                "default_function_name_count": int(symbol_recovery.get("default_function_name_count") or 0),
            },
        ),
        "language_metadata_visibility": _channel(
            "language_metadata_visibility",
            "partial" if symbol_recovery.get("go_language_metadata") == "recovered" else "low" if is_go else "unavailable",
            parse_integrity="reliable" if symbol_recovery.get("go_language_metadata") == "recovered" else "limited" if is_go else "not_applicable",
            reason_codes=[
                "go_language_metadata_recovered" if symbol_recovery.get("go_language_metadata") == "recovered" else "",
                "go_version_not_supported" if is_go and golang_status == "unsupported_version" else "",
                "go_analyzer_failed" if is_go and golang_status == "failed" else "",
            ],
            metrics={
                "golang_analyzer_status": golang_status,
                "detected_go_version": golang_outcome.get("detected_go_version"),
            },
        ),
        "resource_reference_xrefs": _channel(
            "resource_reference_xrefs",
            "partial" if failed_other_analyzers else "high",
            parse_integrity="limited" if failed_other_analyzers else "reliable",
            reason_codes=[item.get("id") for item in failed_other_analyzers],
            metrics={"failed_analyzer_count": len(failed_other_analyzers)},
        ),
        "direct_api_calls": _channel(
            "direct_api_calls", direct_api_coverage,
            reason_codes=[
                "likely_packed" if packed else "",
                "dynamic_resolution_dense" if len(resolver_functions) >= 2 else "",
                "go_static_linking_limits_import_visibility" if is_go else "",
                "no_user_code_behavioral_api_calls" if not user_behavior_calls else "",
            ],
            metrics={
                "behavioral_import_count": len(behavior_imports), "behavioral_import_names": behavior_imports,
                "user_code_behavioral_call_count": len(user_behavior_calls),
                "user_code_behavioral_api_names": user_behavior_api_names,
                "user_code_strong_behavioral_call_count": len(user_strong_behavior_calls),
                **instruction_metrics,
            },
        ),
        "go_named_library_calls": _channel(
            "go_named_library_calls", go_language_coverage,
            parse_integrity="reliable" if is_go and recovered_go_names else "not_applicable" if not is_go else "limited",
            reason_codes=[
                "not_go_toolchain" if not is_go else "",
                "go_function_names_unavailable" if is_go and not recovered_go_names else "",
                "go_named_stdlib_boundaries_recovered" if go_language_calls else "",
                "go_inlining_or_interface_dispatch_can_hide_calls" if is_go else "",
            ],
            metrics={
                "recovered_go_function_name_count": recovered_go_names,
                "language_api_call_count": len(go_language_calls),
                "behavior_effect_call_count": len(go_effect_calls),
                "construction_only_call_count": len(go_language_calls) - len(go_effect_calls),
            },
        ),
        "dynamic_api_resolution": _channel(
            "dynamic_api_resolution", resolver_coverage,
            reason_codes=["resolver_calls_observed" if resolver_functions else "no_resolver_calls_observed"],
            metrics={"resolver_function_count": len(resolver_functions), "resolution_record_count": len(dynamic_resolutions)},
        ),
        "dynamic_api_invocations": _channel(
            "dynamic_api_invocations", "unavailable",
            parse_integrity="not_implemented",
            reason_codes=["resolved_pointer_invocation_tracking_not_available"],
            metrics={"unresolved_indirect_call_count": unresolved_indirect},
        ),
        "plaintext_strings": _channel(
            "plaintext_strings", plaintext_coverage,
            reason_codes=[
                "no_plaintext_behavioral_api_names" if not plaintext_api_names else "",
                "go_length_prefixed_strings_not_fully_recovered" if is_go else "",
            ],
            metrics={"string_count": len(string_values), "plaintext_behavioral_api_name_count": len(plaintext_api_names)},
        ),
        "decoded_strings": _channel(
            "decoded_strings", "unavailable", parse_integrity="not_implemented",
            reason_codes=["static_string_deobfuscation_not_available"],
        ),
        "direct_cfg": _channel(
            "direct_cfg", direct_cfg_coverage,
            metrics={"resolved_call_count": instruction_metrics["resolved_call_count"]},
            reason_codes=["likely_packed" if packed else ""],
        ),
        "indirect_cfg": _channel(
            "indirect_cfg", indirect_cfg_coverage,
            metrics={"unresolved_indirect_call_count": unresolved_indirect},
            reason_codes=["unresolved_indirect_calls" if unresolved_indirect else ""],
        ),
        "instruction_semantics": _channel(
            "instruction_semantics", "low" if packed else "high" if raw.get("instructions") else "unavailable",
            metrics={"instruction_count": len(raw.get("instructions") or [])},
            reason_codes=["likely_packed" if packed else "no_instruction_stream" if not raw.get("instructions") else ""],
        ),
        "decompilation": _channel(
            "decompilation", decomp_coverage,
            metrics={"coverage_percent": decompile_percent},
            reason_codes=["decompilation_does_not_resolve_dynamic_targets" if api_obfuscated else ""],
        ),
        "high_pcode": _channel(
            "high_pcode", pcode_coverage,
            metrics={"coverage_of_all_functions_percent": high_pcode_percent},
            reason_codes=["budget_limited" if 0.0 < high_pcode_percent < 80.0 else ""],
        ),
    }

    limitations: List[Dict[str, Any]] = []
    if packed:
        limitations.append({
            "id": "packed_code_visibility_low", "severity": "high",
            "channels": ["code_visibility", "direct_api_calls", "plaintext_strings", "direct_cfg"],
            "reason_codes": [item["kind"] for item in packing["evidence"]],
            "effect": "Static behavior recall is not assessable until the payload is unpacked.",
            "recommendation": "Unpack or supply an analyst-produced memory dump, then re-run analysis.",
        })
    if api_obfuscated:
        limitations.append({
            "id": "behavioral_api_visibility_low", "severity": "high",
            "channels": ["direct_api_calls", "plaintext_strings", "indirect_cfg"],
            "reason_codes": ["user_code_high_signal_api_calls_sparse", "dynamic_resolution_dense", "unresolved_indirect_calls"],
            "effect": "Rules that require identified API invocations can remain silent despite recoverable code and CFG.",
            "recommendation": "Trace GetProcAddress/LdrGetProcedureAddress and resolved-pointer invocations.",
        })
    if is_go:
        if golang_status in {"unsupported_version", "failed"}:
            limitations.append({
                "id": "go_analyzer_unavailable", "severity": "high",
                "channels": ["function_identity_visibility", "language_metadata_visibility", "go_named_library_calls", "high_pcode"],
                "reason_codes": list(golang_outcome.get("diagnostic_codes") or ["go_analyzer_failed"]),
                "effect": "Go language metadata was not recovered reliably; runtime/user classification and named-library behavior recall are limited.",
                "recommendation": "Use a Ghidra-supported Go version for controlled fixtures; retain this sample as a forward-compatibility coverage sentinel.",
            })
        limitations.append({
            "id": "go_static_analysis_channels_limited", "severity": "high",
            "channels": ["direct_api_calls", "go_named_library_calls", "plaintext_strings", "high_pcode"],
            "reason_codes": [
                "go_static_linking_limits_import_visibility",
                "go_length_prefixed_strings_not_fully_recovered",
                "go_register_abi_parameter_recovery_limited",
            ],
            "effect": "Import- and C-string-dependent rules can remain silent; named stdlib boundaries are only partially visible and parameter links may be incomplete.",
            "recommendation": "Enable Ghidra Golang analyzers, prioritize named main/module functions, and validate syscall/lazy-DLL behavior dynamically.",
        })
    if failed_other_analyzers:
        limitations.append({
            "id": "ghidra_analyzer_failures", "severity": "medium",
            "channels": ["resource_reference_xrefs"],
            "reason_codes": sorted({
                code for item in failed_other_analyzers
                for code in (item.get("diagnostic_codes") or [item.get("id")]) if code
            }),
            "effect": "One or more optional Ghidra analyzers failed; the affected derived xrefs may be incomplete.",
            "recommendation": "Review analyzer_outcomes and rely on the independent bounded PE parser for resource inventory.",
        })
    if 0.0 < high_pcode_percent < 80.0:
        limitations.append({
            "id": "high_pcode_budget_limited", "severity": "medium",
            "channels": ["high_pcode"], "reason_codes": ["budget_limited"],
            "effect": "Interprocedural value-flow evidence is available only for a subset of functions.",
            "recommendation": "Review skipped priority functions or increase the bounded deep-analysis budget.",
        })
    overall = "low" if packed else "partial" if is_go or api_obfuscated or high_pcode_percent < 80.0 else "high"
    return {
        "sample_class": {
            "packing": packing,
            "toolchain": toolchain or {"name": "unknown", "status": "unknown", "confidence": 0, "evidence": []},
            "code_visibility_class": "low" if packed else "partial" if code_coverage == "partial" else "high",
            "function_identity_visibility_class": symbol_recovery.get("function_identity_visibility") or "unavailable",
            "api_visibility_class": "low" if api_obfuscated or is_go else direct_api_coverage,
            "api_obfuscation": {
                "status": "likely" if api_obfuscated else "not_detected",
                "mechanism": "unknown_dynamic_resolution" if api_obfuscated else None,
                "confidence": 90 if api_obfuscated else 0,
                "reason_codes": [
                    code for code, present in (
                        ("user_code_high_signal_api_calls_sparse", len(user_strong_behavior_calls) <= 1),
                        ("dynamic_resolution_dense", len(resolver_functions) >= 2),
                        ("plaintext_high_signal_api_names_sparse", len(plaintext_strong_api_names) <= 1),
                        ("unresolved_indirect_calls", unresolved_indirect >= 3),
                    ) if present
                ] if api_obfuscated else [],
            },
        },
        "channel_visibility": channels,
        "analysis_limitations": limitations,
        "coverage_verdict": {
            "overall": overall,
            "behavioral_claims": "coverage_limited" if overall != "high" else "statically_assessable",
            "not_assessable_is_not_ground_truth": True,
        },
        "metrics": {
            "user_code_function_count": len(user_functions),
            "runtime_function_count": len(runtime_functions),
            "resolver_function_count": len(resolver_functions),
            "behavioral_import_count": len(behavior_imports),
            "user_code_behavioral_call_count": len(user_behavior_calls),
            "user_code_strong_behavioral_call_count": len(user_strong_behavior_calls),
            "unresolved_indirect_call_count": unresolved_indirect,
            "go_language_api_call_count": len(go_language_calls),
            "go_language_effect_call_count": len(go_effect_calls),
        },
    }


def default_evidence_profiles(rule: Mapping[str, Any]) -> List[Dict[str, Any]]:
    if rule.get("id") == "dynamic_api_resolution":
        return [{"id": "resolver_calls", "requires_all": ["dynamic_api_resolution"]}]
    if rule.get("kind") == "composite":
        return [{"id": "contributor_findings", "requires_all": ["direct_api_calls"]}]
    direct = ["direct_api_calls"]
    if len(rule.get("groups") or []) > 1:
        direct.append("direct_cfg")
    if rule.get("string_regex"):
        direct.append("plaintext_strings")
    return [
        {"id": "direct_static", "requires_all": direct},
        {"id": "resolved_indirect", "requires_all": ["dynamic_api_invocations", "indirect_cfg"]},
    ]


def assess_rules(
    rules: Sequence[Mapping[str, Any]], channel_visibility: Mapping[str, Mapping[str, Any]],
) -> List[Dict[str, Any]]:
    rows = []
    status_rank = {"not_assessable": 0, "partially_assessable": 1, "assessable": 2}
    for rule in rules:
        profiles = list(rule.get("evidence_profiles") or default_evidence_profiles(rule))
        evaluated = []
        for profile in profiles:
            requirements = list(profile.get("requires_all") or [])
            coverages = [
                str((channel_visibility.get(channel) or {}).get("behavioral_coverage") or "unavailable")
                for channel in requirements
            ]
            if requirements and all(value == "high" for value in coverages):
                status = "assessable"
            elif requirements and all(BEHAVIORAL_COVERAGE_ORDER.get(value, 0) >= 2 for value in coverages):
                status = "partially_assessable"
            else:
                status = "not_assessable"
            evaluated.append({
                "profile_id": profile.get("id"), "status": status,
                "requires_all": requirements,
                "channel_coverage": dict(zip(requirements, coverages)),
            })
        best = max((item["status"] for item in evaluated), key=lambda value: status_rank[value], default="not_assessable")
        rows.append({
            "rule_id": rule.get("id"), "status": best, "profiles": evaluated,
            "reason_codes": sorted({
                reason
                for profile in evaluated if profile["status"] != "assessable"
                for channel in profile["requires_all"]
                for reason in (channel_visibility.get(channel) or {}).get("reason_codes") or []
            }),
        })
    return rows
