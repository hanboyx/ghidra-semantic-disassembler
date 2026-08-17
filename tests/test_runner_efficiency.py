#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
import tempfile
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from runner.execution_support import (
    analysis_progress,
    analysis_watchdog_budget,
    assess_go_environment,
    analyzer_outcomes,
    cache_key_material,
    dependency_tree_hash,
    inspect_ghidra_environment,
    load_raw_cache,
    raw_cache_key,
    resolve_launcher,
    store_raw_cache,
    symbol_recovery,
)
from runner.run_ghidra_export import PhaseJournal, validate_ghidra_project_workdir


def complete_raw(sample_sha: str) -> dict:
    return {
        "schema_version": "ghidra.raw_semantic_export.v4",
        "sample": {"sha256": sample_sha},
        "deep_analysis": {"status": "completed"},
        "export_budget": {},
        "functions": [
            {"name": "runtime.main", "is_external": False},
            {"name": "main.main", "is_external": False},
        ],
        "analyzer_observations": {
            "golang_symbols": {"status": "observed", "runtime_symbol_count": 1, "user_symbol_count": 1},
        },
    }


with tempfile.TemporaryDirectory() as temporary:
    temp = Path(temporary)
    ghidra_root = temp / "ghidra_12.1.2_PUBLIC"
    support = ghidra_root / "support"
    installed = ghidra_root / "Ghidra" / "Extensions" / "Jython"
    bundled = ghidra_root / "Extensions" / "Ghidra"
    support.mkdir(parents=True)
    installed.mkdir(parents=True)
    bundled.mkdir(parents=True)
    launcher = support / "analyzeHeadless.bat"
    launcher.write_text("@echo off\n", encoding="utf-8")
    properties = ghidra_root / "Ghidra" / "application.properties"
    properties.parent.mkdir(parents=True, exist_ok=True)
    properties.write_text("application.version=12.1.2\n", encoding="utf-8")
    (installed / "extension.properties").write_text("name=Jython\nversion=12.1.2\n", encoding="utf-8")
    (bundled / "ghidra_12.1.2_Jython.zip").write_bytes(b"fixture")
    exporter = temp / "Export.py"
    exporter.write_text("# @runtime Jython\nprint('ok')\n", encoding="utf-8")

    java_ready = {
        "status": "ready", "home": "fixture-jdk", "version": 'version "21.0.1"',
        "major": 21, "required_major": 21, "release_sha256": "f" * 64,
        "executable_sha256": "e" * 64,
    }
    with patch("runner.execution_support.inspect_java_environment", return_value=java_ready):
        preflight = inspect_ghidra_environment(str(launcher), exporter, "fixture-jdk")
    assert preflight["status"] == "ready"
    assert preflight["ghidra_version"] == "12.1.2"
    assert preflight["capability_baselines"]["go_analysis"]["status"] == "at_or_above_validated_version"
    assert preflight["jython"]["installed"] is True
    assert preflight["jython"]["version"] == "12.1.2"
    assert preflight["java"]["executable_sha256"] == "e" * 64
    assert preflight["jython"]["installed_tree_sha256"]
    assert preflight["distribution"]["identity_kind"] == "installation_manifest_fallback"
    assert "ghidra_distribution_digest_unpinned" in preflight["warnings"]

    with patch("runner.execution_support.inspect_java_environment", return_value=java_ready):
        pinned = inspect_ghidra_environment(
            str(launcher), exporter, "fixture-jdk", "c" * 64,
        )
    assert pinned["distribution"] == {
        "archive_sha256": "c" * 64,
        "identity_kind": "verified_archive_sha256",
        "installation_manifest_sha256": None,
    }

    (installed / "extension.properties").write_text("name=Jython\nversion=12.0\n", encoding="utf-8")
    with patch("runner.execution_support.inspect_java_environment", return_value=java_ready):
        mismatch = inspect_ghidra_environment(str(launcher), exporter, "fixture-jdk")
    assert mismatch["status"] == "failed"
    assert "jython_extension_version_mismatch" in mismatch["failures"]

    (installed / "extension.properties").unlink()
    with patch("runner.execution_support.inspect_java_environment", return_value=java_ready):
        failed = inspect_ghidra_environment(str(launcher), exporter, "fixture-jdk")
    assert failed["status"] == "failed"
    assert "jython_extension_not_installed" in failed["failures"]

    properties.write_text("application.version=10.0\napplication.java.min=11\n", encoding="utf-8")
    java_11 = {**java_ready, "version": "11.0.11", "major": 11, "required_major": 11}
    with patch("runner.execution_support.inspect_java_environment", return_value=java_11):
        legacy_go = inspect_ghidra_environment(str(launcher), exporter, "fixture-jdk")
    assert legacy_go["status"] == "ready"
    assert "ghidra_version_below_validated_go_baseline" in legacy_go["warnings"]
    assert legacy_go["capability_baselines"]["go_analysis"]["status"] == "below_validated_baseline"

    go_metadata = {"toolchain_signals": {"go": {
        "build_id_present": True, "build_info_present": True,
        "validated_pclntab_headers": [{"magic": "0xfffffff1"}],
    }}}
    assert assess_go_environment(go_metadata, preflight)["status"] == "allowed"
    blocked_go = assess_go_environment(go_metadata, legacy_go)
    assert blocked_go["status"] == "blocked"
    assert blocked_go["reason"] == "ghidra_below_validated_go_baseline"
    assert assess_go_environment({"toolchain_signals": {}}, legacy_go)["status"] == "allowed"

    phase_path = temp / "runner.phases.jsonl"
    phase_journal = PhaseJournal(phase_path, 0.0)
    phase_journal.record("preflight_started")
    phase_journal.record("preflight_completed", status="ready")
    phase_rows = [json.loads(line) for line in phase_path.read_text(encoding="utf-8").splitlines()]
    assert [row["phase"] for row in phase_rows] == ["preflight_started", "preflight_completed"]
    assert all(row["schema_version"] == "fridascope.runner_phase.v1" for row in phase_rows)

    sample_sha = "a" * 64
    material = cache_key_material(
        sample_sha256=sample_sha,
        environment=preflight,
        dependency_hash=dependency_tree_hash([exporter]),
        analyzer_profile="test-profile",
        export_mode="standard",
        telemetry_parser_sha256="d" * 64,
    )
    assert material["java_executable_sha256"] == "e" * 64
    assert material["jython_installed_tree_sha256"]
    assert material["ghidra_installation_manifest_sha256"]
    key = raw_cache_key(material)

    # Every load-bearing runtime identity must independently invalidate the
    # content-addressed raw cache. These are negative fixtures: a cache test
    # is not meaningful unless a known-bad environment can make it miss.
    for field in (
        "java_executable_sha256", "jython_installed_tree_sha256",
        "ghidra_installation_manifest_sha256",
    ):
        changed_identity = dict(material)
        changed_identity[field] = "0" * 64
        assert raw_cache_key(changed_identity) != key
    pinned_material = cache_key_material(
        sample_sha256=sample_sha,
        environment=pinned,
        dependency_hash=dependency_tree_hash([exporter]),
        analyzer_profile="test-profile",
        export_mode="standard",
        telemetry_parser_sha256="d" * 64,
    )
    assert pinned_material["ghidra_distribution_archive_sha256"] == "c" * 64
    assert raw_cache_key(pinned_material) != key
    cache_dir = temp / "cache"
    raw = complete_raw(sample_sha)
    assert store_raw_cache(cache_dir, key, material, raw)
    assert load_raw_cache(cache_dir, key, material) == raw

    # A partial core checkpoint is useful output but must never become a raw
    # cache hit for native closure or performance comparisons.
    partial = {**raw, "deep_analysis": {"status": "pending"}}
    assert not store_raw_cache(cache_dir, "partial", material, partial)

    # Both key material and compressed bytes are authenticated on read.
    changed = {**material, "analyzer_profile": "changed"}
    assert load_raw_cache(cache_dir, key, changed) is None
    payload_path = cache_dir / (key + ".json.gz")
    payload_path.write_bytes(payload_path.read_bytes() + b"corrupt")
    assert load_raw_cache(cache_dir, key, material) is None

diagnostics = """
Reading Go binary info...
ERROR Untested Go version [1.26.6]
Missing Go bootstrap type info
Go symbol analyzer error: unable to get GoRttiMapper
Go string analyzer error: unable to get GoRttiMapper
ghidra.app.script.GhidraScriptLoadException: The class could not be found
at WindowsResourceReferenceAnalyzer.runScript
"""
raw = complete_raw("b" * 64)
raw["analyzer_observations"]["golang_symbols"]["status"] = "not_observed"
outcomes = analyzer_outcomes(diagnostics, raw)
assert outcomes["golang"]["status"] == "unsupported_version"
assert outcomes["golang"]["detected_go_version"] == "1.26.6"
assert set(outcomes["golang"]["diagnostic_codes"]) == {
    "go_bootstrap_type_info_missing", "go_string_analyzer_failed",
    "go_symbol_analyzer_failed", "go_version_not_supported",
}
assert outcomes["other_analyzers"] == [{
    "id": "windows_resource_reference",
    "status": "failed",
    "diagnostic_codes": ["analyzer_script_load_failed"],
    "impact": "Ghidra's Windows resource-reference xrefs may be incomplete; bounded PE resource parsing remains independent.",
    "evidence_source": "ghidra_log",
}]

supported = analyzer_outcomes("Reading Go binary info for go1.25.0", complete_raw("c" * 64))
assert supported["golang"]["status"] == "succeeded_observed"
assert supported["golang"]["detected_go_version"] == "go1.25.0"
# Function names may still be recovered from DWARF or another source.  A
# failed/unsupported Golang analyzer must take precedence over that proxy.
raw["analyzer_observations"]["golang_symbols"]["status"] = "observed"
recovery = symbol_recovery(raw, outcomes)
assert recovery["go_language_metadata"] == "unavailable"
assert recovery["go_runtime_user_classification"] == "unreliable"

exporter_source = (ROOT / "ghidra_scripts" / "ExportSemanticDisasm.py").read_text(encoding="utf-8")
assert exporter_source.splitlines()[0] == "# @runtime Jython"

try:
    validate_ghidra_project_workdir(Path("C:/workspace/.cache/ghidra-work"))
    raise AssertionError("dot-prefixed Ghidra project path must fail before launch")
except ValueError as error:
    assert "dot-prefixed" in str(error)
validate_ghidra_project_workdir(Path("C:/workspace/ghidra-work"))

# The API watchdog independently covers the runner's Ghidra and enrichment
# budgets. Its negative boundary prevents another infinite 82%-progress job.
watchdog = analysis_watchdog_budget(1800, 900, 60)
assert watchdog == {
    "ghidra_seconds": 1800, "enrichment_seconds": 900,
    "grace_seconds": 60, "hard_limit_seconds": 2760,
}
assert analysis_progress(1799, watchdog)["phase"] == "ghidra_analysis_export"
assert analysis_progress(1800, watchdog)["phase"] == "checkpoint_or_semantic_enrichment"
assert analysis_progress(2700, watchdog)["phase"] == "watchdog_grace"
assert analysis_progress(2759, watchdog)["watchdog_expired"] is False
assert analysis_progress(2760, watchdog)["watchdog_expired"] is True

# Empty launcher text previously resolved to the current working directory,
# producing a misleading application-properties error instead of fail-fast.
for invalid_launcher in ("", str(ROOT)):
    try:
        resolve_launcher(invalid_launcher)
        raise AssertionError("invalid launcher must fail before preflight")
    except RuntimeError as error:
        assert "launcher" in str(error).lower()

print("ok")
