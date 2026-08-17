#!/usr/bin/env python3
"""Deterministic Ghidra preflight, diagnostics, and raw-export caching.

This module deliberately contains no Ghidra imports.  It runs before an
untrusted sample is imported and can therefore fail fast on an unusable
launcher/runtime combination.  The cache stores only complete raw Ghidra
exports; semantic enrichment is always re-run from the current source tree.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, Mapping, Optional, Sequence, Tuple


CACHE_SCHEMA_VERSION = "fridascope.ghidra_raw_cache.v1"
RAW_SCHEMA_VERSION = "ghidra.raw_semantic_export.v4"
JYTHON_RUNTIME_HEADER = "# @runtime Jython"


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_file(path: Path) -> Optional[str]:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def stable_json_hash(value: Any) -> str:
    return sha256_bytes(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def dependency_tree_hash(paths: Iterable[Path]) -> str:
    rows = []
    for path in sorted({item.resolve() for item in paths}, key=lambda item: str(item).lower()):
        rows.append({"name": path.name, "sha256": sha256_file(path)})
    return stable_json_hash(rows)


def directory_content_hash(root: Optional[Path]) -> Optional[str]:
    """Hash every installed file below a small, load-bearing component tree."""
    if root is None or not root.is_dir():
        return None
    rows = []
    try:
        for path in sorted((item for item in root.rglob("*") if item.is_file()), key=lambda item: str(item).lower()):
            rows.append({
                "path": path.relative_to(root).as_posix(),
                "sha256": sha256_file(path),
            })
    except OSError:
        return None
    return stable_json_hash(rows)


def directory_manifest_hash(root: Optional[Path]) -> Optional[str]:
    """Cheap installation fingerprint used when the archive digest is unpinned.

    This deliberately identifies, rather than attests, a local installation.
    Closure capture supplies the verified distribution archive SHA-256.  The
    manifest fallback still invalidates ordinary cache entries after files are
    added, removed, resized, or replaced by a normal installer/update.
    """
    if root is None or not root.is_dir():
        return None
    rows = []
    try:
        for path in sorted((item for item in root.rglob("*") if item.is_file()), key=lambda item: str(item).lower()):
            stat = path.stat()
            rows.append({
                "path": path.relative_to(root).as_posix(),
                "size": stat.st_size,
                "mtime_ns": stat.st_mtime_ns,
            })
    except OSError:
        return None
    return stable_json_hash(rows)


def resolve_launcher(value: str) -> Path:
    if not str(value or "").strip():
        raise RuntimeError("Ghidra launcher was not configured. Set GHIDRA_HEADLESS or pass --ghidra.")
    requested = Path(value)
    if requested.exists():
        resolved = requested.resolve()
        if not resolved.is_file():
            raise RuntimeError("Ghidra launcher is not a file: %s" % value)
        return resolved
    located = shutil.which(value)
    if located:
        return Path(located).resolve()
    raise RuntimeError("Ghidra launcher was not found: %s" % value)


def analysis_watchdog_budget(
    analysis_timeout: int, semantic_timeout: int, grace_seconds: int,
) -> Dict[str, int]:
    """Mirror the runner's two bounded stages for an independent API watchdog."""
    ghidra_seconds = max(60, int(analysis_timeout))
    enrichment_seconds = max(120, min(ghidra_seconds, int(semantic_timeout)))
    grace = max(5, int(grace_seconds))
    return {
        "ghidra_seconds": ghidra_seconds,
        "enrichment_seconds": enrichment_seconds,
        "grace_seconds": grace,
        "hard_limit_seconds": ghidra_seconds + enrichment_seconds + grace,
    }


def analysis_progress(elapsed_seconds: float, budget: Mapping[str, int]) -> Dict[str, Any]:
    """Return phase-aware estimated progress without claiming engine telemetry."""
    elapsed = max(0.0, float(elapsed_seconds))
    ghidra = max(1, int(budget["ghidra_seconds"]))
    enrichment = max(1, int(budget["enrichment_seconds"]))
    hard_limit = max(ghidra + enrichment, int(budget["hard_limit_seconds"]))
    if elapsed < ghidra:
        progress = min(81, 12 + int((elapsed / ghidra) * 69))
        phase = "ghidra_analysis_export"
        message = "Ghidra analysis/export is running."
    elif elapsed < ghidra + enrichment:
        progress = min(90, 82 + int(((elapsed - ghidra) / enrichment) * 8))
        phase = "checkpoint_or_semantic_enrichment"
        message = "Runner is finalizing a checkpoint or semantic enrichment."
    else:
        progress = 91
        phase = "watchdog_grace"
        message = "Runner exceeded stage budgets; watchdog cleanup is pending."
    return {
        "progress": progress,
        "phase": phase,
        "message": message,
        "elapsed_seconds": round(elapsed, 1),
        "hard_limit_seconds": hard_limit,
        "watchdog_expired": elapsed >= hard_limit,
    }


def assess_go_environment(
    pe_metadata: Mapping[str, Any], environment: Mapping[str, Any],
) -> Dict[str, Any]:
    """Apply the validated Ghidra baseline only when the sample is Go-like."""
    signals = ((pe_metadata.get("toolchain_signals") or {}).get("go") or {})
    sample_is_go = bool(
        signals.get("build_id_present") or signals.get("build_info_present")
        or signals.get("validated_pclntab_headers")
    )
    baseline = ((environment.get("capability_baselines") or {}).get("go_analysis") or {})
    baseline_status = str(baseline.get("status") or "unknown")
    blocked = sample_is_go and baseline_status == "below_validated_baseline"
    return {
        "sample_is_go": sample_is_go,
        "status": "blocked" if blocked else "allowed",
        "reason": "ghidra_below_validated_go_baseline" if blocked else None,
        "observed_ghidra_version": environment.get("ghidra_version"),
        "validated_ghidra_version": baseline.get("validated_ghidra_version"),
        "go_signal_summary": {
            "build_id_present": bool(signals.get("build_id_present")),
            "build_info_present": bool(signals.get("build_info_present")),
            "validated_pclntab_header_count": len(signals.get("validated_pclntab_headers") or []),
        },
    }


def parse_properties(path: Path) -> Dict[str, str]:
    properties: Dict[str, str] = {}
    if not path.exists():
        return properties
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "!")) or "=" not in line:
            continue
        key, value = line.split("=", 1)
        properties[key.strip()] = value.strip()
    return properties


def version_tuple(value: str) -> Tuple[int, ...]:
    parts = re.findall(r"\d+", str(value or ""))
    return tuple(int(item) for item in parts[:3])


def exporter_runtime(script_path: Path) -> Optional[str]:
    try:
        for line in script_path.read_text(encoding="utf-8").splitlines()[:20]:
            stripped = line.strip()
            if stripped.lower().startswith("# @runtime"):
                return stripped.split(None, 2)[-1]
    except OSError:
        pass
    return None


def inspect_java_environment(java_home: Optional[str], required_major: Optional[int]) -> Dict[str, Any]:
    requested = str(java_home or "").strip()
    if not requested:
        return {"status": "missing", "home": None, "version": None, "major": None, "release_sha256": None}
    home = Path(requested).resolve()
    executable = home / "bin" / ("java.exe" if os.name == "nt" else "java")
    if not executable.exists():
        return {"status": "invalid", "home": str(home), "version": None, "major": None, "release_sha256": None}
    version_text = ""
    try:
        result = subprocess.run(
            [str(executable), "-version"], text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=10, check=False,
        )
        version_text = (result.stderr or result.stdout or "").strip()
    except (OSError, subprocess.SubprocessError):
        pass
    match = re.search(r'version\s+"([^"]+)"', version_text, flags=re.IGNORECASE)
    version = match.group(1) if match else None
    major_match = re.match(r"(\d+)", version or "")
    major = int(major_match.group(1)) if major_match else None
    status = "ready" if major is not None and (required_major is None or major >= required_major) else "unsupported"
    return {
        "status": status,
        "home": str(home),
        "executable_sha256": sha256_file(executable),
        "version": version,
        "major": major,
        "required_major": required_major,
        "release_sha256": sha256_file(home / "release"),
    }


def inspect_ghidra_environment(
    launcher: str, export_script: Path, java_home: Optional[str] = None,
    distribution_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """Return a fail-fast, hash-bearing environment assessment."""
    resolved = resolve_launcher(launcher)
    support_dir = resolved.parent
    root = support_dir.parent if support_dir.name.lower() == "support" else None
    application_properties = root / "Ghidra" / "application.properties" if root else None
    properties = parse_properties(application_properties) if application_properties else {}
    version = properties.get("application.version")
    required_java_major = None
    try:
        required_java_major = int(properties.get("application.java.min") or 0) or None
    except ValueError:
        pass
    java = inspect_java_environment(java_home, required_java_major)
    runtime = exporter_runtime(export_script)
    failures = []
    warnings = []

    pinned_distribution_sha256 = str(distribution_sha256 or "").strip().lower() or None
    if pinned_distribution_sha256 and not re.fullmatch(r"[0-9a-f]{64}", pinned_distribution_sha256):
        failures.append("ghidra_distribution_sha256_invalid")
    if not pinned_distribution_sha256:
        warnings.append("ghidra_distribution_digest_unpinned")

    if not application_properties or not application_properties.exists():
        failures.append("ghidra_application_properties_missing")
    if runtime != "Jython":
        failures.append("exporter_runtime_not_explicit_jython")
    if java["status"] == "missing":
        failures.append("java_home_not_explicit")
    elif java["status"] == "invalid":
        failures.append("java_executable_missing")
    elif java["status"] != "ready":
        failures.append("java_version_unsupported")

    jython_properties = root / "Ghidra" / "Extensions" / "Jython" / "extension.properties" if root else None
    bundled_jython = None
    if root:
        candidates = sorted((root / "Extensions" / "Ghidra").glob("*_Jython.zip"))
        bundled_jython = candidates[-1] if candidates else None
    requires_extension = bool(version and version_tuple(version) >= (12, 0))
    jython_installed = bool(jython_properties and jython_properties.exists())
    jython_root = jython_properties.parent if jython_properties else None
    jython_metadata = parse_properties(jython_properties) if jython_installed else {}
    jython_version = jython_metadata.get("version")
    if requires_extension and not jython_installed:
        failures.append("jython_extension_not_installed")
    elif requires_extension and jython_version and version and version_tuple(jython_version) != version_tuple(version):
        failures.append("jython_extension_version_mismatch")
    elif requires_extension and not jython_version:
        warnings.append("jython_extension_version_unknown")
    if not version:
        warnings.append("ghidra_version_unknown")
    go_baseline = "12.1.2"
    if version and version_tuple(version) < version_tuple(go_baseline):
        warnings.append("ghidra_version_below_validated_go_baseline")

    return {
        "status": "ready" if not failures else "failed",
        "failures": failures,
        "warnings": warnings,
        "launcher": {
            "requested": launcher,
            "resolved": str(resolved),
            "sha256": sha256_file(resolved),
        },
        "ghidra_root": str(root) if root else None,
        "ghidra_version": version,
        "capability_baselines": {
            "go_analysis": {
                "validated_ghidra_version": go_baseline,
                "status": (
                    "below_validated_baseline" if version and version_tuple(version) < version_tuple(go_baseline)
                    else "at_or_above_validated_version" if version else "unknown"
                ),
            },
        },
        "distribution": {
            "archive_sha256": pinned_distribution_sha256,
            "identity_kind": "verified_archive_sha256" if pinned_distribution_sha256 else "installation_manifest_fallback",
            "installation_manifest_sha256": (
                None if pinned_distribution_sha256 else directory_manifest_hash(root)
            ),
        },
        "application_properties_sha256": sha256_file(application_properties) if application_properties else None,
        "java": java,
        "exporter_runtime": runtime,
        "jython": {
            "required_as_extension": requires_extension,
            "installed": jython_installed,
            "version": jython_version,
            "extension_properties_sha256": sha256_file(jython_properties) if jython_properties else None,
            "installed_tree_sha256": directory_content_hash(jython_root) if jython_installed else None,
            "bundled_archive": str(bundled_jython) if bundled_jython else None,
            "bundled_archive_sha256": sha256_file(bundled_jython) if bundled_jython else None,
        },
    }


def require_ready_environment(assessment: Mapping[str, Any]) -> None:
    if assessment.get("status") == "ready":
        return
    failures = ", ".join(str(item) for item in assessment.get("failures") or [])
    jython = assessment.get("jython") or {}
    bundled = jython.get("bundled_archive")
    detail = ""
    if "jython_extension_not_installed" in (assessment.get("failures") or []):
        detail = (
            " Install the version-matched archive%s into "
            "<GhidraRoot>\\Ghidra\\Extensions and retry."
            % (" %s" % bundled if bundled else "")
        )
    raise RuntimeError("Ghidra preflight failed: %s.%s" % (failures or "unknown_failure", detail))


def cache_key_material(
    *, sample_sha256: str, environment: Mapping[str, Any], dependency_hash: str,
    analyzer_profile: str, export_mode: str, telemetry_parser_sha256: str,
) -> Dict[str, Any]:
    launcher = environment.get("launcher") or {}
    jython = environment.get("jython") or {}
    distribution = environment.get("distribution") or {}
    java = environment.get("java") or {}
    return {
        "cache_schema_version": CACHE_SCHEMA_VERSION,
        "sample_sha256": sample_sha256,
        "ghidra_version": environment.get("ghidra_version"),
        "ghidra_application_properties_sha256": environment.get("application_properties_sha256"),
        "ghidra_launcher_sha256": launcher.get("sha256"),
        "ghidra_distribution_archive_sha256": distribution.get("archive_sha256"),
        "ghidra_installation_manifest_sha256": distribution.get("installation_manifest_sha256"),
        "java_executable_sha256": java.get("executable_sha256"),
        "java_release_sha256": java.get("release_sha256"),
        "jython_extension_properties_sha256": jython.get("extension_properties_sha256"),
        "jython_installed_tree_sha256": jython.get("installed_tree_sha256"),
        "jython_bundled_archive_sha256": jython.get("bundled_archive_sha256"),
        "exporter_dependency_tree_sha256": dependency_hash,
        "telemetry_parser_sha256": telemetry_parser_sha256,
        "analyzer_profile": analyzer_profile,
        "export_mode": export_mode,
    }


def raw_cache_key(material: Mapping[str, Any]) -> str:
    return stable_json_hash(material)


def _complete_raw_export(payload: Mapping[str, Any]) -> bool:
    if payload.get("schema_version") != RAW_SCHEMA_VERSION:
        return False
    deep = payload.get("deep_analysis") or {}
    budget = payload.get("export_budget") or {}
    return (
        deep.get("status") == "completed"
        and not deep.get("interrupted")
        and not budget.get("deep_interrupted_after_core_checkpoint")
    )


def load_raw_cache(cache_dir: Path, key: str, material: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    payload_path = cache_dir / (key + ".json.gz")
    metadata_path = cache_dir / (key + ".meta.json")
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        if metadata.get("schema_version") != CACHE_SCHEMA_VERSION:
            return None
        if metadata.get("key") != key or metadata.get("key_material") != dict(material):
            return None
        compressed = payload_path.read_bytes()
        if sha256_bytes(compressed) != metadata.get("compressed_sha256"):
            return None
        raw_bytes = gzip.decompress(compressed)
        if sha256_bytes(raw_bytes) != metadata.get("raw_json_sha256"):
            return None
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, ValueError, json.JSONDecodeError, gzip.BadGzipFile):
        return None
    if not _complete_raw_export(payload):
        return None
    sample = payload.get("sample") or {}
    if str(sample.get("sha256") or "").lower() != str(material.get("sample_sha256") or "").lower():
        return None
    return payload


def store_raw_cache(cache_dir: Path, key: str, material: Mapping[str, Any], payload: Mapping[str, Any]) -> bool:
    if not _complete_raw_export(payload):
        return False
    sample = payload.get("sample") or {}
    if str(sample.get("sha256") or "").lower() != str(material.get("sample_sha256") or "").lower():
        return False
    cache_dir.mkdir(parents=True, exist_ok=True)
    raw_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    compressed = gzip.compress(raw_bytes, compresslevel=6, mtime=0)
    metadata = {
        "schema_version": CACHE_SCHEMA_VERSION,
        "key": key,
        "key_material": dict(material),
        "raw_json_sha256": sha256_bytes(raw_bytes),
        "compressed_sha256": sha256_bytes(compressed),
        "raw_size": len(raw_bytes),
        "compressed_size": len(compressed),
    }
    payload_path = cache_dir / (key + ".json.gz")
    metadata_path = cache_dir / (key + ".meta.json")
    with tempfile.NamedTemporaryFile(dir=str(cache_dir), prefix=key + ".", suffix=".tmp", delete=False) as handle:
        payload_temp = Path(handle.name)
        handle.write(compressed)
    with tempfile.NamedTemporaryFile(
        dir=str(cache_dir), prefix=key + ".meta.", suffix=".tmp", delete=False,
    ) as handle:
        metadata_temp = Path(handle.name)
        handle.write(json.dumps(metadata, indent=2, sort_keys=True).encode("utf-8"))
    try:
        payload_temp.replace(payload_path)
        metadata_temp.replace(metadata_path)
    finally:
        if payload_temp.exists():
            payload_temp.unlink()
        if metadata_temp.exists():
            metadata_temp.unlink()
    return True


def bounded_log_text(paths: Sequence[Path], stdout: str = "", stderr: str = "", limit: int = 4 * 1024 * 1024) -> str:
    chunks = [stdout or "", stderr or ""]
    for path in paths:
        try:
            chunks.append(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    text = "\n".join(chunks)
    if len(text) <= limit:
        return text
    half = limit // 2
    return text[:half] + "\n...<bounded-log-gap>...\n" + text[-half:]


def analyzer_outcomes(log_text: str, raw: Mapping[str, Any]) -> Dict[str, Any]:
    lower = log_text.lower()
    observations = (raw.get("analyzer_observations") or {}).get("golang_symbols") or {}
    unsupported = re.search(r"untested go version\s*\[([^\]]+)\]", log_text, flags=re.IGNORECASE)
    detected_version = unsupported.group(1) if unsupported else None
    if not detected_version:
        version_match = re.search(r"\bgo1\.\d+(?:\.\d+)?\b", log_text, flags=re.IGNORECASE)
        if version_match:
            detected_version = version_match.group(0).lower()
    if not detected_version:
        for item in raw.get("strings") or []:
            version_match = re.search(r"\bgo1\.\d+(?:\.\d+)?\b", str(item.get("value") or ""), flags=re.IGNORECASE)
            if version_match:
                detected_version = version_match.group(0).lower()
                break
    diagnostic_codes = []
    if unsupported:
        diagnostic_codes.append("go_version_not_supported")
    if "go symbol analyzer error" in lower:
        diagnostic_codes.append("go_symbol_analyzer_failed")
    if "go string analyzer error" in lower:
        diagnostic_codes.append("go_string_analyzer_failed")
    if "missing go bootstrap type info" in lower:
        diagnostic_codes.append("go_bootstrap_type_info_missing")
    attempted = any(token in lower for token in (
        "reading go binary info", "golang symbols", "go symbol analyzer error",
        "go string analyzer error", "untested go version",
    ))
    symbols_observed = observations.get("status") == "observed"
    if unsupported:
        status = "unsupported_version"
    elif any(code.endswith("_failed") for code in diagnostic_codes):
        status = "failed"
    elif symbols_observed:
        status = "succeeded_observed"
    elif attempted:
        status = "completed_no_symbols_observed"
    else:
        status = "not_observed"
    other = []
    if "windowsresourcereferenceanalyzer" in lower and "ghidrascriptloadexception" in lower:
        other.append({
            "id": "windows_resource_reference",
            "status": "failed",
            "diagnostic_codes": ["analyzer_script_load_failed"],
            "impact": "Ghidra's Windows resource-reference xrefs may be incomplete; bounded PE resource parsing remains independent.",
            "evidence_source": "ghidra_log",
        })
    return {
        "golang": {
            "status": status,
            "attempted": attempted,
            "detected_go_version": detected_version,
            "diagnostic_codes": sorted(set(diagnostic_codes)),
            "evidence_sources": ["ghidra_log", "post_analysis_function_names"],
        },
        "other_analyzers": other,
    }


def symbol_recovery(raw: Mapping[str, Any], outcomes: Mapping[str, Any]) -> Dict[str, Any]:
    functions = [item for item in raw.get("functions") or [] if not item.get("is_external")]
    names = [str(item.get("name") or "") for item in functions]
    defaults = sum(1 for name in names if name.startswith("FUN_"))
    named = sum(1 for name in names if name and not name.startswith("FUN_"))
    observations = (raw.get("analyzer_observations") or {}).get("golang_symbols") or {}
    go_observed = observations.get("status") == "observed"
    go_status = ((outcomes.get("golang") or {}).get("status") or "not_observed")
    if not functions:
        identity = "unavailable"
    elif defaults == 0:
        identity = "high"
    elif named > defaults:
        identity = "partial"
    else:
        identity = "low"
    if go_status in {"unsupported_version", "failed"}:
        go_metadata = "unavailable"
        runtime_classification = "unreliable"
    elif go_observed:
        go_metadata = "recovered"
        runtime_classification = "reliable"
    else:
        go_metadata = "not_observed"
        runtime_classification = "unknown"
    return {
        "function_identity_visibility": identity,
        "named_function_count": named,
        "default_function_name_count": defaults,
        "go_language_metadata": go_metadata,
        "go_runtime_user_classification": runtime_classification,
        "evidence_only": True,
        "does_not_attribute_names_to_a_specific_analyzer": True,
    }
