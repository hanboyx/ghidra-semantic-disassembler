"""Toolchain detection and language-aware function classification.

The detector intentionally reports evidence rather than treating one string as
truth. File-level Go metadata and recovered symbols complement each other; a
generic occurrence of the word ``go`` is not a signal.
"""
from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Sequence, Tuple


GO_RUNTIME_PREFIXES = (
    "runtime.", "runtime/", "internal/", "internal.", "syscall.", "syscall/",
    "vendor/", "vendor.", "type:", "go:",
)
GO_STDLIB_PREFIXES = (
    "archive/", "bufio.", "bytes.", "compress/", "container/", "context.",
    "crypto/", "database/", "debug/", "encoding/", "errors.", "expvar.",
    "flag.", "fmt.", "hash/", "html/", "image/", "io.", "io/", "log.",
    "log/", "math.", "math/", "mime/", "net.", "net/", "os.", "os/",
    "path.", "path/", "plugin.", "reflect.", "regexp.", "regexp/", "sort.",
    "strconv.", "strings.", "sync.", "sync/", "text/", "time.", "unicode/",
    "unsafe.",
)
GO_USER_PREFIXES = ("main.", "command-line-arguments.")
GO_DOMAIN_MARKERS = ("github.com/", "gitlab.com/", "bitbucket.org/", "golang.org/x/")
GO_CHARACTERISTIC_STRINGS = (
    "gomaxprocs", "runtime.main", "runtime.morestack", "runtime.newproc",
    "go build id:", "go:buildid",
)


def _function_name(item: Mapping[str, Any]) -> str:
    return str(item.get("name") or item.get("function") or "")


def go_symbol_class(name: Any, toolchain: Mapping[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """Classify an explicitly named Go function when Go is actually detected."""
    if str(toolchain.get("name") or "") != "go" or toolchain.get("status") not in {"likely", "detected"}:
        return None, None
    value = str(name or "")
    lower = value.lower()
    if lower.startswith(("vendor/", "vendor.")) or "/vendor/" in lower:
        return "compiler_runtime", "go_vendored_dependency_symbol"
    if lower.startswith(GO_USER_PREFIXES) or any(marker in lower for marker in GO_DOMAIN_MARKERS):
        return "user_code", "go_user_package_symbol"
    if lower.startswith(GO_RUNTIME_PREFIXES):
        return "compiler_runtime", "go_runtime_symbol"
    if lower.startswith(GO_STDLIB_PREFIXES):
        return "compiler_runtime", "go_standard_library_symbol"
    return None, None


def detect_toolchain(
    raw: Mapping[str, Any], functions: Sequence[Mapping[str, Any]] = (),
) -> Dict[str, Any]:
    """Return a multi-signal toolchain assessment for the current sample."""
    functions = list(functions or raw.get("functions") or [])
    pe_go = (((raw.get("pe_metadata") or {}).get("toolchain_signals") or {}).get("go") or {})
    names = [_function_name(item) for item in functions if _function_name(item)]
    lowered_names = [name.lower() for name in names]
    runtime_names = [name for name in lowered_names if name.startswith(GO_RUNTIME_PREFIXES)]
    user_names = [
        name for name in lowered_names
        if name.startswith(GO_USER_PREFIXES) or any(marker in name for marker in GO_DOMAIN_MARKERS)
    ]
    strings = [str(item.get("value") or "") for item in raw.get("strings") or [] if isinstance(item, Mapping)]
    lowered_strings = [value.lower() for value in strings]
    characteristic = sorted({
        marker for marker in GO_CHARACTERISTIC_STRINGS
        if any(marker in value for value in lowered_strings)
    })

    evidence = []
    if pe_go.get("validated_pclntab_headers"):
        evidence.append({
            "kind": "validated_pclntab_header", "weight": 60,
            "count": len(pe_go.get("validated_pclntab_headers") or []),
            "versions": sorted({str(row.get("version_family")) for row in pe_go.get("validated_pclntab_headers") or []}),
        })
    if pe_go.get("build_id_present"):
        evidence.append({"kind": "go_build_id", "weight": 50})
    if pe_go.get("build_info_present"):
        evidence.append({"kind": "go_build_info", "weight": 50})
    if len(runtime_names) >= 3:
        evidence.append({
            "kind": "go_runtime_symbol_density", "weight": 35,
            "runtime_symbol_count": len(runtime_names), "function_count": len(names),
            "density_percent": round(100.0 * len(runtime_names) / len(names), 2) if names else 0.0,
        })
    if user_names:
        evidence.append({"kind": "go_user_package_symbols", "weight": 20, "count": len(user_names)})
    if len(characteristic) >= 2:
        evidence.append({"kind": "go_characteristic_strings", "weight": 20, "markers": characteristic})

    score = min(100, sum(int(item["weight"]) for item in evidence))
    strong_file_signal = any(
        item["kind"] in {"validated_pclntab_header", "go_build_id", "go_build_info"}
        for item in evidence
    )
    independent_kinds = len({item["kind"] for item in evidence})
    if score >= 75 and independent_kinds >= 2:
        status, name = "detected", "go"
    elif strong_file_signal and score >= 50:
        status, name = "likely", "go"
    elif len(runtime_names) >= 8 and independent_kinds >= 2:
        status, name = "likely", "go"
    else:
        status, name = "unknown", "unknown"

    pcln_versions = {
        str(row.get("version_family")) for row in pe_go.get("validated_pclntab_headers") or []
    }
    register_abi_likely = bool(pcln_versions & {"go1.16-1.17", "go1.18-1.19", "go1.20+"})
    return {
        "name": name,
        "status": status,
        "confidence": score if name == "go" else min(score, 49),
        "evidence": evidence,
        "function_naming": {
            "recovered_function_count": len(names),
            "runtime_symbol_count": len(runtime_names),
            "user_package_symbol_count": len(user_names),
        },
        "abi": {
            "model": "register_based_or_mixed" if register_abi_likely else "unknown",
            "parameter_recovery": "limited" if name == "go" else "not_applicable",
            "reason_codes": ["go_register_abi_possible"] if name == "go" else [],
        },
    }
