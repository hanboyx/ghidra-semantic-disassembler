"""Go standard-library call boundaries that carry behavioral meaning.

Go statically links its standard library, so these targets are internal
functions rather than PE/ELF imports.  Code ownership and call semantics are
therefore intentionally separate: the callee remains compiler/runtime code,
while a direct call from user code can be a language-level API observation.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Mapping, Optional, Sequence


GO_LANGUAGE_API_SPECS: Sequence[Dict[str, Any]] = (
    {
        "pattern": r"^os/exec\.command(?:context)?$",
        "canonical_api": "go:os/exec.Command",
        "family": "process_execution",
        "effect": "construction",
        "behavior_trigger": False,
        "description": "Constructs a command object but does not start it.",
    },
    {
        "pattern": r"^os/exec\.\(\*cmd\)\.(?:run|start|output|combinedoutput)$",
        "canonical_api": "go:os/exec.(*Cmd).Execute",
        "family": "process_execution",
        "effect": "execution",
        "behavior_trigger": True,
        "description": "Starts a configured command or captures its output.",
    },
    {
        "pattern": r"^net/http\.newrequest(?:withcontext)?$",
        "canonical_api": "go:net/http.NewRequest",
        "family": "network_http",
        "effect": "construction",
        "behavior_trigger": False,
        "description": "Constructs an HTTP request but does not send it.",
    },
    {
        "pattern": r"^net/http\.\(\*client\)\.do$",
        "canonical_api": "go:net/http.(*Client).Do",
        "family": "network_http",
        "effect": "network_dispatch",
        "behavior_trigger": True,
        "description": "Dispatches an HTTP request through a client.",
    },
    {
        "pattern": r"^net/http\.(?:get|post|postform|head)$",
        "canonical_api": "go:net/http.RequestDispatch",
        "family": "network_http",
        "effect": "network_dispatch",
        "behavior_trigger": True,
        "description": "Uses a package-level HTTP request helper that performs I/O.",
    },
    {
        "pattern": r"^os\.writefile$",
        "canonical_api": "go:os.WriteFile",
        "family": "file_activity",
        "effect": "file_write",
        "behavior_trigger": True,
        "description": "Writes a complete byte slice to a filesystem path.",
    },
    {
        "pattern": r"^syscall\.(?:rawsyscall6?|syscall6?|syscall9|syscalln)$",
        "canonical_api": "go:syscall.Dispatch",
        "family": "direct_syscall",
        "effect": "unresolved_dispatch",
        "behavior_trigger": False,
        "requires": "resolved_syscall_number_or_target",
        "description": "Invokes a syscall dispatcher; the operation is unknown without its number or resolved target.",
    },
)


def normalized_go_symbol(value: Any) -> str:
    """Normalize only ABI/wrapper suffixes; preserve package/receiver identity."""
    symbol = str(value or "").strip().replace("::", ".").replace("·", ".")
    symbol = re.sub(r"(?:\.abi\d+|-fm)$", "", symbol, flags=re.I)
    return symbol


def resolve_go_language_api(
    symbol: Any, caller_code_class: str, toolchain: Mapping[str, Any],
) -> Optional[Dict[str, Any]]:
    """Describe a direct user-to-stdlib boundary without reclassifying its callee."""
    if (
        str(toolchain.get("name") or "") != "go"
        or toolchain.get("status") not in {"likely", "detected"}
        or caller_code_class != "user_code"
    ):
        return None
    normalized = normalized_go_symbol(symbol)
    lowered = normalized.lower()
    for spec in GO_LANGUAGE_API_SPECS:
        if re.match(str(spec["pattern"]), lowered):
            return {
                key: value for key, value in spec.items() if key != "pattern"
            } | {
                "language": "go",
                "surface": "stdlib",
                "symbol": normalized,
                "evidence_scope": "direct_user_to_stdlib_call",
            }
    return None


GO_BEHAVIOR_API_NAMES = frozenset(
    str(spec["canonical_api"])
    for spec in GO_LANGUAGE_API_SPECS
    if spec.get("behavior_trigger")
)
