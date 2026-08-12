"""Load and validate the constrained declarative semantic rule pack.

The default `.yaml` file intentionally uses the JSON subset of YAML 1.2 so the
runtime needs no YAML parser and never evaluates expressions or Python code.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List


REQUIRED_RULE_FIELDS = {"id", "revision", "behavior", "severity", "confidence", "groups", "summary", "attack"}
VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}
ATTACK_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def load_rule_pack(path: Path) -> Dict[str, Any]:
    payload = path.read_bytes()
    document = json.loads(payload.decode("utf-8"))
    if document.get("schema_version") != "fridascope.semantic_rule_pack.v1":
        raise ValueError("unsupported semantic rule-pack schema")
    if not document.get("version"):
        raise ValueError("rule pack version is required")
    rules = document.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ValueError("rule pack must contain a non-empty rules list")
    seen = set()
    for rule in rules:
        missing = REQUIRED_RULE_FIELDS - set(rule)
        if missing:
            raise ValueError("rule %r is missing %s" % (rule.get("id"), sorted(missing)))
        if rule["id"] in seen:
            raise ValueError("duplicate rule id %s" % rule["id"])
        seen.add(rule["id"])
        if rule["severity"] not in VALID_SEVERITIES:
            raise ValueError("invalid severity for %s" % rule["id"])
        if not 0 <= int(rule["confidence"]) <= 100:
            raise ValueError("invalid confidence for %s" % rule["id"])
        if not all(isinstance(group, list) and group for group in rule["groups"]):
            raise ValueError("rule %s has an invalid API group" % rule["id"])
        attack = rule.get("attack") or {}
        if not isinstance(attack.get("techniques", []), list):
            raise ValueError("rule %s attack.techniques must be a list" % rule["id"])
        invalid_techniques = [item for item in attack.get("techniques", []) if not ATTACK_TECHNIQUE_RE.match(str(item))]
        if invalid_techniques:
            raise ValueError("rule %s has invalid ATT&CK technique ids %r" % (rule["id"], invalid_techniques))
    return {
        "schema_version": document["schema_version"],
        "version": document["version"],
        "content_sha256": hashlib.sha256(payload).hexdigest(),
        "rules": rules,
    }


def load_default_rule_pack() -> Dict[str, Any]:
    return load_rule_pack(Path(__file__).resolve().parent / "rules" / "default.yaml")


def rule_apis(rules: List[Dict[str, Any]]) -> set[str]:
    return {
        str(api)
        for rule in rules
        for group in rule.get("groups") or []
        for api in group
    }
