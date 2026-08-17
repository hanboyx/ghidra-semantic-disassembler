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

try:
    from .analysis_scope import CHANNEL_IDS, default_evidence_profiles
except ImportError:  # Script-mode execution from backend/semantic_enricher.py.
    from analysis_scope import CHANNEL_IDS, default_evidence_profiles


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
        if rule.get("kind") == "composite":
            if rule["groups"]:
                raise ValueError("composite rule %s must not declare API groups" % rule["id"])
            contributors = rule.get("contributor_rule_ids") or []
            if len(set(contributors)) < int(rule.get("min_contributors") or 3):
                raise ValueError("composite rule %s has insufficient contributors" % rule["id"])
            families = rule.get("contributor_families") or {}
            if set(families) != set(contributors):
                raise ValueError("composite rule %s must map every contributor to one family" % rule["id"])
            if len(set(families.values())) < int(rule.get("min_contributor_families") or 3):
                raise ValueError("composite rule %s has insufficient independent families" % rule["id"])
            if int(rule.get("min_strong_contributors") or 1) > len(set(contributors)):
                raise ValueError("composite rule %s has an impossible strong-contributor threshold" % rule["id"])
        elif not rule["groups"]:
            if not (rule.get("string_regex") and rule.get("hints")):
                raise ValueError(
                    "rule %s without API groups must require both string_regex and instruction hints" % rule["id"]
                )
        elif not all(isinstance(group, list) and group for group in rule["groups"]):
            raise ValueError("rule %s has an invalid API group" % rule["id"])
        group_ids = rule.get("group_ids") or ["operation_%d" % (index + 1) for index in range(len(rule["groups"]))]
        if len(group_ids) != len(rule["groups"]) or len(set(group_ids)) != len(group_ids):
            raise ValueError("rule %s must declare one unique group id per API group" % rule["id"])
        if any(not re.match(r"^[a-z][a-z0-9_]*$", str(item)) for item in group_ids):
            raise ValueError("rule %s has an invalid group id" % rule["id"])
        rule["group_ids"] = list(group_ids)
        profiles = rule.get("evidence_profiles") or default_evidence_profiles(rule)
        for profile in profiles:
            if not profile.get("id") or not profile.get("requires_all"):
                raise ValueError("rule %s has an invalid evidence profile" % rule["id"])
            unknown_channels = set(profile.get("requires_all") or []) - set(CHANNEL_IDS)
            if unknown_channels:
                raise ValueError("rule %s profile references unknown channels %r" % (rule["id"], sorted(unknown_channels)))
        rule["evidence_profiles"] = profiles
        attack = rule.get("attack") or {}
        if not isinstance(attack.get("techniques", []), list):
            raise ValueError("rule %s attack.techniques must be a list" % rule["id"])
        invalid_techniques = [item for item in attack.get("techniques", []) if not ATTACK_TECHNIQUE_RE.match(str(item))]
        if invalid_techniques:
            raise ValueError("rule %s has invalid ATT&CK technique ids %r" % (rule["id"], invalid_techniques))
    for rule in rules:
        if rule.get("kind") != "composite":
            continue
        unknown = set(rule.get("contributor_rule_ids") or []) - seen
        if unknown:
            raise ValueError("composite rule %s references unknown contributors %r" % (rule["id"], sorted(unknown)))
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
