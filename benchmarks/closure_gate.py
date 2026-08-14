#!/usr/bin/env python3
"""Aggregate independent benchmark suites into explicit closure milestones."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, Mapping


SCHEMA_VERSION = "fridascope.closure_gate.v1"


def evaluate_closure_plan(
    plan: Mapping[str, Any], reports: Mapping[str, Mapping[str, Any]],
) -> Dict[str, Any]:
    profile_specs = plan.get("profiles") or {}
    resolved: Dict[str, Dict[str, Any]] = {}
    resolving = set()

    def resolve(name: str) -> Dict[str, Any]:
        if name in resolved:
            return resolved[name]
        if name in resolving:
            raise ValueError("closure_profile_cycle:%s" % name)
        spec = profile_specs.get(name)
        if not isinstance(spec, Mapping):
            raise ValueError("unknown_closure_profile:%s" % name)
        resolving.add(name)
        blockers = []
        requirements = []
        inherited = []
        parent_name = str(spec.get("extends") or "")
        if parent_name:
            parent = resolve(parent_name)
            inherited.append(parent_name)
            if not parent.get("eligible"):
                blockers.append({"type": "inherited_profile_ineligible", "profile": parent_name})
        for requirement in spec.get("requires") or []:
            suite_id = str(requirement.get("suite_id") or "")
            profile_name = str(requirement.get("profile") or "")
            report = reports.get(suite_id)
            row = {"suite_id": suite_id, "profile": profile_name, "eligible": False}
            if report is None:
                row["reason"] = "suite_report_missing"
            elif str(report.get("suite_id") or "") != suite_id:
                row["reason"] = "suite_id_mismatch"
            else:
                profile = (report.get("closure_profiles") or {}).get(profile_name)
                if not isinstance(profile, Mapping):
                    row["reason"] = "suite_profile_missing"
                else:
                    row["eligible"] = bool(profile.get("eligible"))
                    row["eligible_case_count"] = int(profile.get("eligible_case_count") or 0)
                    row["blocker_count"] = len(profile.get("blockers") or [])
                    if not row["eligible"]:
                        row["reason"] = "suite_profile_ineligible"
            requirements.append(row)
            if not row["eligible"]:
                blockers.append({"type": row.get("reason"), "suite_id": suite_id, "profile": profile_name})
        resolved[name] = {
            "description": spec.get("description"),
            "extends": parent_name or None,
            "inherited_profiles": inherited,
            "requirements": requirements,
            "eligible": not blockers,
            "blockers": blockers,
        }
        resolving.remove(name)
        return resolved[name]

    for profile_name in profile_specs:
        resolve(str(profile_name))
    return {
        "schema_version": SCHEMA_VERSION,
        "profiles": resolved,
        "native_core_eligible": bool((resolved.get("native_core") or {}).get("eligible")),
        "wave_closure_eligible": bool((resolved.get("wave_closure") or {}).get("eligible")),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Aggregate benchmark suite closure profiles")
    parser.add_argument("--plan", required=True)
    parser.add_argument(
        "--report", action="append", default=[], metavar="SUITE_ID=PATH",
        help="Benchmark report binding; may be repeated",
    )
    parser.add_argument("--profile", choices=("native_core", "wave_closure"))
    parser.add_argument("--out")
    args = parser.parse_args()
    reports = {}
    for binding in args.report:
        if "=" not in binding:
            raise ValueError("invalid_report_binding:%s" % binding)
        suite_id, path = binding.split("=", 1)
        reports[suite_id] = json.loads(Path(path).read_text(encoding="utf-8"))
    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    output = evaluate_closure_plan(plan, reports)
    rendered = json.dumps(output, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    if args.profile and not (output.get("profiles") or {}).get(args.profile, {}).get("eligible"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
