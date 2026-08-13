#!/usr/bin/env python3
"""One-time upgrade of trusted full corpus v4 + session captures to corpus v5.

This is not a benchmark input path. It exists only to establish the PR-A
baseline without re-running Ghidra when the archived raw export is unavailable.
Detection tuple fields are copied byte-for-value from findings.json.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import zipfile
from pathlib import Path
from typing import Any, Dict


V4 = "ghidra.semantic_ai_corpus.v4"
V5 = "ghidra.semantic_ai_corpus.v5"
ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _table(records: Any) -> Dict[str, Any]:
    rows = list(records or [])
    return {"schema_version": V5, "count": len(rows), "records": rows}


def upgrade(corpus_path: Path, session_path: Path) -> bytes:
    session = json.loads(session_path.read_text(encoding="utf-8"))
    with zipfile.ZipFile(corpus_path) as source:
        files = {name: source.read(name) for name in source.namelist() if name != "manifest.json"}
        manifest = json.loads(source.read("manifest.json"))
    if manifest.get("schema_version") != V4 or manifest.get("mode") != "full":
        raise ValueError("expected a full corpus v4 capture")
    session_sha = str((session.get("sample") or {}).get("sha256") or "")
    corpus_sha = str((manifest.get("sample") or {}).get("sha256") or "")
    if not session_sha or session_sha != corpus_sha:
        raise ValueError("session/corpus sample SHA-256 mismatch")

    instructions = {
        str(row.get("address")): row
        for row in (
            json.loads(line) for line in files["assembly.jsonl"].decode("utf-8").splitlines() if line.strip()
        )
    }
    findings_doc = json.loads(files["findings.json"])
    findings = findings_doc.get("records") or []
    findings_by_address: Dict[str, list] = {}
    for finding in findings:
        linked = (
            str(finding.get("evidence_scope") or "").startswith("bounded_interprocedural")
            or ":interprocedural:" in str(finding.get("id") or "")
        )
        finding["finding_scope"] = finding.get("finding_scope") or "behavior_candidate"
        finding["chain_depth"] = max(1, int((finding.get("confidence_model") or {}).get("parameter_chain_depth") or 0)) if linked else 0
        for binding in finding.get("parameter_evidence") or []:
            binding.setdefault("chain_depth", 1 if linked else 0)
            binding.setdefault("max_chain_depth", 3 if linked else 0)
        for address in finding.get("addresses") or []:
            findings_by_address.setdefault(str(address), []).append(finding)
    files["findings.json"] = _json_bytes(_table(findings))

    breakpoints = []
    for candidate in session.get("breakpoint_candidates") or []:
        row = dict(candidate)
        instruction = instructions.get(str(row.get("address") or "")) or {}
        row["function"] = instruction.get("function") or row.get("function")
        if row.get("breakpoint_kind") == "semantic_api":
            anchors = findings_by_address.get(str(row.get("address") or ""), [])
            if not anchors:
                raise ValueError("semantic breakpoint has no finding anchor: %s" % row.get("address"))
            anchor = anchors[0]
            row["anchor_finding_id"] = anchor.get("id")
            row["anchor_function"] = anchor.get("function")
        breakpoints.append(row)
    files["breakpoint-candidates.json"] = _json_bytes(_table(breakpoints))

    for name, content in list(files.items()):
        if not name.endswith(".json") or name in {"findings.json", "breakpoint-candidates.json"}:
            continue
        try:
            document = json.loads(content)
        except json.JSONDecodeError:
            continue
        if isinstance(document, dict) and document.get("schema_version") == V4:
            document["schema_version"] = V5
            files[name] = _json_bytes(document)
    manifest["schema_version"] = V5
    manifest["capture_provenance"] = "trusted_full_v4_plus_session_capture"
    manifest["migration_provenance"] = {
        "kind": "trusted_full_v4_plus_session_capture",
        "source_corpus": corpus_path.name,
        "source_session": session_path.name,
        "detection_fields_modified": False,
    }
    manifest["files"] = [
        {"path": name, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()}
        for name, content in sorted(files.items())
    ]
    files["manifest.json"] = _json_bytes(manifest)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, content in sorted(files.items()):
            info = zipfile.ZipInfo(name, ZIP_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, content, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    return output.getvalue()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--session", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    destination = Path(args.out)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(upgrade(Path(args.corpus), Path(args.session)))
    print(json.dumps({"status": "ok", "output": str(destination), "size": destination.stat().st_size}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
