#!/usr/bin/env python3
from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ghidra_scripts"))

from deep_budget import allocate_operation_quotas, classify_candidate_status


rows = [("highest", 1200), ("high", 900), ("context", 260), ("low", 100)]
quotas = allocate_operation_quotas(rows, total_ops=1000, per_function_cap=600, minimum_ops=100)
assert set(quotas) == {name for name, _ in rows}
assert sum(quotas.values()) == 1000
assert all(value >= 100 for value in quotas.values())
assert quotas["highest"] >= quotas["high"] >= quotas["context"] >= quotas["low"]

bounded = allocate_operation_quotas(rows, total_ops=200, per_function_cap=80, minimum_ops=128)
assert sum(bounded.values()) == 200
assert all(1 <= value <= 80 for value in bounded.values())

assert allocate_operation_quotas([], 50000, 4000) == {}
assert allocate_operation_quotas(rows, 0, 4000) == {}

# Negative denominator fixture: an entry thunk can carry high-signal reasons,
# but it is still excluded before candidate ranking and must never be reported
# as a skipped priority function.
high_signal = {"score": 2200, "reasons": ["entry_or_main_root", "exported_entry"]}
thunk = classify_candidate_status(True, False, high_signal, False)
assert thunk == {
    "candidate": False, "status": "excluded_thunk", "reasons": ["function_is_thunk"],
}
assert thunk["status"] != "skipped_candidate_limit"
runtime = classify_candidate_status(False, True, high_signal, False)
assert runtime["candidate"] is False and runtime["status"] == "excluded_runtime_support"
candidate = classify_candidate_status(False, False, high_signal, False)
assert candidate["candidate"] is True and candidate["status"] == "skipped_candidate_limit"

exporter = (ROOT / "ghidra_scripts" / "ExportSemanticDisasm.py").read_text(encoding="utf-8")
assert "allocate_operation_quotas" in exporter
assert '"operation_quota_strategy": "base_plus_rank_weight_with_carry"' in exporter
assert '"skipped_high_signal_function_count"' in exporter

print("ok")
