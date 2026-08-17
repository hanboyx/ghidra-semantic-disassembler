"""Deterministic operation-quota allocation shared by Ghidra and tests.

Kept Python 2/Jython compatible because Ghidra 10.x may embed Jython.
"""


def allocate_operation_quotas(candidates, total_ops, per_function_cap, minimum_ops=128):
    """Return {name: quota} with a base guarantee plus score-weighted remainder."""
    rows = [(str(name), max(1, int(score or 0))) for name, score in candidates]
    if not rows or int(total_ops) <= 0 or int(per_function_cap) <= 0:
        return {}
    total_ops = int(total_ops)
    cap = int(per_function_cap)
    affordable = max(1, total_ops // len(rows))
    base = min(cap, max(1, min(int(minimum_ops), affordable)))
    quotas = dict((name, base) for name, _ in rows)
    remaining = max(0, total_ops - base * len(rows))
    eligible = list(rows)
    while remaining > 0 and eligible:
        total_weight = sum(score for name, score in eligible if quotas[name] < cap)
        if total_weight <= 0:
            break
        distributable = remaining
        additions = []
        for name, score in eligible:
            room = cap - quotas[name]
            if room <= 0:
                continue
            addition = min(room, (distributable * score) // total_weight)
            if addition > 0:
                additions.append((name, addition))
        if not additions:
            additions = [(name, 1) for name, score in eligible if quotas[name] < cap][:remaining]
        progress = 0
        for name, addition in additions:
            addition = min(addition, remaining)
            quotas[name] += addition
            remaining -= addition
            progress += addition
            if remaining <= 0:
                break
        eligible = [(name, score) for name, score in eligible if quotas[name] < cap]
        if progress <= 0:
            break
    return quotas


def classify_candidate_status(is_thunk, is_runtime_support, evidence, selected):
    """Classify a function against the deep-analysis candidate denominator.

    Thunks and runtime-support functions are exclusions, not skipped priority
    candidates. Keeping this pure makes the negative invariant testable without
    launching Ghidra.
    """
    if is_thunk:
        return {"candidate": False, "status": "excluded_thunk", "reasons": ["function_is_thunk"]}
    if is_runtime_support:
        return {"candidate": False, "status": "excluded_runtime_support", "reasons": []}
    if evidence is None:
        return {"candidate": False, "status": "not_candidate", "reasons": []}
    result = {
        "candidate": True,
        "status": "selected" if selected else "skipped_candidate_limit",
        "score": evidence.get("score"),
        "reasons": evidence.get("reasons") or [],
    }
    return result
