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
