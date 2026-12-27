"""BFS over escalation hops with path scoring."""

from __future__ import annotations

from collections import deque

from .graph import Account
from .primitives import Hop, Primitive, escalation_hops, load_primitives


def _is_terminal(account: Account, hops: dict[str, list[Hop]], target: str) -> bool:
    if target.endswith(" (self-admin)"):
        return True
    principal = account.principals.get(target)
    return principal is not None and account.is_admin(principal)


def score_path(account: Account, hops: list[Hop], weights: dict[str, int], start_admin: bool = False) -> int:
    end = hops[-1].target if hops else ""
    end_principal = account.principals.get(end)
    if end.endswith(" (self-admin)"):
        target_weight = 2
    elif end_principal is not None and account.is_admin(end_principal):
        target_weight = 3
    else:
        target_weight = 1
    hop_penalty = len(hops)
    primitive_weight = min(weights.get(h.primitive, 1) for h in hops) if hops else 0
    condition_penalty = 3 if any(h.conditioned for h in hops) else 0
    return 10 * target_weight - hop_penalty + primitive_weight - condition_penalty


def find_paths(account: Account, max_hops: int = 5, limit: int = 10) -> list[dict]:
    hops_map = escalation_hops(account)
    weights = {p.id: p.weight for p in load_primitives()}
    results: list[dict] = []
    seen: set[tuple[str, ...]] = set()

    for start in account.principals.values():
        if start.kind == "group" or account.is_admin(start):
            continue
        # BFS storing (current node, path hops)
        queue = deque([(start.name, [])])
        while queue:
            node, path = queue.popleft()
            if len(path) >= max_hops:
                continue
            for hop in hops_map.get(node, []):
                new_path = path + [hop]
                if _is_terminal(account, hops_map, hop.target):
                    key = (start.name,) + tuple(h.target for h in new_path)
                    if key in seen:
                        continue
                    seen.add(key)
                    results.append(
                        {
                            "start": start.name,
                            "start_arn": start.arn,
                            "end": hop.target,
                            "hops": new_path,
                            "conditioned": any(h.conditioned for h in new_path),
                            "score": score_path(account, new_path, weights),
                        }
                    )
                elif hop.target in account.principals:
                    # Paths differ by edge as well as node: dedupe on the hop trail.
                    trail = (start.name,) + tuple(h.target for h in new_path)
                    if trail in seen:
                        continue
                    seen.add(trail)
                    queue.append((hop.target, new_path))

    results.sort(key=lambda r: (-r["score"], len(r["hops"]), tuple(h.primitive for h in r["hops"]), r["start"]))
    return results[:limit]
