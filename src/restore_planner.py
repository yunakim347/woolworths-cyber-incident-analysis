"""Restore planner: in what order can systems be switched back on?

Input 1: a JSON file listing systems, the host each runs on, and what each
         system depends on (a system cannot work until its dependencies work).
Input 2: findings from log_hunter.py (--format json).
Input 3: one recovery-gate file per host (see recovery_gate.py).

A system can be restored now only if its own host got GO from the recovery gate
AND everything it depends on can be restored too. A host with no gate file is
treated as NOT ASSESSED, which blocks it (the safe choice).

The dependency list in sample_data is INVENTED for learning. Woolworths has not
published its real system dependencies. Exit codes: 0 = everything can be
restored, 1 = some systems are blocked, 3 = bad input (unknown name, cycle).
"""
import argparse
import json
import sys
from collections import defaultdict

from recovery_gate import evaluate


def plan(systems, decisions):
    by_name = {}
    for s in systems:
        if s["name"] in by_name:
            raise ValueError(f"Duplicate system name: {s['name']}")
        by_name[s["name"]] = s
    for s in systems:
        for d in s.get("depends_on", []):
            if d not in by_name:
                raise ValueError(f"{s['name']} depends on unknown system '{d}'")

    # Topological order (Kahn). level = 1 + the deepest dependency.
    level, done = {}, set()
    remaining = set(by_name)
    while remaining:
        ready = [n for n in remaining if all(d in done for d in by_name[n].get("depends_on", []))]
        if not ready:
            raise ValueError("Dependency cycle among: " + ", ".join(sorted(remaining)))
        for n in ready:
            deps = by_name[n].get("depends_on", [])
            level[n] = 1 + max((level[d] for d in deps), default=0)
        done.update(ready)
        remaining.difference_update(ready)

    order = sorted(by_name, key=lambda n: (level[n], n))
    gate, restorable, why = {}, {}, {}
    for n in order:                      # dependencies always come first
        gate[n] = decisions.get(by_name[n]["host"], "NOT ASSESSED")
        deps = by_name[n].get("depends_on", [])
        waiting = [d for d in deps if not restorable[d]]
        restorable[n] = gate[n] == "GO" and not waiting
        parts = []
        if gate[n] != "GO":
            parts.append(f"own gate: {gate[n]}")
        if waiting:
            parts.append("waiting for " + ", ".join(waiting))
        why[n] = "; ".join(parts)

    # Who is held up by each system that fails its own gate?
    children = defaultdict(list)
    for n in by_name:
        for d in by_name[n].get("depends_on", []):
            children[d].append(n)

    def downstream(n, seen=None):
        seen = set() if seen is None else seen
        for c in children[n]:
            if c not in seen:
                seen.add(c)
                downstream(c, seen)
        return seen

    blockers = []
    for n in order:
        if gate[n] != "GO":
            blockers.append((n, sorted(downstream(n))))
    blockers.sort(key=lambda b: (-len(b[1]), b[0]))

    rows = [{"order": i + 1, "system": n, "host": by_name[n]["host"], "level": level[n],
             "gate": gate[n], "restorable": restorable[n], "why": why[n]}
            for i, n in enumerate(order)]
    return rows, blockers


def to_markdown(rows, blockers):
    ok = sum(r["restorable"] for r in rows)
    lines = ["# Restore plan", "",
             f"{ok} of {len(rows)} systems can be restored now.", "",
             "| Order | System | Host | Gate | Restore now? | Why not |",
             "|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['order']} | {r['system']} | {r['host']} | {r['gate']} | "
                     f"{'yes' if r['restorable'] else 'no'} | {r['why']} |")
    if blockers:
        lines += ["", "Biggest blockers (fixing these frees the most systems):", ""]
        for n, down in blockers:
            tail = ", ".join(down) if down else "nothing else"
            lines.append(f"- **{n}** blocks {len(down)} other system(s): {tail}")
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("systems", help="JSON file with the systems and their dependencies")
    p.add_argument("findings", help="JSON from log_hunter.py --format json")
    p.add_argument("gates", nargs="+", help="one recovery-gate JSON file per host")
    args = p.parse_args(argv)
    try:
        with open(args.systems) as fh:
            systems = json.load(fh)["systems"]
        with open(args.findings) as fh:
            findings = json.load(fh)
        decisions = {}
        for path in args.gates:
            with open(path) as fh:
                gate = json.load(fh)
            decisions[gate["host"]] = evaluate(findings, gate)[0]
        rows, blockers = plan(systems, decisions)
    except (ValueError, KeyError, OSError) as e:
        print(f"Input error: {e}", file=sys.stderr)
        return 3
    print(to_markdown(rows, blockers))
    return 0 if all(r["restorable"] for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
