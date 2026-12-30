"""Recovery gate: decide whether a system is safe enough to be restored.

Input 1: findings from log_hunter.py (run it with --format json).
Input 2: a small JSON "gate file" for ONE host: a checklist done by a person,
         plus findings the person has reviewed and explained.

Decision: GO (exit 0), HOLD (exit 1) or NO-GO (exit 2).
This is a learning tool with simple rules made up for this project. It is not
how Woolworths or any real company decides, and it does not replace people.
"""
import argparse
import json
import sys

# Checklist items. "block" items give NO-GO when not done, "review" items give HOLD.
CHECKLIST = {
    "logs_preserved": ("block", "Logs and disk evidence saved before any cleanup"),
    "persistence_removed": ("block", "Unknown accounts, tasks and services removed or explained"),
    "credentials_reset": ("block", "Passwords and keys reset for accounts seen on this host"),
    "clean_backup_verified": ("block", "Restore source checked and known to be from before the intrusion"),
    "monitoring_enabled": ("review", "Extra logging and alerting turned on for this host"),
    "owner_approval": ("review", "System owner has approved the restore"),
}
RANK = {"GO": 0, "HOLD": 1, "NO-GO": 2}


def key(f):
    return (f.get("host"), f.get("time"), f.get("rule"))


def evaluate(findings, gate):
    host = gate["host"]
    resolved = {}
    for r in gate.get("resolved_findings", []):
        if str(r.get("note", "")).strip():          # an explanation is required
            resolved[(r.get("host", host), r.get("time"), r.get("rule"))] = r["note"]
    reasons = []

    for f in findings:
        if f["host"] != host or key(f) in resolved:
            continue
        level = "NO-GO" if f["severity"] == "high" else "HOLD"
        reasons.append((level, f"Unresolved {f['severity']} finding: {f['rule']} at {f['time']} ({f['summary']})"))

    done = gate.get("checklist", {})
    for name, (kind, text) in CHECKLIST.items():
        if done.get(name) is not True:
            reasons.append(("NO-GO" if kind == "block" else "HOLD", f"Checklist not done: {name} - {text}"))

    for name in done:
        if name not in CHECKLIST:
            reasons.append(("HOLD", f"Unknown checklist item '{name}' (check spelling)"))

    decision = "GO"
    for level, _ in reasons:
        if RANK[level] > RANK[decision]:
            decision = level
    return decision, reasons, resolved


def to_markdown(host, decision, reasons, resolved):
    lines = [f"# Recovery gate: {host}", "", f"**Decision: {decision}**", ""]
    if reasons:
        lines += ["| Level | Reason |", "|---|---|"]
        lines += [f"| {lv} | {txt} |" for lv, txt in reasons]
    else:
        lines.append("All checks passed.")
    if resolved:
        lines += ["", "Findings accepted as resolved (reviewer notes):", ""]
        lines += [f"- {k[2]} at {k[1]}: {note}" for k, note in resolved.items()]
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("findings", help="JSON from log_hunter.py --format json")
    p.add_argument("gate", help="JSON gate file for one host")
    args = p.parse_args(argv)
    with open(args.findings) as fh:
        findings = json.load(fh)
    with open(args.gate) as fh:
        gate = json.load(fh)
    decision, reasons, resolved = evaluate(findings, gate)
    print(to_markdown(gate["host"], decision, reasons, resolved))
    return {"GO": 0, "HOLD": 1, "NO-GO": 2}[decision]


if __name__ == "__main__":
    sys.exit(main())
