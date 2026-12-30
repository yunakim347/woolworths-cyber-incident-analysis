#!/usr/bin/env python3
"""Tool A: log hunter.

Reads Windows security events (one JSON object per line) and flags signs of
what an intruder leaves behind: new accounts, admin group changes, scheduled
tasks, new services and cleared audit logs. Brute force is only one optional
rule, because many intrusions (for example stolen valid credentials) produce no
failed logons. Lab and learning use only.
"""
import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}


def load_events(path):
    """Load events, skipping blank or broken lines and lines missing time/event_id."""
    events = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
                e["_t"] = datetime.fromisoformat(e["time"])
                e["event_id"] = int(e["event_id"])
            except (json.JSONDecodeError, KeyError, ValueError, TypeError):
                continue
            events.append(e)
    events.sort(key=lambda e: e["_t"])
    return events


def finding(e, severity, rule, attack, summary):
    return {"time": e["_t"].isoformat(), "severity": severity, "rule": rule,
            "attack": attack, "host": e.get("host", "?"), "summary": summary}


def detect_bruteforce(events, threshold=5, window=timedelta(minutes=10)):
    fails = defaultdict(list)
    for e in events:
        if e["event_id"] == 4625 and e.get("ip"):
            fails[(e.get("host"), e["ip"])].append(e)
    out = []
    for (host, ip), lst in fails.items():
        start = 0
        for i, e in enumerate(lst):
            while e["_t"] - lst[start]["_t"] > window:
                start += 1
            if i - start + 1 < threshold:
                continue
            first = lst[start]["_t"]
            n = sum(1 for x in lst if timedelta(0) <= x["_t"] - first <= window)
            ok = [x for x in events if x["event_id"] == 4624 and x.get("host") == host
                  and x.get("ip") == ip and timedelta(0) <= x["_t"] - e["_t"] <= window]
            if ok:
                out.append(finding(ok[0], "high", "bruteforce_success", "T1110, T1078",
                                   f"{n} failed logons from {ip}, then a successful logon "
                                   f"as {ok[0].get('user')}"))
            else:
                out.append(finding(e, "medium", "bruteforce", "T1110",
                                   f"{n} failed logons from {ip} within {int(window.total_seconds() // 60)} minutes"))
            break
    return out


def detect_single_events(events):
    out = []
    for e in events:
        eid = e["event_id"]
        if eid == 4720:
            out.append(finding(e, "medium", "account_created", "T1136.001",
                               f"Account {e.get('target_user')} created by {e.get('user')}"))
        elif eid == 4732 and "administrators" in str(e.get("group", "")).lower():
            out.append(finding(e, "high", "admin_group_add", "T1098",
                               f"{e.get('target_user')} added to {e.get('group')} by {e.get('user')}"))
        elif eid == 4698:
            out.append(finding(e, "medium", "scheduled_task_created", "T1053.005",
                               f"Scheduled task {e.get('task')} created by {e.get('user')}"))
        elif eid == 7045:
            out.append(finding(e, "medium", "service_installed", "T1543.003",
                               f"Service {e.get('service')} installed"))
        elif eid == 1102:
            out.append(finding(e, "high", "audit_log_cleared", "T1070.001",
                               f"Security audit log cleared by {e.get('user')}"))
        elif eid == 4719:
            out.append(finding(e, "medium", "audit_policy_changed", "T1562.002",
                               f"Audit policy changed by {e.get('user')}"))
    return out


def detect_persistence_chain(events, window=timedelta(minutes=60)):
    """New account, then admin group add for the same account, within the window."""
    out = []
    for c in (e for e in events if e["event_id"] == 4720):
        for a in events:
            if (a["event_id"] == 4732 and "administrators" in str(a.get("group", "")).lower()
                    and a.get("host") == c.get("host")
                    and a.get("target_user") == c.get("target_user")
                    and timedelta(0) <= a["_t"] - c["_t"] <= window):
                later = [x for x in events if x["event_id"] in (4698, 7045)
                         and x.get("host") == c.get("host")
                         and x.get("user") == c.get("target_user")
                         and timedelta(0) <= x["_t"] - a["_t"] <= window]
                extra = f", then {len(later)} persistence event(s)" if later else ""
                out.append(finding(a, "high", "persistence_chain", "T1136.001, T1098",
                                   f"{c.get('target_user')} created and made admin within "
                                   f"{int((a['_t'] - c['_t']).total_seconds() // 60)} min{extra}"))
                break
    return out


def hunt(events):
    findings = (detect_bruteforce(events) + detect_single_events(events)
                + detect_persistence_chain(events))
    findings.sort(key=lambda f: (f["time"], SEVERITY_RANK[f["severity"]]))
    return findings


def to_markdown(findings, total_events):
    lines = ["# Log hunter findings", "",
             f"Events read: {total_events}. Findings: {len(findings)}.", ""]
    if findings:
        lines += ["| Time | Severity | Rule | ATT&CK | Host | Summary |",
                  "|---|---|---|---|---|---|"]
        for f in findings:
            lines.append(f"| {f['time']} | {f['severity']} | {f['rule']} | {f['attack']} "
                         f"| {f['host']} | {f['summary']} |")
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("log", help="JSON-lines file of security events")
    p.add_argument("--format", choices=["md", "json"], default="md")
    p.add_argument("--fail-on", choices=["high", "medium"],
                   help="exit with code 2 if any finding at or above this severity")
    args = p.parse_args(argv)
    events = load_events(args.log)
    findings = hunt(events)
    if args.format == "json":
        print(json.dumps(findings, indent=2))
    else:
        print(to_markdown(findings, len(events)))
    if args.fail_on:
        limit = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f["severity"]] <= limit for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
