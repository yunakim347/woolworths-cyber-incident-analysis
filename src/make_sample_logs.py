#!/usr/bin/env python3
"""Make a synthetic Windows security log with normal noise and two example attack chains.

All hosts, users and addresses are invented. This is NOT based on any real
company's data.
"""
import json
import random
import sys
from datetime import datetime, timedelta, timezone

TZ = timezone(timedelta(hours=11))


def ev(t, event_id, host, **kw):
    return {"time": t.isoformat(), "event_id": event_id, "host": host, **kw}


def make(seed=1):
    rnd = random.Random(seed)
    base = datetime(2026, 12, 10, 1, 0, 0, tzinfo=TZ)
    users = ["alice", "bob", "carol", "dave"]
    events = []
    # Normal noise: successful logons and a few single typos
    for i in range(60):
        t = base + timedelta(minutes=rnd.randint(0, 300))
        u = rnd.choice(users)
        ip = f"10.1.1.{rnd.randint(10, 40)}"
        events.append(ev(t, 4624, "SRV-APP-01", user=u, ip=ip, logon_type=3))
        if rnd.random() < 0.15:
            events.append(ev(t - timedelta(seconds=20), 4625, "SRV-APP-01", user=u, ip=ip))
    # Example attack chain (invented)
    t0 = base + timedelta(hours=2, minutes=14)
    atk = "10.1.2.50"
    for i in range(12):
        events.append(ev(t0 + timedelta(seconds=8 * i), 4625, "SRV-APP-01", user="admin", ip=atk))
    events.append(ev(t0 + timedelta(minutes=2), 4624, "SRV-APP-01", user="admin", ip=atk, logon_type=3))
    events.append(ev(t0 + timedelta(minutes=5), 4720, "SRV-APP-01", user="admin", target_user="svc_helpdesk2"))
    events.append(ev(t0 + timedelta(minutes=6), 4732, "SRV-APP-01", user="admin",
                     target_user="svc_helpdesk2", group="Administrators"))
    events.append(ev(t0 + timedelta(minutes=9), 4698, "SRV-APP-01", user="svc_helpdesk2", task="UpdateCheck"))
    events.append(ev(t0 + timedelta(minutes=11), 7045, "SRV-APP-01", user="svc_helpdesk2", service="WinUpdateSvc"))
    events.append(ev(t0 + timedelta(minutes=14), 1102, "SRV-APP-01", user="svc_helpdesk2"))
    # Second invented scenario: valid credentials, so NO failed logons at all
    t1 = base + timedelta(hours=4, minutes=2)
    events.append(ev(t1, 4624, "SRV-DB-01", user="svc_sql", ip="10.1.3.77", logon_type=10))
    events.append(ev(t1 + timedelta(minutes=3), 4698, "SRV-DB-01", user="svc_sql", task="SyncHelper"))
    events.append(ev(t1 + timedelta(minutes=4), 7045, "SRV-DB-01", user="svc_sql", service="DbSyncSvc"))
    events.sort(key=lambda e: e["time"])
    return events


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "sample_data/sample_security_log.jsonl"
    with open(out, "w", encoding="utf-8") as f:
        for e in make():
            f.write(json.dumps(e) + "\n")
    print(f"wrote {out}")
