# Recovery gate

A small Python tool (standard library only) that answers one question: **is this system safe enough to be restored yet?** It combines the findings from the [log hunter](tool-a-log-hunter.md) with a checklist that a person fills in.

## Why this exists

In the December 2026 incident, Woolworths said it was restoring online services in stages, and the CEO said online shopping would not return before 2027 (see the [timeline](timeline.md)). The company has not published how it decided when each system was safe. This tool is **my own simple model** of that kind of decision. It is not Woolworths' process, and it uses synthetic data only.

The idea: a system should not be switched back on just because people want it back. Restoring too early can bring the attacker back in with them.

## How it works

```
python3 src/log_hunter.py sample_data/sample_security_log.jsonl --format json > findings.json
python3 src/recovery_gate.py findings.json sample_data/gate_SRV-APP-01.json
```

One gate file is made per host. It holds a checklist (true/false) and the findings a reviewer has looked at, each with a written note.

| Situation | Result |
|---|---|
| High finding on the host, not resolved | **NO-GO** |
| Medium finding on the host, not resolved | **HOLD** |
| A "block" checklist item not done | **NO-GO** |
| A "review" checklist item not done | **HOLD** |
| Everything done and every finding explained | **GO** |

Exit codes: `0` = GO, `1` = HOLD, `2` = NO-GO, so a script or pipeline can stop on it.

Checklist items:

| Item | Type |
|---|---|
| logs_preserved | block |
| persistence_removed | block |
| credentials_reset | block |
| clean_backup_verified | block |
| monitoring_enabled | review |
| owner_approval | review |

A finding only counts as resolved if the reviewer wrote a note. An empty note is ignored.

## Examples (synthetic)

- `gate_SRV-APP-01.json`: attack scenario A. Most findings are unresolved and credentials were not reset, so the result is **NO-GO**.
- `gate_SRV-DB-01.json`: scenario B. Both findings were reviewed and removed, and the whole checklist is done, so the result is **GO**.

## Limits

- The rules and checklist are my own and have not been checked against any real recovery process.
- The tool trusts what the reviewer writes. It cannot check that a password was really reset or that a backup is really clean.
- It only sees what the log hunter finds. No findings does not mean a clean system, because the log hunter misses things (see its limits).
- It works per host. It does not model dependencies between systems, such as a database that other services need.
- A GO is a recommendation for a person to act on, not an automatic approval.
