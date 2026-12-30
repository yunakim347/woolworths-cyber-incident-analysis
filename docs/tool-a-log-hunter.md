# Tool A: log hunter

A small Python tool (standard library only) that reads Windows security events and flags what an intruder tends to leave behind: new accounts, admin group changes, scheduled tasks, new services and cleared audit logs. It is a learning tool, tested on **synthetic** logs only.

## Design idea: do not rely on failed logons

Failed logons are only one possible way in, and an easy one to miss. Stolen valid credentials, phishing or an exploited vulnerability can give an attacker access with **no failed logons at all**. For the real Woolworths incident the entry method has not been made public, so this tool makes no assumption about it. Most rules look at what happens **after** access (persistence and cover-up), which shows up whatever the way in was. The brute-force rule is kept as one optional signal among several.

## Run

```
python3 src/make_sample_logs.py            # makes sample_data/sample_security_log.jsonl
python3 src/log_hunter.py sample_data/sample_security_log.jsonl
python3 src/log_hunter.py sample_data/sample_security_log.jsonl --format json
python3 src/log_hunter.py sample_data/sample_security_log.jsonl --fail-on high   # exit code 2 if any high finding
python3 -m unittest discover -s tests      # 11 tests
```

## Input format

One JSON object per line. Required: `time` (ISO 8601), `event_id`, `host`. Other fields used: `user`, `ip`, `target_user`, `group`, `task`, `service`. Lines that are blank, not JSON, or missing `time` or `event_id` are skipped.

## Rules

| Rule | Events | Severity | ATT&CK |
|---|---|---|---|
| bruteforce | 5 or more failed logons (4625) from one IP within 10 minutes | medium | T1110 |
| bruteforce_success | same, followed by a successful logon (4624) from that IP within 10 minutes | high | T1110, T1078 |
| account_created | new account (4720) | medium | T1136.001 |
| admin_group_add | member added to a group named Administrators (4732) | high | T1098 |
| scheduled_task_created | scheduled task created (4698) | medium | T1053.005 |
| service_installed | new service installed (7045) | medium | T1543.003 |
| audit_log_cleared | Security log cleared (1102) | high | T1070.001 |
| audit_policy_changed | audit policy changed (4719) | medium | T1562.002 |
| persistence_chain | account created, then added to Administrators within 60 minutes | high | T1136.001, T1098 |

## Sample data

`sample_data/sample_security_log.jsonl` has 90 events: normal logons with a few single typos, and two invented scenarios. All names and addresses are made up. They are **not** based on Woolworths or any real company's data.

- Scenario A (SRV-APP-01): 12 failed logons, a successful logon, a new account made admin, a scheduled task, a service, then the audit log cleared.
- Scenario B (SRV-DB-01): a logon with valid credentials (**no failed logons**), then a scheduled task and a new service.

On this file the tool reports 9 findings and nothing for the normal noise. Scenario B shows that the tool still sees the persistence without any failed logons.

## Limitations

- Thresholds are fixed guesses (5 failures, 10 minutes, 60 minutes), not tuned on real traffic.
- It reads JSON lines, not raw `.evtx` files.
- It only knows the event types above. It cannot tell a legitimate admin action from an attack, so a real account creation by IT staff would also be reported.
- Only tested on synthetic data.

## What it does not detect

- The way in: phishing, an exploited vulnerability or a stolen valid logon leave no trace in these rules by themselves.
- Unusual but valid behaviour, such as a real admin logging on from a new place. That needs a baseline of normal activity, which I did not build.
- Network activity, data theft or ransomware encryption. Those need network and file-level logs.
