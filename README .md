# Woolworths cyber incidents, December 2026: recovering availability

A case study of the December 2026 cyber incidents at Woolworths Group, plus three small Python tools that model one question: **after a cyber attack, how do you bring systems back safely, and in what order?**

> **Please read first.** This is an educational project by a student. It uses **public information only**, and the tools run on **synthetic (made-up) data**. I have no access to Woolworths systems or data, and nothing here shows how the attackers got in, because that has not been made public. The tools are my own simple models, not Woolworths' real process.

## Why availability

In the first incident (4 December) an outsider accessed a customer database. In the second (8 December) Woolworths shut down online shopping and isolated systems, which also disturbed stock and deliveries. The second incident cost far more in sales: the company estimated about **A$180 million** of lost sales in the first six days. For a supermarket, availability is the visible cost.

My design principle: **fast recovery has to be safe recovery.** Switching a system back on before checking it for intruder leftovers can bring the attacker back and cause a second outage. So each tool below makes a restore decision more explicit.

## How the tools fit together

```mermaid
flowchart LR
    L["Security logs<br/>(synthetic)"] --> H["log_hunter.py<br/>finds intruder leftovers"]
    H --> F["Findings"]
    F --> G["recovery_gate.py<br/>GO / HOLD / NO-GO per host"]
    C["Reviewer checklist<br/>and notes"] --> G
    G --> P["restore_planner.py<br/>order and blockers"]
    D["System dependencies<br/>(invented)"] --> P
    P --> R["Restore plan"]
```

| Tool | Question it answers | Main idea |
|---|---|---|
| [`log_hunter.py`](docs/tool-a-log-hunter.md) | Did someone leave something behind? | Looks for new accounts, admin changes, scheduled tasks, new services and cleared logs. Does **not** rely on failed logons, because stolen valid credentials leave none. |
| [`recovery_gate.py`](docs/recovery-gate.md) | Is this host safe enough to restore? | Findings plus a human checklist give GO, HOLD or NO-GO. Every finding needs a written reviewer note. |
| [`restore_planner.py`](docs/restore-planner.md) | What can come back first, and what is holding the rest up? | Respects dependencies, treats unknown hosts as blocked, and ranks the biggest blockers. |

## What is in the repo

| Folder | Contents |
|---|---|
| `docs/` | [Public timeline](docs/timeline.md), [impact analysis](docs/impact-analysis.md), and one page per tool |
| `src/` | The three tools, and a script that makes the synthetic log |
| `sample_data/` | Synthetic security log, example gate files, example system dependencies |
| `tests/` | 31 unit tests |

## Try it

Python 3, no extra packages. Tested with Python 3.14 on macOS.

```
python3 -m unittest discover -s tests
python3 src/log_hunter.py sample_data/sample_security_log.jsonl --format json > findings.json
python3 src/recovery_gate.py findings.json sample_data/gate_SRV-APP-01.json
python3 src/restore_planner.py sample_data/systems.json findings.json sample_data/gate_SRV-*.json
```

With the sample data the log hunter reports 9 findings, the gate says NO-GO for the attacked server and GO for the cleaned one, and the planner says 3 of 6 systems can be restored now, with `inventory_app` as the biggest blocker.

## Key facts from public sources

Every number has a source label in the [impact analysis](docs/impact-analysis.md) (Company, Media, My calculation or Claim).

- About 14 million Australian customer records were in the accessed database. The company said card details, bank details and passwords were not affected.
- Estimated sales impact of about A$180 million for 8-13 December. This is a sales estimate, not a profit loss.
- Online shopping was closed from 8 December. The CEO said it would not return before 2027 and would come back in stages once safe.
- Unknown as of 30 December 2026: how the attackers got in, who they are, the final cost, and the full restore date.

## What I learned

- Containing an attack (switching systems off) is fast. Knowing when each system is safe to switch on again is the slow part.
- Do not depend on one signal. Failed logons are easy to miss, so the log hunter looks at what an intruder tends to leave behind.
- A restore decision should be written down and explainable, with a reason for every accepted risk.
- Connected systems fail together, so the order of recovery matters as much as the speed.

## Limits

- All logs, hosts and dependencies are synthetic, and thresholds are guesses that were not tuned on real traffic.
- The tools trust the reviewer's notes and cannot check that a password was really reset or a backup really clean.
- They have no model of time, staff or capacity, and no partial or degraded restore.
- They would not have prevented this incident. They model the recovery decision only.

## Author

Yuna Kim, Bachelor of Information Technology (Cyber Security), Macquarie University. Built in December 2026 as a portfolio project.
