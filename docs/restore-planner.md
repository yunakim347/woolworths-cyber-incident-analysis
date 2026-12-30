# Restore planner

A small Python tool (standard library only) that answers the availability question: **which systems can be switched back on now, in what order, and what is holding the rest up?**

## Why this exists

In December 2026 the biggest cost of the Woolworths incidents was **availability**: online shopping and back-end systems stopped, and the company estimated about A$180 million of lost sales in six days (see the [impact analysis](impact-analysis.md)). Media reported more than 20 systems down, including inventory and delivery systems (see the [timeline](timeline.md)). The CEO said services would return in stages once they were known to be safe.

Restoring many connected systems is not one decision. Each system depends on others, and each must be judged safe. This tool models that in a simple way. It is **my own learning model**. Woolworths has not published its real systems or dependencies, so the example below is **invented**.

## The pipeline

```
log_hunter.py     finds signs of intruder activity in logs      (evidence)
recovery_gate.py  decides GO / HOLD / NO-GO for one host        (is it safe?)
restore_planner.py  combines hosts and dependencies             (what first, what is blocked?)
```

## How to run

```
python3 src/log_hunter.py sample_data/sample_security_log.jsonl --format json > findings.json
python3 src/restore_planner.py sample_data/systems.json findings.json sample_data/gate_SRV-*.json
```

`systems.json` lists each system, the host it runs on, and what it depends on. One gate file is given per host.

## Rules

- A system can be restored now only if **its host got GO** from the recovery gate **and everything it depends on can be restored too**.
- A host with no gate file is **NOT ASSESSED** and counts as blocked. Unknown is treated as unsafe.
- The order puts dependencies first. A system with several dependencies comes after the deepest one.
- The tool lists the **biggest blockers**: failing systems ranked by how many other systems they hold up. These are the best places to spend effort first.
- Bad input (a dependency on an unknown system, a duplicate name, or a dependency cycle) stops the tool with an error.

Exit codes: `0` = everything can be restored, `1` = some systems are blocked, `3` = input error.

## Example result (synthetic)

With the sample files, 3 of 6 systems can be restored: `identity_service`, `product_database` and `loyalty_service`. `inventory_app` fails its gate (the attack scenario from the log hunter's sample log), and `delivery_routing` and `online_shop` also cannot start: their hosts have no gate file yet (NOT ASSESSED), and they both depend on `inventory_app`. The planner names `inventory_app` as the biggest blocker, since it holds up two other systems. Even if those two hosts passed their gates, they would still have to wait for it.

This echoes the public picture of the incident: shop and delivery systems stayed down while the systems behind them were recovered. It is only an echo, because the dependencies are invented.

## Limits

- The dependency list is invented. Real systems have many more links, and some links are optional or can run in a reduced mode. This tool only has "works" or "does not work".
- It ignores time, staff and capacity. It does not estimate how long each system takes to restore.
- It trusts the gate files, which trust the reviewer (see the limits in [recovery-gate.md](recovery-gate.md)).
- A GO is a recommendation for a person, not an automatic switch-on.
