import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import log_hunter as lh  # noqa: E402

TZ = timezone(timedelta(hours=11))
T0 = datetime(2026, 12, 10, 2, 0, 0, tzinfo=TZ)


def E(minutes, event_id, **kw):
    t = T0 + timedelta(minutes=minutes)
    return {"_t": t, "time": t.isoformat(), "event_id": event_id, "host": "H1", **kw}


class HunterTests(unittest.TestCase):
    def test_three_failures_do_not_alert(self):
        ev = [E(i, 4625, ip="1.1.1.1") for i in range(3)]
        self.assertEqual(lh.detect_bruteforce(ev), [])

    def test_five_failures_alert_medium(self):
        ev = [E(i, 4625, ip="1.1.1.1") for i in range(5)]
        f = lh.detect_bruteforce(ev)
        self.assertEqual([x["severity"] for x in f], ["medium"])

    def test_failures_then_success_is_high(self):
        ev = [E(i, 4625, ip="1.1.1.1") for i in range(6)] + [E(7, 4624, ip="1.1.1.1", user="admin")]
        f = lh.detect_bruteforce(ev)
        self.assertEqual(f[0]["rule"], "bruteforce_success")

    def test_failures_spread_over_hours_do_not_alert(self):
        ev = [E(i * 60, 4625, ip="1.1.1.1") for i in range(6)]
        self.assertEqual(lh.detect_bruteforce(ev), [])

    def test_only_administrators_group_is_high(self):
        ev = [E(0, 4732, target_user="x", group="Users", user="a"),
              E(1, 4732, target_user="y", group="Administrators", user="a")]
        f = lh.detect_single_events(ev)
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["rule"], "admin_group_add")

    def test_chain_detected_and_not_for_other_account(self):
        ev = [E(0, 4720, user="a", target_user="new1"),
              E(5, 4732, user="a", target_user="new1", group="Administrators"),
              E(0, 4720, user="a", target_user="new2")]
        chains = lh.detect_persistence_chain(ev)
        self.assertEqual(len(chains), 1)
        self.assertIn("new1", chains[0]["summary"])

    def test_chain_not_detected_after_window(self):
        ev = [E(0, 4720, user="a", target_user="n"),
              E(180, 4732, user="a", target_user="n", group="Administrators")]
        self.assertEqual(lh.detect_persistence_chain(ev), [])

    def test_chain_found_without_any_failed_logons(self):
        ev = [E(0, 4624, user="stolen_admin", ip="9.9.9.9"),
              E(3, 4720, user="stolen_admin", target_user="n"),
              E(4, 4732, user="stolen_admin", target_user="n", group="Administrators")]
        self.assertEqual(lh.detect_bruteforce(ev), [])
        self.assertEqual(len(lh.hunt(ev)) >= 2, True)
        self.assertTrue(any(f["rule"] == "persistence_chain" for f in lh.hunt(ev)))

    def test_persistence_without_account_creation_is_flagged(self):
        ev = [E(0, 4698, user="svc", task="T"), E(1, 7045, user="svc", service="S")]
        self.assertEqual(sorted(f["rule"] for f in lh.hunt(ev)),
                         ["scheduled_task_created", "service_installed"])

    def test_audit_log_cleared_is_high(self):
        f = lh.detect_single_events([E(0, 1102, user="x")])
        self.assertEqual((f[0]["rule"], f[0]["severity"]), ("audit_log_cleared", "high"))

    def test_bad_lines_are_skipped(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as f:
            f.write('not json\n{"event_id": 4720}\n\n'
                    '{"time": "2026-12-10T02:00:00+11:00", "event_id": 4720, "host": "H", "target_user": "z"}\n')
            name = f.name
        try:
            self.assertEqual(len(lh.load_events(name)), 1)
        finally:
            os.unlink(name)


if __name__ == "__main__":
    unittest.main()
