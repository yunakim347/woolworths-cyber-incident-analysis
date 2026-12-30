import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import recovery_gate as rg

ALL = {k: True for k in rg.CHECKLIST}

def F(sev, rule="r", host="H", time="t1"):
    return {"severity": sev, "rule": rule, "host": host, "time": time, "attack": "", "summary": "s"}

class GateTests(unittest.TestCase):
    def test_clean_host_is_go(self):
        self.assertEqual(rg.evaluate([], {"host": "H", "checklist": ALL})[0], "GO")

    def test_unresolved_high_is_no_go(self):
        self.assertEqual(rg.evaluate([F("high")], {"host": "H", "checklist": ALL})[0], "NO-GO")

    def test_unresolved_medium_is_hold(self):
        self.assertEqual(rg.evaluate([F("medium")], {"host": "H", "checklist": ALL})[0], "HOLD")

    def test_resolved_with_note_is_accepted(self):
        gate = {"host": "H", "checklist": ALL,
                "resolved_findings": [{"time": "t1", "rule": "r", "note": "removed"}]}
        self.assertEqual(rg.evaluate([F("high")], gate)[0], "GO")

    def test_resolved_without_note_is_not_accepted(self):
        gate = {"host": "H", "checklist": ALL,
                "resolved_findings": [{"time": "t1", "rule": "r", "note": "  "}]}
        self.assertEqual(rg.evaluate([F("high")], gate)[0], "NO-GO")

    def test_other_hosts_findings_are_ignored(self):
        self.assertEqual(rg.evaluate([F("high", host="OTHER")], {"host": "H", "checklist": ALL})[0], "GO")

    def test_missing_blocking_item_is_no_go(self):
        c = dict(ALL); c["credentials_reset"] = False
        self.assertEqual(rg.evaluate([], {"host": "H", "checklist": c})[0], "NO-GO")

    def test_missing_review_item_is_hold(self):
        c = dict(ALL); del c["owner_approval"]
        self.assertEqual(rg.evaluate([], {"host": "H", "checklist": c})[0], "HOLD")

    def test_unknown_item_is_hold(self):
        c = dict(ALL); c["credentails_reset"] = True
        self.assertEqual(rg.evaluate([], {"host": "H", "checklist": c})[0], "HOLD")

if __name__ == "__main__":
    unittest.main()
