import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import restore_planner as rp

def S(name, host, deps=()):
    return {"name": name, "host": host, "depends_on": list(deps)}

def run(systems, decisions):
    rows, blockers = rp.plan(systems, decisions)
    return {r["system"]: r for r in rows}, rows, blockers

class PlannerTests(unittest.TestCase):
    def test_order_respects_dependencies(self):
        systems = [S("c", "H3", ["b"]), S("b", "H2", ["a"]), S("a", "H1")]
        _, rows, _ = run(systems, {"H1": "GO", "H2": "GO", "H3": "GO"})
        names = [r["system"] for r in rows]
        self.assertEqual(names, ["a", "b", "c"])

    def test_all_go_all_restorable(self):
        by, _, blockers = run([S("a", "H1"), S("b", "H2", ["a"])], {"H1": "GO", "H2": "GO"})
        self.assertTrue(all(r["restorable"] for r in by.values()))
        self.assertEqual(blockers, [])

    def test_own_gate_blocks(self):
        by, _, _ = run([S("a", "H1")], {"H1": "NO-GO"})
        self.assertFalse(by["a"]["restorable"])
        self.assertEqual(by["a"]["why"], "own gate: NO-GO")

    def test_blocked_dependency_blocks_children(self):
        systems = [S("a", "H1"), S("b", "H2", ["a"]), S("c", "H3", ["b"])]
        by, _, _ = run(systems, {"H1": "HOLD", "H2": "GO", "H3": "GO"})
        self.assertFalse(by["b"]["restorable"])
        self.assertFalse(by["c"]["restorable"])
        self.assertEqual(by["b"]["why"], "waiting for a")
        self.assertEqual(by["c"]["why"], "waiting for b")

    def test_independent_system_is_not_blocked(self):
        systems = [S("a", "H1"), S("x", "HX")]
        by, _, _ = run(systems, {"H1": "NO-GO", "HX": "GO"})
        self.assertTrue(by["x"]["restorable"])

    def test_host_without_gate_is_not_assessed_and_blocked(self):
        by, _, _ = run([S("a", "H1")], {})
        self.assertEqual(by["a"]["gate"], "NOT ASSESSED")
        self.assertFalse(by["a"]["restorable"])

    def test_blockers_ranked_by_downstream_count(self):
        systems = [S("a", "H1"), S("b", "H2", ["a"]), S("c", "H3", ["a"]), S("z", "HZ")]
        _, _, blockers = run(systems, {"H1": "NO-GO", "H2": "GO", "H3": "GO", "HZ": "HOLD"})
        self.assertEqual(blockers[0][0], "a")
        self.assertEqual(blockers[0][1], ["b", "c"])
        self.assertEqual(blockers[1], ("z", []))

    def test_diamond_dependency(self):
        systems = [S("a", "H1"), S("b", "H2", ["a"]), S("c", "H3", ["a"]), S("d", "H4", ["b", "c"])]
        by, _, _ = run(systems, {"H1": "GO", "H2": "GO", "H3": "HOLD", "H4": "GO"})
        self.assertTrue(by["b"]["restorable"])
        self.assertFalse(by["d"]["restorable"])
        self.assertEqual(by["d"]["why"], "waiting for c")

    def test_cycle_is_rejected(self):
        with self.assertRaises(ValueError):
            rp.plan([S("a", "H1", ["b"]), S("b", "H2", ["a"])], {})

    def test_unknown_dependency_is_rejected(self):
        with self.assertRaises(ValueError):
            rp.plan([S("a", "H1", ["ghost"])], {})

    def test_duplicate_name_is_rejected(self):
        with self.assertRaises(ValueError):
            rp.plan([S("a", "H1"), S("a", "H2")], {})

if __name__ == "__main__":
    unittest.main()
