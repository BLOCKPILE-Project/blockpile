"""Tests of the Analyzer, with invented Caldera reports. No model is
called and Caldera is not needed.

    python -m unittest tests.test_analyzer -v
"""
import base64
import unittest
from unittest.mock import patch

from agents.analyzer.analyzer import (
    analyze_reports,
    discover_reports,
    format_result,
)
from agents.analyzer.reports import REPO_ROOT

T = "2026-12-21T10:00:{:02d}Z"


def b64(text):
    return base64.b64encode(text.encode()).decode()


def step(name, minute, status=0, err="", tid="T1552.003",
         tactic="credential-access", cmd="cat /home/v/.h", ability="h1"):
    return {"ability_id": ability, "name": name, "command": b64(cmd),
            "status": status,
            "output": {"stdout": "" if status else "secret", "stderr": err,
                       "exit_code": status},
            "delegated": T.format(minute), "run": T.format(minute + 1),
            "attack": {"tactic": tactic, "technique_id": tid,
                       "technique_name": name}}


def defense(minute, status=0, out="SUCCESS: done", tid="D3-LFP",
            tactic="isolate", cmd="export TARGET_PATH=/home/v/.h; "
            "bash defense.sh && bash success_check.sh"):
    return {"ability_id": "def", "name": f"{tid} defense", "command": b64(cmd),
            "status": status,
            "output": {"stdout": out, "stderr": "", "exit_code": status},
            "delegated": T.format(minute), "run": T.format(minute + 1),
            "attack": {"tactic": tactic, "technique_id": tid,
                       "technique_name": "x"}}


def check(minute, ok=True, tid="D3-TESTD", tactic="detect"):
    return {"ability_id": "chk", "name": f"{tid} success_check",
            "command": b64("bash success_check.sh"), "status": 0 if ok else 1,
            "output": {"stdout": "SUCCESS: seen" if ok else "ERROR: nothing",
                       "stderr": "", "exit_code": 0 if ok else 1},
            "delegated": T.format(minute), "run": T.format(minute + 1),
            "attack": {"tactic": tactic, "technique_id": tid,
                       "technique_name": "x"}}


def report(steps, name="op", start=None, adversary="a", user="kali"):
    return {"name": name, "start": start or T.format(0),
            "adversary": {"adversary_id": adversary},
            "host_group": [{"paw": "p", "host": "kali", "username": user}],
            "steps": {"p": {"steps": steps}}, "skipped_abilities": []}


READ_OK = step("Read history", 0)
DENIED = step("Read history", 30, 1, "cat: /home/v/.h: Permission denied")
STILL_OK = step("Read history", 30)


def run(*reports):
    result = analyze_reports(list(reports), output_dir="/nonexistent")
    print("\n" + format_result(result))
    return result


class TestPrevent(unittest.TestCase):
    def test_blocked_attack_passes(self):
        r = run(report([READ_OK]), report([defense(10)]), report([DENIED]))
        self.assertEqual((r.tactic, r.score, r.route),
                         ("Isolate", 100.0, "passed"))
        self.assertIn("/home/v/.h", " ".join(r.evidence))

    def test_attack_that_still_works_fails(self):
        r = run(report([READ_OK]), report([defense(10)]), report([STILL_OK]))
        self.assertEqual((r.verdict, r.route), ("FAIL", "reimplement"))
        for secret in ("Read history", "cat /home/v/.h", "T1552"):
            self.assertNotIn(secret, r.defense_feedback)

    def test_one_operation_with_the_defense_inside(self):
        r = run(report([READ_OK, defense(10), DENIED]))
        self.assertEqual(r.score, 100.0)

    def test_partial_score(self):
        second = step("Copy history", 31, ability="h2",
                      cmd="cp /home/v/.h /tmp/x")
        r = run(report([READ_OK, dict(second, delegated=T.format(1),
                                      run=T.format(2))]),
                report([defense(10)]), report([DENIED, second]))
        self.assertEqual(r.verdict, "PARTIAL")

    def test_harden_by_tactic_in_report(self):
        d = defense(10, tid="D3-TESTH", tactic="harden")
        r = run(report([READ_OK]), report([d]), report([DENIED]))
        self.assertEqual((r.tactic, r.route), ("Harden", "passed"))

    def test_event_logs_format(self):
        events = [{"command": b64("whoami"), "status": 0,
                   "delegated_timestamp": T.format(0),
                   "finished_timestamp": T.format(1),
                   "agent_metadata": {"paw": "p", "host": "kali"},
                   "ability_metadata": {"ability_id": "w",
                                        "ability_name": "whoami"},
                   "attack_metadata": {"tactic": "discovery",
                                       "technique_id": "T1033"}}]
        r = run(events, report([defense(10)]))
        self.assertEqual(r.steps_total, 0)   # whoami was before the defense


class TestRoute(unittest.TestCase):
    def test_attack_failed_before_the_defense_is_rerun(self):
        early = dict(DENIED, delegated=T.format(0), run=T.format(1))
        r = run(report([early]), report([defense(10)]), report([DENIED]))
        self.assertEqual(r.route, "rerun")

    def test_refused_values_is_rebind(self):
        r = run(report([READ_OK]), report([defense(10, 2, "ERROR: Missing")]),
                report([DENIED]))
        self.assertEqual(r.route, "rebind")

    def test_other_resource_is_rebind(self):
        other = defense(10, cmd="export TARGET_PATH=/srv/other; bash defense.sh")
        r = run(report([READ_OK]), report([other]), report([STILL_OK]))
        self.assertEqual(r.route, "rebind")

    def test_other_user_after_is_rerun(self):
        r = run(report([READ_OK], user="kali"), report([defense(10)]),
                report([DENIED], user="root"))
        self.assertEqual(r.route, "rerun")

    def test_failed_defense_is_reimplement(self):
        r = run(report([READ_OK]), report([defense(10, 1, "ERROR: no root")]),
                report([DENIED]))
        self.assertEqual(r.route, "reimplement")
        self.assertIn("defense step itself failed", r.warnings[0])

    def test_no_defense_in_reports(self):
        with self.assertRaisesRegex(ValueError, "No defense step"):
            run(report([READ_OK]))


class TestSuccessCheck(unittest.TestCase):
    def detect_defense(self):
        return defense(10, tid="D3-TESTD", tactic="detect",
                       cmd="bash defense.sh")

    def test_detect_passes_when_check_after_attack_passes(self):
        r = run(report([READ_OK]), report([self.detect_defense()]),
                report([STILL_OK]), report([check(40)]))
        self.assertEqual((r.tactic, r.route), ("Detect", "passed"))

    def test_detect_fails_when_check_after_attack_fails(self):
        r = run(report([READ_OK]), report([self.detect_defense()]),
                report([STILL_OK]), report([check(40, ok=False)]))
        self.assertEqual((r.verdict, r.route), ("FAIL", "reimplement"))

    def test_detect_check_before_the_attack_does_not_count(self):
        d = defense(10, tid="D3-TESTD", tactic="detect")  # defense && check
        r = run(report([READ_OK]), report([d]), report([STILL_OK]))
        self.assertEqual((r.verdict, r.route), ("INCONCLUSIVE", "rerun"))

    def test_evict_attack_first_uses_check(self):
        d = defense(10, tid="D3-PT", tactic="evict")
        r = run(report([READ_OK]), report([d]))
        self.assertEqual((r.tactic, r.route), ("Evict", "passed"))

    def test_restore_failed_check(self):
        d = defense(10, 1, "ERROR: still broken", tid="D3-TESTR",
                    tactic="restore")
        r = run(report([READ_OK]), report([d]))
        self.assertNotEqual(r.route, "passed")


class TestCaldera(unittest.TestCase):
    def caldera(self, reports):
        ops = [{"id": r["name"], "name": r["name"]} for r in reports]
        by_id = {r["name"]: r for r in reports}
        return (patch("integrations.caldera.caldera_api.list_operations",
                      lambda: ops),
                patch("integrations.caldera.caldera_api.fetch_report",
                      lambda i: by_id[i]))

    def test_finds_the_test_of_each_defense(self):
        pt = defense(70, tid="D3-PT", tactic="evict")
        a, b = self.caldera([
            report([READ_OK], "old", "2026-12-09T09:00:00Z", "other"),
            report([READ_OK], "1-before", T.format(0), "hist"),
            report([defense(10)], "2-defense", T.format(10), "def"),
            report([DENIED], "3-after", T.format(30), "hist"),
            report([pt], "pt", "2026-12-21T11:00:00Z", "x")])
        with a, b:
            lfp = [r["name"] for r in discover_reports("d3-lfp")]
            pt_found = [r["name"] for r in discover_reports("D3-PT")]
            none = discover_reports("D3-DF")
        self.assertEqual(lfp, ["1-before", "2-defense", "3-after"])
        self.assertEqual(pt_found[-1], "pt")
        self.assertEqual(none, [])

    def test_finds_a_success_check_after_the_attack(self):
        d = defense(10, tid="D3-TESTD", tactic="detect", cmd="bash defense.sh")
        a, b = self.caldera([report([READ_OK], "b", T.format(0), "h"),
                             report([d], "d", T.format(10), "x"),
                             report([STILL_OK], "a", T.format(30), "h"),
                             report([check(40)], "v", T.format(40), "y")])
        with a, b:
            names = [r["name"] for r in discover_reports("D3-TESTD")]
        self.assertEqual(names, ["b", "d", "a", "v"])

    def test_operation_names_are_fetched(self):
        a, b = self.caldera([report([READ_OK], "1-b"),
                             report([defense(10)], "2-d"),
                             report([DENIED], "3-a")])
        with a, b, patch("integrations.caldera.caldera_api.find_operation",
                         lambda ref: {"id": ref, "name": ref}):
            r = run("1-b", "2-d", "3-a")
        self.assertEqual(r.route, "passed")

    def test_real_reports_if_present(self):
        files = sorted((REPO_ROOT / "output" / "D3-LFP" / "reports")
                       .glob("*.json")) or sorted(
            (REPO_ROOT / "samples").glob("*_report.json"))
        if len(files) < 2:
            self.skipTest("no saved reports of D3-LFP")
        r = analyze_reports(files)
        print("\n" + format_result(r))
        self.assertIsNotNone(r.score)


if __name__ == "__main__":
    unittest.main()
