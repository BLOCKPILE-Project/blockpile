"""Tests of the Analyzer, with invented Caldera reports. No model is
called and Caldera is not needed.

    python -m unittest tests.test_analyzer -v
"""
import base64
import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from agents.analyzer import reports as reports_module
from agents.analyzer.analyzer import (
    analyze_reports,
    discover_reports,
    failed_attempts,
    find_reports,
    format_result,
    save_analysis,
)
from agents.analyzer.library import add_to_library, ability_id
from agents.analyzer.reports import REPO_ROOT

T = "2026-12-21T10:00:{:02d}Z"


def b64(text):
    return base64.b64encode(text.encode()).decode()


def step(name, second, status=0, err="", tid="T1552.003",
         tactic="credential-access", cmd="cat /home/v/.h", ability="h1",
         end=None, exit_code=None):
    return {"ability_id": ability, "name": name, "command": b64(cmd),
            "status": status,
            "output": {"stdout": "" if status else "secret", "stderr": err,
                       "exit_code": status if exit_code is None else exit_code},
            "delegated": T.format(second),
            "run": T.format(second + 1 if end is None else end),
            "attack": {"tactic": tactic, "technique_id": tid,
                       "technique_name": name}}


def defense(second, status=0, out="SUCCESS: done", tid="D3-LFP",
            tactic="isolate", cmd="export TARGET_PATH=/home/v/.h; "
            "bash defense.sh && bash success_check.sh", end=None,
            exit_code=None):
    return {"ability_id": "def", "name": f"{tid} defense", "command": b64(cmd),
            "status": status,
            "output": {"stdout": out, "stderr": "",
                       "exit_code": status if exit_code is None else exit_code},
            "delegated": T.format(second),
            "run": T.format(second + 1 if end is None else end),
            "attack": {"tactic": tactic, "technique_id": tid,
                       "technique_name": "x"}}


def check(second, ok=True, tid="D3-TESTD", tactic="detect"):
    return {"ability_id": "chk", "name": f"{tid} success_check",
            "command": b64("bash success_check.sh"), "status": 0 if ok else 1,
            "output": {"stdout": "SUCCESS: seen" if ok else "ERROR: nothing",
                       "stderr": "", "exit_code": 0 if ok else 1},
            "delegated": T.format(second), "run": T.format(second + 1),
            "attack": {"tactic": tactic, "technique_id": tid,
                       "technique_name": "x"}}


def rollback(second, tid="D3-LFP", tactic="isolate"):
    return {"ability_id": "rb", "name": f"{tid} rollback",
            "command": b64("bash rollback.sh"), "status": 0,
            "output": {"stdout": "SUCCESS: Rollback complete", "stderr": "",
                       "exit_code": 0},
            "delegated": T.format(second), "run": T.format(second + 1),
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
    result = analyze_reports(list(reports))
    print("\n" + format_result(result))
    return result


class Base(unittest.TestCase):
    """Every test gets its own empty output folder."""
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.out = self.tmp / "output"
        self.out.mkdir()
        p = patch.object(reports_module, "OUTPUT_DIR", self.out)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write_scripts(self, tid, when=None):
        folder = self.out / tid
        folder.mkdir(parents=True, exist_ok=True)
        for name in ("defense", "success_check", "rollback"):
            (folder / f"{name}.sh").write_text(f"#!/bin/bash\necho {name}\n")
        if when:
            ts = datetime.fromisoformat(when.replace("Z", "+00:00")).timestamp()
            os.utime(folder / "defense.sh", (ts, ts))
        return folder


# -- a defense that prevents the attack ----------------------------------
class TestPrevent(Base):
    def test_blocked_attack_passes(self):
        r = run(report([READ_OK]), report([defense(10)]), report([DENIED]))
        self.assertEqual((r.tactic, r.score, r.route),
                         ("Isolate", 100.0, "passed"))
        self.assertEqual(r.phases["after"], 1)
        self.assertEqual(r.phases["before"], 1)

    def test_attack_that_still_works_fails(self):
        r = run(report([READ_OK]), report([defense(10)]), report([STILL_OK]))
        self.assertEqual((r.verdict, r.route), ("FAIL", "reimplement"))
        for secret in ("Read history", "cat /home/v/.h", "T1552"):
            self.assertNotIn(secret, r.defense_feedback)

    def test_one_operation_with_the_defense_inside(self):
        r = run(report([READ_OK, defense(10), DENIED]))
        self.assertEqual(r.score, 100.0)

    def test_order_of_the_reports_does_not_matter(self):
        r = run(report([DENIED]), report([defense(10)]), report([READ_OK]))
        self.assertEqual(r.route, "passed")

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

    def test_no_baseline_is_scored_with_a_warning(self):
        r = run(report([defense(10)]), report([DENIED]))
        self.assertEqual(r.route, "passed")
        self.assertTrue(any("without the defense" in w for w in r.warnings))

    def test_attack_after_the_rollback_is_a_baseline(self):
        later = step("Read history", 50)
        r = run(report([defense(10), DENIED, rollback(40), later]))
        self.assertEqual(r.phases["no_defense"], 1)
        self.assertEqual(r.route, "passed")

    def test_missing_file_is_not_called_a_broken_attack(self):
        # An evicted or restored file gives "No such file": not a bug
        gone = step("Read history", 30, 1, "cat: /home/v/.h: No such file "
                    "or directory")
        r = run(report([READ_OK]), report([defense(10)]), report([gone]))
        self.assertNotIn("attack_broken", " ".join(r.evidence))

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
        self.assertEqual(r.phases["before"], 1)


# -- a defense that acts while the attack is running ----------------------
class TestDuring(Base):
    def test_attack_stopped_in_the_middle_passes(self):
        # The attack starts at 5 and runs until 15; the defense at 10
        # kills it (exit 137). Nothing ran after the defense
        long_ok = step("Exfil loop", 0, ability="x1", tactic="exfiltration",
                       end=3)
        killed = step("Exfil loop", 5, 1, "Killed", ability="x1",
                      tactic="exfiltration", end=15, exit_code=137)
        d = defense(10, tid="D3-TESTI", tactic="isolate",
                    cmd="bash defense.sh")
        r = run(report([long_ok]), report([killed, d]))
        self.assertEqual(r.phases["during"], 1)
        self.assertEqual((r.score, r.route), (100.0, "passed"))
        self.assertIn("stopped in the middle", " ".join(r.evidence))

    def test_attack_that_kept_running_fails(self):
        long_ok = step("Exfil loop", 0, ability="x1", end=3)
        survived = step("Exfil loop", 5, ability="x1", end=15)
        d = defense(10, tid="D3-TESTI", tactic="isolate",
                    cmd="bash defense.sh")
        r = run(report([long_ok]), report([survived, d]))
        self.assertEqual(r.route, "reimplement")
        self.assertIn("already running", r.defense_feedback)

    def test_attack_that_ended_before_the_defense_was_ready_is_not_judged(self):
        d = defense(10, tid="D3-TESTI", tactic="isolate",
                    cmd="bash defense.sh", end=20)
        early = step("Read history", 8, end=12)    # done at 12, ready at 20
        r = run(report([READ_OK]), report([early, d]), report([DENIED]))
        self.assertTrue(any("still starting" in w for w in r.warnings))
        self.assertEqual(r.route, "passed")

    def test_detector_that_reports_during_the_attack_passes(self):
        # A monitor runs from 10 to 40 and reports the attack at 20
        d = defense(10, tid="D3-TESTD", tactic="detect",
                    cmd="bash defense.sh", end=40,
                    out="ALERT: suspicious read detected")
        r = run(report([READ_OK]), report([d, step("Read history", 20)]))
        self.assertEqual((r.tactic, r.route), ("Detect", "passed"))

    def test_evict_kills_a_running_attack(self):
        d = defense(10, tid="D3-PT", tactic="evict")
        killed = step("Implant", 5, 1, "Terminated", ability="i1",
                      tactic="persistence", end=15, exit_code=143)
        r = run(report([step("Implant", 0, ability="i1", end=2)]),
                report([killed, d]))
        self.assertEqual((r.tactic, r.route), ("Evict", "passed"))


# -- a defense judged by its success_check ---------------------------------
class TestSuccessCheck(Base):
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

    def test_detect_is_not_punished_for_letting_the_attack_run(self):
        r = run(report([READ_OK]), report([self.detect_defense()]),
                report([STILL_OK]), report([check(40)]))
        self.assertEqual(r.score, 100.0)

    def test_detect_check_before_the_attack_does_not_count(self):
        d = defense(10, tid="D3-TESTD", tactic="detect")  # defense && check
        r = run(report([READ_OK]), report([d]), report([STILL_OK]))
        self.assertEqual((r.verdict, r.route), ("INCONCLUSIVE", "rerun"))

    def test_evict_after_the_attack_uses_check(self):
        d = defense(10, tid="D3-PT", tactic="evict")
        r = run(report([READ_OK]), report([d]))
        self.assertEqual((r.tactic, r.route), ("Evict", "passed"))

    def test_restore_failed_defense_goes_back_to_implementer(self):
        d = defense(10, 1, "ERROR: still broken", tid="D3-TESTR",
                    tactic="restore")
        r = run(report([READ_OK]), report([d]))
        self.assertEqual(r.route, "reimplement")


# -- valid test or not ------------------------------------------------------
class TestRoute(Base):
    def test_attack_failed_without_the_defense_is_rerun(self):
        early = dict(DENIED, delegated=T.format(0), run=T.format(1))
        r = run(report([early]), report([defense(10)]), report([DENIED]))
        self.assertEqual(r.route, "rerun")

    def test_refused_values_is_rerun(self):
        r = run(report([READ_OK]),
                report([defense(10, 1, "ERROR: Missing", exit_code=2)]),
                report([DENIED]))
        self.assertEqual(r.route, "rerun")

    def test_other_resource_goes_back_to_implementer(self):
        other = defense(10, cmd="export TARGET_PATH=/srv/other; bash defense.sh")
        r = run(report([READ_OK]), report([other]), report([STILL_OK]))
        self.assertEqual(r.route, "reimplement")
        self.assertIn("different resource", r.defense_feedback)

    def test_other_user_with_the_defense_is_rerun(self):
        r = run(report([READ_OK], user="kali"), report([defense(10)]),
                report([DENIED], user="root"))
        self.assertEqual(r.route, "rerun")

    def test_failed_defense_is_reimplement(self):
        r = run(report([READ_OK]), report([defense(10, 1, "ERROR: no root")]),
                report([DENIED]))
        self.assertEqual(r.route, "reimplement")

    def test_no_defense_in_reports(self):
        with self.assertRaisesRegex(ValueError, "No defense step"):
            run(report([READ_OK]))

    def test_timeline_tells_the_whole_story(self):
        r = run(report([READ_OK]), report([defense(10)]), report([DENIED]))
        actors = [line.split()[1] for line in r.timeline]
        self.assertEqual(actors, ["attack", "defense", "defense", "attack"])


# -- only reports of the current scripts -------------------------------------
class TestCaldera(Base):
    def caldera(self, reports):
        ops = [{"id": r["name"], "name": r["name"], "start": r["start"]}
               for r in reports]
        by_id = {r["name"]: r for r in reports}
        return (patch("integrations.caldera.caldera_api.list_operations",
                      lambda: ops),
                patch("integrations.caldera.caldera_api.fetch_report",
                      lambda i: by_id[i]))

    def test_operations_before_the_scripts_are_ignored(self):
        self.write_scripts("D3-LFP", when="2026-12-21T09:00:00Z")
        old = report([defense(10)], "old-defense", "2026-12-20T10:00:00Z")
        a, b = self.caldera([
            old,
            report([READ_OK], "1-before", T.format(0)),
            report([defense(10)], "2-defense", T.format(10)),
            report([DENIED], "3-after", T.format(30))])
        with a, b:
            names = [r["name"] for r in discover_reports("d3-lfp")]
        self.assertEqual(names, ["1-before", "2-defense", "3-after"])

    def test_no_test_of_the_new_scripts_yet(self):
        self.write_scripts("D3-LFP", when="2026-12-21T12:00:00Z")
        a, b = self.caldera([report([defense(10)], "old", T.format(10))])
        with a, b:
            self.assertEqual(discover_reports("D3-LFP"), [])

    def test_the_test_of_another_defense_is_ignored(self):
        pt = defense(40, tid="D3-PT", tactic="evict")
        a, b = self.caldera([report([defense(10)], "lfp", T.format(10)),
                             report([pt], "pt", T.format(40))])
        with a, b:
            names = [r["name"] for r in discover_reports("D3-LFP")]
        self.assertEqual(names, ["lfp"])

    def test_saved_reports_of_old_scripts_are_ignored(self):
        folder = self.write_scripts("D3-LFP", when="2026-12-21T12:00:00Z")
        saved = folder / "reports"
        saved.mkdir()
        (saved / "1.json").write_text(json.dumps(
            report([defense(10)], start=T.format(10))))
        self.assertEqual(find_reports("D3-LFP"), [])

    def test_operation_names_are_fetched(self):
        a, b = self.caldera([report([READ_OK], "1-b"),
                             report([defense(10)], "2-d"),
                             report([DENIED], "3-a")])
        with a, b, patch("integrations.caldera.caldera_api.find_operation",
                         lambda ref: {"id": ref, "name": ref}):
            r = run("1-b", "2-d", "3-a")
        self.assertEqual(r.route, "passed")


# -- the library and the history --------------------------------------------
class TestLibrary(Base):
    def test_passed_defense_goes_into_the_library(self):
        self.write_scripts("D3-LFP")
        r = run(report([READ_OK]), report([defense(10)]), report([DENIED]))
        library = self.tmp / "data"
        add_to_library(r, library_dir=library)
        index = json.loads((library / "library.json").read_text())
        self.assertEqual(index["D3-LFP"]["score"], 100.0)
        ability = (library / "abilities" / "blockpile-defense"
                   / f"{ability_id('D3-LFP', 'defense')}.yml").read_text()
        self.assertIn("TARGET_PATH=/home/v/.h", ability)
        self.assertTrue((library / "payloads" / "d3-lfp-defense.sh").exists())

    def test_failed_attempts_are_counted_until_a_pass(self):
        r = run(report([READ_OK]), report([defense(10)]), report([STILL_OK]))
        with patch("common.run_log.save_record", lambda *a: None):
            save_analysis(r)
            save_analysis(r)
        self.assertEqual(failed_attempts("D3-LFP"), 2)


# -- the workflow after Caldera ---------------------------------------------
class TestWorkflow(Base):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("GOOGLE_API_KEY", "test")   # never called
        try:
            import workflows.defense_workflow as wf
        except ImportError as error:
            raise unittest.SkipTest(f"workflow needs: {error}")
        cls.wf = wf

    def analyzed(self, after_step):
        result = run(report([READ_OK]), report([defense(10)]),
                     report([after_step]))
        with patch.object(self.wf, "run_analysis", lambda *a: result):
            return self.wf.analyzer_step({"technique_id": "D3-LFP"})

    def test_pass_goes_to_the_library(self):
        update = self.analyzed(DENIED)
        self.assertEqual(self.wf.after_analyzer(update), "library")

    def test_fail_goes_back_to_the_implementer_with_feedback(self):
        update = self.analyzed(STILL_OK)
        self.assertEqual(self.wf.after_analyzer(update), "implementer")
        self.assertTrue(update["implementer_feedback"])
        self.assertEqual(update["review_attempts"], 0)

    def test_gives_up_after_too_many_failed_tests(self):
        with patch.object(self.wf, "failed_attempts", lambda t: 3):
            update = self.analyzed(STILL_OK)
        self.assertEqual(update["status"], "failed_in_caldera")

    def test_no_reports_yet_waits_for_caldera(self):
        with patch.object(self.wf, "run_analysis", lambda *a: None):
            update = self.wf.analyzer_step({"technique_id": "D3-LFP"})
        self.assertEqual(update["status"], "waiting_for_caldera")

    def test_compatible_stops_before_caldera(self):
        self.assertEqual(self.wf.after_compatibility(
            {"status": "waiting_for_caldera"}), self.wf.END)


class TestRealReports(unittest.TestCase):
    def test_real_reports_if_present(self):
        files = sorted((REPO_ROOT / "output" / "D3-LFP" / "reports")
                       .glob("*.json"))
        if len(files) < 2:
            self.skipTest("no saved reports of D3-LFP")
        r = analyze_reports(files)
        print("\n" + format_result(r))
        self.assertIsNotNone(r.score)


if __name__ == "__main__":
    unittest.main()
