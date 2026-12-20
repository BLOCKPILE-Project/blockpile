"""Tests of the analyzer, with invented reports. No model is called.

    python -m unittest tests.test_analyzer
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agents.analyzer import analyzer
from agents.analyzer.models import Judgment, Judgments

DENIED = "cat: /srv/secret: Permission denied"


def step(name, minute, status=0, out=None, err="", attack="T1005",
         ability=None, command=None):
    raw = {"link_id": f"{name}{minute}", "ability_id": ability or name,
           "command": command or name, "plaintext_command": command or name,
           "delegated": f"2026-12-20T10:{minute:02}:00Z",
           "run": f"2026-12-20T10:{minute:02}:05Z", "status": status,
           "platform": "linux", "executor": "sh", "pid": 1,
           "description": "", "name": name,
           "attack": {"tactic": "x", "technique_name": "x",
                      "technique_id": attack}}
    if out is not None:
        raw["output"] = {"stdout": out, "stderr": err, "exit_code": ""}
    return raw


def report(name, steps, hour="10"):
    return {"name": name, "start": f"2026-12-20T{hour}:00:00Z",
            "host_group": [{"paw": "p", "host": "lab"}],
            "steps": {"p": {"steps": steps}}, "skipped_abilities": []}


def fake_model(technique_id, content):
    """Answers like a good model: denied means stopped."""
    answers = []
    for block in content.split("=== S")[1:]:
        denied = "Permission denied" in block
        answers.append(Judgment(
            step="S" + block.split(" ===")[0],
            outcome="stopped" if denied else "achieved",
            evidence="Permission denied" if denied else "token", reason="r"))
    return Judgments(judgments=answers)


class AnalyzerTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(analyzer, "OUTPUT_DIR", self.folder))

    def run_on(self, *reports, model=fake_model, **options):
        paths = []
        for i, data in enumerate(reports):
            paths.append(self.folder / f"r{i}.json")
            paths[-1].write_text(json.dumps(data), encoding="utf-8")
        with patch.object(analyzer, "_ask_model", model):
            return analyzer.run_analyzer(paths, **options)

    def test_blocked_attack_gets_100(self):
        runs = [report(f"d{i}", [
            step("steal", 1, 0, "token"),
            step("D3-LFP defense", 2, 0, "OK", attack="D3-LFP"),
            step("D3-LFP success_check", 3, 0, "OK", attack="D3-LFP"),
            # Exit status 0, but the output shows that it was denied
            step("steal", 4, 0, "", DENIED)], hour=f"1{i}") for i in range(3)]
        result = self.run_on(*runs)[0]
        self.assertEqual((result.score, result.confidence), (100, "high"))

    def test_attack_that_still_works_gets_0(self):
        result = self.run_on(
            report("base", [step("steal", 1, 0, "token")]),
            report("def", [step("D3-LFP defense", 2, attack="D3-LFP"),
                           step("steal", 3, 0, "token")], "11"))[0]
        self.assertEqual(result.score, 0)

    def test_half_blocked(self):
        runs = [report(f"r{i}", [
            step("steal", 1, 0, "token"), step("D3-LFP", 2),
            step("steal", 3, 0, "token" if i else "", "" if i else DENIED)],
            hour=f"1{i}") for i in range(2)]
        self.assertEqual(self.run_on(*runs)[0].score, 50)

    def test_attack_broken_without_defense_gives_no_score(self):
        result = self.run_on(report("r", [
            step("steal", 1, 1, "", DENIED), step("D3-LFP", 2),
            step("steal", 3, 1, "", DENIED)]))[0]
        self.assertIsNone(result.score)
        self.assertEqual(result.confidence, "none")

    def test_no_baseline_is_low_confidence(self):
        result = self.run_on(report("r", [
            step("D3-LFP", 2), step("steal", 3, 1, "", DENIED)]))[0]
        self.assertEqual((result.score, result.confidence), (100, "low"))

    def test_eviction_uses_success_check(self):
        result = self.run_on(report("r", [
            step("start miner", 1),
            step("D3-PT defense", 2, attack="D3-PT"),
            step("D3-PT success_check", 3, 0, attack="D3-PT")]))[0]
        self.assertEqual(result.score, 100)
        self.assertNotEqual(result.confidence, "high")

    def test_rollback_ends_the_defense(self):
        result = self.run_on(report("r", [
            step("steal", 1, 0, "token"), step("D3-LFP", 2, command="a"),
            step("steal", 3, 1, "", DENIED),
            step("D3-LFP", 4, command="undo"),
            step("steal", 5, 0, "token")]))[0]
        self.assertEqual(result.score, 100)

    def test_stockpile_cleanup_is_not_an_attack(self):
        ability = next(
            a for a in json.loads(
                analyzer_stockpile().read_text(encoding="utf-8"))
            if a["cleanup"] == "rm -rf staged" and a["platform"] == "linux")
        result = self.run_on(report("r", [
            step("stage", 1, 0, ability=ability["id"]), step("D3-LFP", 2),
            step("stage", 3, 1, ability=ability["id"]),
            step("stage", 4, 0, ability=ability["id"],
                 command="rm -rf staged")]))[0]
        self.assertEqual(result.score, 100)

    def test_invented_evidence_is_not_used(self):
        def liar(technique_id, content):
            answers = fake_model(technique_id, content)
            for judgment in answers.judgments:
                judgment.evidence = "not in the log"
            return answers
        result = self.run_on(report("r", [
            step("steal", 1, 0, "token"), step("D3-LFP", 2),
            step("steal", 3, 1, "", DENIED)]), model=liar)[0]
        self.assertIsNone(result.score)

    def test_event_logs_and_report_count_once(self):
        steps = [step("steal", 1, 0, "token"), step("D3-LFP", 2),
                 step("steal", 3, 1, "", DENIED)]
        events = [{
            "plaintext_command": s["plaintext_command"],
            "delegated_timestamp": s["delegated"], "status": s["status"],
            "agent_metadata": {"paw": "p", "host": "lab"},
            "ability_metadata": {"ability_id": s["ability_id"],
                                 "ability_name": s["name"]},
            "operation_metadata": {"operation_name": "r",
                                   "operation_start": "2026-12-20T10:00:00Z"},
            "attack_metadata": s["attack"],
            **({"output": s["output"]} if "output" in s else {}),
        } for s in steps]
        result = self.run_on(report("r", steps), events)[0]
        self.assertEqual(result.score, 100)
        self.assertEqual(len(result.attacks[0].attempts), 2)

    def test_defense_outside_the_operation(self):
        result = self.run_on(
            report("base", [step("steal", 1, 0, "token")]),
            report("def", [step("steal", 1, 1, "", DENIED)], "11"),
            defended={"r1.json": "D3-LFP"})[0]
        self.assertEqual(result.score, 100)

    def test_three_separate_operations(self):
        base = report("1", [step("steal", 1, 0, "token")], "10")
        after = report("3", [step("steal", 1, 1, "", DENIED)], "12")
        named = report("2", [step("D3-LFP defense", 1, attack="D3-LFP")], "11")
        unnamed = report("2", [step("protect file", 1)], "11")
        for result in (
            self.run_on(base, named, after)[0],
            self.run_on(base, unnamed, after,
                        defense_reports={"r1.json": "D3-LFP"})[0],
        ):
            attack, = result.attacks
            self.assertEqual((attack.success_before, attack.success_after,
                              result.score), (1, 0, 100))

    def test_baseline_after_a_restored_machine(self):
        result = self.run_on(
            report("2", [step("D3-LFP", 1)], "11"),
            report("3", [step("steal", 1, 1, "", DENIED)], "12"),
            report("1", [step("steal", 1, 0, "token")], "13"),
            baseline={"r2.json"})[0]
        self.assertEqual(result.attacks[0].success_before, 1)
        self.assertEqual(result.score, 100)

    def test_no_defense_explains_what_to_do(self):
        with self.assertRaisesRegex(ValueError, "steal"):
            self.run_on(report("r", [step("steal", 1)]))


def analyzer_stockpile():
    from integrations.caldera.stockpile_client import STOCKPILE_FILE
    return STOCKPILE_FILE


if __name__ == "__main__":
    unittest.main()
