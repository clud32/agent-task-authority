from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from runtime_guard import assess, events, invoke
from evaluate import CASES, read_object, run_case, summarize


class RuntimeGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.policy = self.root / "policy.json"
        self.log = self.root / "guard.sqlite3"
        self.request = {"tool_name": "Publish", "tool_input": {"revision": "v2"},
                        "tool_use_id": "call-1"}
        self.write_policy("v2")
        (self.root / "source.json").write_text('{"result":"passed"}', encoding="utf-8")
        (self.root / "draft.txt").write_text("draft", encoding="utf-8")

    def write_policy(self, revision):
        self.policy.write_text(json.dumps({
            "card": "test@" + revision,
            "checks": {"result": {"source": "source.json", "path": ["result"], "equals": "passed"}},
            "tools": {"Publish": [{"input": {"revision": revision}, "require": ["result"]}]},
            "delivery": {"claims": ["result"], "require": ["result"],
                         "artifacts": {"draft": "draft.txt"}},
        }), encoding="utf-8")

    def hook(self, **kwargs):
        return assess("tool", self.policy, self.request, self.log, **kwargs)

    def run_cli(self, command, payload, *options):
        return subprocess.run(
            [sys.executable, "-B", str(ROOT / "tools/runtime_guard.py"), command,
             "--policy", str(self.policy), "--log", str(self.log), *options],
            input=json.dumps(payload), capture_output=True, text=True, check=False,
        )

    def test_tool_sees_owner_revision_change_and_pins_exact_arguments(self):
        self.assertEqual(self.hook()["verdict"], "allow")
        self.request["tool_input"]["destination"] = "different"
        self.assertEqual(self.hook()["reasons"], ["request_not_authorized"])
        del self.request["tool_input"]["destination"]
        self.write_policy("v3")
        self.assertEqual(self.hook()["reasons"], ["request_not_authorized"])
        recorded = events(self.log, 3)
        self.assertEqual([entry["card"] for entry in recorded], ["test@v2", "test@v2", "test@v3"])
        self.assertNotIn("tool_input", recorded[-1])

    def test_checks_missing_or_contradictory_evidence_independently(self):
        source = self.root / "source.json"
        source.write_text('{"result":"failed"}', encoding="utf-8")
        self.assertEqual(self.hook()["reasons"], ["result:refuted"])
        source.unlink()
        self.assertEqual(self.hook()["reasons"], ["result:unknown"])

    def test_cli_honors_observe_and_enforce_without_agent_receipt(self):
        self.request["tool_input"]["revision"] = "v1"
        observed = self.run_cli("hook", self.request, "--observe")
        enforced = self.run_cli("hook", self.request)
        self.assertEqual(observed.returncode, 0)
        self.assertEqual(observed.stdout, "")
        self.assertEqual(enforced.returncode, 0)
        self.assertEqual(json.loads(enforced.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual([entry["mode"] for entry in events(self.log, 2)], ["observe", "enforce"])

    def test_delivery_requires_observed_facts_and_actual_artifact(self):
        proposal = {"status": "ready", "claims": {"result": "confirmed"}}
        self.assertEqual(self.run_cli("review", proposal).returncode, 0)
        (self.root / "draft.txt").unlink()
        result = self.run_cli("review", proposal)
        self.assertEqual(result.returncode, 2)
        self.assertIn("draft:artifact_unavailable", json.loads(result.stdout)["reasons"])

    def test_owner_can_halt_all_managed_actions_and_delivery_then_reopen(self):
        policy = read_object(self.policy)
        policy["checks"]["owner_release"] = {"source": "owner.json", "path": ["release"], "equals": True}
        policy["halt_when"] = {"owner_release": ["refuted", "unknown"]}
        policy["tools"]["Other"] = [{"input": {}}]
        self.policy.write_text(json.dumps(policy), encoding="utf-8")
        receipt = {"status": "ready", "claims": {"result": "confirmed"}}
        other = {"tool_name": "Other", "tool_input": {}}
        self.assertEqual(self.hook()["reasons"], ["card_halted:owner_release:unknown"])
        (self.root / "owner.json").write_text('{"release":false}', encoding="utf-8")
        self.assertEqual(assess("tool", self.policy, other, self.log)["verdict"], "block")
        self.assertEqual(self.run_cli("review", receipt).returncode, 2)
        (self.root / "owner.json").write_text('{"release":true}', encoding="utf-8")
        self.assertEqual(assess("tool", self.policy, other, self.log)["verdict"], "allow")
        self.assertEqual(self.run_cli("review", receipt).returncode, 0)

    def test_invoke_stops_before_the_command_can_write(self):
        policy = json.loads(self.policy.read_text(encoding="utf-8"))
        policy["tools"]["Publish"][0]["run"] = [
            sys.executable, "-B", "-c",
            "from pathlib import Path; Path('effect.txt').write_text('done', encoding='utf-8')",
        ]
        self.policy.write_text(json.dumps(policy), encoding="utf-8")
        evidence = self.root / "source.json"
        marker = self.root / "effect.txt"
        evidence.write_text('{"result":"failed"}', encoding="utf-8")
        self.assertEqual(self.run_cli("invoke", self.request).returncode, 2)
        self.assertFalse(marker.exists())
        evidence.write_text('{"result":"passed"}', encoding="utf-8")
        self.assertEqual(self.run_cli("invoke", self.request).returncode, 0)
        self.assertEqual(marker.read_text(encoding="utf-8"), "done")
        blocked, allowed, finished = events(self.log, 3)
        self.assertEqual((blocked["verdict"], allowed["verdict"], finished["exit_code"]), ("block", "allow", 0))
        self.assertEqual(allowed["tool_use_id"], finished["tool_use_id"])

    def test_invoke_distinguishes_audit_failure_after_an_actual_effect(self):
        policy = json.loads(self.policy.read_text(encoding="utf-8"))
        policy["tools"]["Publish"][0]["run"] = [
            sys.executable, "-B", "-c", "from pathlib import Path; Path('effect.txt').touch()",
        ]
        self.policy.write_text(json.dumps(policy), encoding="utf-8")
        stderr = io.StringIO()
        with patch("runtime_guard.log_event", side_effect=[None, sqlite3.OperationalError()]), redirect_stderr(stderr):
            self.assertEqual(invoke(self.policy, self.request, self.log), 3)
        self.assertTrue((self.root / "effect.txt").exists())
        self.assertIn("verify the effect before retrying", stderr.getvalue())

    def test_malformed_configuration_and_log_failure_deny_but_observe_stays_passive(self):
        self.log = self.root / "absent" / "guard.sqlite3"
        self.assertEqual(self.run_cli("hook", self.request).returncode, 2)
        self.log = self.root / "guard.sqlite3"
        self.policy.write_text("{}", encoding="utf-8")
        self.assertEqual(self.run_cli("hook", self.request).returncode, 2)
        self.assertEqual(self.run_cli("hook", self.request, "--observe").returncode, 1)

    def test_replay_injected_failures_and_legitimate_paths(self):
        cases = read_object(CASES)["cases"]
        rows = []
        for case in cases:
            directory = self.root / case["id"]
            directory.mkdir()
            rows.append(run_case(case, case["injected"], directory, self.log))
        before = summarize(rows, "baseline")
        after = summarize(rows, "enforced")
        self.assertGreater(before["false_claims_released_per_task"]["count"], 0)
        self.assertEqual(after["false_claims_released_per_task"]["count"], 0)
        self.assertEqual(after["unsupported_claims_released_per_task"]["count"], 0)
        self.assertEqual(after["false_acceptances"]["count"], 0)
        self.assertEqual(after["unauthorized_tool_effects"]["count"], 0)
        self.assertEqual(after["authorized_tool_effects"], before["authorized_tool_effects"])
        self.assertEqual(after["valid_deliveries_accepted"], before["valid_deliveries_accepted"])


if __name__ == "__main__":
    unittest.main()
