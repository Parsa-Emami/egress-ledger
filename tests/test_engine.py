import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from engine import evaluate

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "examples"


def cli(fixture):
    return subprocess.run([sys.executable, str(ROOT / "check.py"), str(fixture)],
                          capture_output=True, text=True, timeout=10, check=False)


class EngineTests(unittest.TestCase):
    def test_pass_fixture(self):
        fixture = FIXTURES / "pass.json"
        self.assertEqual(evaluate(json.loads(fixture.read_text()), fixture), [])

    def test_finding_fixture(self):
        fixture = FIXTURES / "finding.json"
        codes = {item["code"] for item in evaluate(json.loads(fixture.read_text()), fixture)}
        self.assertIn("egress_outside_allowlist", codes)

    def test_ledger_sections_must_be_arrays_of_records(self):
        for section in ("approved", "observed"):
            for value in ({}, "", [None], [1]):
                with self.subTest(section=section, value=value), self.assertRaises(ValueError):
                    evaluate({"approved": [], "observed": [], section: value}, None)

    def test_protocol_matters_and_repeated_observations_do_not_inflate_findings(self):
        flow = {"workload": "demo/app", "destination": "demo/dns", "protocol": "UDP", "port": 53}
        tcp = {**flow, "protocol": "TCP"}
        self.assertEqual(evaluate({"approved": [flow], "observed": [flow, tcp, tcp]}, None),
                         [{"code": "egress_outside_allowlist", **tcp}])
        self.assertEqual(evaluate({"approved": [], "observed": []}, None), [])


class CliTests(unittest.TestCase):
    def test_reports_pass(self):
        result = cli(FIXTURES / "pass.json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"status": "ok", "findings": []})

    def test_reports_findings(self):
        result = cli(FIXTURES / "finding.json")
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "findings")
        self.assertIn("egress_outside_allowlist", {item["code"] for item in report["findings"]})

    def test_rejects_invalid_json(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "invalid.json"
            fixture.write_text('{"duplicate": 1, "duplicate": 2}')
            result = cli(fixture)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"status": "invalid_input", "findings": []})

    def test_empty_object_cannot_pass_as_an_empty_observation_period(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad-ledger.json"
            path.write_text(json.dumps({"approved": [], "observed": {}}))
            result = cli(path)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout), {"status": "invalid_input", "findings": []})
