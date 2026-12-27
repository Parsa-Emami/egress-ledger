from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from check import unique_object
from hubble import compare

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
POLICY = json.loads((EX / "approved.json").read_text())
FLOW = json.loads((EX / "hubble.jsonl").read_text())["flow"]


def assess(*flows):
    events = "\n".join(json.dumps({"flow": f}) for f in flows)
    return compare(POLICY, events, unique_object)


class HubbleTests(unittest.TestCase):
    def test_namespace_kind_and_protocol(self):
        for field, value in (("namespace", "other"), ("kind", "StatefulSet")):
            entry = deepcopy(FLOW)
            endpoint = entry["source"]
            (endpoint if field == "namespace" else endpoint["workloads"][0])[field] = value
            findings, coverage = assess(FLOW, entry, entry)
            self.assertEqual(coverage, {"compared": 3, "unique": 2, "excluded": {}})
            self.assertEqual(len(findings), 1)
            self.assertIn(value, findings[0]["workload"])
        self.assertEqual(assess(dict(FLOW, l4={"TCP": {"destination_port": 53}}))[0][0]["protocol"], "TCP")

    def test_incomplete_visibility(self):
        for change in ({"source": {}}, {"destination": {"workloads": [{}, {}]}},
                       {"l4": {"TCP": {"destination_port": True}}}, {"l4": {}},
                       {"traffic_direction": "UNKNOWN"}, {"is_reply": None}, {"verdict": None}):
            self.assertEqual(assess(FLOW, {**FLOW, **change})[0], [{"code": "incomplete_visibility"}])
        self.assertTrue(assess()[0])
        self.assertTrue(assess(dict(FLOW, verdict="DROPPED"))[0])

    def test_exclusions(self):
        findings, counts = assess(FLOW, dict(FLOW, is_reply=True), dict(FLOW, verdict="DROPPED"),
                                  dict(FLOW, traffic_direction="INGRESS"))
        self.assertFalse(findings)
        self.assertEqual(counts["excluded"], {"excluded_drop": 1, "excluded_reply": 1, "excluded_ingress": 1})

    def test_cli(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "flows"
            for raw, code in [((EX / "hubble.jsonl").read_text(), 0),
                              ('{"flow":{"private":"omit-me"}}', 1),
                              ('{"flow":{},"flow":{}}', 2), ("bad json", 2), (" " * 2097153, 2)]:
                path.write_text(raw)
                result = subprocess.run([sys.executable, str(ROOT / "check.py"), str(EX / "approved.json"),
                                         "--hubble", str(path)], capture_output=True, text=True, timeout=10)
                self.assertEqual((result.returncode, result.stderr), (code, ""))
                self.assertNotIn("omit-me", result.stdout)
                self.assertIn("findings", json.loads(result.stdout))
