"""Test the offline replay evidence and its correlation boundary."""

import json
import unittest
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from demo.lab import Lab, SCENARIOS, detect, fixtures


class DemoTests(unittest.TestCase):
    def test_full_suite_links_evidence_and_persists_resource_state(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "lab.sqlite3"
            lab = Lab(path)
            run_ids = {scenario: lab.replay(scenario) for scenario in SCENARIOS}
            lab = Lab(path)
            expected = [(100109, "Inactive"), (100121, "Accès bloqué"),
                        (100104, "Active"), (100205, "Inactive"), (100111, None)]
            for run_id, (rule, state) in zip(run_ids.values(), expected):
                with self.subTest(rule=rule):
                    report = lab.report(run_id)
                    incident, = report["incidents"]
                    self.assertEqual(incident["rule"]["id"], rule)
                    self.assertEqual(incident["current_state"], state)
                    self.assertEqual(incident["event_id"], report["events"][-1]["id"])
                    self.assertTrue(lab.verify(incident["ticket"]))
                    self.assertIsNotNone(lab.report(run_id)["incidents"][0]["verified"])
            metrics = lab.overview()["metrics"]
            self.assertEqual((metrics["events"], metrics["alerts"], metrics["actions"]), (27, 5, 4))
            self.assertEqual((metrics["detected"], metrics["trials"]), (4, 4))
            self.assertEqual((metrics["false_positives"], metrics["baseline"]), (1, 4))

    def test_correlation_requires_same_ip_and_time_window(self):
        events = fixtures("bulk")
        start = datetime.now(timezone.utc)
        for split_address, spacing in [(True, 1), (False, 8), (False, 1)]:
            with self.subTest(split_address=split_address, spacing=spacing):
                history = defaultdict(deque)
                matches = []
                for index, event in enumerate(events):
                    event["aws"]["sourceIPAddress"] = "192.0.2.12" if split_address and index == 19 else "192.0.2.11"
                    matches.append(detect(event, json.dumps(event), start + timedelta(seconds=index * spacing), history))
                self.assertEqual(matches[:-1], [100120] * 19)
                self.assertEqual(matches[-1], 100120 if split_address or spacing == 8 else 100205)
