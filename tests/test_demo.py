"""Test the offline replay evidence and its correlation boundary."""

import json
import unittest
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from demo.lab import CORE_SCENARIOS, Lab, detect, fixtures


class DemoTests(unittest.TestCase):
    def test_guided_replay_runs_each_operation_only_at_its_stage(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "guided.sqlite3"
            lab = Lab(path)
            run_id = lab.prepare("storage")
            self.assertEqual(lab.report(run_id)["events"], [])
            self.assertFalse(lab.advance(run_id, "detect"))
            self.assertTrue(lab.advance(run_id, "collect"))
            self.assertTrue(lab.advance(run_id, "collect"))
            self.assertEqual(len(lab.report(run_id)["events"]), 1)
            self.assertEqual(lab.overview()["metrics"]["trials"], 0)
            self.assertTrue(lab.advance(run_id, "detect"))
            incident, = lab.report(run_id)["incidents"]
            self.assertEqual(incident["rule"]["id"], 100121)
            self.assertIsNone(incident["ticket"])
            self.assertTrue(lab.advance(run_id, "ticket"))
            self.assertTrue(lab.advance(run_id, "ticket"))
            incident, = lab.report(run_id)["incidents"]
            self.assertIsNotNone(incident["notified"])
            self.assertIn(incident["ticket"], incident["notification"])
            self.assertEqual(incident["current_state"], "Accès public")
            self.assertEqual(incident["probe_before"], "Lecture anonyme de l’objet témoin autorisée")
            self.assertEqual(lab.overview()["metrics"]["actions"], 0)
            self.assertFalse(lab.verify(incident["ticket"]))
            lab = Lab(path)
            self.assertTrue(lab.advance(run_id, "respond"))
            incident, = lab.report(run_id)["incidents"]
            self.assertEqual(incident["current_state"], "Accès bloqué")
            self.assertTrue(lab.advance(run_id, "verify"))
            report = lab.report(run_id)
            self.assertEqual(report["run"]["stage"], 5)
            self.assertIsNotNone(report["incidents"][0]["verified"])
            self.assertEqual(report["incidents"][0]["probe_after"], "Lecture anonyme de l’objet témoin refusée")

    def test_full_suite_links_evidence_and_persists_resource_state(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "lab.sqlite3"
            lab = Lab(path)
            run_ids = {scenario: lab.replay(scenario) for scenario in CORE_SCENARIOS}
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

    def test_behavioral_detection_has_offline_intelligence_evidence(self):
        with TemporaryDirectory() as temp:
            lab = Lab(Path(temp) / "travel.sqlite3")
            report = lab.report(lab.replay("travel"))
            alert, = report["incidents"]
            self.assertEqual(alert["rule"]["id"], 100402)
            self.assertEqual(alert["event_id"], report["events"][1]["id"])
            self.assertEqual(alert["indicator"], "192.0.2.42")
            self.assertIsNone(alert["action"])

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
