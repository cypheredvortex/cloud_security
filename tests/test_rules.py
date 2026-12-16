"""Offline logic tests on synthetic events. NOT a measure of real detection rate."""
import re, sys, pathlib, importlib.util, unittest
from unittest.mock import Mock, patch
root = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(root/"detection"))
from rules import CLOUDTRAIL, CORRELATION
spec = importlib.util.spec_from_file_location("soar", root/"response/custom-soar.py")
soar = importlib.util.module_from_spec(spec); spec.loader.exec_module(soar)
def match(ev):
    return {r[1] for r in CLOUDTRAIL if all(re.search(rx, str(ev.get(f, ""))) for f, rx in r[6].items())}
class T(unittest.TestCase):
    def test_hits(self):
        self.assertIn("trail_stop", match({"eventName": "StopLogging"}))
        self.assertIn("admin_attach", match({"eventName": "AttachUserPolicy", "requestParameters.policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}))
    def test_benign(self):
        self.assertEqual(match({"eventName": "GetObject"}), set())
        self.assertNotIn("admin_attach", match({"eventName": "AttachUserPolicy", "requestParameters.policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}))
    def test_ids(self):
        ids = [r[0] for r in CLOUDTRAIL] + [r[0] for r in CORRELATION]
        self.assertEqual(len(ids), len(set(ids)))
    def test_protected_user(self):
        a = {"rule": {"id": "100109"}, "data": {"aws": {"userIdentity": {"type": "IAMUser", "userName": "pfa-admin", "accessKeyId": "x"}}}}
        conf = {"managed_user": "pfa-dev"}
        self.assertIsNone(soar.plan(a, conf))
        a["data"]["aws"]["userIdentity"]["userName"] = "pfa-dev"
        self.assertEqual(soar.plan(a, conf)[0], "disable_key")

    def test_containment_targets(self):
        conf = {"trail_name": "pfa-trail", "managed_buckets": ["pfa-data"],
                "target_private_ip": "10.20.1.2", "target_instance_id": "i-test"}
        cases = [
            ({"rule": {"id": "100104"}, "data": {"aws": {"eventName": "StopLogging",
              "requestParameters": {"name": "pfa-trail"}}}}, "restart_trail"),
            ({"rule": {"id": "100121"}, "data": {"aws": {"requestParameters":
              {"bucketName": "pfa-data"}}}}, "block_public"),
            ({"rule": {"id": "100302"}, "agent": {"ip": "10.20.1.2"}}, "isolate"),
        ]
        for alert, action in cases:
            with self.subTest(action=action):
                self.assertEqual(soar.plan(alert, conf)[0], action)
                self.assertIsNone(soar.plan(alert, {}))

    def test_dry_run_creates_ticket_without_action(self):
        import json
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            config = base / "conf.json"
            config.write_text(json.dumps({"dry_run": True, "trail_name": "pfa-trail",
                "managed_user": "pfa-dev", "managed_buckets": ["pfa-data"],
                "target_private_ip": "10.20.1.2", "target_instance_id": "i-test"}))
            cases = [
                ("100109", "disable_key", {"data": {"aws": {"userIdentity": {
                    "type": "IAMUser", "userName": "pfa-dev", "accessKeyId": "test"}}}}),
                ("100121", "block_public", {"data": {"aws": {"requestParameters": {
                    "bucketName": "pfa-data"}}}}),
                ("100104", "restart_trail", {"data": {"aws": {"eventName": "StopLogging",
                    "requestParameters": {"name": "pfa-trail"}}}}),
                ("100302", "isolate", {"agent": {"ip": "10.20.1.2"}}),
            ]
            with patch.object(soar, "BASE", base), patch.object(soar, "CONF", config), patch.object(soar, "execute") as execute:
                for rule_id, action, fields in cases:
                    with self.subTest(action=action):
                        event = base / "event.json"
                        event.write_text(json.dumps({"id": rule_id, "rule": {"id": rule_id,
                            "level": 14, "description": action, "groups": ["pfa"]}, **fields}))
                        soar.main(event)
                        self.assertTrue((base / f"pfa_tickets/INC-{rule_id}.md").exists())
                execute.assert_not_called()
            records = [json.loads(line) for line in (base / "pfa_soar.jsonl").read_text().splitlines()]
            self.assertEqual([(row["action"]["name"], row["result"]) for row in records],
                             [(action, "dry-run") for _, action, _ in cases])
            self.assertEqual(records[2]["action"]["trail_name"], "pfa-trail")

    def test_containment_api_actions(self):
        boto = Mock()
        client = boto.Session.return_value.client.return_value
        flags = dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy",
                               "RestrictPublicBuckets"), True)
        cases = [
            ("restart_trail", {"trail_name": "pfa-trail"}, "cloudtrail", "start_logging", {"Name": "pfa-trail"}),
            ("block_public", {"bucket": "pfa-data"}, "s3", "put_public_access_block",
             {"Bucket": "pfa-data", "PublicAccessBlockConfiguration": flags}),
            ("disable_key", {"user": "pfa-dev", "key": "test"}, "iam", "update_access_key",
             {"UserName": "pfa-dev", "AccessKeyId": "test", "Status": "Inactive"}),
            ("isolate", {"instance_id": "i-test"}, "ec2", "modify_instance_attribute",
             {"InstanceId": "i-test", "Groups": ["sg-test"]}),
        ]
        with patch.dict(sys.modules, {"boto3": boto}):
            for action, args, service, method, kwargs in cases:
                with self.subTest(action=action):
                    boto.reset_mock()
                    soar.execute(action, args, {"region": "eu-west-3", "quarantine_sg": "sg-test"})
                    boto.Session.return_value.client.assert_called_once_with(service)
                    getattr(client, method).assert_called_once_with(**kwargs)

class Anomaly(unittest.TestCase):
    MA, US = {"countryCode": "MA", "lat": 34.0, "lon": -6.8}, {"countryCode": "US", "lat": 40.7, "lon": -74.0}
    def ev(self, arn="arn:aws:iam::1:user/a", kind="IAMUser", ip="8.8.8.8"):
        return {"sourceIPAddress": ip, "userIdentity": {"type": kind, "arn": arn}}
    def test_travel(self):
        st = {}
        self.assertEqual(soar.anomalies(self.ev(), self.MA, st, {}, 0), [])
        self.assertEqual(soar.anomalies(self.ev(), self.US, st, {}, 600), ["unusual_country", "impossible_travel"])
        self.assertEqual(soar.anomalies(self.ev(), self.MA, st, {}, 300), [])
    def test_instance_creds(self):
        e = self.ev("arn:aws:sts::1:assumed-role/r/i-0abc", "AssumedRole")
        self.assertEqual(soar.anomalies(e, self.MA, {}, {}, 0), ["instance_creds_external"])
        self.assertEqual(soar.anomalies(e, self.MA, {}, {"lab_ips": ["8.8.8.8"]}, 0), [])

if __name__ == "__main__":
    unittest.main()
