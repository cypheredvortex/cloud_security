"""Offline logic tests on synthetic events. NOT a measure of real detection rate."""
import re, sys, pathlib, importlib.util, unittest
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
        self.assertIsNone(soar.plan(a, {"protected_users": ["pfa-admin"]}))
        a["data"]["aws"]["userIdentity"]["userName"] = "pfa-dev"
        self.assertEqual(soar.plan(a, {"protected_users": ["pfa-admin"]})[0], "disable_key")

class Anomaly(unittest.TestCase):
    MA, US = {"countryCode": "MA", "lat": 34.0, "lon": -6.8}, {"countryCode": "US", "lat": 40.7, "lon": -74.0}
    def ev(self, arn="arn:aws:iam::1:user/a", kind="IAMUser", ip="8.8.8.8"):
        return {"sourceIPAddress": ip, "userIdentity": {"type": kind, "arn": arn}}
    def test_travel(self):
        st = {}
        self.assertEqual(soar.anomalies(self.ev(), self.MA, st, {}, 0), [])
        self.assertEqual(soar.anomalies(self.ev(), self.US, st, {}, 600), ["unusual_country", "impossible_travel"])
    def test_instance_creds(self):
        e = self.ev("arn:aws:sts::1:assumed-role/r/i-0abc", "AssumedRole")
        self.assertEqual(soar.anomalies(e, self.MA, {}, {}, 0), ["instance_creds_external"])
        self.assertEqual(soar.anomalies(e, self.MA, {}, {"lab_ips": ["8.8.8.8"]}, 0), [])

if __name__ == "__main__":
    unittest.main()
