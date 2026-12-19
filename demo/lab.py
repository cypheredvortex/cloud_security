"""Collect, correlate and respond to fixed synthetic events in a local lab."""

import importlib.util
import json
import re
import sqlite3
from collections import defaultdict, deque
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import perf_counter
from uuid import uuid4

from detection.rules import CLOUDTRAIL, CORRELATION, SPECIAL


spec = importlib.util.spec_from_file_location(
    "pfa_soar", Path(__file__).resolve().parents[1] / "response" / "custom-soar.py"
)
soar = importlib.util.module_from_spec(spec)
spec.loader.exec_module(soar)

CONFIG = {"trail_name": "pfa-trail", "managed_user": "pfa-dev", "managed_buckets": ["pfa-data-demo"]}
IDENTITY = {"type": "IAMUser", "userName": "pfa-dev", "accessKeyId": "demo-key"}
ACTIONS = {
    "disable_key": ("PB1", "Clé IAM", "Désactiver la clé", "Active", "Inactive"),
    "block_public": ("PB2", "Bucket S3", "Bloquer l’accès public", "Accès public", "Accès bloqué"),
    "restart_trail": ("PB3", "Trail CloudTrail", "Rétablir la journalisation", "Arrêtée", "Active"),
}
SCENARIOS = {
    "iam": ("Privilèges IAM", "Une politique administrateur apparaît dans le journal IAM.", 100109, 1),
    "storage": ("Bucket exposé", "Une modification de politique rend le stockage public.", 100121, 1),
    "logging": ("Journalisation interrompue", "Le flux d’audit signale l’arrêt d’un trail.", 100104, 1),
    "bulk": ("Lectures S3 groupées", "Vingt lectures depuis une même adresse déclenchent une corrélation.", 100205, 20),
    "baseline": ("Activité de référence", "Quatre opérations autorisées, dont une modification de politique S3.", None, 4),
}
RULES = [
    {"id": rid, "title": title, "level": level, "technique": technique, "false_positive": note,
     "logic": " · ".join(f"{field} : {pattern}" for field, pattern in conditions.items())
     + (f" · événement : {SPECIAL[key]}" if key in SPECIAL else "")}
    for rid, key, title, level, technique, _, conditions, note in CLOUDTRAIL
] + [
    {"id": rid, "title": title, "level": level, "technique": technique, "false_positive": note,
     "logic": f"{count} événements de la règle {base} par IP en {seconds} s"}
    for rid, title, level, technique, base, count, seconds, note in CORRELATION
]
RULE_BY_ID = {rule["id"]: rule for rule in RULES}

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY, scenario TEXT NOT NULL, created TEXT NOT NULL, expected INTEGER
);
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), sequence INTEGER NOT NULL,
    source TEXT NOT NULL, received TEXT NOT NULL, payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY, event_id TEXT NOT NULL REFERENCES events(id), rule INTEGER NOT NULL,
    detected TEXT NOT NULL, latency_ms REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS tickets (
    id TEXT PRIMARY KEY, alert_id TEXT NOT NULL UNIQUE REFERENCES alerts(id), created TEXT NOT NULL,
    action TEXT, resource TEXT, state_before TEXT, state_after TEXT, verified TEXT
);
CREATE TABLE IF NOT EXISTS resources (
    run_id TEXT NOT NULL REFERENCES runs(id), name TEXT NOT NULL, state TEXT NOT NULL,
    PRIMARY KEY (run_id, name)
);
CREATE INDEX IF NOT EXISTS events_run ON events(run_id, sequence);
CREATE INDEX IF NOT EXISTS alerts_event ON alerts(event_id);
"""


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def cloud(service, event, **fields):
    return {"integration": "aws", "aws": {"source": "cloudtrail", "eventName": event,
            "eventSource": f"{service}.amazonaws.com", "sourceIPAddress": "192.0.2.11", **fields}}


def fixtures(scenario):
    bucket = CONFIG["managed_buckets"][0]
    if scenario == "iam":
        return [cloud("iam", "AttachUserPolicy", userIdentity=IDENTITY, requestParameters={
            "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})]
    if scenario == "storage":
        return [cloud("s3", "PutBucketPolicy", requestParameters={"bucketName": bucket,
                     "bucketPolicy": json.dumps({"Statement": [{"Principal": "*"}]})})]
    if scenario == "logging":
        return [cloud("cloudtrail", "StopLogging", requestParameters={"name": CONFIG["trail_name"]})]
    if scenario == "bulk":
        return [cloud("s3", "GetObject", userIdentity=IDENTITY,
                      requestParameters={"bucketName": bucket, "key": f"objet-{index:02}"})
                for index in range(1, 21)]
    return [cloud("sts", "GetCallerIdentity"), cloud("dynamodb", "GetItem"),
            cloud("s3", "GetObject", requestParameters={"bucketName": bucket}),
            cloud("s3", "PutBucketPolicy", requestParameters={"bucketName": bucket,
                  "bucketPolicy": json.dumps({"Statement": [{"Principal": {"AWS": "pfa-dev"}}]})})]


def field(event, name):
    for part in name.split("."):
        event = event.get(part) if isinstance(event, dict) else None
    return event if isinstance(event, str) else ""


def detect(event, payload, event_time, history):
    aws = event["aws"]
    matches = []
    for rid, key, _, _, _, _, conditions, _ in CLOUDTRAIL:
        if all(re.search(pattern, field(aws, name)) for name, pattern in conditions.items()):
            if key not in SPECIAL or re.search(SPECIAL[key], payload):
                matches.append(rid)
    if not matches:
        return None
    for rid, _, _, _, base, count, seconds, _ in CORRELATION:
        if base not in matches:
            continue
        window = history[base, aws["sourceIPAddress"]]
        while window and (event_time - window[0]).total_seconds() > seconds:
            window.popleft()
        window.append(event_time)
        if len(window) == count:
            matches.append(rid)
    return max(matches, key=lambda rid: (RULE_BY_ID[rid]["level"], rid))


class Lab:
    def __init__(self, path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as db:
            db.executescript(SCHEMA)

    def connect(self):
        db = sqlite3.connect(self.path)
        db.execute("PRAGMA foreign_keys = ON")
        db.row_factory = sqlite3.Row
        return db

    def replay(self, scenario):
        run_id = uuid4().hex
        events = fixtures(scenario)
        history = defaultdict(deque)
        start = datetime.now(timezone.utc) - timedelta(seconds=len(events) - 1)
        with closing(self.connect()) as db, db:
            db.execute("INSERT INTO runs VALUES (?, ?, ?, ?)", (run_id, scenario, timestamp(), SCENARIOS[scenario][2]))
            for index, event in enumerate(events):
                received = timestamp()
                started = perf_counter()
                event_id = uuid4().hex
                event_time = start + timedelta(seconds=index)
                event["aws"].update(eventID=event_id, eventTime=event_time.isoformat())
                payload = json.dumps(event, ensure_ascii=False)
                db.execute("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?)",
                           (event_id, run_id, index, event["aws"]["eventSource"], received, payload))
                rid = detect(event, payload, event_time, history)
                if rid is None or RULE_BY_ID[rid]["level"] < 10:
                    continue
                alert_id = uuid4().hex
                db.execute("INSERT INTO alerts VALUES (?, ?, ?, ?, ?)",
                           (alert_id, event_id, rid, timestamp(), (perf_counter() - started) * 1000))
                plan = soar.plan({"rule": {"id": rid}, "data": event}, CONFIG)
                action = resource = before = after = None
                if plan:
                    action, target = plan
                    resource = "/".join(target.values())
                    _, _, _, before, after = ACTIONS[action]
                    db.execute("INSERT OR IGNORE INTO resources VALUES (?, ?, ?)", (run_id, resource, before))
                    db.execute("UPDATE resources SET state = ? WHERE run_id = ? AND name = ?",
                               (after, run_id, resource))
                db.execute("INSERT INTO tickets (id, alert_id, created, action, resource, state_before, state_after) "
                           "VALUES (?, ?, ?, ?, ?, ?, ?)",
                           ("INC-" + alert_id[:12], alert_id, timestamp(), action, resource, before, after))
        return run_id

    def verify(self, ticket):
        with closing(self.connect()) as db, db:
            result = db.execute("UPDATE tickets SET verified = COALESCE(verified, ?) WHERE id = ?", (timestamp(), ticket))
            return result.rowcount == 1

    def report(self, run_id):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN")
            run = db.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
            if run is None:
                return None
            events = [dict(row) for row in db.execute(
                "SELECT * FROM events WHERE run_id = ? ORDER BY sequence", (run_id,))]
            incidents = [dict(row) for row in db.execute("""
                SELECT a.*, t.id AS ticket, t.created, t.action, t.resource, t.state_before, t.state_after,
                       t.verified, resource.state AS current_state
                FROM alerts a JOIN events e ON e.id = a.event_id JOIN tickets t ON t.alert_id = a.id
                LEFT JOIN resources resource ON resource.run_id = e.run_id AND resource.name = t.resource
                WHERE e.run_id = ? ORDER BY e.sequence
            """, (run_id,))]
        for event in events:
            event["payload"] = json.loads(event["payload"])
        for incident in incidents:
            incident["rule"] = RULE_BY_ID[incident["rule"]]
            incident["response"] = ACTIONS.get(incident["action"])
        return {"mode": "synthetic-local", "run": dict(run), "events": events, "incidents": incidents}

    def overview(self):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN")
            runs = [dict(row) for row in db.execute("""
                SELECT r.*, COUNT(e.id) AS events, COUNT(a.id) AS alerts,
                       COUNT(DISTINCT CASE WHEN a.rule = r.expected THEN r.id END) AS detected,
                       COUNT(DISTINCT CASE WHEN a.id IS NOT NULL AND r.expected IS NULL THEN e.id END) AS false_positives
                FROM runs r JOIN events e ON e.run_id = r.id LEFT JOIN alerts a ON a.event_id = e.id
                GROUP BY r.id ORDER BY r.created DESC, r.rowid DESC LIMIT 100
            """)]
            metrics = dict(db.execute("""
                SELECT COUNT(DISTINCT e.id) AS events, COUNT(a.id) AS alerts, COUNT(t.action) AS actions,
                       COUNT(DISTINCT CASE WHEN r.expected IS NOT NULL THEN r.id END) AS trials,
                       COUNT(DISTINCT CASE WHEN a.rule = r.expected THEN r.id END) AS detected,
                       COUNT(DISTINCT CASE WHEN r.expected IS NULL THEN e.id END) AS baseline,
                       COUNT(DISTINCT CASE WHEN a.id IS NOT NULL AND r.expected IS NULL THEN e.id END) AS false_positives,
                       AVG(a.latency_ms) AS latency_ms
                FROM runs r JOIN events e ON e.run_id = r.id
                LEFT JOIN alerts a ON a.event_id = e.id LEFT JOIN tickets t ON t.alert_id = a.id
            """).fetchone())
        return {"runs": runs, "metrics": metrics}
