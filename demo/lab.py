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

from detection.rules import ANOMALY, CLOUDTRAIL, CORRELATION, SPECIAL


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
    "travel": ("Déplacement impossible", "Deux connexions de la même identité dans des lieux éloignés, à une seconde d’écart.", 100402, 2),
}
CORE_SCENARIOS = ("iam", "storage", "logging", "bulk", "baseline")
LAB_GEOGRAPHY = {
    "192.0.2.41": {"countryCode": "MA", "lat": 33.57, "lon": -7.59},
    "192.0.2.42": {"countryCode": "US", "lat": 40.71, "lon": -74.0},
}
LAB_INTELLIGENCE = {"192.0.2.42": "Indicateur d’exercice associé aux connexions inhabituelles"}
ANOMALY_RULE = {name: rid for rid, name, *_ in ANOMALY}
RULES = [
    {"id": rid, "title": title, "level": level, "technique": technique, "false_positive": note,
     "logic": " · ".join(f"{field} : {pattern}" for field, pattern in conditions.items())
     + (f" · événement : {SPECIAL[key]}" if key in SPECIAL else "")}
    for rid, key, title, level, technique, _, conditions, note in CLOUDTRAIL
] + [
    {"id": rid, "title": title, "level": level, "technique": technique, "false_positive": note,
     "logic": f"{count} événements de la règle {base} par IP en {seconds} s"}
    for rid, title, level, technique, base, count, seconds, note in CORRELATION
] + [
    {"id": rid, "title": title, "level": level, "technique": technique, "false_positive": note,
     "logic": {"unusual_country": "Pays hors du profil attendu",
               "impossible_travel": "Même identité, distance > 500 km et vitesse > 900 km/h",
               "instance_creds_external": "Identifiants de rôle d’instance utilisés hors des adresses autorisées"}[name]}
    for rid, name, title, level, technique, note in ANOMALY
]
RULE_BY_ID = {rule["id"]: rule for rule in RULES}
STEPS = ("prepare", "collect", "detect", "ticket", "respond", "verify")

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY, scenario TEXT NOT NULL, created TEXT NOT NULL, expected INTEGER
);
CREATE TABLE IF NOT EXISTS run_progress (
    run_id TEXT PRIMARY KEY REFERENCES runs(id), stage INTEGER NOT NULL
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
CREATE TABLE IF NOT EXISTS notifications (
    ticket_id TEXT PRIMARY KEY REFERENCES tickets(id), delivered TEXT NOT NULL, message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS enrichments (
    event_id TEXT PRIMARY KEY REFERENCES events(id), indicator TEXT NOT NULL,
    source TEXT NOT NULL, description TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS response_probes (
    ticket_id TEXT NOT NULL REFERENCES tickets(id), phase TEXT NOT NULL, outcome TEXT NOT NULL,
    checked TEXT NOT NULL, PRIMARY KEY (ticket_id, phase)
);
CREATE TABLE IF NOT EXISTS trail_canaries (
    run_id TEXT NOT NULL REFERENCES runs(id), event_id TEXT PRIMARY KEY, created TEXT NOT NULL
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
    if scenario == "travel":
        return [cloud("signin", "ConsoleLogin", sourceIPAddress=address, userIdentity=IDENTITY,
                      additionalEventData={"MFAUsed": "Yes"}, responseElements={"ConsoleLogin": "Success"})
                for address in LAB_GEOGRAPHY]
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

    def prepare(self, scenario):
        run_id = uuid4().hex
        with closing(self.connect()) as db, db:
            db.execute("INSERT INTO runs VALUES (?, ?, ?, ?)", (run_id, scenario, timestamp(), SCENARIOS[scenario][2]))
            db.execute("INSERT INTO run_progress VALUES (?, 0)", (run_id,))
        return run_id

    def collect(self, db, run_id, scenario):
        events = fixtures(scenario)
        start = datetime.now(timezone.utc) - timedelta(seconds=len(events) - 1)
        for index, event in enumerate(events):
            event_id = uuid4().hex
            event_time = start + timedelta(seconds=index)
            event["aws"].update(eventID=event_id, eventTime=event_time.isoformat())
            db.execute("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?)",
                       (event_id, run_id, index, event["aws"]["eventSource"], timestamp(),
                        json.dumps(event, ensure_ascii=False)))

    def analyze(self, db, run_id):
        history = defaultdict(deque)
        identities = {}
        for row in db.execute("SELECT id, payload FROM events WHERE run_id = ? ORDER BY sequence", (run_id,)):
            started = perf_counter()
            event = json.loads(row["payload"])
            aws = event["aws"]
            event_time = datetime.fromisoformat(aws["eventTime"])
            rid = detect(event, row["payload"], event_time, history)
            address = aws["sourceIPAddress"]
            anomalies = soar.anomalies(aws, LAB_GEOGRAPHY.get(address), identities, {}, event_time.timestamp(),
                                        eligible_source=LAB_GEOGRAPHY.__contains__)
            matches = [rule for rule in [rid, *(ANOMALY_RULE[name] for name in anomalies)]
                       if rule is not None and RULE_BY_ID[rule]["level"] >= 10]
            if address in LAB_INTELLIGENCE:
                db.execute("INSERT INTO enrichments VALUES (?, ?, ?, ?)",
                           (row["id"], address, "Catalogue synthétique local", LAB_INTELLIGENCE[address]))
            if matches:
                rid = max(matches, key=lambda rule: RULE_BY_ID[rule]["level"])
                db.execute("INSERT INTO alerts VALUES (?, ?, ?, ?, ?)",
                           (uuid4().hex, row["id"], rid, timestamp(), (perf_counter() - started) * 1000))

    def create_tickets(self, db, run_id):
        for row in db.execute("""
            SELECT a.*, e.payload FROM alerts a JOIN events e ON a.event_id = e.id WHERE e.run_id = ?
        """, (run_id,)):
            plan = soar.plan({"rule": {"id": row["rule"]}, "data": json.loads(row["payload"])}, CONFIG)
            action = resource = before = after = None
            if plan:
                action, target = plan
                resource = "/".join(target.values())
                _, _, _, before, after = ACTIONS[action]
                db.execute("INSERT OR IGNORE INTO resources VALUES (?, ?, ?)", (run_id, resource, before))
            ticket_id = "INC-" + row["id"][:12]
            db.execute("INSERT INTO tickets (id, alert_id, created, action, resource, state_before, state_after) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (ticket_id, row["id"], timestamp(), action, resource, before, after))
            db.execute("INSERT INTO notifications VALUES (?, ?, ?)",
                       (ticket_id, timestamp(), f"Ticket {ticket_id} ouvert pour l’alerte {row['rule']}."))
            if plan:
                self.probe(db, run_id, ticket_id, action, resource, "before")

    def probe(self, db, run_id, ticket, action, resource, phase):
        """Exercise a fixed lab operation against the current resource configuration."""
        state = db.execute("SELECT state FROM resources WHERE run_id = ? AND name = ?", (run_id, resource)).fetchone()
        if state is None:
            raise ValueError("La ressource du laboratoire est introuvable.")
        if action == "disable_key":
            outcome = "Authentification de test acceptée" if state["state"] == "Active" else "Authentification de test refusée"
        elif action == "block_public":
            outcome = "Lecture anonyme de l’objet témoin autorisée" if state["state"] == "Accès public" else "Lecture anonyme de l’objet témoin refusée"
        else:
            outcome = "Événement témoin non journalisé"
            if state["state"] == "Active":
                db.execute("INSERT INTO trail_canaries VALUES (?, ?, ?)", (run_id, uuid4().hex, timestamp()))
                outcome = "Événement témoin inscrit au journal d’audit local"
        db.execute("INSERT INTO response_probes VALUES (?, ?, ?, ?)", (ticket, phase, outcome, timestamp()))

    def advance(self, run_id, step):
        target = STEPS.index(step)
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            run = db.execute("""
                SELECT r.scenario, COALESCE(p.stage, 4) AS stage FROM runs r
                LEFT JOIN run_progress p ON p.run_id = r.id WHERE r.id = ?
            """, (run_id,)).fetchone()
            if run is None:
                return None
            if target <= run["stage"]:
                return True
            if target != run["stage"] + 1:
                return False
            if step == "collect":
                self.collect(db, run_id, run["scenario"])
            elif step == "detect":
                self.analyze(db, run_id)
            elif step == "ticket":
                self.create_tickets(db, run_id)
            elif step in ("respond", "verify"):
                tickets = db.execute("""
                    SELECT t.* FROM tickets t JOIN alerts a ON a.id = t.alert_id
                    JOIN events e ON e.id = a.event_id WHERE e.run_id = ?
                """, (run_id,))
                for ticket in tickets:
                    if step == "respond" and ticket["action"]:
                        db.execute("UPDATE resources SET state = ? WHERE run_id = ? AND name = ?",
                                   (ticket["state_after"], run_id, ticket["resource"]))
                    elif step == "verify":
                        if ticket["action"]:
                            state = db.execute("SELECT state FROM resources WHERE run_id = ? AND name = ?",
                                               (run_id, ticket["resource"])).fetchone()
                            if state is None or state["state"] != ticket["state_after"]:
                                raise ValueError("L’état de la ressource ne correspond pas au résultat attendu.")
                            self.probe(db, run_id, ticket["id"], ticket["action"], ticket["resource"], "after")
                        db.execute("UPDATE tickets SET verified = COALESCE(verified, ?) WHERE id = ?",
                                   (timestamp(), ticket["id"]))
            db.execute("INSERT INTO run_progress VALUES (?, ?) ON CONFLICT(run_id) DO UPDATE SET stage = excluded.stage",
                       (run_id, target))
        return True

    def replay(self, scenario):
        run_id = self.prepare(scenario)
        for step in STEPS[1:5]:
            self.advance(run_id, step)
        return run_id

    def verify(self, ticket):
        with closing(self.connect()) as db:
            row = db.execute("""
                SELECT e.run_id FROM tickets t JOIN alerts a ON a.id = t.alert_id
                JOIN events e ON e.id = a.event_id WHERE t.id = ?
            """, (ticket,)).fetchone()
        return row is not None and self.advance(row["run_id"], "verify") is True

    def report(self, run_id):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN")
            run = db.execute("""
                SELECT r.*, p.stage FROM runs r LEFT JOIN run_progress p ON r.id = p.run_id WHERE r.id = ?
            """, (run_id,)).fetchone()
            if run is None:
                return None
            events = [dict(row) for row in db.execute(
                "SELECT * FROM events WHERE run_id = ? ORDER BY sequence", (run_id,))]
            incidents = [dict(row) for row in db.execute("""
                SELECT a.*, t.id AS ticket, t.created, t.action, t.resource, t.state_before, t.state_after,
                       t.verified, resource.state AS current_state, n.delivered AS notified, n.message AS notification,
                       intel.indicator, intel.source AS intelligence_source, intel.description AS intelligence_description,
                       initial.outcome AS probe_before, verified.outcome AS probe_after
                FROM alerts a JOIN events e ON e.id = a.event_id LEFT JOIN tickets t ON t.alert_id = a.id
                LEFT JOIN notifications n ON n.ticket_id = t.id
                LEFT JOIN enrichments intel ON intel.event_id = a.event_id
                LEFT JOIN response_probes initial ON initial.ticket_id = t.id AND initial.phase = 'before'
                LEFT JOIN response_probes verified ON verified.ticket_id = t.id AND verified.phase = 'after'
                LEFT JOIN resources resource ON resource.run_id = e.run_id AND resource.name = t.resource
                WHERE e.run_id = ? ORDER BY e.sequence
            """, (run_id,))]
        for event in events:
            event["payload"] = json.loads(event["payload"])
        for incident in incidents:
            incident["rule"] = RULE_BY_ID[incident["rule"]]
            incident["response"] = ACTIONS.get(incident["action"])
        run = dict(run)
        if run["stage"] is None:
            run["stage"] = 5 if incidents and all(incident["verified"] for incident in incidents) else 4
        return {"mode": "synthetic-local", "run": run, "events": events, "incidents": incidents}

    def overview(self):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN")
            runs = [dict(row) for row in db.execute("""
                SELECT r.*, COALESCE(p.stage, 4) AS stage, COUNT(e.id) AS events, COUNT(a.id) AS alerts,
                       GROUP_CONCAT(DISTINCT a.rule) AS observed_rules, AVG(a.latency_ms) AS analysis_ms,
                       COUNT(DISTINCT CASE WHEN a.rule = r.expected THEN r.id END) AS detected,
                       COUNT(DISTINCT CASE WHEN a.id IS NOT NULL AND r.expected IS NULL THEN e.id END) AS false_positives
                FROM runs r LEFT JOIN run_progress p ON p.run_id = r.id
                LEFT JOIN events e ON e.run_id = r.id LEFT JOIN alerts a ON a.event_id = e.id
                GROUP BY r.id ORDER BY r.created DESC, r.rowid DESC LIMIT 100
            """)]
            metrics = dict(db.execute("""
                SELECT COUNT(DISTINCT e.id) AS events, COUNT(a.id) AS alerts,
                       COUNT(CASE WHEN COALESCE(p.stage, 4) >= 4 THEN t.action END) AS actions,
                       COUNT(DISTINCT CASE WHEN r.expected IS NOT NULL AND COALESCE(p.stage, 4) >= 2 THEN r.id END) AS trials,
                       COUNT(DISTINCT CASE WHEN a.rule = r.expected THEN r.id END) AS detected,
                       COUNT(DISTINCT CASE WHEN r.expected IS NULL AND COALESCE(p.stage, 4) >= 2 THEN e.id END) AS baseline,
                       COUNT(DISTINCT CASE WHEN a.id IS NOT NULL AND r.expected IS NULL THEN e.id END) AS false_positives,
                       AVG(a.latency_ms) AS latency_ms
                FROM runs r JOIN events e ON e.run_id = r.id LEFT JOIN run_progress p ON p.run_id = r.id
                LEFT JOIN alerts a ON a.event_id = e.id LEFT JOIN tickets t ON t.alert_id = a.id
            """).fetchone())
        return {"runs": runs, "metrics": metrics}
