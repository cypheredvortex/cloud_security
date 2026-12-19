#!/usr/bin/env python3
"""Wazuh integration: anomaly detection, enrichment, ticket, notification, containment."""
import json, sys, time, math, re, ssl, pathlib, ipaddress, urllib.request, urllib.parse
from contextlib import contextmanager

CONF = pathlib.Path("/var/ossec/etc/pfa_soar.json")
BASE = pathlib.Path("/var/ossec/logs")

def http(url, data=None, headers=None, context=None):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    with urllib.request.urlopen(req, timeout=10, context=context) as r:
        return json.loads(r.read() or "{}")

def public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except (ValueError, TypeError):
        return False

def geolocate(ip):
    d = http(f"https://ipapi.co/{ip}/json/")
    if d.get("country_code") and isinstance(d.get("latitude"), (float, int)) and isinstance(d.get("longitude"), (float, int)):
        return {"countryCode": d["country_code"], "lat": d["latitude"], "lon": d["longitude"]}
    return None

def km(a, b):
    la1, lo1, la2, lo2 = map(math.radians, (a["lat"], a["lon"], b["lat"], b["lon"]))
    h = math.sin((la2-la1)/2)**2 + math.cos(la1)*math.cos(la2)*math.sin((lo2-lo1)/2)**2
    return 12742 * math.asin(math.sqrt(min(1, h)))

def anomalies(aws, geo, state, conf, now, *, eligible_source=public):
    """Pure function: returns the anomaly names for one event and updates state."""
    out, ip = [], aws.get("sourceIPAddress", "")
    who = aws.get("userIdentity", {})
    if not eligible_source(ip):
        return out
    arn = who.get("arn", "")
    if re.search(r":assumed-role/.+/i-[0-9a-f]+$", arn) and ip not in conf.get("lab_ips", []):
        out.append("instance_creds_external")
    if who.get("type") not in ("IAMUser", "Root") or not geo:
        return out
    if geo["countryCode"] not in conf.get("allowed_countries", ["MA"]):
        out.append("unusual_country")
    key = arn or who.get("userName", "root")
    last = state.get(key)
    if last and now <= last["t"]:
        return out
    if last:
        dist, hours = km(last, geo), (now - last["t"]) / 3600
        if dist > 500 and dist / hours > 900:
            out.append("impossible_travel")
    state[key] = {"lat": geo["lat"], "lon": geo["lon"], "t": now}
    return out

def event_time(aws, default):
    from datetime import datetime
    try:
        return datetime.fromisoformat(aws["eventTime"].replace("Z", "+00:00")).timestamp()
    except (KeyError, ValueError, AttributeError):
        return default

@contextmanager
def locked_state(directory, write=True):
    import fcntl
    with (directory / "state.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        path = directory / "state.json"
        state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"users": {}, "geo": {}, "seen": {}}
        yield state
        if write:
            pending = path.with_suffix(".tmp")
            pending.write_text(json.dumps(state), encoding="utf-8")
            pending.replace(path)

def detect(alert, conf):
    aws = alert.get("data", {}).get("aws", {})
    ip = aws.get("sourceIPAddress", "")
    if aws.get("source") != "cloudtrail" or not public(ip):
        return
    now = time.time()
    directory = BASE / "pfa_state"
    with locked_state(directory, write=False) as state:
        expires, geo = state["geo"].get(ip, (0, None))
    if conf.get("geolocation_enabled") is True and expires <= now:
        try:
            geo = geolocate(ip)
        except (OSError, ValueError):
            geo = None
        expires = now + (86400 if geo else 900)
    with locked_state(directory) as state:
        if expires > now:
            state["geo"][ip] = [expires, geo]
        state["geo"] = {address: entry for address, entry in state["geo"].items() if entry[0] > now}
        state["seen"] = {key: value for key, value in state["seen"].items() if now - value < 900}
        state["users"] = {key: entry for key, entry in state["users"].items() if now - entry["t"] < 86400}
        for name in anomalies(aws, geo, state["users"], conf, event_time(aws, now)):
            user = aws.get("userIdentity", {}).get("arn", "")
            key = f"{name}|{user}|{ip}"
            if key in state["seen"]:
                continue
            with (BASE / "pfa_anomaly.json").open("a", encoding="utf-8") as f:
                f.write(json.dumps({"pfa_anomaly": name, "srcip": ip, "identity": user,
                                    "event": aws.get("eventName")}) + "\n")
            state["seen"][key] = now

def plan(alert, conf):
    rid = int(alert["rule"]["id"])
    aws = alert.get("data", {}).get("aws", {})
    params = aws.get("requestParameters") or {}
    who = aws.get("userIdentity") or {}
    if aws.get("errorCode"):
        return None
    trail = conf.get("trail_name")
    if rid == 100104 and aws.get("eventName") == "StopLogging" and trail and params.get("name") == trail:
        return ("restart_trail", {"trail_name": trail})
    if rid in (100112, 100121) and params.get("bucketName") in conf.get("managed_buckets", []):
        return ("block_public", {"bucket": params["bucketName"]})
    if rid in (100109, 100205) and who.get("type") == "IAMUser" and who.get("accessKeyId"):
        if who.get("userName") and who["userName"] == conf.get("managed_user"):
            return ("disable_key", {"user": who["userName"], "key": who["accessKeyId"]})
    if rid in (100302, 100303):
        ip = alert.get("agent", {}).get("ip")
        if ip and ip == conf.get("target_private_ip") and conf.get("target_instance_id"):
            return ("isolate", {"instance_id": conf["target_instance_id"]})
    return None

def execute(action, args, conf):
    import boto3
    s = boto3.Session(region_name=conf["region"])
    if action == "restart_trail":
        s.client("cloudtrail").start_logging(Name=args["trail_name"])
    elif action == "block_public":
        flags = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]
        s.client("s3").put_public_access_block(Bucket=args["bucket"], PublicAccessBlockConfiguration=dict.fromkeys(flags, True))
    elif action == "disable_key":
        s.client("iam").update_access_key(UserName=args["user"], AccessKeyId=args["key"], Status="Inactive")
    elif action == "isolate":
        s.client("ec2").modify_instance_attribute(InstanceId=args["instance_id"], Groups=[conf["quarantine_sg"]])

def enrich(ip, conf):
    intel = {}
    if not public(ip):
        return intel
    try:
        if conf.get("abuseipdb_key"):
            q = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
            intel["abuseipdb_score"] = http(f"https://api.abuseipdb.com/api/v2/check?{q}",
                headers={"Key": conf["abuseipdb_key"], "Accept": "application/json"})["data"]["abuseConfidenceScore"]
        if conf.get("otx_key"):
            family = f"IPv{ipaddress.ip_address(ip).version}"
            d = http(f"https://otx.alienvault.com/api/v1/indicators/{family}/{ip}/general", headers={"X-OTX-API-KEY": conf["otx_key"]})
            intel["otx_pulses"] = d["pulse_info"]["count"]
    except Exception as e:
        intel["error"] = str(e)
    return intel

def ticket(rec, alert):
    """Local incident ticket, always created, even without TheHive."""
    d = BASE / "pfa_tickets"
    d.mkdir(exist_ok=True)
    p = d / f"INC-{alert['id']}.md"
    p.write_text(f"# INC-{alert['id']} — {rec['title']}\n- Statut : ouvert\n- Niveau : {alert['rule']['level']}\n"
                 f"- IP source : {rec['source_ip']}\n- Renseignement : {rec['intel']}\n- Action : {rec['action']} -> {rec['result']}\n\n"
                 f"```json\n{json.dumps(alert, indent=2)}\n```\n", encoding="utf-8")
    return str(p)

def main(path):
    alert, conf = json.loads(pathlib.Path(path).read_text()), json.loads(CONF.read_text())
    rule = alert["rule"]
    try:
        detect(alert, conf)
    except Exception as e:
        with (BASE / "pfa_soar.jsonl").open("a") as f:
            f.write(json.dumps({"detect_error": str(e)}) + "\n")
    if rule["level"] < 10 or "pfa" not in rule.get("groups", []):
        return
    data = alert.get("data", {})
    ip = data.get("aws", {}).get("sourceIPAddress") or data.get("srcip", "")
    rec = {"time": time.time(), "alert_id": alert["id"], "rule": rule["id"], "title": rule["description"],
           "source_ip": ip, "intel": enrich(ip, conf), "action": None, "result": None}
    todo = plan(alert, conf)
    if todo:
        rec["action"] = {"name": todo[0], **todo[1]}
        if str(conf.get("dry_run", "true")).lower() == "false":
            try:
                execute(*todo, conf); rec["result"] = "done"
            except Exception as e:
                rec["result"] = f"error: {e}"
        else:
            rec["result"] = "dry-run"
    rec["ticket"] = ticket(rec, alert)
    text = f"[{rule['level']}] {rule['description']}\nIP: {ip or '-'}\nAction: {rec['action']} -> {rec['result']}\nTicket: INC-{alert['id']}"
    errors = {}
    if conf.get("telegram_token"):
        try:
            http(f"https://api.telegram.org/bot{conf['telegram_token']}/sendMessage",
                 urllib.parse.urlencode({"chat_id": conf["telegram_chat_id"], "text": text}).encode())
        except Exception as e:
            errors["telegram"] = type(e).__name__
    if conf.get("thehive_url"):
        try:
            body = {"type": "wazuh", "source": "pfa", "sourceRef": alert["id"], "title": rule["description"],
                    "description": text, "severity": 3 if rule["level"] >= 12 else 2}
            ctx = None if str(conf.get("thehive_verify_tls", "true")).lower() == "true" else ssl._create_unverified_context()
            http(conf["thehive_url"].rstrip("/") + "/api/v1/alert", json.dumps(body).encode(),
                 {"Authorization": "Bearer " + conf["thehive_key"], "Content-Type": "application/json"}, ctx)
        except Exception as e:
            errors["thehive"] = type(e).__name__
    if errors:
        rec["notify_error"] = errors
    with (BASE / "pfa_soar.jsonl").open("a") as f:
        f.write(json.dumps(rec) + "\n")

if __name__ == "__main__":
    main(sys.argv[1])
