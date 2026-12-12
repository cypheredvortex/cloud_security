#!/usr/bin/env python3
"""Wazuh integration: anomaly detection, enrichment, ticket, notification, containment."""
import json, sys, time, math, re, ssl, pathlib, ipaddress, urllib.request, urllib.parse

CONF = pathlib.Path("/var/ossec/etc/pfa_soar.json")
BASE = pathlib.Path("/var/ossec/logs")

def http(url, data=None, headers=None, context=None):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    with urllib.request.urlopen(req, timeout=10, context=context) as r:
        return json.loads(r.read() or "{}")

def public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False

def geolocate(ip):
    """Lab use of the free ip-api.com service (HTTP, non-commercial)."""
    d = http(f"http://ip-api.com/json/{ip}?fields=status,countryCode,lat,lon")
    return d if d.get("status") == "success" else None

def km(a, b):
    la1, lo1, la2, lo2 = map(math.radians, (a["lat"], a["lon"], b["lat"], b["lon"]))
    h = math.sin((la2-la1)/2)**2 + math.cos(la1)*math.cos(la2)*math.sin((lo2-lo1)/2)**2
    return 12742 * math.asin(math.sqrt(h))

def anomalies(aws, geo, state, conf, now):
    """Pure function: returns the anomaly names for one event and updates state."""
    out, ip = [], aws.get("sourceIPAddress", "")
    who = aws.get("userIdentity", {})
    if not public(ip):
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
    if last:
        dist, hours = km(last, geo), max(now - last["t"], 1) / 3600
        if dist > 500 and dist / hours > 900:
            out.append("impossible_travel")
    state[key] = {"lat": geo["lat"], "lon": geo["lon"], "t": now}
    return out

def event_time(aws, default):
    from datetime import datetime
    try:
        return datetime.fromisoformat(aws["eventTime"].replace("Z", "+00:00")).timestamp()
    except (KeyError, ValueError):
        return default

def detect(alert, conf):
    aws = alert.get("data", {}).get("aws", {})
    ip = aws.get("sourceIPAddress", "")
    if aws.get("source") != "cloudtrail" or not public(ip):
        return
    path = BASE / "pfa_state.json"
    state = json.loads(path.read_text()) if path.exists() else {"users": {}, "geo": {}, "seen": {}}
    if ip not in state["geo"]:
        state["geo"][ip] = geolocate(ip)
    for name in anomalies(aws, state["geo"][ip], state["users"], conf, event_time(aws, time.time())):
        user = aws.get("userIdentity", {}).get("arn", "")
        key = f"{name}|{user}|{ip}"
        if time.time() - state["seen"].get(key, 0) > 900:   # one alert per 15 min
            state["seen"][key] = time.time()
            with (BASE / "pfa_anomaly.json").open("a") as f:
                f.write(json.dumps({"pfa_anomaly": name, "srcip": ip, "identity": user,
                                    "event": aws.get("eventName")}) + "\n")
    path.write_text(json.dumps(state))

def plan(alert, conf):
    rid = int(alert["rule"]["id"])
    aws = alert.get("data", {}).get("aws", {})
    params = aws.get("requestParameters", {})
    who = aws.get("userIdentity", {})
    if rid == 100104 and aws.get("eventName") == "StopLogging":
        return ("restart_trail", {"name": params.get("name")})
    if rid in (100112, 100121) and params.get("bucketName"):
        return ("block_public", {"bucket": params["bucketName"]})
    if rid in (100109, 100203, 100205) and who.get("type") == "IAMUser" and who.get("accessKeyId"):
        if who.get("userName") in conf.get("protected_users", []):
            return None
        return ("disable_key", {"user": who["userName"], "key": who["accessKeyId"]})
    if rid in (100302, 100303):
        ip = alert.get("agent", {}).get("ip")
        return ("isolate", {"private_ip": ip}) if ip else None
    return None

def execute(action, args, conf):
    import boto3
    s = boto3.Session(region_name=conf["region"])
    if action == "restart_trail":
        s.client("cloudtrail").start_logging(Name=args["name"])
    elif action == "block_public":
        flags = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]
        s.client("s3").put_public_access_block(Bucket=args["bucket"], PublicAccessBlockConfiguration=dict.fromkeys(flags, True))
    elif action == "disable_key":
        s.client("iam").update_access_key(UserName=args["user"], AccessKeyId=args["key"], Status="Inactive")
    elif action == "isolate":
        ec2 = s.client("ec2")
        res = ec2.describe_instances(Filters=[{"Name": "private-ip-address", "Values": [args["private_ip"]]},
                                             {"Name": "tag:Project", "Values": ["pfa-cloud-detection"]}])
        for r in res["Reservations"]:
            for i in r["Instances"]:
                ec2.modify_instance_attribute(InstanceId=i["InstanceId"], Groups=[conf["quarantine_sg"]])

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
            d = http(f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general", headers={"X-OTX-API-KEY": conf["otx_key"]})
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
                 f"```json\n{json.dumps(alert, indent=2)}\n```\n")
    return str(p)

def main(path):
    alert, conf = json.loads(pathlib.Path(path).read_text()), json.loads(CONF.read_text())
    rule = alert["rule"]
    try:
        detect(alert, conf)
    except Exception as e:
        with (BASE / "pfa_soar.jsonl").open("a") as f:
            f.write(json.dumps({"detect_error": str(e)}) + "\n")
    if rule["level"] < 10:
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
    try:
        if conf.get("telegram_token"):
            http(f"https://api.telegram.org/bot{conf['telegram_token']}/sendMessage",
                 urllib.parse.urlencode({"chat_id": conf["telegram_chat_id"], "text": text}).encode())
        if conf.get("thehive_url"):
            body = {"type": "wazuh", "source": "pfa", "sourceRef": alert["id"], "title": rule["description"],
                    "description": text, "severity": 3 if rule["level"] >= 12 else 2}
            ctx = None if str(conf.get("thehive_verify_tls", "true")).lower() == "true" else ssl._create_unverified_context()
            http(conf["thehive_url"].rstrip("/") + "/api/v1/alert", json.dumps(body).encode(),
                 {"Authorization": "Bearer " + conf["thehive_key"], "Content-Type": "application/json"}, ctx)
    except Exception as e:
        rec["notify_error"] = str(e)
    with (BASE / "pfa_soar.jsonl").open("a") as f:
        f.write(json.dumps(rec) + "\n")

if __name__ == "__main__":
    main(sys.argv[1])
