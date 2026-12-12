#!/usr/bin/env python3
"""Wazuh integration: enrich, notify, open a ticket and (if dry_run=false) contain."""
import json, sys, time, pathlib, urllib.request, urllib.parse, ipaddress

CONF = pathlib.Path("/var/ossec/etc/pfa_soar.json")
LOG = pathlib.Path("/var/ossec/logs/pfa_soar.jsonl")

def http(url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read() or "{}")

def plan(alert, conf):
    """Return the containment action for an alert: (name, kwargs) or None."""
    rid = int(alert["rule"]["id"])
    aws = alert.get("data", {}).get("aws", {})
    params = aws.get("requestParameters", {})
    who = aws.get("userIdentity", {})
    if rid == 100104 and aws.get("eventName") == "StopLogging":
        return ("restart_trail", {"name": params.get("name")})
    if rid == 100112 and params.get("bucketName"):
        return ("block_public", {"bucket": params["bucketName"]})
    if rid in (100109, 100203) and who.get("type") == "IAMUser" and who.get("accessKeyId"):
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
    try:
        if not conf.get("abuseipdb_key") or not ipaddress.ip_address(ip).is_global:
            return None
        q = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
        d = http(f"https://api.abuseipdb.com/api/v2/check?{q}", headers={"Key": conf["abuseipdb_key"], "Accept": "application/json"})
        return d["data"]["abuseConfidenceScore"]
    except Exception:
        return None

def main(path):
    alert, conf = json.loads(pathlib.Path(path).read_text()), json.loads(CONF.read_text())
    rule = alert["rule"]
    if rule["level"] < 10:
        return
    aws = alert.get("data", {}).get("aws", {})
    ip = aws.get("sourceIPAddress") or alert.get("data", {}).get("srcip", "")
    rec = {"time": time.time(), "alert_id": alert["id"], "rule": rule["id"], "title": rule["description"],
           "source_ip": ip, "abuse_score": enrich(ip, conf), "action": None, "result": None}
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
    text = f"[{rule['level']}] {rule['description']}\nIP: {ip or '-'}\nAction: {rec['action']} -> {rec['result']}"
    try:
        if conf.get("telegram_token"):
            http(f"https://api.telegram.org/bot{conf['telegram_token']}/sendMessage",
                 urllib.parse.urlencode({"chat_id": conf["telegram_chat_id"], "text": text}).encode())
        if conf.get("thehive_url"):
            body = {"type": "wazuh", "source": "pfa", "sourceRef": alert["id"], "title": rule["description"],
                    "description": text, "severity": 3 if rule["level"] >= 12 else 2}
            http(conf["thehive_url"].rstrip("/") + "/api/v1/alert", json.dumps(body).encode(),
                 {"Authorization": "Bearer " + conf["thehive_key"], "Content-Type": "application/json"})
    except Exception as e:
        rec["notify_error"] = str(e)
    with LOG.open("a") as f:
        f.write(json.dumps(rec) + "\n")

if __name__ == "__main__":
    main(sys.argv[1])
