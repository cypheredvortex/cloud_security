"""Check ingestion, indexation and simulated tickets in the local Wazuh stack."""

import argparse
import json
import os
import subprocess
import time
from pathlib import Path
from uuid import uuid4

from check_wazuh import cloud


ROOT = Path(__file__).resolve().parents[1]
RULES = {"100104": "restart_trail", "100109": "disable_key", "100121": "block_public"}
CONFIG = """<ossec_config>
  <localfile><log_format>json</log_format><location>/var/ossec/logs/pfa-local.jsonl</location></localfile>
  <integration><name>custom-soar</name><group>pfa,</group><alert_format>json</alert_format></integration>
</ossec_config>"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("single_node", type=Path, help="Official Wazuh 4.14.5 single-node directory")
    parser.add_argument("--json", action="store_true", help="Print structured evidence from the indexer")
    args = parser.parse_args()
    endpoint = os.environ.get("DOCKER_HOST") or subprocess.check_output(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        text=True, timeout=10).strip()
    if not endpoint.startswith(("npipe://", "unix://")):
        raise SystemExit("This Wazuh check requires a local Docker socket")
    compose = ["docker", "compose", "-p", "pfa-local",
               "-f", str(args.single_node.resolve() / "docker-compose.yml"),
               "-f", str(ROOT / "tests/local-compose.yml")]

    def run(*command, stdin=None):
        return subprocess.run([*compose, *command], check=True, input=stdin, text=True,
                              encoding="utf-8", stdout=subprocess.PIPE, timeout=90).stdout

    def manager(script):
        return run("exec", "-T", "wazuh.manager", "python3", "-", stdin=script)

    for attempt in range(30):
        status = run("exec", "-T", "wazuh.manager", "sh", "-c",
                     "/var/ossec/bin/wazuh-control status || true")
        if "wazuh-logcollector is running" in status:
            break
        if attempt == 4:
            run("exec", "-T", "wazuh.manager", "/var/ossec/bin/wazuh-control", "start")
        time.sleep(4)
    else:
        raise SystemExit("The local Wazuh manager did not start")

    for source, target in [("detection/wazuh/pfa_rules.xml", "/tmp/pfa_rules.xml"),
                           ("response/custom-soar.py", "/tmp/pfa-response.py")]:
        run("cp", str(ROOT / source), f"wazuh.manager:{target}")
    changed = manager(f"""
import os, pathlib, shutil
base = pathlib.Path('/var/ossec')
changed = False
for source, target, mode in [('/tmp/pfa_rules.xml', 'etc/rules/pfa_rules.xml', 0o640),
                             ('/tmp/pfa-response.py', 'integrations/custom-soar', 0o750)]:
    path = base / target
    changed = changed or not path.exists() or path.read_bytes() != pathlib.Path(source).read_bytes()
    shutil.copyfile(source, path)
    shutil.chown(path, user='root', group='wazuh')
    path.chmod(mode)
conf = base / 'etc/pfa_soar.json'
content = '{{"dry_run":true,"trail_name":"pfa-trail","managed_user":"pfa-dev","managed_buckets":["pfa-data-test"]}}'
changed = changed or not conf.exists() or conf.read_text() != content
conf.write_text(content)
shutil.chown(conf, user='root', group='wazuh')
conf.chmod(0o640)
for name in ('pfa_tickets', 'pfa_state'):
    path = base / 'logs' / name
    path.mkdir(exist_ok=True)
    shutil.chown(path, user='root', group='wazuh')
    path.chmod(0o770)
(base / 'logs/pfa-local.jsonl').touch()
ossec = base / 'etc/ossec.conf'
config = ossec.read_text()
if 'pfa-local.jsonl' not in config:
    with ossec.open('a') as handle:
        handle.write('\\n' + {CONFIG!r} + '\\n')
    changed = True
print('changed' if changed else 'same')
""")
    if changed.strip() == "changed":
        run("exec", "-T", "wazuh.manager", "/var/ossec/bin/wazuh-analysisd", "-t")
        run("exec", "-T", "wazuh.manager", "/var/ossec/bin/wazuh-control", "restart")
        time.sleep(5)

    start = time.time()
    events = [
        cloud("StopLogging", requestParameters={"name": "pfa-trail"}),
        cloud("AttachUserPolicy", userIdentity={"type": "IAMUser", "userName": "pfa-dev",
              "accessKeyId": "local-test"}, requestParameters={
                  "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
        cloud("PutBucketPolicy", requestParameters={"bucketName": "pfa-data-test",
              "bucketPolicy": json.dumps({"Statement": [{"Principal": "*"}]})}),
    ]
    probe_ids = set()
    for event in events:
        event_id = str(uuid4())
        event["aws"]["eventID"] = event_id
        probe_ids.add(event_id)
    payload = "".join(json.dumps(event) + "\n" for event in events)
    manager(f"""
from pathlib import Path
with Path('/var/ossec/logs/pfa-local.jsonl').open('a') as handle:
    handle.write({payload!r})
""")

    for _ in range(30):
        output = manager(f"""
import base64, json, os, pathlib, ssl, urllib.error, urllib.request
base = pathlib.Path('/var/ossec/logs')
log = base / 'pfa_soar.jsonl'
rows = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
tickets = {{row['alert_id']: row for row in rows if row.get('time', 0) >= {start!r}
           and row.get('result') == 'dry-run' and pathlib.Path(row['ticket']).is_file()}}
credentials = base64.b64encode((os.environ['INDEXER_USERNAME'] + ':' + os.environ['INDEXER_PASSWORD']).encode()).decode()
payload = json.dumps({{'query': {{'terms': {{'id': list(tickets)}}}}, 'size': 20}}).encode()
request = urllib.request.Request('https://wazuh.indexer:9200/wazuh-alerts-*/_search', data=payload,
    headers={{'Authorization': 'Basic ' + credentials, 'Content-Type': 'application/json'}})
try:
    with urllib.request.urlopen(request, context=ssl.create_default_context(cafile='/etc/ssl/root-ca.pem'), timeout=5) as result:
        hits = json.load(result)['hits']['hits']
except (OSError, urllib.error.URLError):
    hits = []
evidence = []
for hit in hits:
    source = hit['_source']
    event_id = source.get('data', {{}}).get('aws', {{}}).get('eventID')
    if event_id in {sorted(probe_ids)!r}:
        record = tickets[source['id']]
        evidence.append({{'event_id': event_id, 'alert_id': source['id'], 'index': hit['_index'],
                          'indexed_rule': source['rule']['id'], 'action': record['action']['name'],
                          'wazuh_mitre': source['rule'].get('mitre', {{}}).get('id', []),
                          'result': record['result'], 'ticket': pathlib.Path(record['ticket']).name,
                          'response_delay_seconds': round(record['time'] - {start!r}, 3)}})
print(json.dumps(evidence))
""")
        rows = json.loads(output)
        if {str(row["indexed_rule"]): row["action"] for row in rows} == RULES and all(row["wazuh_mitre"] for row in rows):
            rows.sort(key=lambda row: row["indexed_rule"])
            if args.json:
                print(json.dumps(rows))
            else:
                for row in rows:
                    print(f"{row['indexed_rule']} indexed | {row['action']} | dry-run | {row['ticket']}")
            return
        time.sleep(4)
    raise SystemExit("Timed out waiting for three indexed alerts linked to simulated tickets")


if __name__ == "__main__":
    main()
