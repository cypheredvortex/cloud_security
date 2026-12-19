"""Check ingestion, indexation and simulated tickets in the local Wazuh stack."""

import argparse
import json
import subprocess
import time
from pathlib import Path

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
    args = parser.parse_args()
    compose = ["docker", "compose", "-p", "pfa-local",
               "-f", str(args.single_node.resolve() / "docker-compose.yml"),
               "-f", str(ROOT / "tests/local-compose.yml")]

    def run(*command, stdin=None):
        return subprocess.run([*compose, *command], check=True, input=stdin, text=True,
                              encoding="utf-8", stdout=subprocess.PIPE).stdout

    def manager(script):
        return run("exec", "-T", "wazuh.manager", "python3", "-", stdin=script)

    for _ in range(30):
        status = run("exec", "-T", "wazuh.manager", "sh", "-c",
                     "/var/ossec/bin/wazuh-control status || true")
        if "wazuh-logcollector is running" in status:
            break
        time.sleep(4)
    else:
        raise SystemExit("The local Wazuh manager did not start")

    for source, target in [("detection/wazuh/pfa_rules.xml", "/tmp/pfa_rules.xml"),
                           ("response/custom-soar.py", "/tmp/pfa-response.py")]:
        run("cp", str(ROOT / source), f"wazuh.manager:{target}")
    manager(f"""
import os, pathlib, shutil
base = pathlib.Path('/var/ossec')
for source, target, mode in [('/tmp/pfa_rules.xml', 'etc/rules/pfa_rules.xml', 0o640),
                             ('/tmp/pfa-response.py', 'integrations/custom-soar', 0o750)]:
    path = base / target
    shutil.copyfile(source, path)
    shutil.chown(path, user='root', group='wazuh')
    path.chmod(mode)
conf = base / 'etc/pfa_soar.json'
conf.write_text('{{"dry_run":true,"trail_name":"pfa-trail","managed_user":"pfa-dev","managed_buckets":["pfa-data-test"]}}')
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
""")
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
print(json.dumps([tickets[hit['_source']['id']] for hit in hits]))
""")
        rows = json.loads(output)
        if {row["rule"]: row["action"]["name"] for row in rows} == RULES:
            for row in sorted(rows, key=lambda record: record["rule"]):
                print(f"{row['rule']} indexed | {row['action']['name']} | dry-run | {Path(row['ticket']).name}")
            return
        time.sleep(4)
    raise SystemExit("Timed out waiting for three indexed alerts linked to simulated tickets")


if __name__ == "__main__":
    main()
