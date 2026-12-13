"""Replay synthetic, non-executing logs in a network-isolated Wazuh container."""
import json
import re
import subprocess
from pathlib import Path


def cloud(event, **fields):
    return {"integration": "aws", "aws": {
        "source": "cloudtrail", "eventSource": "example.amazonaws.com",
        "sourceIPAddress": "192.0.2.11", "eventName": event, **fields,
    }}


def main():
    cases = [
        (cloud("GetCallerIdentity", userIdentity={"type": "Root"}), 100101),
        (cloud("ConsoleLogin", additionalEventData={"MFAUsed": "No"},
               responseElements={"ConsoleLogin": "Success"}), 100102),
        (cloud("ConsoleLogin", responseElements={"ConsoleLogin": "Failure"}), 100103),
        (cloud("StopLogging", requestParameters={"name": "pfa-trail"}), 100104),
        (cloud("UpdateTrail"), 100105),
        (cloud("DeleteFlowLogs"), 100106),
        (cloud("CreateUser"), 100107),
        (cloud("CreateAccessKey"), 100108),
        (cloud("AttachUserPolicy", requestParameters={"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}), 100109),
        (cloud("UpdateAssumeRolePolicy"), 100110),
        (cloud("PutBucketAcl"), 100111),
        (cloud("DeleteBucketPublicAccessBlock"), 100112),
        (cloud("ModifySnapshotAttribute"), 100113),
        (cloud("GetSecretValue"), 100114),
        (cloud("GetObject", requestParameters={"bucketName": "pfa-data-test"}), 100120),
        (cloud("GetObject", requestParameters={"bucketName": "other-test"}), 100100),
        (cloud("ListBuckets"), 100115),
        (cloud("DescribeSecurityGroups", errorCode="UnauthorizedOperation"), 100116),
        (cloud("RunInstances"), 100117),
        (cloud("AuthorizeSecurityGroupIngress", requestParameters={"cidrIp": "0.0.0.0/0"}), 100118),
        (cloud("ConsoleLogin", responseElements={"ConsoleLogin": "Success"}), 100119),
        (cloud("PutBucketPolicy", requestParameters={"bucketName": "pfa-data-test",
               "bucketPolicy": json.dumps({"Statement": [{"Principal": "*"}]})}), 100121),
        (cloud("PutRolePolicy"), 100122),
        (cloud("GetCallerIdentity", userAgent="pacu"), 100123),
        (cloud("GetItem", eventSource="dynamodb.amazonaws.com"), 100100),
        ({"integration": "aws", "aws": {"source": "vpc", "action": "ACCEPT"}}, 80401),
        ({"rule": "PFA Cryptominer Process"}, 100302),
        ({"rule": "PFA Container Host Access"}, 100303),
        ({"pfa_anomaly": "impossible_travel", "srcip": "192.0.2.11"}, 100402),
    ]
    reads = [cloud("GetObject", sourceIPAddress="192.0.2.22",
                   requestParameters={"bucketName": "pfa-data-test", "key": f"record-{number}"})
             for number in range(20)]
    cases.extend((event, 100120) for event in reads[:-1])
    cases.append((reads[-1], 100205))
    rules = Path(__file__).resolve().parents[1] / "detection/wazuh/pfa_rules.xml"
    result = subprocess.run(
        ["docker", "run", "-i", "--rm", "--network", "none", "--workdir", "/var/ossec",
         "--mount", f"type=bind,source={rules},target=/var/ossec/etc/rules/pfa_rules.xml,readonly",
         "--entrypoint", "/bin/sh", "wazuh/wazuh-manager:4.14.5",
         "-c", "cp -a data_tmp/exclusion/var/ossec/etc/. etc/ && bin/wazuh-logtest-legacy"],
        input="".join(json.dumps(event) + "\n" for event, _ in cases),
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True,
    )
    actual = [int(rule) for rule in re.findall(r"Rule id: '(\d+)'", result.stdout)]
    expected = [rule for _, rule in cases]
    if actual != expected:
        if len(actual) != len(expected):
            raise SystemExit(f"Expected {len(expected)} rule matches, received {len(actual)}\n{result.stdout}")
        errors = [f"Record {index}: expected {want}, got {got}"
                  for index, (want, got) in enumerate(zip(expected, actual), 1) if want != got]
        raise SystemExit("\n".join(errors))
    print(f"{len(cases)} synthetic events matched their expected Wazuh rules")


if __name__ == "__main__":
    main()
