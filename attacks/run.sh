#!/usr/bin/env bash
# Run ONLY against your own lab account. Needs stratus, aws CLI, admin profile for the lab.
set -uo pipefail
: "${AWS_PROFILE:?export AWS_PROFILE=<lab profile>}"
read -rp "Account $(aws sts get-caller-identity --query Account --output text) is MY lab (type yes): " ok
[[ $ok == yes ]] || exit 1
DATA_BUCKET=$(terraform -chdir=../terraform output -raw data_bucket)
OUT=results.csv
[[ -f $OUT ]] || echo "scenario,technique,expected_rule,start_utc" > $OUT
log() { echo "$1,$2,$3,$(date -u +%FT%TZ)" >> $OUT; }

echo "== IAM enumeration"; log iam-enumeration T1580 100202
for i in $(seq 1 8); do aws iam list-users >/dev/null; aws iam list-roles >/dev/null; aws s3api list-buckets >/dev/null; done

echo "== Bucket exfiltration (fake data)"; log s3-bulk-download T1530 100205
for i in $(seq 1 30); do aws s3api get-object --bucket "$DATA_BUCKET" --key clients/fake_clients.csv /tmp/pfa.csv >/dev/null; done
rm -f /tmp/pfa.csv

# id technique expected_rule
while read -r id tech rule <&3; do
  echo "== $id"
  t=$(date -u +%FT%TZ)
  if stratus detonate "$id"; then echo "$id,$tech,$rule,$t" >> $OUT; else echo "FAILED $id (check: stratus list --platform aws)"; fi
  stratus cleanup "$id" || echo "CLEANUP FAILED: $id - clean manually"
  sleep 60
done 3<<'LIST'
aws.credential-access.ec2-steal-instance-credentials T1552.005 100403
aws.defense-evasion.cloudtrail-stop T1685.002 100104
aws.defense-evasion.cloudtrail-delete T1685.002 100104
aws.defense-evasion.vpc-remove-flow-logs T1685.002 100106
aws.persistence.iam-create-admin-user T1098.003 100109
aws.persistence.iam-create-user-login-profile T1098.001 100108
aws.persistence.iam-backdoor-role T1098.003 100110
aws.exfiltration.s3-backdoor-bucket-policy T1530 100111
aws.exfiltration.ec2-share-ami T1537 100113
aws.exfiltration.ec2-security-group-open-port-22-ingress T1686.001 100118
aws.credential-access.ec2-get-password-data T1555.006 100114
aws.credential-access.secretsmanager-retrieve-secrets T1555.006 100206
LIST
