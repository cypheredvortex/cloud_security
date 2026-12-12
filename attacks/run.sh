#!/usr/bin/env bash
# Run ONLY against your own lab account. Needs stratus + an admin profile for the lab.
set -euo pipefail
: "${AWS_PROFILE:?export AWS_PROFILE=<lab profile>}"
read -rp "Account $(aws sts get-caller-identity --query Account --output text) is MY lab (type yes): " ok
[[ $ok == yes ]] || exit 1
OUT=results.csv
[[ -f $OUT ]] || echo "scenario,technique,expected_rule,start_utc" > $OUT
while read -r id tech rule; do
  echo "== $id"
  t=$(date -u +%FT%TZ)
  if stratus detonate "$id"; then echo "$id,$tech,$rule,$t" >> $OUT; else echo "FAILED $id (check: stratus list --platform aws)"; fi
  stratus cleanup "$id" || echo "CLEANUP FAILED: $id - clean manually"
  sleep 60
done <<'LIST'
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
aws.credential-access.secretsmanager-retrieve-secrets T1555.006 100114
LIST
