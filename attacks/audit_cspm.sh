#!/usr/bin/env bash
# Configuration audit (CSPM). Install: pipx install prowler
set -e
prowler aws --services iam s3 ec2 cloudtrail --output-directory prowler-out
prowler aws --list-compliance | grep -i cis || true
echo "Re-run with: prowler aws --compliance <cis id listed above>"
