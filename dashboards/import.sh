#!/usr/bin/env bash
# Usage: bash import.sh <manager_ip> [admin_password] (self-signed lab certificate)
set -euo pipefail

manager=${1:?manager IP required}
credentials=admin
if [[ -n ${2:-} ]]; then
  credentials="admin:$2"
fi

result=$(curl --fail-with-body --insecure --user "$credentials" \
  -X POST "https://${manager}/api/saved_objects/_import?overwrite=true" \
  -H 'osd-xsrf: true' -F file=@"$(dirname "$0")/wazuh_dashboards.ndjson")
printf '%s\n' "$result"
python3 -c 'import json, sys; sys.exit(not json.load(sys.stdin).get("success", False))' <<< "$result"
