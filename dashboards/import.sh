#!/usr/bin/env bash
# Usage: ./import.sh <manager_ip> <admin_password>   (self-signed lab certificate)
curl -k -u "admin:${2:?password}" -X POST "https://${1:?ip}/api/saved_objects/_import?overwrite=true" \
  -H 'osd-xsrf: true' -F file=@"$(dirname "$0")/wazuh_dashboards.ndjson"
