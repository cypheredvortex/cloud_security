#!/usr/bin/env bash
# Usage: ./ssh_bruteforce.sh <YOUR_TARGET_IP>  (failed logins with a non-existent user)
for i in $(seq 1 12); do ssh -o BatchMode=yes -o ConnectTimeout=5 "pfa_fake_$i@${1:?target ip}" true 2>/dev/null; done
echo "done: expect rule 100301"
