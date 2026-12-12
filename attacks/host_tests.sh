#!/usr/bin/env bash
# Harmless simulations. Run on YOUR pfa-target instance.
case "${1:-}" in
  miner)  cp /bin/sleep /tmp/xmrig && /tmp/xmrig 5; rm -f /tmp/xmrig ;;
  escape) sudo k3s kubectl run pfa-escape --rm -i --restart=Never --image=busybox \
            --overrides='{"spec":{"containers":[{"name":"pfa-escape","image":"busybox","command":["cat","/host/etc/hostname"],"volumeMounts":[{"name":"h","mountPath":"/host","readOnly":true}]}],"volumes":[{"name":"h","hostPath":{"path":"/"}}]}}' ;;
  *) echo "usage: $0 miner|escape" ;;
esac
