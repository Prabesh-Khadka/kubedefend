#!/bin/bash
echo "=== Running Privilege Escalation Attack ==="
kubectl run test-sudo --image=ubuntu --restart=Never --rm -it -- /bin/bash -c "
  sudo whoami 2>/dev/null || echo 'sudo not available'
  sleep 20
"