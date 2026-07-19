#!/bin/bash
echo "=== Running Container Escape Attack ==="
kubectl run test-escape --image=ubuntu --restart=Never --rm -it -- /bin/bash -c "
  mount | grep docker.sock 2>/dev/null || echo 'no socket mount'
  sleep 20
"