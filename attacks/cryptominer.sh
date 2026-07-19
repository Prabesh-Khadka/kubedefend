#!/bin/bash
echo "=== Running Cryptominer Attack ==="
kubectl run test-crypto --image=ubuntu --restart=Never --rm -it -- /bin/bash -c "
  exec -a xmrig /bin/echo 'xmrig --donate-level=1' &
  sleep 20
"