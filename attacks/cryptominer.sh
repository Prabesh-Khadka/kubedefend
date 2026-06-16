#!/bin/bash
# Simulate cryptominer with renamed binary
kubectl run test-crypto --image=ubuntu --restart=Never --rm -it -- /bin/bash -c "cp /bin/echo /tmp/crypto_run && /tmp/crypto_run 'xmrig --donate-level=1'"