#!/bin/bash
kubectl run test-escape --image=ubuntu --restart=Never --rm -it -- /bin/bash -c "mount | grep docker.sock || echo 'no mount attempt'"