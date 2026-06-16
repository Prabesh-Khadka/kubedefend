#!/bin/bash
# Simulate sudo attempt
kubectl run test-sudo --image=ubuntu --restart=Never --rm -it -- sudo whoami