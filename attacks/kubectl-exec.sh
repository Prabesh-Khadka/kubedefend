#!/bin/bash
POD=$(kubectl get pods -n default -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || echo "none")
if [ "$POD" != "none" ]; then
  kubectl exec -it $POD -- ls /
else
  echo "No pod found to exec into"
fi