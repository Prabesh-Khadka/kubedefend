#!/bin/bash
echo "=== Running Kubectl Exec Attack ==="
# Create a victim pod
kubectl run test-victim --image=nginx --restart=Never -- /bin/bash -c "sleep 60" &
sleep 20
# Get pod name
POD=$(kubectl get pods -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)
if [ -n "$POD" ]; then
  kubectl exec $POD -- whoami
else
  echo "No pod found"
fi
# Clean up victim pod
kubectl delete pod test-victim --ignore-not-found