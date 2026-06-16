#!/bin/bash
# Install hey: go install github.com/rakyll/hey@latest
# Target the sample application's external IP
export TARGET_URL="http://$(kubectl get svc frontend -n demo -o jsonpath='{.status.loadBalancer.ingress[0].hostname}')"
hey -z 10m -c 50 -q 100 $TARGET_URL