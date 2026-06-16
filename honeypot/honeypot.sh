#!/bin/sh
# Fake SSH on port 22
nc -lvp 22 -e /bin/sh 2>&1 | tee /honeypot-logs/ssh.log &
# Fake HTTP API on port 8080
while true; do echo -e "HTTP/1.1 200 OK\n\nFake K8s API" | nc -l -p 8080 -q 1; done >> /honeypot-logs/http.log 2>&1
# Keep container alive
tail -f /dev/null