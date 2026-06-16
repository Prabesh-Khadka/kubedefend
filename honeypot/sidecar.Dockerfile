FROM alpine:latest

RUN apk add --no-cache netcat-openbsd

COPY honeypot.sh /honeypot.sh
RUN chmod +x /honeypot.sh

ENTRYPOINT ["/honeypot.sh"]