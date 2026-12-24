# The three third-party services, on their pinned upstream image plus the system
# fixes published since. The package manager goes once they are installed.

FROM postgres:17.12-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325 AS database
# gosu only serves a container started as root to step down; this one never is.
RUN apk upgrade --no-cache \
 && rm -f /usr/local/bin/gosu /sbin/apk /usr/sbin/apk
USER 70:70


FROM redis:8.2-alpine@sha256:c2f846a0f0768d6b8049518442de3de14b71e07e12a1450fcb2573602ac0dcf3 AS queue
RUN apk upgrade --no-cache \
 && rm -f /sbin/apk /usr/sbin/apk
USER 999:999


FROM nginxinc/nginx-unprivileged:1.31-alpine-slim@sha256:a8cb0f33d51fa107c96fd2bd3a71aaf564ec131e9d2bdf8700944f0ed8b170d7 AS proxy
USER root
RUN apk upgrade --no-cache \
 && rm -f /sbin/apk /usr/sbin/apk
USER 101:101
