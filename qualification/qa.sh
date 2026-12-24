#!/bin/sh
# Run docker compose on the isolated qualification stack.
#   QA_RUN_ID=YYYYMMDD-HHMMSS sh qualification/qa.sh up -d --build --wait
set -eu
cd "$(dirname "$0")/.."
: "${QA_RUN_ID:?set QA_RUN_ID to YYYYMMDD-HHMMSS}"
exec docker compose -p xenoproxy-qa -f docker-compose.yml \
  -f qualification/compose.qualification.yml \
  -f qualification/compose.qualification-auth.yml \
  --env-file qualification/.env "$@"
