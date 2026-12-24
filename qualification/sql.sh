#!/bin/sh
# Run SQL (stdin) in the throwaway qualification database.
#   echo 'select 1' | QA_RUN_ID=... sh qualification/sql.sh
exec sh "$(dirname "$0")/qa.sh" exec -T database sh -c \
  'PGPASSWORD="${POSTGRES_PASSWORD:-$(cat "$POSTGRES_PASSWORD_FILE")}" exec psql -w -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -P pager=off "$@"' sh "$@"
