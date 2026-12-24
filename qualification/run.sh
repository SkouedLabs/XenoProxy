#!/bin/sh
# Run harness tests inside the running qa-runner container.
#   QA_RUN_ID=... sh qualification/run.sh tests/test_10_setup.py
exec sh "$(dirname "$0")/qa.sh" exec -T qa-runner pytest -q -p no:cacheprovider --tb=short -W ignore "$@"
