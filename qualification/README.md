# Qualification harness

Tests a throwaway copy of XenoProxy: its own compose project (`xenoproxy-qa`), its own volumes,
no published port, no Internet route. The development stack and its data are not touched.

What is tested, and what is left out: [test-plan.md](test-plan.md).

## Run

```sh
export QA_RUN_ID=$(date +%Y%m%d-%H%M%S)     # on Git Bash, also: export MSYS_NO_PATHCONV=1
python qualification/prepare.py              # throwaway secrets, test CA, proxy file
sh qualification/qa.sh --profile qa up -d --build --wait
sh qualification/run.sh tests/test_10_setup.py tests/test_15_seed.py
python qualification/host.py prepare         # route table and verdicts the next files rely on
sh qualification/run.sh tests/test_20_functional.py      # one file per layer, in numeric order
python qualification/host.py data            # checks run from the host, one word each:
                                             # data deploy audit migrate config sessions outages cli
sh qualification/qa.sh --profile qa down -v --remove-orphans
```

- Start with `test_10_setup.py`, `test_15_seed.py` and `host.py prepare`: the other files use their accounts and jobs.
- `host.py outages` stops qa services, and `host.py cli` resets the qa administrator's password.
  Run them last.
- `scan.sh sqlmap|baseline|active` runs sqlmap and the two ZAP scans against the qa stack only.
- `diagnostics/ldap_candidate_fix.py` tries a candidate fix of the directory connection in a throwaway process. It is not a check.
- Two identity servers run in the stack: Keycloak for OIDC and an OpenLDAP directory (`ldap/`) for LDAPS.

## Results

Each check writes one file in `reports/<run>/artifacts/records/`. They are gathered into
`reports/<run>/results.json`, with the static scans and the features, measures, gaps and tasks,
which are written for each run. Then:

```sh
python .claude/skills/project-qualification/scripts/build_report.py qualification/reports/<run>/results.json
```

`reports/`, `.env` and the generated keys are ignored by git. A report describes unfixed
weaknesses: do not publish it.
