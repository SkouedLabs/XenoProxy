#!/bin/sh
# Intrusive scanners, against the qa stack only: sh qualification/scan.sh sqlmap|baseline|active
# Needs QA_RUN_ID, and the accounts created by test_10_setup.py.
set -eu
out="qualification/reports/$QA_RUN_ID/artifacts/zap"
mkdir -p "$out"
wrk="$(cd "$out" && { pwd -W 2>/dev/null || pwd; })"
runner=xenoproxy-qa-qa-runner-1
image="$(docker image inspect ghcr.io/zaproxy/zaproxy:stable --format '{{index .RepoDigests 0}}')"

zap() { # name memory, then the ZAP command
  name="xenoproxy-qa-zap-$1"; memory="$2"; shift 2
  timeout 590 docker run --rm --name "$name" --network xenoproxy-qa_edge -v "$wrk:/zap/wrk:rw" \
    -e ZAP_AUTH_HEADER -e ZAP_AUTH_HEADER_VALUE \
    --cap-drop ALL --security-opt no-new-privileges --memory "$memory" "$image" "$@"
}

case "$1" in
sqlmap)
  docker exec -i -w /tmp "$runner" sh -s <<'IN'
umask 077
python -c 'import sys; sys.path.insert(0, "/qa/tests"); import qa; open("/tmp/admin.cookie", "w").write(qa.load()["admin_cookie"])'
one() { # name, path, parameters
  timeout 400 sqlmap -u "http://api:8000/api/v1$2" -p "$3" --cookie "__Host-session=$(cat /tmp/admin.cookie)" \
    --batch --risk 2 --level 2 --dbms postgresql --threads 3 --timeout 20 --flush-session \
    --output-dir "/tmp/sqlmap-$1" --disable-coloring --skip-waf > "/tmp/sqlmap-$1.log" 2>&1
  echo "$1 exit=$? hits=$(grep -ciE 'is vulnerable|appears to be .*injectable|identified the following injection' "/tmp/sqlmap-$1.log") cleared: $(grep -oE "parameter '[a-z_]+' does not seem to be injectable" "/tmp/sqlmap-$1.log" | cut -d"'" -f2 | sort -u | tr '\n' ' ')401=$(grep -c '401 (Unauthorized)' "/tmp/sqlmap-$1.log")"
}
one jobs "/jobs?search=a&tag=b&requested_by=c&plugin=d&order=newest" "search,tag,requested_by,plugin,order" &
one results "/jobs/results?search=a&observable_type=ip&created_from=2026-01-01" "search,observable_type,created_from" &
one audit "/admin/audit?action=auth.login" "action" &
one investigations "/investigations/search?q=example" "q" &
one match "/admin/xeno-score/lists/match?value=example.com&kind=domain" "value,kind" &
one iocs "/iocs?type=ip&min_verdict=malicious" "type,min_verdict" &
wait
rm -f /tmp/admin.cookie
IN
  ;;
baseline)
  export ZAP_AUTH_HEADER= ZAP_AUTH_HEADER_VALUE=
  zap baseline 4g zap-baseline.py -t https://proxy:8443/ -m 2 -I -J baseline.json -r baseline.html
  ;;
active)
  # An analyst's key. Routes that would end the scanner's own access, or never close, are left out.
  token="$(docker exec -i "$runner" python - <<'PY'
import json, re, sys
sys.path.insert(0, "/qa/tests")
import qa

key = qa.user("qa-analyst-b").post("/auth/api-keys", {"name": "zap", "days_valid": 1}).json()
document = json.loads((qa.OUT / "static/openapi.json").read_text())
skip = r"logout|/events|/stream|/mcp$|/auth/password|/auth/api-keys/|/auth/login|legal/refuse|/auth/mfa"
document["paths"] = {k: v for k, v in document["paths"].items() if not re.search(skip, k)}
(qa.OUT / "zap/openapi.json").write_text(json.dumps(document))


def texts(o):
    if isinstance(o, dict):
        for v in o.values():
            yield from texts(v)
    elif isinstance(o, str):
        yield o


token = next(v for v in texts(key) if re.fullmatch(r"xenoproxy_[A-Za-z0-9_-]{20,}", v))
assert qa.Api(token=token).get("/auth/me").status_code == 200
print(token)
PY
)"
  export ZAP_AUTH_HEADER=Authorization ZAP_AUTH_HEADER_VALUE="Bearer $token"
  rule="replacer.full_list(0)"
  zap active 6g zap-api-scan.py -t openapi.json -f openapi -O http://api:8000 -I -J active.json -r active.html \
    -z "-config scanner.maxScanDurationInMins=7 -config scanner.threadPerHost=8 -config $rule.description=x -config $rule.enabled=true -config $rule.matchtype=REQ_HEADER -config $rule.matchstr=X-Requested-With -config $rule.replacement=XMLHttpRequest"
  # The key must not stay in the reports.
  sed -i -E 's/xenoproxy_[A-Za-z0-9_-]{20,}/xenoproxy_.../g' "$out"/*.html "$out"/*.json
  ;;
*) echo "sqlmap, baseline or active" >&2; exit 2 ;;
esac
