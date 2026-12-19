#!/usr/bin/env bash
# Smoke test for a running stack (make up): is every service answering, and do one allowed
# read, one denied read and the audit trail work end to end? Takes a few seconds.
set -uo pipefail

API_URL="${OSTROG_API_URL:-http://127.0.0.1:8181}"
GUARD_URL="${OSTROG_GUARD_URL:-http://127.0.0.1:8082}"
MCP_URL="${OSTROG_MCP_URL:-http://127.0.0.1:8090}"
TRINO_URL="${TRINO_URL:-http://127.0.0.1:8081}"
: "${OSTROG_ADMIN_TOKEN:?set OSTROG_ADMIN_TOKEN (see deploy/.env)}"

failed=0
check() { # check NAME EXPECTED ACTUAL
  if [ "$2" = "$3" ]; then
    echo "ok    $1"
  else
    echo "FAIL  $1: expected $2, got $3"
    failed=1
  fi
}
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
field() { python3 -c 'import json,sys; print(json.load(sys.stdin).get(sys.argv[1], ""))' "$1"; }

# Runs one statement through Trino's client protocol and prints "ok <first value>" or "error <message>".
trino() { # trino USER SQL
  python3 - "$TRINO_URL" "$1" "$2" <<'PY'
import json, sys, time, urllib.request
url, user, sql = sys.argv[1:4]
headers = {"X-Trino-User": user, "X-Trino-Source": "ostrog-smoke"}
req = urllib.request.Request(url + "/v1/statement", data=sql.encode(), headers=headers, method="POST")
rows = []
for _ in range(600):
    try:
        page = json.load(urllib.request.urlopen(req, timeout=30))
    except Exception as e:  # Trino may still be starting
        print("error", e); sys.exit(0)
    if "error" in page:
        print("error", page["error"]["message"]); sys.exit(0)
    rows += page.get("data", [])
    if "nextUri" not in page:
        print("ok", rows[0][0] if rows else ""); sys.exit(0)
    req = urllib.request.Request(page["nextUri"], headers=headers)
    time.sleep(0.05)
print("error timeout")
PY
}

check "ostrog is live"                         200 "$(status "$API_URL/healthz")"
check "ostrog is ready"                        200 "$(status "$API_URL/readyz")"
check "metrics are served"                     1 "$(curl -s "$API_URL/metrics" | grep -c '^ostrog_audit_backend{')"
check "Unity Catalog answers through the guard" 200 "$(status "$GUARD_URL/api/2.1/unity-catalog/catalogs")"
check "MCP refuses a caller without tokens"    401 "$(status -X POST "$MCP_URL" -H 'Content-Type: application/json' -d '{}')"
check "admin API refuses a wrong token"        401 "$(status -X POST "$API_URL/v1/decisions" -H 'Authorization: Bearer wrong' -d '{}')"
check "access-control endpoints need the key"  404 "$(status -X POST "$API_URL/v1/data/trino/allow" -d '{}')"

check "Trino: staff reads reference data"      "ok 25" "$(trino dave 'select count(*) from tpch.tiny.nation')"
check "Trino: sales sees only its own segment" "ok 1" "$(trino bob 'select count(distinct mktsegment) from tpch.tiny.customer')"
denied="$(trino dave 'select count(*) from tpch.tiny.customer')"
case "$denied" in
  *"Access Denied"*) echo "ok    Trino: staff is denied customer data" ;;
  *) echo "FAIL  Trino: staff must be denied customer data, got: $denied"; failed=1 ;;
esac

token="$(curl -s -X POST "$API_URL/v1/tokens" -H "Authorization: Bearer $OSTROG_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -d '{"principal":"user:alice"}' | field token)"
check "a token is issued for the security user" 1 "$([ -n "$token" ] && echo 1 || echo 0)"
check "the denial is in the audit log"         1 "$(curl -s "$API_URL/v1/audit?actor=user:dave&decision=deny&limit=1" \
  -H "Authorization: Bearer $token" | python3 -c 'import json,sys; print(len(json.load(sys.stdin).get("records", [])))')"
check "the audit hash chain is intact"         True "$(curl -s "$API_URL/v1/audit/verify" -H "Authorization: Bearer $token" | field intact)"

if [ "$failed" = 0 ]; then echo "smoke: all checks passed"; else echo "smoke: FAILED"; fi
exit "$failed"
