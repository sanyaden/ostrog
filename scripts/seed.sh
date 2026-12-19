#!/usr/bin/env bash
# Creates the sample catalog, schemas and tables in Unity Catalog, through ostrog's
# credential guard, then asks ostrog to register them. Safe to run again.
set -euo pipefail

GUARD_URL="${OSTROG_GUARD_URL:-http://127.0.0.1:8082}"
API_URL="${OSTROG_API_URL:-http://127.0.0.1:8181}"
: "${OSTROG_ADMIN_TOKEN:?set OSTROG_ADMIN_TOKEN (see deploy/.env)}"
here="$(cd "$(dirname "$0")/.." && pwd)"

for f in "$here"/deploy/seed/*.json; do
  endpoint="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["endpoint"])' "$f")"
  body="$(python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["body"]))' "$f")"
  out="$(curl -s -w '\n%{http_code}' -X POST "$GUARD_URL/api/2.1/unity-catalog/$endpoint" \
    -H 'Content-Type: application/json' -d "$body")"
  code="${out##*$'\n'}"
  if [ "$code" = 200 ] || [ "$code" = 201 ]; then
    echo "created  $(basename "$f")"
  elif [[ "$out" == *ALREADY_EXISTS* ]]; then
    echo "exists   $(basename "$f")"
  else
    echo "failed   $(basename "$f"): HTTP $code" >&2
    exit 1
  fi
done

curl -sf -X POST "$API_URL/v1/catalog/discover" -H "Authorization: Bearer $OSTROG_ADMIN_TOKEN"
echo
