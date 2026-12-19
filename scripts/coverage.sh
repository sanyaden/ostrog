#!/usr/bin/env bash
# Runs the unit tests with the race detector and fails when total statement coverage
# drops below the threshold (COVERAGE_MIN, default 85).
set -euo pipefail

min="${COVERAGE_MIN:-85}"
profile="${COVERAGE_PROFILE:-coverage.out}"

go test -race -count=1 -covermode=atomic -coverpkg=./... -coverprofile="$profile" ./...
total="$(go tool cover -func="$profile" | awk '/^total:/ {gsub("%", "", $3); print $3}')"
echo "total coverage: ${total}% (minimum ${min}%)"
if ! awk -v t="$total" -v m="$min" 'BEGIN { exit (t + 0 >= m + 0) ? 0 : 1 }'; then
  echo "coverage is below the minimum" >&2
  exit 1
fi
