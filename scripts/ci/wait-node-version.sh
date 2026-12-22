#!/usr/bin/env bash
# Wait for the deployed node to answer healthy at the expected version.
#
# `phala deploy --wait` (phala 1.1.19) stops waiting after 300 s and exits non-zero, although the
# update was accepted and the CVM keeps starting. A CVM that needs longer to start then ended the
# deploy before quota reconciliation ran. The deploy step calls this script only in that case: it
# polls the node's own endpoints and succeeds once both hold in the same poll:
#
#   GET <origin>/healthz   answers 2xx (the node reaches its database)
#   GET <origin>/version   is JSON whose `.version` equals <expected-version> exactly
#
# Usage:  wait-node-version.sh <origin> <expected-version>
#         e.g. wait-node-version.sh https://node.tinycloud.xyz 1.26.45
# Env:    NODE_READY_EXTRA_WAIT_SECONDS  total wait (default 600)
#         NODE_READY_POLL_SECONDS        pause between polls (default 10)
#         NODE_READY_CURL_MAX_TIME       per-request limit in seconds (default 10)
#
# Exits 0 on the first poll where both hold. Exits 1 (fail closed) when the wait ends first: the node
# never answered, never answered healthy, or reported another version. Response bodies are never
# printed; the log names only the poll number, the health result and a version that is a plain word.
set -euo pipefail

usage() { echo "usage: wait-node-version.sh <origin> <expected-version>" >&2; exit 2; }
[ "$#" -eq 2 ] || usage
origin="${1%/}"
expected="$2"
total="${NODE_READY_EXTRA_WAIT_SECONDS:-600}"
pause="${NODE_READY_POLL_SECONDS:-10}"
max_time="${NODE_READY_CURL_MAX_TIME:-10}"

[[ "${origin}" =~ ^https?://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || { echo "::error::origin must be a bare http(s) origin" >&2; exit 2; }
[[ "${expected}" =~ ^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$ ]] || { echo "::error::expected version must be a plain version string" >&2; exit 2; }
for name in total pause max_time; do
  [[ "${!name}" =~ ^[0-9]{1,5}$ ]] || { echo "::error::wait settings must be whole seconds" >&2; exit 2; }
done
[ "${pause}" -ge 1 ] || { echo "::error::NODE_READY_POLL_SECONDS must be at least 1" >&2; exit 2; }
[ "${max_time}" -ge 1 ] || { echo "::error::NODE_READY_CURL_MAX_TIME must be at least 1" >&2; exit 2; }

# One poll now, then one per pause until the total has passed. Both a poll count and the wall clock
# bound the wait, so slow requests cannot stretch it far past the total.
polls=$(( total / pause + 1 ))
deadline=$(( SECONDS + total ))
health="unavailable"
reported=""
for poll in $(seq 1 "${polls}"); do
  health="unavailable"
  if curl -fsS --max-time "${max_time}" -o /dev/null "${origin}/healthz" 2>/dev/null; then
    health="ok"
  fi
  reported="$(curl -fsS --max-time "${max_time}" "${origin}/version" 2>/dev/null | jq -r '.version // empty' 2>/dev/null || true)"
  if [ "${health}" = "ok" ] && [ "${reported}" = "${expected}" ]; then
    echo "poll ${poll}/${polls}: ${origin} is healthy and serves ${expected}."
    exit 0
  fi
  # Only a plain version string is echoed; anything else from the network is not printed.
  if ! [[ "${reported}" =~ ^[0-9A-Za-z.+-]{1,64}$ ]]; then
    reported="unreadable"
  fi
  echo "poll ${poll}/${polls}: healthz ${health}, version ${reported}; expecting ${expected}"
  if [ "${poll}" -ge "${polls}" ] || [ "${SECONDS}" -ge "${deadline}" ]; then
    break
  fi
  sleep "${pause}"
done
echo "::error::${origin} did not answer healthy at version ${expected} within ${total}s (last poll: healthz ${health}, version ${reported})." >&2
exit 1
