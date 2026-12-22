#!/usr/bin/env bash
# Tests wait-node-version.sh with a stubbed `curl` and `sleep` that play a script of polls: no network.
# Usage: test-wait-node-version.sh   (from anywhere)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
waiter="${here}/wait-node-version.sh"
root="$(mktemp -d -p "${TMPDIR:-/var/tmp}")"
trap 'rm -rf "${root}"' EXIT
mkdir "${root}/bin"

# Each poll is one line of ${STUB_SCRIPT}: "<health> <version>".
#   health:  ok (2xx), down (connection refused, exit 7) or 503 (curl -f exit 22)
#   version: a version string, "none" (no answer), "text" (not JSON) or "inject" (a workflow command)
# A /healthz request starts the next poll; the /version request after it reads the same line.
cat >"${root}/bin/curl" <<'STUB'
#!/usr/bin/env bash
url="${*: -1}"
case " $* " in *" --max-time "*) ;; *) echo "curl called without --max-time" >&2; exit 90 ;; esac
case "${url}" in
  */healthz)
    n=$(( $(cat "${STUB_COUNT}") + 1 )); echo "${n}" >"${STUB_COUNT}"
    line="$(sed -n "${n}p" "${STUB_SCRIPT}")"
    [ -n "${line}" ] || { echo "stub called too often" >&2; exit 9; }
    case "${line%% *}" in ok) exit 0 ;; down) exit 7 ;; 503) exit 22 ;; *) exit 91 ;; esac ;;
  */version)
    n="$(cat "${STUB_COUNT}")"
    version="$(sed -n "${n}p" "${STUB_SCRIPT}")"; version="${version#* }"
    case "${version}" in
      none) exit 7 ;;
      text) echo "Secret-looking text that must never be echoed" ;;
      inject) printf '%s\n' '{"version":"::error::Secret-looking injected command"}' ;;
      *) printf '{"version":"%s","features":[]}\n' "${version}" ;;
    esac ;;
  *) echo "unexpected URL ${url}" >&2; exit 92 ;;
esac
STUB
cat >"${root}/bin/sleep" <<'STUB'
#!/usr/bin/env bash
echo "$1" >>"${STUB_SLEEPS}"
STUB
chmod +x "${root}/bin/curl" "${root}/bin/sleep"

failures=0
# run <expected-version> <polls...>: sets $out, $code, $calls and $sleeps. Extra env via RUN_ENV.
run() {
  local expected="$1"; shift
  printf '%s\n' "$@" >"${root}/script"
  echo 0 >"${root}/count"
  : >"${root}/sleeps"
  set +e
  # shellcheck disable=SC2086 # RUN_ENV is a list of NAME=value words
  out="$(env -i PATH="${root}/bin:/usr/bin:/bin" STUB_SCRIPT="${root}/script" STUB_COUNT="${root}/count" \
    STUB_SLEEPS="${root}/sleeps" ${RUN_ENV:-} bash "${waiter}" https://node.example.invalid "${expected}" 2>&1)"
  code=$?
  set -e
  calls="$(cat "${root}/count")"
  sleeps="$(wc -l <"${root}/sleeps" | tr -d ' ')"
}
expect() { # <label> <code> <polls> <sleeps> [<output-regex>]
  local ok=1
  [ "${code}" = "$2" ] || ok=0
  [ "${calls}" = "$3" ] || ok=0
  [ "${sleeps}" = "$4" ] || ok=0
  [ -z "${5:-}" ] || grep -Eq "$5" <<<"${out}" || ok=0
  ! grep -q "Secret-looking" <<<"${out}" || ok=0
  if [ "${ok}" = 1 ]; then echo "ok   $1"; else echo "FAIL $1 (code ${code}, polls ${calls}, sleeps ${sleeps}): ${out}"; failures=$((failures + 1)); fi
}

short="NODE_READY_EXTRA_WAIT_SECONDS=30 NODE_READY_POLL_SECONDS=10"

RUN_ENV="${short}" run 1.26.45 "ok 1.26.45"
expect "healthy at the expected version on the first poll" 0 1 0 "poll 1/4: .* is healthy and serves 1.26.45"

RUN_ENV="${short}" run 1.26.45 "down none" "503 none" "ok 1.26.44" "ok 1.26.45"
expect "comes up healthy at the expected version after three more polls" 0 4 3 "poll 3/4: healthz ok, version 1.26.44"
grep -q "poll 1/4: healthz unavailable, version unreadable" <<<"${out}" \
  || { echo "FAIL an unanswered poll is logged as unavailable"; failures=$((failures + 1)); }

RUN_ENV="${short}" run 1.26.45 "ok 1.26.44" "ok 1.26.44" "ok 1.26.44" "ok 1.26.44"
expect "another version until the end of the wait fails closed" 1 4 3 \
  "::error::https://node.example.invalid did not answer healthy at version 1.26.45 within 30s \(last poll: healthz ok, version 1.26.44\)"

RUN_ENV="${short}" run 1.26.45 "down none" "down none" "down none" "down none"
expect "a node that never answers fails closed" 1 4 3 "last poll: healthz unavailable, version unreadable"

RUN_ENV="${short}" run 1.26.45 "503 1.26.45" "503 1.26.45" "503 1.26.45" "503 1.26.45"
expect "the expected version without a healthy /healthz is not enough" 1 4 3 "last poll: healthz unavailable, version 1.26.45"

RUN_ENV="${short}" run 1.26.45 "ok 1.26.45-dstack" "ok 1.26.450" "ok text" "ok inject"
expect "only an exact version matches, and response text is never echoed" 1 4 3 "last poll: healthz ok, version unreadable"
grep -q "::error::Secret" <<<"${out}" && { echo "FAIL a workflow command from the response reached the log"; failures=$((failures + 1)); }

mapfile -t never < <(yes "down none" | head -n 70)
RUN_ENV="" run 1.26.45 "${never[@]}"
expect "the default wait is 600 s in 10 s polls (61 polls)" 1 61 60 "within 600s"
[ "$(sort -u "${root}/sleeps")" = "10" ] || { echo "FAIL the default pause is 10 s"; failures=$((failures + 1)); }

RUN_ENV="NODE_READY_EXTRA_WAIT_SECONDS=0" run 1.26.45 "down none"
expect "a zero extra wait still polls once" 1 1 0 "within 0s"

for bad in "NODE_READY_POLL_SECONDS=0" "NODE_READY_EXTRA_WAIT_SECONDS=ten" "NODE_READY_CURL_MAX_TIME=0"; do
  RUN_ENV="${bad}" run 1.26.45 "ok 1.26.45"
  expect "invalid setting ${bad} is refused before any request" 2 0 0
done

RUN_ENV="" run '1.26.45;id' "ok 1.26.45"
expect "an expected version that is not a plain version string is refused" 2 0 0 "plain version string"

set +e
out="$(env -i PATH="${root}/bin:/usr/bin:/bin" bash "${waiter}" https://node.example.invalid 2>&1)"; code=$?
set -e
if [ "${code}" = 2 ] && grep -q usage <<<"${out}"; then
  echo "ok   a missing argument prints the usage"
else
  echo "FAIL a missing argument prints the usage (code ${code})"; failures=$((failures + 1))
fi

[ "${failures}" = 0 ] || { echo "${failures} failure(s)"; exit 1; }
echo "all wait-node-version tests passed"
