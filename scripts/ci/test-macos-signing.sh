#!/usr/bin/env bash
# Regression test for scripts/ci/macos-signing.sh.
# check: with no secrets the release keeps dist's binaries, with all of them the
# job signs, and a partial or malformed set fails by name.
# sign and notarize run against stub codesign / security / xcrun / ditto on PATH,
# so the test runs on any runner: sign must pass --force --options runtime
# --timestamp and rewrite the archive's .sha256 and dist-manifest.json checksum;
# notarize must refuse an unsigned, untimestamped or rejected binary and a log
# with issues.
set -euo pipefail

SCRIPT="$(cd "$(dirname "$0")" && pwd)/macos-signing.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

TEAM=ABCDE12345
# Built at run time so the sample UUID and key are not literal assignments in the source.
ISSUER="$(printf '%s-%s-%s-%s-%s' 01234567 89ab cdef 0123 456789abcdef)"
P8="$(printf -- '-----%s-----\n%s\n-----%s-----' 'BEGIN PRIVATE KEY' fixture-p8 'END PRIVATE KEY')"
CERT_B64="$(printf 'not-a-real-p12' | base64)"
IDENTITY="Developer ID Application: Example Org (${TEAM})"
failures=0

pass() { echo "ok   $1"; }
flunk() {
  echo "FAIL $1"
  failures=$((failures + 1))
}

ALL_SET=(
  APPLE_CERTIFICATE="${CERT_B64}"
  APPLE_CERTIFICATE_PASSWORD=p12-password
  "APPLE_SIGNING_IDENTITY=${IDENTITY}"
  APPLE_TEAM_ID="${TEAM}"
  APPLE_API_KEY=KEYID12345
  APPLE_API_ISSUER="${ISSUER}"
  "APPLE_API_PRIVATE_KEY=${P8}"
)

# run <name> <expected exit: 0|1> <subcommand args...> -- [VAR=value ...]
# leaves the outputs in $WORK/<name>.{out,log}
run() {
  local name="$1" expected="$2" actual args=()
  shift 2
  while [ "$#" -gt 0 ] && [ "$1" != -- ]; do
    args+=("$1")
    shift
  done
  shift
  : >"${WORK}/${name}.out"
  if env -i PATH="${STUB_PATH:-}${PATH}" HOME="${WORK}" RUNNER_TEMP="${WORK}" GITHUB_OUTPUT="${WORK}/${name}.out" \
    STUB_LOG="${WORK}/${name}.calls" STUB_MODE="${STUB_MODE:-good}" "$@" \
    bash "${SCRIPT}" "${args[@]}" >"${WORK}/${name}.log" 2>&1; then
    actual=0
  else
    actual=1
  fi
  if [ "${actual}" = "${expected}" ]; then
    pass "exit ${expected}: ${name}"
  else
    flunk "expected exit ${expected}, got ${actual}: ${name}"
    sed 's/^/     /' "${WORK}/${name}.log"
  fi
}

expect_grep() {
  local desc="$1" pattern="$2" file="$3"
  if grep -qE -- "${pattern}" "${file}"; then pass "${desc}"; else flunk "${desc}: no '${pattern}' in ${file##*/}"; fi
}

no_secret_in() {
  local desc="$1" file="$2"
  if grep -qF "p12-password" "${file}" || grep -qF "fixture-p8" "${file}" || grep -qF "${CERT_B64}" "${file}"; then
    flunk "${desc}: a secret value reached the log"
  else
    pass "${desc}: no secret value in the log"
  fi
}

# --- check ---------------------------------------------------------------

run unsigned 0 check --
expect_grep "unsigned: signed=false" '^signed=false$' "${WORK}/unsigned.out"

run empty-strings 0 check -- APPLE_CERTIFICATE= APPLE_TEAM_ID=
expect_grep "empty strings count as absent" '^signed=false$' "${WORK}/empty-strings.out"

run signed 0 check -- "${ALL_SET[@]}"
expect_grep "signed: signed=true" '^signed=true$' "${WORK}/signed.out"
no_secret_in "check" "${WORK}/signed.log"

run partial 1 check -- APPLE_CERTIFICATE="${CERT_B64}" APPLE_TEAM_ID="${TEAM}"
expect_grep "partial: names the missing secrets" 'missing APPLE_CERTIFICATE_PASSWORD APPLE_SIGNING_IDENTITY' "${WORK}/partial.log"

run bad-team 1 check -- "${ALL_SET[@]}" APPLE_TEAM_ID=short
run identity-other-team 1 check -- "${ALL_SET[@]}" "APPLE_SIGNING_IDENTITY=Developer ID Application: Example Org (ZZZZZ99999)"
run apple-development-identity 1 check -- "${ALL_SET[@]}" "APPLE_SIGNING_IDENTITY=Apple Development: Someone (${TEAM})"
run bad-key-id 1 check -- "${ALL_SET[@]}" APPLE_API_KEY=key
run bad-issuer 1 check -- "${ALL_SET[@]}" APPLE_API_ISSUER=issuer
run bad-certificate 1 check -- "${ALL_SET[@]}" APPLE_CERTIFICATE='not base64!'
run key-not-pem 1 check -- "${ALL_SET[@]}" APPLE_API_PRIVATE_KEY=fixture-p8
expect_grep "key-not-pem: names the PEM header" 'BEGIN PRIVATE KEY' "${WORK}/key-not-pem.log"

if ! bash "${SCRIPT}" >/dev/null 2>&1; then pass "no subcommand: usage error"; else flunk "no subcommand: expected a usage error"; fi

# --- stubs for sign and notarize --------------------------------------------

STUBS="${WORK}/stubs"
mkdir -p "${STUBS}"
# codesign: signing appends a marker to the file and records the flags; -dvvv
# reports Developer ID details (missing the timestamp for unsigned files, or
# when STUB_MODE=no-timestamp).
cat >"${STUBS}/codesign" <<'STUB'
#!/usr/bin/env bash
echo "codesign $*" >>"$STUB_LOG"
file="${!#}"
case "$1" in
  --force)
    printf 'SIGNED' >>"$file"
    ;;
  --verify) exit 0 ;;
  -dvvv)
    echo "Executable=$file" >&2
    echo "CodeDirectory v=20500 size=100 flags=0x10000(runtime) hashes=1+7 location=embedded" >&2
    echo "Authority=Developer ID Application: Example Org (ABCDE12345)" >&2
    echo "Authority=Developer ID Certification Authority" >&2
    if [ "$STUB_MODE" != no-timestamp ] && [ "$(tail -c 6 "$file")" = SIGNED ]; then
      echo "Timestamp=Dec 14, 2026 at 12:00:00" >&2
    else
      echo "Signed Time=Dec 14, 2026 at 12:00:00" >&2
    fi
    echo "TeamIdentifier=ABCDE12345" >&2
    ;;
esac
STUB
cat >"${STUBS}/security" <<'STUB'
#!/usr/bin/env bash
echo "security $1" >>"$STUB_LOG"
case "$1" in
  find-identity) echo '  1) 0123 "Developer ID Application: Example Org (ABCDE12345)"' ;;
  list-keychains) [ "${2:-}" = -d ] && [ "$#" -eq 3 ] && echo '"/login.keychain-db"' ;;
esac
exit 0
STUB
cat >"${STUBS}/ditto" <<'STUB'
#!/usr/bin/env bash
if [ "$1" = -c ]; then : >"$4"; else mkdir -p "$(dirname "$2")" && cp "$1" "$2"; fi
STUB
cat >"${STUBS}/xcrun" <<'STUB'
#!/usr/bin/env bash
echo "xcrun $1 $2" >>"$STUB_LOG"
case "$2" in
  submit)
    status=Accepted
    [ "$STUB_MODE" = rejected ] && status=Invalid
    echo "{\"id\":\"sub-1\",\"status\":\"$status\"}"
    ;;
  log)
    if [ "$STUB_MODE" = issues ]; then
      echo '{"status":"Accepted","issues":[{"severity":"warning","message":"x"}]}'
    else
      echo '{"status":"Accepted","issues":null}'
    fi
    ;;
esac
STUB
chmod +x "${STUBS}"/*

# distrib <dir>: a dist-like target/distrib with one macOS archive, its .sha256 and a manifest.
distrib() {
  local dir="$1" stage="${WORK}/stage-$RANDOM" hash
  mkdir -p "${dir}" "${stage}/tinycloud-node-aarch64-apple-darwin"
  printf '\xcf\xfa\xed\xfe-macho' >"${stage}/tinycloud-node-aarch64-apple-darwin/tinycloud-node"
  chmod +x "${stage}/tinycloud-node-aarch64-apple-darwin/tinycloud-node"
  printf 'readme' >"${stage}/tinycloud-node-aarch64-apple-darwin/README.md"
  tar -cJf "${dir}/tinycloud-node-aarch64-apple-darwin.tar.xz" -C "${stage}" tinycloud-node-aarch64-apple-darwin
  hash="$(sha256sum "${dir}/tinycloud-node-aarch64-apple-darwin.tar.xz" | cut -d' ' -f1)"
  printf '%s *%s\n\n' "${hash}" tinycloud-node-aarch64-apple-darwin.tar.xz >"${dir}/tinycloud-node-aarch64-apple-darwin.tar.xz.sha256"
  printf '{"artifacts":{"tinycloud-node-aarch64-apple-darwin.tar.xz":{"kind":"executable-zip","checksums":{"sha256":"%s"}}}}\n' \
    "${hash}" >"${dir}/aarch64-apple-darwin-dist-manifest.json"
  echo "${hash}"
}

STUB_PATH="${STUBS}:"

# --- sign --------------------------------------------------------------------

D="${WORK}/sign-distrib"
before="$(distrib "${D}")"
run sign 0 sign "${D}" -- "${ALL_SET[@]}"
expect_grep "sign: --force --options runtime --timestamp with the identity" \
  "^codesign --force --options runtime --timestamp --sign ${IDENTITY//[()]/.} --keychain .*/tinycloud-node$" "${WORK}/sign.calls"
if grep -q '^codesign .*README' "${WORK}/sign.calls"; then flunk "sign: only Mach-O files are signed"; else pass "sign: only Mach-O files are signed"; fi
after="$(sha256sum "${D}/tinycloud-node-aarch64-apple-darwin.tar.xz" | cut -d' ' -f1)"
if [ "${after}" != "${before}" ]; then pass "sign: archive re-packed"; else flunk "sign: archive unchanged"; fi
if tar -xJOf "${D}/tinycloud-node-aarch64-apple-darwin.tar.xz" tinycloud-node-aarch64-apple-darwin/tinycloud-node | grep -q 'SIGNED$'; then
  pass "sign: archive holds the signed binary at dist's path"
else
  flunk "sign: archive does not hold the signed binary at dist's path"
fi
if [ "$(cat "${D}/tinycloud-node-aarch64-apple-darwin.tar.xz.sha256")" = "${after} *tinycloud-node-aarch64-apple-darwin.tar.xz" ] &&
  [ "$(tail -c 2 "${D}/tinycloud-node-aarch64-apple-darwin.tar.xz.sha256" | od -An -tx1 | tr -d ' ')" = 0a0a ]; then
  pass "sign: .sha256 rewritten in dist's format"
else
  flunk "sign: .sha256 not rewritten in dist's format"
fi
if [ "$(jq -r '.artifacts["tinycloud-node-aarch64-apple-darwin.tar.xz"].checksums.sha256' "${D}/aarch64-apple-darwin-dist-manifest.json")" = "${after}" ]; then
  pass "sign: dist-manifest.json checksum updated"
else
  flunk "sign: dist-manifest.json checksum not updated"
fi
expect_grep "sign: temporary keychain deleted" '^security delete-keychain$' "${WORK}/sign.calls"
no_secret_in "sign" "${WORK}/sign.log"

run sign-no-archives 1 sign "${WORK}/empty-distrib" -- "${ALL_SET[@]}"
mkdir -p "${WORK}/empty-distrib"
run sign-empty-dir 1 sign "${WORK}/empty-distrib" -- "${ALL_SET[@]}"
run sign-missing-secret 1 sign "${WORK}/sign-distrib" -- "${ALL_SET[@]}" APPLE_CERTIFICATE_PASSWORD=

# --- notarize ----------------------------------------------------------------

run notarize 0 notarize "${D}" -- "${ALL_SET[@]}"
expect_grep "notarize: submits and reads Apple's log" '^xcrun notarytool log$' "${WORK}/notarize.calls"
expect_grep "notarize: reports Accepted" 'Accepted, no issues' "${WORK}/notarize.log"
if grep -q spctl "${WORK}/notarize.calls" "${WORK}/notarize.log"; then flunk "notarize: no spctl on bare binaries"; else pass "notarize: no spctl on bare binaries"; fi
no_secret_in "notarize" "${WORK}/notarize.log"

U="${WORK}/unsigned-distrib"
distrib "${U}" >/dev/null
run notarize-unsigned 1 notarize "${U}" -- "${ALL_SET[@]}"
expect_grep "notarize-unsigned: names the missing timestamp" 'no secure timestamp' "${WORK}/notarize-unsigned.log"
STUB_MODE=no-timestamp run notarize-no-timestamp 1 notarize "${D}" -- "${ALL_SET[@]}"
STUB_MODE=rejected run notarize-rejected 1 notarize "${D}" -- "${ALL_SET[@]}"
expect_grep "notarize-rejected: names the status" "status 'Invalid'" "${WORK}/notarize-rejected.log"
STUB_MODE=issues run notarize-issues 1 notarize "${D}" -- "${ALL_SET[@]}"
expect_grep "notarize-issues: names the issues" 'lists issues' "${WORK}/notarize-issues.log"
run notarize-other-team 1 notarize "${D}" -- "${ALL_SET[@]}" APPLE_TEAM_ID=ZZZZZ99999
run notarize-key-not-pem 1 notarize "${D}" -- "${ALL_SET[@]}" APPLE_API_PRIVATE_KEY=fixture-p8

if [ "${failures}" -ne 0 ]; then
  echo "${failures} failure(s)"
  exit 1
fi
echo "all macos-signing checks passed"
