#!/usr/bin/env bash
# Developer ID signing and notarization of the macOS release binaries.
# release.yml's sign-macos-artifacts job runs it on each apple-darwin artifact of
# a tag build, after build-local-artifacts and before build-global-artifacts.
# Secret values come from the macos-release environment and are never printed.
#
#   macos-signing.sh check
#       With every signing and notarization secret set, check their shapes and
#       write signed=true to "$GITHUB_OUTPUT". With none set, write signed=false:
#       the release keeps the binaries as dist built them. A partial or
#       malformed set fails with the names involved.
#   macos-signing.sh sign <distrib dir>
#       for each *-apple-darwin.tar.xz under <distrib dir>: sign every Mach-O
#       binary in it with `codesign --force --options runtime --timestamp` from a
#       temporary keychain, verify the signature, re-pack the archive, and
#       rewrite its .sha256 file and its sha256 in every dist-manifest.json under
#       <distrib dir>, so the checksums, installers and Homebrew formula that
#       build-global-artifacts writes match the signed archives.
#   macos-signing.sh notarize <distrib dir>
#       verify every Mach-O binary in those archives (Developer ID authority,
#       APPLE_TEAM_ID, hardened runtime, secure timestamp), submit them to
#       notarytool and wait, and require status Accepted with no issues in
#       Apple's log.
set -euo pipefail

SIGNING=(APPLE_CERTIFICATE APPLE_CERTIFICATE_PASSWORD APPLE_SIGNING_IDENTITY APPLE_TEAM_ID)
NOTARY=(APPLE_API_KEY APPLE_API_ISSUER APPLE_API_PRIVATE_KEY)
ALL=("${SIGNING[@]}" "${NOTARY[@]}")

fail() {
  echo "::error::$1"
  exit 1
}

output() { echo "$1" >>"${GITHUB_OUTPUT:-/dev/null}"; }

require() {
  local name
  for name in "$@"; do [ -n "${!name:-}" ] || fail "$name is required"; done
}

check_team() {
  [[ $APPLE_TEAM_ID =~ ^[A-Z0-9]{10}$ ]] || fail "APPLE_TEAM_ID must be the 10-character Team ID"
}

check_signing() {
  check_team
  case "$APPLE_SIGNING_IDENTITY" in
    "Developer ID Application: "*"($APPLE_TEAM_ID)") ;;
    *) fail "APPLE_SIGNING_IDENTITY must be the 'Developer ID Application: <name> (<APPLE_TEAM_ID>)' identity" ;;
  esac
  [[ $APPLE_CERTIFICATE =~ ^[A-Za-z0-9+/=[:space:]]+$ ]] || fail "APPLE_CERTIFICATE must be base64 of the Developer ID Application .p12"
}

check_notary() {
  check_team
  [[ $APPLE_API_KEY =~ ^[A-Z0-9]{10}$ ]] || fail "APPLE_API_KEY must be the 10-character App Store Connect key ID"
  [[ $APPLE_API_ISSUER =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] ||
    fail "APPLE_API_ISSUER must be the App Store Connect issuer ID (a UUID)"
  case "$APPLE_API_PRIVATE_KEY" in
    *"-----BEGIN PRIVATE KEY-----"*"-----END PRIVATE KEY-----"*) ;;
    *) fail "APPLE_API_PRIVATE_KEY must be the PEM contents of AuthKey_<id>.p8 (BEGIN PRIVATE KEY)" ;;
  esac
}

check() {
  local present=() missing=() name
  for name in "${ALL[@]}"; do
    if [ -n "${!name:-}" ]; then present+=("$name"); else missing+=("$name"); fi
  done
  if [ "${#present[@]}" -eq 0 ]; then
    echo "::notice::macOS binaries are released as dist built them: no macos-release signing secrets in this run."
    output signed=false
    return 0
  fi
  if [ "${#missing[@]}" -gt 0 ]; then
    fail "macOS signing is partly set up: the macos-release environment is missing ${missing[*]}."
  fi
  check_signing
  check_notary
  output signed=true
  echo "macos-release secrets present: ${ALL[*]}"
}

is_macho() {
  case "$(head -c 4 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n')" in
    cffaedfe | cefaedfe | feedfacf | feedface | cafebabe | bebafeca) return 0 ;;
    *) return 1 ;;
  esac
}

sha256() {
  if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1"; else sha256sum "$1"; fi | cut -d' ' -f1
}

# archives <distrib dir> -> one *-apple-darwin.tar.xz path per line
archives() {
  find "$1" -type f -name '*-apple-darwin.tar.xz' | sort
}

# machos <dir> -> one executable Mach-O path per line
machos() {
  local bin
  while IFS= read -r bin; do
    if is_macho "$bin"; then echo "$bin"; fi
  done < <(find "$1" -type f -perm -u+x | sort)
}

# verify <binary>: Developer ID by APPLE_TEAM_ID, hardened runtime, secure timestamp.
verify() {
  local bin=$1 name details
  name=$(basename "$bin")
  codesign --verify --strict --verbose=2 "$bin" || fail "codesign --verify --strict failed for $name"
  details=$(codesign -dvvv "$bin" 2>&1) || fail "codesign -dvvv failed for $name"
  grep -qF "Authority=Developer ID Application:" <<<"$details" || fail "$name is not signed with Developer ID"
  grep -qxF "TeamIdentifier=$APPLE_TEAM_ID" <<<"$details" || fail "$name is not signed by team $APPLE_TEAM_ID"
  grep -qE '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime[^)]*\)' <<<"$details" ||
    fail "$name is not signed with the hardened runtime"
  grep -qE '^Timestamp=' <<<"$details" || fail "$name has no secure timestamp"
}

sign() {
  local distrib=${1:?usage: macos-signing.sh sign <distrib dir>} archive name unpacked bin hash manifest manifests=() count=0
  local password p12 list=() bins=()
  require "${SIGNING[@]}"
  check_signing
  # Globals so the EXIT trap still sees them after fail().
  work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/macos-sign.XXXXXX")
  keychain="$work/signing.keychain-db"
  trap 'security delete-keychain "$keychain" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

  password=$(openssl rand -hex 24)
  p12="$work/developer-id.p12"
  security create-keychain -p "$password" "$keychain"
  security set-keychain-settings "$keychain"
  security unlock-keychain -p "$password" "$keychain"
  (umask 077 && printf '%s' "$APPLE_CERTIFICATE" | tr -d ' \t\r\n' | base64 --decode >"$p12") ||
    fail "APPLE_CERTIFICATE is not base64 of the .p12"
  security import "$p12" -k "$keychain" -f pkcs12 -P "$APPLE_CERTIFICATE_PASSWORD" -T /usr/bin/codesign >&2 ||
    fail "cannot import APPLE_CERTIFICATE with APPLE_CERTIFICATE_PASSWORD"
  rm -f "$p12"
  security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" >/dev/null
  # codesign resolves --keychain within the search list; deleting the keychain removes it again.
  # shellcheck disable=SC2046 # one keychain path per word
  security list-keychains -d user -s "$keychain" $(security list-keychains -d user | tr -d '"')
  security find-identity -v -p codesigning "$keychain" | grep -qF "\"$APPLE_SIGNING_IDENTITY\"" ||
    fail "APPLE_CERTIFICATE holds no valid codesigning identity named APPLE_SIGNING_IDENTITY"

  [ -d "$distrib" ] || fail "no directory $distrib"
  distrib=$(cd "$distrib" && pwd)
  while IFS= read -r archive; do list+=("$archive"); done < <(archives "$distrib")
  [ "${#list[@]}" -gt 0 ] || fail "no *-apple-darwin.tar.xz archives under $distrib"

  for archive in "${list[@]}"; do
    name=$(basename "$archive")
    unpacked="$work/unpacked/$name"
    mkdir -p "$unpacked"
    tar -xJf "$archive" -C "$unpacked"
    bins=()
    while IFS= read -r bin; do bins+=("$bin"); done < <(machos "$unpacked")
    [ "${#bins[@]}" -gt 0 ] || fail "no macOS binaries in $name"
    for bin in "${bins[@]}"; do
      codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" --keychain "$keychain" "$bin" ||
        fail "codesign failed for $(basename "$bin") in $name"
      verify "$bin"
    done
    count=$((count + ${#bins[@]}))

    # Same top-level entries as dist wrote, without macOS extended attributes.
    rm -f "$archive"
    (cd "$unpacked" && COPYFILE_DISABLE=1 tar -cJf "$archive.new" -- *)
    mv "$archive.new" "$archive"
    hash=$(sha256 "$archive")
    # dist's checksum file format: "<sha256> *<name>", then an empty line.
    if [ -f "$archive.sha256" ]; then printf '%s *%s\n\n' "$hash" "$name" >"$archive.sha256"; fi
    manifests=()
    while IFS= read -r manifest; do manifests+=("$manifest"); done < <(find "$distrib" -type f -name '*dist-manifest.json')
    for manifest in "${manifests[@]}"; do
      jq --arg name "$name" --arg hash "$hash" \
        'if .artifacts[$name] then .artifacts[$name].checksums.sha256 = $hash else . end' \
        "$manifest" >"$manifest.new"
      mv "$manifest.new" "$manifest"
    done
    echo "$name: ${#bins[@]} binaries signed, sha256 $hash"
  done
  echo "$count macOS binaries signed by team $APPLE_TEAM_ID with the hardened runtime and a secure timestamp"
}

notarize() {
  local distrib=${1:?usage: macos-signing.sh notarize <distrib dir>} key archive bin result status id log issues count=0
  local bins=()
  require APPLE_TEAM_ID "${NOTARY[@]}"
  check_notary
  # Global so the EXIT trap still sees it after fail(); it holds the App Store Connect key.
  work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/notarize.XXXXXX")
  trap 'rm -rf "$work"' EXIT
  key="$work/AuthKey_${APPLE_API_KEY}.p8"
  (umask 077 && printf '%s\n' "$APPLE_API_PRIVATE_KEY" >"$key")

  while IFS= read -r archive; do
    mkdir -p "$work/unpacked/$(basename "$archive")"
    tar -xJf "$archive" -C "$work/unpacked/$(basename "$archive")"
  done < <(archives "$distrib")
  if [ -d "$work/unpacked" ]; then
    while IFS= read -r bin; do bins+=("$bin"); done < <(machos "$work/unpacked")
  fi
  [ "${#bins[@]}" -gt 0 ] || fail "no macOS binaries in the *-apple-darwin.tar.xz archives under $distrib"

  mkdir -p "$work/submit"
  for bin in "${bins[@]}"; do
    verify "$bin"
    count=$((count + 1))
    ditto "$bin" "$work/submit/$count/$(basename "$bin")"
  done

  # notarytool takes a zip; notarization does not change the binaries in the archives.
  ditto -c -k "$work/submit" "$work/submit.zip"
  result=$(xcrun notarytool submit "$work/submit.zip" --key "$key" --key-id "$APPLE_API_KEY" --issuer "$APPLE_API_ISSUER" \
    --wait --timeout 45m --output-format json) || true
  echo "$result"
  status=$(jq -r '.status // empty' <<<"$result" 2>/dev/null || true)
  id=$(jq -r '.id // empty' <<<"$result" 2>/dev/null || true)
  [ -n "$id" ] || fail "notarytool returned no submission id (status '${status:-none}')"
  log=$(xcrun notarytool log "$id" --key "$key" --key-id "$APPLE_API_KEY" --issuer "$APPLE_API_ISSUER") || log=""
  if [ "$status" != Accepted ]; then
    echo "$log"
    fail "notarization of the macOS binaries was not accepted (status '${status:-none}')"
  fi
  issues=$(jq -r '(.issues // []) | length' <<<"$log" 2>/dev/null || echo unreadable)
  if [ "$issues" != 0 ]; then
    echo "$log"
    fail "notarization log for $id lists issues ($issues)"
  fi
  echo "$count macOS binaries notarized (submission $id, Accepted, no issues)"
}

case "${1:-}" in
  check) check ;;
  sign) sign "${2:-}" ;;
  notarize) notarize "${2:-}" ;;
  *)
    echo "usage: macos-signing.sh check | sign <distrib dir> | notarize <distrib dir>" >&2
    exit 2
    ;;
esac
