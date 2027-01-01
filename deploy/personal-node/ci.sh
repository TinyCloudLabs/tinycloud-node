#!/usr/bin/env bash
# Run only on an isolated GitHub Actions runner, not a shared Docker host.
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=release.env
source "$here/release.env"
work="$(mktemp -d)"
owner=$(openssl rand -hex 32)
passphrase="$work/backup-passphrase"
openssl rand -base64 48 > "$passphrase"
probe() { printf '%s\n' "$owner" | "$here/node.sh" "$1" -; }

cleanup() {
  for name in tc1282-a tc1282-b tc1282-c tc1282-d tc1282-e; do
    if [[ -f "$work/$name/tls-mode" ]]; then
      NODE_HOME="$work/$name" "$here/node.sh" destroy-test || true
    fi
  done
  sudo rm -rf -- "$work"
}
trap cleanup EXIT

export NODE_HOME="$work/tc1282-e"
"$here/node.sh" init localhost test
"$here/node.sh" check-missing-key
saved_image="$(<"$NODE_HOME/image")"
printf '%s\n' 'not a valid image reference' > "$NODE_HOME/image"
unrelated_status=0
"$here/node.sh" compose-check >/dev/null 2>&1 || unrelated_status=$?
[[ "$unrelated_status" == 1 ]] ||
  { printf '%s\n' 'Negative control did not produce an unrelated exit 1' >&2; exit 1; }
if "$here/node.sh" check-missing-key; then
  printf '%s\n' 'Missing-key guard accepted an unrelated exit 1' >&2
  exit 1
fi
printf '%s\n' "$saved_image" > "$NODE_HOME/image"
"$here/node.sh" start
"$here/node.sh" check-version
"$here/node.sh" check-bare-image-missing-key
probe seed
"$here/node.sh" restart
probe verify
"$here/node.sh" stop

export NODE_HOME="$work/tc1282-a"
"$here/node.sh" init localhost test "$previous_version"
"$here/node.sh" check-missing-key
"$here/node.sh" start
"$here/node.sh" check-version "$previous_version"
probe seed
"$here/node.sh" restart
probe verify
"$here/node.sh" backup "$work/pre-upgrade" "$passphrase"
"$here/node.sh" stop

export NODE_HOME="$work/tc1282-b"
"$here/node.sh" restore "$work/pre-upgrade" "$passphrase"
"$here/node.sh" start
"$here/node.sh" check-version "$previous_version"
probe verify
"$here/node.sh" upgrade
"$here/node.sh" check-version
"$here/node.sh" restart
probe verify
"$here/node.sh" backup "$work/post-upgrade" "$passphrase"
"$here/node.sh" stop

export NODE_HOME="$work/tc1282-c"
"$here/node.sh" restore "$work/post-upgrade" "$passphrase"
"$here/node.sh" start
"$here/node.sh" check-version
probe verify
"$here/node.sh" stop

# Restore the pre-upgrade snapshot rather than downgrade the live database.
export NODE_HOME="$work/tc1282-d"
"$here/node.sh" restore "$work/pre-upgrade" "$passphrase"
"$here/node.sh" start
"$here/node.sh" check-version "$previous_version"
probe verify
"$here/node.sh" stop
printf '%s\n' 'Personal-node lifecycle passed: TLS, signed KV/SQL, restart, fresh restore, upgrade, rollback restore'
