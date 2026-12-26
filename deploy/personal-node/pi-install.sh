#!/usr/bin/env bash
# Install the pinned ARM Linux binary without touching the service, data or key.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=release.env
source "$here/release.env"
install_root=/opt/tinycloud-node
version=${1:-$current_version}
case "$version" in
  "$current_version") checksum=$current_arm_sha256; program=$current_arm_program ;;
  "$previous_version") checksum=$previous_arm_sha256; program=$previous_arm_program ;;
  *) printf 'Use %s or %s\n' "$current_version" "$previous_version" >&2; exit 1 ;;
esac

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
asset=tinycloud-node-aarch64-unknown-linux-gnu
curl -fsSL --retry 3 -o "$work/$asset.tar.xz" \
  "https://github.com/TinyCloudLabs/tinycloud-node/releases/download/v$version/$asset.tar.xz"
(cd "$work" && printf '%s  %s.tar.xz\n' "$checksum" "$asset" | sha256sum --check)
tar -xJf "$work/$asset.tar.xz" -C "$work" -- "$asset/$program"
install -D -m 0755 "$work/$asset/$program" "$install_root/$version/tinycloud-node"
ln -sfnT "$version" "$install_root/current"
printf 'Installed TinyCloud %s\n' "$version"
