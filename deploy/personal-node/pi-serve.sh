#!/bin/sh
set -eu
TINYCLOUD_KEYS__SECRET=$(cat "$CREDENTIALS_DIRECTORY/node-key")
export TINYCLOUD_KEYS__SECRET
exec /opt/tinycloud-node/current/tinycloud-node serve --config /etc/tinycloud-node/tinycloud.toml
