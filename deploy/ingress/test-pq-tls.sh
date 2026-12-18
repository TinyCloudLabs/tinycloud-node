#!/usr/bin/env bash
# TC-2518: verify that the ingress wrapper starts with its entrypoint-generated
# nginx TLS server block and negotiates X25519MLKEM768 as well as classical
# fallback groups (X25519, P-256, P-384) over TLS 1.3.
#
# Usage: deploy/ingress/test-pq-tls.sh
#   IMAGE=<ref>   test an existing image instead of building deploy/ingress
#   DOCKER=...    docker command (default: docker)
set -euo pipefail

DOCKER=${DOCKER:-docker}
HERE=$(cd "$(dirname "$0")" && pwd)
RUN_ID="tc2518-ingress-pqtest-$$-$RANDOM"
INGRESS="$RUN_ID-ingress"
BUILT_IMAGE=""

cleanup() {
    $DOCKER rm -f "$INGRESS" >/dev/null 2>&1 || true
    if [ -n "$BUILT_IMAGE" ]; then
        $DOCKER image rm "$BUILT_IMAGE" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

if [ -z "${IMAGE:-}" ]; then
    IMAGE="$RUN_ID:test"
    BUILT_IMAGE="$IMAGE"
    $DOCKER build -q -t "$IMAGE" "$HERE" >/dev/null
fi
echo "testing $IMAGE"

DOMAIN="ingress-pqtest.local"

# shellcheck disable=SC2016
INGRESS_SETUP='
set -eo pipefail
source /scripts/functions.sh
mkdir -p "/etc/letsencrypt/live/$DOMAIN"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$DOMAIN" \
    -keyout "/etc/letsencrypt/live/$DOMAIN/privkey.pem" \
    -out "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" 2>/dev/null
PROXY_CMD=proxy
# setup_nginx_conf runs up to the next function; its heredoc has a column-0 "}".
eval "$(sed -n "/^setup_nginx_conf() {/,/^set_alias_record() {/p" /scripts/entrypoint.sh | sed "\$d")"
setup_nginx_conf
cat >/etc/nginx/conf.d/zz-fake-node.conf <<EOF
server {
    listen 127.0.0.1:8000;
    access_log off;
    location / { return 200 "ok\n"; }
}
EOF
exec nginx -g "daemon off;"
'

$DOCKER run -d --name "$INGRESS" \
    -e DOMAIN="$DOMAIN" -e PORT=443 -e TARGET_ENDPOINT=http://127.0.0.1:8000 \
    -e CLIENT_MAX_BODY_SIZE=95m \
    --entrypoint /bin/bash "$IMAGE" -c "$INGRESS_SETUP" >/dev/null

ready=""
for _ in $(seq 1 50); do
    if $DOCKER exec "$INGRESS" curl -sk --connect-timeout 1 --max-time 2 \
        --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/healthz" >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.2
done
[ -n "$ready" ] || { $DOCKER logs "$INGRESS" >&2 || true; fail "ingress did not become ready"; }

$DOCKER exec "$INGRESS" grep -qxF \
    "    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;" \
    /etc/nginx/conf.d/default.conf \
    || fail "generated /etc/nginx/conf.d/default.conf missing expected ssl_ecdh_curve"

run_s_client() {
    # shellcheck disable=SC2016
    $DOCKER exec "$INGRESS" sh -c '
        domain=$1
        shift
        printf "GET /healthz HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" "$domain" \
            | timeout 10 openssl s_client -connect 127.0.0.1:443 -servername "$domain" "$@" -ign_eof 2>&1
    ' sh "$DOMAIN" "$@"
}

assert_tls13_group() {
    local label=$1
    local expected_re=$2
    shift 2
    local out
    if ! out=$(run_s_client -tls1_3 "$@"); then
        echo "$out" >&2
        fail "TLS 1.3 handshake failed for $label"
    fi
    grep -qE 'New, TLSv1\.3,|Protocol version: TLSv1\.3' <<<"$out" \
        || { echo "$out" >&2; fail "did not negotiate TLSv1.3 for $label"; }
    grep -q 'HTTP/1\.1 200 OK' <<<"$out" \
        || { echo "$out" >&2; fail "did not receive HTTP/1.1 200 OK for $label"; }
    grep -qE "$expected_re" <<<"$out" \
        || { echo "$out" >&2; fail "expected group matching /$expected_re/ for $label"; }
    echo "ok   $label"
}

assert_tls13_group "default (prefers X25519MLKEM768)" \
    '^Negotiated TLS1\.3 group: X25519MLKEM768$'
assert_tls13_group "X25519MLKEM768" \
    '^Negotiated TLS1\.3 group: X25519MLKEM768$' \
    -groups X25519MLKEM768
assert_tls13_group "X25519" \
    '^(Negotiated TLS1\.3 group: [Xx]25519|Peer Temp Key: X25519(, |$))' \
    -groups X25519
assert_tls13_group "P-256" \
    '^(Negotiated TLS1\.3 group: (P-256|secp256r1|prime256v1)|Peer Temp Key: ECDH, (P-256|secp256r1|prime256v1), 256 bits)$' \
    -groups P-256
assert_tls13_group "P-384" \
    '^(Negotiated TLS1\.3 group: (P-384|secp384r1)|Peer Temp Key: ECDH, (P-384|secp384r1), 384 bits)$' \
    -groups P-384

if ! tls12_out=$(run_s_client -tls1_2); then
    echo "$tls12_out" >&2
    fail "TLS 1.2 handshake failed"
fi
grep -q 'HTTP/1\.1 200 OK' <<<"$tls12_out" \
    || { echo "$tls12_out" >&2; fail "TLS 1.2 did not receive HTTP/1.1 200 OK"; }
echo "ok   TLS 1.2 fallback"

echo "PASS: TLS 1.3 negotiated X25519MLKEM768 (default and explicit), X25519, P-256, P-384, and TLS 1.2 fallback"
