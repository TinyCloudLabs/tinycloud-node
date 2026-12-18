FROM dstacktee/dstack-ingress:1.4@sha256:11c0481ca1e2ef9c959187ff3c01c7f59c26d631c7717a571ad994b96203bb0b AS upstream-scripts

FROM nginx:1.30.9-trixie@sha256:2ece2c0e9b7e6585b9877609bb3d843d8fd336abc61a05b5b11661e313fdc442

# TC-2518: use Debian trixie + nginx 1.30 + OpenSSL 3.5 for X25519MLKEM768
# TLS key exchange while preserving upstream dstack-ingress scripts.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssl \
        bash \
        python3 \
        python3-pip \
        python3-pkg-resources \
        python3-requests \
        python3-venv \
        curl \
        jq \
        coreutils \
    && rm -rf /var/lib/apt/lists/* /var/log/* /var/cache/ldconfig/aux-cache

RUN mkdir -p \
    /etc/letsencrypt \
    /var/www/certbot \
    /usr/share/nginx/html \
    /etc/nginx/conf.d \
    /var/log/nginx

COPY --from=upstream-scripts /scripts /scripts
COPY --from=upstream-scripts /etc/.GIT_REV /etc/.GIT_REV

ENV PATH=/scripts:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV PYTHONPATH=/scripts
ENV PYTHONUNBUFFERED=1

# nginx.conf includes conf.d/*.conf in http {}; 00 sorts before the generated server block.
COPY header-buffers.conf /etc/nginx/conf.d/00-header-buffers.conf

# TC-970: the base nginx.conf writes every raw request line and the client IP
# to /var/log/nginx/access.log, and request errors to error.log. Those are
# regular files: the image has no logrotate binary or cron, so they grow until
# the disk fills. Drop both; redacted-logging.conf logs each request to stdout
# by route template instead. nginx still opens its compiled-in error.log while
# parsing the config (parse warnings land there), so that path points to
# stderr. The checks fail the build if the base image changes these lines.
COPY redacted-logging.conf /etc/nginx/conf.d/00-redacted-logging.conf
RUN sed -i \
        -e '/^[[:space:]]*access_log[[:space:]]/d' \
        -e 's#^error_log[[:space:]].*#error_log  /dev/stderr notice;#' \
        /etc/nginx/nginx.conf \
    && ! grep -q -e 'access_log' -e '/var/log/nginx' /etc/nginx/nginx.conf \
    && grep -q '^error_log  /dev/stderr notice;$' /etc/nginx/nginx.conf \
    && mkdir -p /var/log/nginx \
    && ln -sf /dev/stderr /var/log/nginx/error.log

# TC-2518: prefer X25519MLKEM768 first, followed by X25519, P-256, and P-384,
# so TLS 1.3 clients negotiate X25519MLKEM768 directly while retaining classical
# group interoperability. Fail closed if the upstream script changes.
RUN test "$(grep -cF 'ssl_ecdh_curve secp384r1;' /scripts/entrypoint.sh)" = 1 \
    && sed -i 's#ssl_ecdh_curve secp384r1;#ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;#' /scripts/entrypoint.sh \
    && test "$(grep -cF 'ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;' /scripts/entrypoint.sh)" = 1 \
    && ! grep -qF 'ssl_ecdh_curve secp384r1;' /scripts/entrypoint.sh

# TC-3972: only a locally generated 502 with no upstream connect becomes 503.
# Keep proxy_intercept_errors off: node responses, especially typed 503s, pass
# through untouched. Scope error_page to the generated proxy location; the
# named location preserves the original URI for redacted route classification.
COPY upstream-unavailable.conf /etc/nginx/tinycloud-upstream-unavailable.conf
RUN test "$(grep -cFx '    location / {' /scripts/entrypoint.sh)" = 1 \
    && test "$(grep -cFx '        ${PROXY_CMD}_pass ${TARGET_ENDPOINT};' /scripts/entrypoint.sh)" = 1 \
    && ! grep -Eq 'proxy_intercept_errors|proxy_next_upstream|error_page' /scripts/entrypoint.sh \
    && sed -i '/^    location \/ {$/i\    include /etc/nginx/tinycloud-upstream-unavailable.conf;\n' /scripts/entrypoint.sh \
    && sed -i '/^    location \/ {$/a\        error_page 502 = @tc_upstream_unavailable;' /scripts/entrypoint.sh \
    && test "$(grep -cFx '    include /etc/nginx/tinycloud-upstream-unavailable.conf;' /scripts/entrypoint.sh)" = 1 \
    && test "$(grep -cFx '        error_page 502 = @tc_upstream_unavailable;' /scripts/entrypoint.sh)" = 1

# TC-2518: fail closed at build time unless OpenSSL 3.5+ with X25519MLKEM768,
# nginx built against OpenSSL 3.5+, valid nginx config, and Python scripts pass checks.
RUN set -eu; \
    openssl version | grep -Eq '^OpenSSL (3\.[5-9]|3\.[1-9][0-9]+|[4-9]\.)'; \
    tls_groups="$(openssl list -tls-groups)"; \
    printf '%s\n' "$tls_groups" | tr ': \t' '\n' | grep -qxF 'X25519MLKEM768'; \
    nginx_v="$(nginx -V 2>&1)"; \
    printf '%s\n' "$nginx_v" | grep -Eq 'built with OpenSSL (3\.[5-9]|3\.[1-9][0-9]+|[4-9]\.)'; \
    if printf '%s\n' "$nginx_v" | grep -q 'running with OpenSSL'; then \
        printf '%s\n' "$nginx_v" | grep -Eq 'running with OpenSSL (3\.[5-9]|3\.[1-9][0-9]+|[4-9]\.)'; \
    fi; \
    nginx -t; \
    python3 -m py_compile /scripts/*.py /scripts/dns_providers/*.py; \
    python3 /scripts/certman.py --help >/dev/null; \
    python3 /scripts/dnsman.py --help >/dev/null

ENTRYPOINT ["/scripts/entrypoint.sh"]
CMD ["nginx", "-g", "daemon off;"]
