#!/usr/bin/env python3
"""Check the production index inventory without forwarding database output."""
import os
import re
from pathlib import Path

import psycopg
from psycopg.conninfo import conninfo_to_dict


def check():
    url = os.environ.pop("INDEX_CHECK_DATABASE_URL", "")
    if not url.startswith(("postgres://", "postgresql://")):
        return 1
    params = conninfo_to_dict(url)
    host = params.get("host", "")
    port = params.get("port", "5432")
    # Use one TCP endpoint; never let URL options or ambient libpq settings
    # change the peer, TLS policy, or timeouts.
    if not re.fullmatch(r"[a-zA-Z0-9.:-]+", host) or not re.fullmatch(r"[0-9]{1,5}", port):
        return 1
    if not all(params.get(key) for key in ("dbname", "user", "password")):
        return 1
    ca = os.environ.get("PGSSLROOTCERT", "/etc/ssl/certs/ca-certificates.crt")
    for key in [key for key in os.environ if key.startswith("PG")]:
        del os.environ[key]

    sql = Path(__file__).with_name("release-indexes.sql").read_text()
    names = re.findall(r"^\s*\('([a-z0-9_-]+)',", sql, re.MULTILINE)
    with psycopg.connect(
        host=host, port=port, dbname=params["dbname"], user=params["user"], password=params["password"],
        sslmode="verify-full", sslrootcert=ca, gssencmode="disable", connect_timeout=10, autocommit=True,
        options="-c default_transaction_read_only=on",
    ) as conn:
        conn.execute("BEGIN READ ONLY")
        try:
            conn.execute("SET LOCAL statement_timeout = '5s'")
            if conn.execute("SELECT pg_catalog.pg_is_in_recovery()").fetchone() != (False,):
                return 1
            cur = conn.execute(sql, prepare=False)
            rows = cur.fetchall()
            if not cur.nextset():
                return 1
            rows.extend(cur.fetchall())
        finally:
            conn.execute("ROLLBACK")

    verdicts = {row[0]: all(flag is True for flag in row[1:]) for row in rows}
    if not names or len(names) != len(rows) or verdicts.keys() != set(names):
        return 1
    for name in names:  # Never print a value from the database, including names.
        print(f"{name}: {'yes' if verdicts[name] else 'no'}")
    return 0 if all(verdicts.values()) else 1


def main():
    try:
        return check()
    except Exception:
        # Errors at this boundary can include connection data or server text.
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
