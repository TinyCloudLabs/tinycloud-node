#!/usr/bin/env python3
"""Integration tests on a disposable migrated primary and its physical standby.

Set RELEASE_INDEX_TEST_{ADMIN,PRIMARY,STANDBY}_URL (localhost only) and
PGSSLROOTCERT. ADMIN must own the test indexes on the primary; the other URLs
use the catalog reader. The test temporarily replaces indexes on the primary.
"""
import importlib.util
import io
import os
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import psycopg
from psycopg.conninfo import conninfo_to_dict


spec = importlib.util.spec_from_file_location("check", Path(__file__).with_name("check-release-indexes.py"))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def local_url(name):
    url = os.environ[f"RELEASE_INDEX_TEST_{name}_URL"]
    params = conninfo_to_dict(url)
    if params.get("host") != "localhost" or set(params) - {"host", "port", "dbname", "user", "password", "sslmode"}:
        raise ValueError("Tests require a disposable localhost database")
    return url


def run_check(url):
    with patch.dict(os.environ, INDEX_CHECK_DATABASE_URL=url), redirect_stdout(io.StringIO()) as stdout:
        result = checker.main()
    return result, stdout.getvalue().splitlines()


class ReleaseIndexCheckTests(unittest.TestCase):
    def test_connection_starts_read_only_before_begin(self):
        connect = psycopg.connect
        sessions = []

        @contextmanager
        def observe_connection(*args, **kwargs):
            with connect(*args, **kwargs) as conn:
                sessions.append(conn.execute("SHOW transaction_read_only").fetchone())
                yield conn

        with patch.object(psycopg, "connect", observe_connection):
            status, lines = run_check(local_url("PRIMARY"))
        self.assertEqual(sessions, [("on",)])
        self.assertEqual(status, 0)
        self.assertEqual(len(lines), 9)
        self.assertTrue(all(line.endswith(": yes") for line in lines))

    def test_usable_same_name_indexes_with_wrong_keys_are_rejected(self):
        cases = (
            ("idx_invocation_issued_at", "invocation (id)"),
            ("idx_current_kv_space_deleted_key_c", "current_kv (space, deleted)"),
            ("idx_current_kv_space_deleted_key_c", 'current_kv (space, deleted, key COLLATE "POSIX")'),
            ("idx_delegation_expiry_id", "delegation (id, expiry) WHERE expiry IS NOT NULL"),
            ("idx_delegation_expiry_id", "delegation (expiry, id)"),
        )
        with psycopg.connect(local_url("ADMIN"), autocommit=True) as conn:
            for name, definition in cases:
                with self.subTest(name=name, definition=definition):
                    conn.execute(f"ALTER INDEX {name} RENAME TO saved_release_check_index")
                    try:
                        conn.execute(f"CREATE INDEX {name} ON {definition}")
                        status, lines = run_check(local_url("PRIMARY"))
                        self.assertEqual(status, 1)
                        self.assertEqual([line for line in lines if line.endswith(": no")], [f"{name}: no"])
                    finally:
                        conn.execute(f"DROP INDEX IF EXISTS {name}")
                        conn.execute(f"ALTER INDEX saved_release_check_index RENAME TO {name}")

    def test_healthy_physical_standby_is_rejected(self):
        url = local_url("STANDBY")
        with psycopg.connect(url, sslmode="verify-full") as conn:
            self.assertEqual(conn.execute("SELECT pg_is_in_recovery()").fetchone(), (True,))
            cur = conn.execute(Path(checker.__file__).with_name("release-indexes.sql").read_text(), prepare=False)
            rows = cur.fetchall()
            self.assertTrue(cur.nextset())
            rows.extend(cur.fetchall())
            self.assertEqual(len(rows), 9)
            self.assertTrue(all(flag is True for row in rows for flag in row[1:]))
        self.assertEqual(run_check(url), (1, []))

    def test_unexpected_error_is_not_logged(self):
        with patch.object(psycopg, "connect", side_effect=RuntimeError("private database error")):
            self.assertEqual(run_check(local_url("PRIMARY")), (1, []))


if __name__ == "__main__":
    unittest.main()
