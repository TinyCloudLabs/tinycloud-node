#!/usr/bin/env python3
"""Synthetic HTTP contracts for reviewed node/billing quota authority."""
import contextlib
import gzip
import http.client
import io
import json
from pathlib import Path
import random
import secrets
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/reconcile-quota.py"
NS = {"__name__": "quota_authority_test", "__file__": str(SCRIPT)}
exec(compile(SCRIPT.read_text(), str(SCRIPT), "exec"), NS)

OWNER = "tinycloud:pkh:eip155:1:0xd559CCd9EB87c530A9a349262669386dE93cf412"
LIMITS = {OWNER + ":applications": 5368709120, OWNER + ":secrets": 1073741824}
APPLICATIONS, SECRETS = OWNER + ":applications", OWNER + ":secrets"
ACCOUNT_FLOOR_BYTES = 5368709120
HEADROOM_BYTES = 268435456
BILLING_POLICY = {"account_floor_bytes": ACCOUNT_FLOOR_BYTES, "headroom_bytes": HEADROOM_BYTES,
                  "_comment": "Reviewed synthetic billing policy"}
MIB = 1024 * 1024
GIB = 1024 * MIB
SYNTHETIC_ACCOUNT_LIMIT = 6 * GIB
CANARIES = []
USAGE_CAP = 16 * 1024 * 1024


def realistic_inventory(total):
    """The node's real GET /admin/usage body (routes/admin.rs `UsageResponse`):
    every space on the node, unpaginated, as compact serde JSON with `spaces`
    before `count`, sorted by usage descending with unknown (null) last.
    Production held about 1,034 spaces on 2026-10-12 (~107 bytes a row)."""
    rng = random.Random(959)
    rows = [{"space_id": space, "usage_bytes": usage}
            for space, usage in zip(LIMITS, (640743590, 1048576))]
    while len(rows) < total:
        owner = "tinycloud:pkh:eip155:1:0x" + "".join(rng.choice("0123456789abcdef") for _ in range(40))
        name = rng.choice(("default", "applications", "secrets", "kv", "public", "notes"))
        rows.append({"space_id": owner + ":" + name,
                     "usage_bytes": None if rng.random() < 0.4 else rng.randint(1, 700_000_000)})
    rows.sort(key=lambda row: (row["usage_bytes"] is None, -(row["usage_bytes"] or 0)))
    return json.dumps({"spaces": rows, "count": len(rows)}, separators=(",", ":")).encode()


class SafeResult(unittest.TextTestResult):
    def _exc_info_to_string(self, error, test):
        output = super()._exc_info_to_string(error, test)
        for value in [*CANARIES, *LIMITS]:
            output = output.replace(value, "[withheld]")
        return output


class AuthorityTests(unittest.TestCase):
    def setUp(self):
        self.node_secret = secrets.token_urlsafe(32)
        self.billing_secret = secrets.token_urlsafe(32)
        CANARIES.extend([self.node_secret, self.billing_secret])
        self.ports = []
        self.calls = []
        self.values = {}
        self.billing_status = {space: 404 for space in LIMITS}
        self.billing_body = {space: {"active": False, "comp_bytes": 0,
                                    "account_limit_bytes": 104857600, "storage_limit_bytes": None}
                             for space in LIMITS}
        self.transport_failures = 0
        self.apply_put = True
        self.node_status = 200
        self.bad_effective = False
        self.usage = [{"space_id": space, "usage_bytes": 10} for space in LIMITS]
        self.usage_body = None
        self.stream = None
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.config = Path(self.directory.name) / "quota.json"
        self.summary = Path(self.directory.name) / "summary"
        self.configure("node-override")
        self.environment = {
            "QUOTA_ADMIN_SECRET": self.node_secret,
            "QUOTA_BILLING_ADMIN_SECRET": self.billing_secret,
            # The real secret is billing's base URL (the node's TINYCLOUD_QUOTA_URL).
            "QUOTA_BILLING_URL": "https://billing.example.invalid",
            "GITHUB_STEP_SUMMARY": str(self.summary),
        }
        for patcher in (
            patch.object(http.client, "HTTPSConnection", self.connection),
            patch("socket.create_connection", side_effect=AssertionError("Real network forbidden")),
            patch.dict(NS, {"CONFIG_PATH": self.config}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        if "time" in NS:
            patcher = patch.object(NS["time"], "sleep")
            patcher.start()
            self.addCleanup(patcher.stop)

    def configure(self, authority, billing=BILLING_POLICY):
        document = {"authority": authority, "billing": dict(billing), "overrides": {
            space: {"limit_bytes": limit, "_comment": "Reviewed synthetic target"}
            for space, limit in LIMITS.items()
        }}
        self.config.write_text(json.dumps(document))

    def connection(self, host, timeout, **kwargs):
        test = self
        self.assertIn(host, ["node.tinycloud.xyz", "billing.example.invalid"])
        self.assertGreater(timeout, 0)
        test.ports.append((host, kwargs.get("port")))

        class Connection:
            def request(self, method, path, body=None, headers=None):
                expected = test.node_secret if host == "node.tinycloud.xyz" else test.billing_secret
                test.assertTrue(headers.get("Authorization") == "Bearer " + expected,
                                "Distinct credentials must remain in their own TLS headers")
                test.assertFalse(test.node_secret in path or test.billing_secret in path)
                test.calls.append((host, method, path))
                if host == "billing.example.invalid" and test.transport_failures:
                    test.transport_failures -= 1
                    raise OSError(test.billing_secret)
                if host == "billing.example.invalid":
                    test.assertTrue(path.startswith("/api/admin/storage-comp/"),
                                    "Billing paths are fixed, never derived from the operator URL")
                self.method, self.path = method, path
                if method == "PUT" and test.apply_put:
                    test.values[unquote(path.rsplit("/", 1)[1])] = json.loads(body)["limit_bytes"]

            def getresponse(self):
                if host == "billing.example.invalid":
                    space = unquote(self.path.rsplit("/", 1)[1])
                    status = test.billing_status[space]
                    body = test.billing_body[space] if status == 200 else test.billing_secret
                elif test.node_status != 200:
                    status, body = test.node_status, test.node_secret
                elif self.path == "/admin/usage" and test.usage_body is not None:
                    status, body = 200, test.usage_body
                elif self.path == "/admin/usage":
                    status, body = 200, {"count": len(test.usage), "spaces": test.usage}
                else:
                    space = unquote(self.path.rsplit("/", 1)[1])
                    value = test.values.get(space)
                    status, body = 200, {"space_id": space, "override_bytes": value,
                                         "effective_limit_bytes": (value + int(test.bad_effective)) if value is not None else 123,
                                         "current_usage_bytes": 10}

                # Stream semantics of http.client.HTTPResponse.read(amt): at most
                # amt bytes per call, b"" once the body is exhausted.
                stream = io.BytesIO(body if isinstance(body, bytes) else json.dumps(body).encode())
                test.stream = stream
                response = type("Response", (), {"read": lambda _, count: stream.read(count)})()
                response.status = status
                return response

            def close(self):
                pass
        return Connection()

    def run_main(self, args=()):
        output = io.StringIO()
        with patch.dict(NS["os"].environ, self.environment, clear=True):
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                code = NS["main"](list(args))
        logs = output.getvalue() + (self.summary.read_text() if self.summary.exists() else "")
        self.assertFalse(any(value in logs for value in [*CANARIES, *LIMITS, OWNER]),
                         "Secret, raw response or full space identity leaked")
        return code, logs

    def puts(self):
        return [call for call in self.calls if call[1] in ("PUT", "DELETE")]

    def billing_active(self):
        # One shared account pool (floor + 100 MiB); each space's effective limit is the pool minus
        # its siblings' usage, well above its own usage + headroom. Incremental comp_bytes is
        # intentionally tiny: only account_limit_bytes and storage_limit_bytes are authoritative.
        account_limit = ACCOUNT_FLOOR_BYTES + 104857600
        usage = {row["space_id"]: row["usage_bytes"] for row in self.usage}
        for space in LIMITS:
            siblings = sum(value for other, value in usage.items() if other != space and type(value) is int)
            self.billing_status[space] = 200
            self.billing_body[space] = {"active": True, "comp_bytes": 1,
                                        "account_limit_bytes": account_limit,
                                        "storage_limit_bytes": account_limit - siblings}

    def shared_pool(self, account_limit, spaces):
        """Billing-mode scenario: {space: (usage_bytes, storage_limit_bytes)} under one account pool."""
        self.configure("billing")
        self.usage = [{"space_id": space, "usage_bytes": usage} for space, (usage, _) in spaces.items()]
        for space, (_, limit) in spaces.items():
            self.billing_status[space] = 200
            self.billing_body[space] = {"active": True, "comp_bytes": ACCOUNT_FLOOR_BYTES,
                                        "account_limit_bytes": account_limit, "storage_limit_bytes": limit}

    def test_legacy_404_checks_both_authorities_before_any_put(self):
        code, logs = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("billing storage-comp unavailable", logs)
        self.assertEqual(sorted(self.values.values()), sorted(LIMITS.values()))
        first_put = next(index for index, call in enumerate(self.calls) if call[1] == "PUT")
        self.assertEqual(sum(call[0] == "billing.example.invalid" for call in self.calls[:first_put]), 2)
        self.assertEqual([call[1] for call in self.calls], ["GET"] * 3 + ["PUT", "GET", "PUT", "GET"])

    def test_valid_inactive_200_allows_reviewed_legacy_restore(self):
        for space in LIMITS:
            self.billing_status[space] = 200
        self.assertEqual(self.run_main()[0], 0)
        self.assertEqual(len(self.puts()), 2)

    def test_active_comp_on_second_space_blocks_every_legacy_put(self):
        self.billing_active()
        first = next(iter(LIMITS))
        self.billing_body[first]["active"] = False
        code, logs = self.run_main()
        self.assertEqual(code, 1)
        self.assertEqual(self.puts(), [])
        self.assertIn("authority mismatch: flip to billing", logs)

    def test_billing_http_errors_are_not_absence_or_retried(self):
        first = next(iter(LIMITS))
        for status in (401, 403, 500, 503):
            with self.subTest(status=status):
                self.calls.clear()
                self.billing_status[first] = status
                self.assertEqual(self.run_main()[0], 1)
                self.assertEqual(self.puts(), [])
                self.assertEqual(sum(call[0] == "billing.example.invalid" for call in self.calls), 1)

    def test_malformed_billing_body_is_not_absence(self):
        first = next(iter(LIMITS))
        self.billing_status[first] = 200
        for body in ({}, {"active": "false"}, {"active": False},
                     {"active": False, "comp_bytes": True, "account_limit_bytes": 1, "storage_limit_bytes": None}):
            with self.subTest(case=type(body.get("active")).__name__):
                self.calls.clear()
                self.billing_body[first] = body
                self.assertEqual(self.run_main()[0], 1)
                self.assertEqual(self.puts(), [])

    def test_transport_retry_is_bounded_without_details(self):
        self.transport_failures = 2
        self.assertEqual(self.run_main()[0], 0)
        self.calls.clear()
        self.transport_failures = 10
        self.assertEqual(self.run_main()[0], 1)
        self.assertEqual(sum(call[0] == "billing.example.invalid" for call in self.calls), 3)
        self.assertEqual(self.puts(), [])

    def test_billing_mode_uses_absolute_limit_and_accepts_cold_node_cache(self):
        self.configure("billing")
        self.billing_active()
        code, logs = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(self.puts(), [])
        self.assertIn("billing-authoritative; the node fetches on the next write (≤60 s TTL)", logs)

    def test_billing_absent_inactive_or_insufficient_fails_without_mutation(self):
        self.configure("billing")
        for variant in ("404", "inactive", "account-below-floor", "insufficient-headroom", "unknown-limit"):
            with self.subTest(case=variant):
                self.calls.clear()
                self.billing_active()
                first = next(iter(LIMITS))
                if variant == "404":
                    self.billing_status[first] = 404
                elif variant == "inactive":
                    self.billing_body[first]["active"] = False
                elif variant == "account-below-floor":
                    self.billing_body[first]["account_limit_bytes"] = ACCOUNT_FLOOR_BYTES - 1
                elif variant == "insufficient-headroom":
                    self.billing_body[first]["storage_limit_bytes"] = 10 + HEADROOM_BYTES - 1
                else:
                    self.billing_body[first]["storage_limit_bytes"] = None
                code, logs = self.run_main()
                self.assertEqual(code, 1)
                self.assertIn("(failed: applications)", logs)
                self.assertEqual(self.puts(), [])

    def test_failure_names_the_space_and_prints_only_non_secret_billing_fields(self):
        # TC-4519: an unverified run must say which space failed and why, per space.
        self.configure("billing")
        self.billing_active()
        first = next(iter(LIMITS))
        self.billing_body[first].update({"storage_limit_bytes": None, "expires_at": "2026-12-04T00:00:00Z",
                                         "plan": "comp-pro", "contact": "person@example.invalid",
                                         "api_token": self.billing_secret})
        code, logs = self.run_main()
        self.assertEqual(code, 1)
        self.assertEqual(self.puts(), [])
        self.assertIn("(failed: applications)", logs)
        self.assertIn("quota applications: account_floor=5368709120 usage_bytes=10 headroom_bytes=268435456; "
                      "billing active, NO storage_limit_bytes;", logs)
        self.assertIn("expires_at=2026-12-04T00:00:00Z", logs)
        self.assertIn("plan=comp-pro", logs)
        self.assertIn("storage_limit_bytes=null", logs)
        self.assertIn("other_fields=api_token,contact", logs)
        self.assertNotIn("person@example.invalid", logs)
        self.assertIn("quota secrets: account_floor=5368709120 usage_bytes=10 headroom_bytes=268435456; "
                      "billing account pool and space headroom verified;", logs)
        self.assertIn("billing authority does not cover reviewed account pool and space headroom (failed: applications)", logs)
        # The node's own view is read on failure too (GET only), so impact is visible.
        self.assertIn("quota applications: node override_bytes=null effective_limit_bytes=123", logs)
        self.assertIn("quota secrets: node override_bytes=null effective_limit_bytes=123", logs)

    def test_stale_local_override_rejects_billing_mode(self):
        self.configure("billing")
        self.billing_active()
        self.values[next(iter(LIMITS))] = 1
        code, logs = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("stale legacy override", logs)
        self.assertEqual(self.puts(), [])

    def test_unapplied_legacy_put_fails_readback(self):
        self.apply_put = False
        self.assertEqual(self.run_main()[0], 1)
        self.assertEqual(len(self.puts()), 1)

    def test_missing_unknown_authority_fails_validate_only_without_requests(self):
        for value in (None, "unknown"):
            with self.subTest(case=value):
                self.configure(value)
                if value is None:
                    document = json.loads(self.config.read_text())
                    del document["authority"]
                    self.config.write_text(json.dumps(document))
                self.assertEqual(self.run_main(["--validate-only"])[0], 1)
                self.assertEqual(self.calls, [])

    def test_missing_billing_secret_fails_preflight_without_requests(self):
        self.environment.pop("QUOTA_BILLING_ADMIN_SECRET")
        self.assertEqual(self.run_main(["--preflight"])[0], 1)
        self.assertEqual(self.calls, [])

    def test_preflight_does_not_require_a_healthy_node_or_mutate(self):
        self.assertEqual(self.run_main(["--preflight"])[0], 0)
        self.assertEqual(self.calls, [])

    def test_billing_base_url_and_compat_path_drive_the_full_restore(self):
        for url, port in (("https://billing.example.invalid", None), ("https://billing.example.invalid/", None),
                          ("https://billing.example.invalid:8443", 8443), ("https://billing.example.invalid/api/quota", None),
                          ("https://billing.example.invalid/api/quota/", None)):
            with self.subTest(url=url):
                self.calls.clear(); self.values.clear(); self.ports.clear()
                self.environment["QUOTA_BILLING_URL"] = url
                self.assertEqual(self.run_main(["--preflight"])[0], 0)
                self.assertEqual(self.calls, [])
                code, logs = self.run_main()
                self.assertEqual(code, 0)
                self.assertIn("Quota overrides verified", logs)
                self.assertEqual(sorted(self.values.values()), sorted(LIMITS.values()))
                self.assertEqual([call[1] for call in self.calls], ["GET"] * 3 + ["PUT", "GET", "PUT", "GET"])
                self.assertEqual([call[2].rsplit("/", 1)[0] for call in self.calls if call[0] == "billing.example.invalid"],
                                 ["/api/admin/storage-comp"] * 2)
                self.assertEqual({entry for entry in self.ports if entry[0] == "billing.example.invalid"},
                                 {("billing.example.invalid", port)})

    def test_incompatible_or_credential_bearing_billing_url_fails_without_requests(self):
        for url in ("", "billing.example.invalid", "http://billing.example.invalid", "http://billing.example.invalid/api/quota",
                    "https://billing.example.invalid/api", "https://billing.example.invalid/api/quota/x",
                    "https://billing.example.invalid/quota", "https://billing.example.invalid/unreviewed",
                    "https://billing.example.invalid//", "https://billing.example.invalid/api/quota//",
                    "https://user:password@billing.example.invalid", "https://user@billing.example.invalid/api/quota",
                    "https://@billing.example.invalid", "https://billing.example.invalid?key=bad",
                    "https://billing.example.invalid/api/quota?key=bad", "https://billing.example.invalid?",
                    "https://billing.example.invalid#fragment", "https://billing.example.invalid/api/quota#",
                    "https://", "https:///api/quota", "https://:8443", "https://billing.example.invalid:port",
                    "https://billing.example.invalid\n", "https://billing.example.invalid/api/quota\r\n",
                    "https://billing.exa\rmple.invalid", "https://billing.example.invalid/api/\tquota"):
            for args in (["--preflight"], []):
                with self.subTest(url=url.encode(), args=args):
                    self.environment["QUOTA_BILLING_URL"] = url
                    code, logs = self.run_main(args)
                    self.assertEqual(code, 1)
                    self.assertIn("billing quota URL has an incompatible shape", logs)
        self.assertEqual(self.calls, [])

    def test_effective_limit_and_override_must_both_match(self):
        self.bad_effective = True
        self.assertEqual(self.run_main()[0], 1)
        self.assertEqual(len(self.puts()), 1)

    def test_invalid_inventory_never_applies_either_override(self):
        first, second = list(LIMITS)
        for rows in ([{"space_id": first, "usage_bytes": 10}],
                     [{"space_id": first, "usage_bytes": 10}, {"space_id": second, "usage_bytes": None}],
                     [{"space_id": first, "usage_bytes": 10}, {"space_id": second, "usage_bytes": 0}],
                     [{"space_id": first, "usage_bytes": 10}, {"space_id": second, "usage_bytes": True}],
                     [{"space_id": first, "usage_bytes": 10}, {"space_id": first, "usage_bytes": 10}],
                     [{"space_id": self.node_secret, "usage_bytes": 10}]):
            with self.subTest(rows=len(rows)):
                self.calls.clear()
                self.usage = rows
                self.assertEqual(self.run_main()[0], 1)
                self.assertEqual(self.puts(), [])

    def test_prod_sized_inventory_drives_the_full_restore(self):
        self.usage_body = realistic_inventory(3000)
        self.assertGreater(len(self.usage_body), 4 * 65536)
        for authority in ("node-override", "billing"):
            with self.subTest(authority=authority):
                self.calls.clear(); self.values.clear()
                self.configure(authority)
                if authority == "billing":
                    self.billing_active()
                code, logs = self.run_main()
                self.assertEqual(code, 0)
                if authority == "billing":
                    self.assertIn("billing-authoritative", logs)
                    self.assertEqual(self.puts(), [])
                else:
                    self.assertIn("Quota overrides verified", logs)
                    self.assertEqual(sorted(self.values.values()), sorted(LIMITS.values()))
                    self.assertEqual([call[1] for call in self.calls], ["GET"] * 3 + ["PUT", "GET", "PUT", "GET"])

    def test_prod_sized_inventory_keeps_exact_target_invariants(self):
        document = json.loads(realistic_inventory(3000))
        first = next(iter(LIMITS))
        target = next(row for row in document["spaces"] if row["space_id"] == first)
        variants = {
            "missing": [row for row in document["spaces"] if row is not target],
            "duplicate": document["spaces"] + [dict(target)],
            "unknown-usage": [dict(row, usage_bytes=None) if row is target else row for row in document["spaces"]],
        }
        for name, rows in variants.items():
            with self.subTest(case=name):
                self.calls.clear()
                self.usage_body = json.dumps({"spaces": rows, "count": len(rows)}).encode()
                code, logs = self.run_main()
                self.assertEqual(code, 1)
                self.assertIn("no overrides applied", logs)
                self.assertEqual(self.puts(), [])

    def test_usage_body_is_bounded_at_the_documented_cap(self):
        inventory = realistic_inventory(3000)
        at_cap = inventory + b" " * (USAGE_CAP - len(inventory))
        self.usage_body = at_cap
        code, logs = self.run_main()
        self.assertEqual(code, 0, "A valid inventory of exactly the cap is accepted")
        self.calls.clear(); self.values.clear()
        self.usage_body = at_cap + b" "
        code, logs = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("quota API returned an invalid response", logs)
        self.assertEqual(self.calls, [("node.tinycloud.xyz", "GET", "/admin/usage")])
        self.assertLessEqual(self.stream.tell(), USAGE_CAP + 1, "The read stops at cap+1 bytes")

    def test_invalid_usage_body_fails_closed(self):
        inventory = realistic_inventory(3000)
        text = inventory.decode()
        # json.loads(bytes) auto-detects UTF-8-sig/16/32; the node only ever sends
        # plain UTF-8, so every other encoding (and gzip, which the script never
        # requests or decodes) must fail closed.
        for name, body in (("array", json.dumps(json.loads(inventory)["spaces"]).encode()),
                           ("truncated", inventory[:-1]), ("empty", b""), ("string", b'"spaces"'),
                           ("html", b"<html><body>502 Bad Gateway</body></html>"),
                           ("invalid-utf8", b"\xff" * 70000),
                           ("utf8-bom", b"\xef\xbb\xbf" + inventory),
                           ("utf16", text.encode("utf-16")), ("utf16-le", text.encode("utf-16-le")),
                           ("utf32-le", text.encode("utf-32-le")),
                           ("gzip", gzip.compress(inventory))):
            with self.subTest(case=name):
                self.calls.clear()
                self.usage_body = body
                code, logs = self.run_main()
                self.assertEqual(code, 1)
                self.assertIn("quota API returned an invalid response", logs)
                self.assertEqual(self.calls, [("node.tinycloud.xyz", "GET", "/admin/usage")])
        self.calls.clear()
        self.usage_body = inventory
        self.assertEqual(self.run_main()[0], 0, "Plain UTF-8 JSON is still accepted")

    def test_wrong_owner_config_fails_before_any_request(self):
        document = json.loads(self.config.read_text())
        document["overrides"] = {
            space.replace(OWNER, "tinycloud:pkh:eip155:1:0x" + "1" * 40): row
            for space, row in document["overrides"].items()
        }
        self.config.write_text(json.dumps(document))
        self.assertEqual(self.run_main()[0], 1)
        self.assertEqual(self.calls, [])

    def test_checked_in_full_target_and_value_contract(self):
        authority, overrides, billing_policy = NS["load_configuration"](ROOT / "ops/quota-overrides.json")
        self.assertIn(authority, ("node-override", "billing"))
        self.assertTrue(overrides == LIMITS, "Canonical Sam targets/values changed")
        self.assertEqual(billing_policy, {"account_floor_bytes": ACCOUNT_FLOOR_BYTES, "headroom_bytes": HEADROOM_BYTES})
        self.assertEqual((NS["ACCOUNT_FLOOR_BYTES"], NS["HEADROOM_BYTES"]), (ACCOUNT_FLOOR_BYTES, HEADROOM_BYTES))

    def test_shipped_billing_config_reconciles_against_account_floor_and_headroom(self):
        shipped = ROOT / "ops/quota-overrides.json"
        document = json.loads(shipped.read_text())
        self.assertEqual(document["authority"], "billing")
        self.assertEqual(document["billing"]["account_floor_bytes"], ACCOUNT_FLOOR_BYTES)
        self.assertEqual(document["billing"]["headroom_bytes"], HEADROOM_BYTES)
        self.billing_active()
        for space in LIMITS:
            self.billing_body[space]["account_limit_bytes"] = ACCOUNT_FLOOR_BYTES
            self.billing_body[space]["storage_limit_bytes"] = 10 + HEADROOM_BYTES
        secrets_space = OWNER + ":secrets"
        with patch.dict(NS, {"CONFIG_PATH": shipped}):
            code, logs = self.run_main()
            self.assertEqual(code, 0)
            self.assertIn("billing-authoritative", logs)
            self.assertEqual(self.puts(), [])
            self.billing_body[secrets_space]["storage_limit_bytes"] = 10 + HEADROOM_BYTES - 1
            code, logs = self.run_main()
            self.assertEqual(code, 1)
            self.assertIn("billing authority does not cover reviewed account pool and space headroom (failed: secrets)", logs)
            self.assertEqual(self.puts(), [])
            self.billing_body[secrets_space]["storage_limit_bytes"] = 10 + HEADROOM_BYTES
            self.billing_body[secrets_space]["account_limit_bytes"] = ACCOUNT_FLOOR_BYTES - 1
            code, logs = self.run_main()
            self.assertEqual(code, 1)
            self.assertIn("quota secrets: account_floor=5368709120 usage_bytes=10 headroom_bytes=268435456; "
                          "billing account_limit_bytes BELOW account_floor;", logs)
            self.assertEqual(self.puts(), [])
        self.billing_body[secrets_space]["account_limit_bytes"] = ACCOUNT_FLOOR_BYTES
        document["authority"] = "node-override"
        self.config.write_text(json.dumps(document))
        code, logs = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("authority mismatch: flip to billing", logs)
        self.assertEqual(self.puts(), [])

    def test_shared_account_pool_passes_read_only(self):
        # Synthetic shared pool: 6 GiB account pool with 2 GiB used by other spaces, so
        # applications has a 4 GiB - 16 MiB effective limit (below 5 GiB, well above usage + headroom).
        apps_usage, secrets_usage = 1 * GIB, 16 * MIB
        apps_limit, secrets_limit = 4 * GIB - 16 * MIB, 3 * GIB
        self.shared_pool(SYNTHETIC_ACCOUNT_LIMIT, {APPLICATIONS: (apps_usage, apps_limit),
                                                   SECRETS: (secrets_usage, secrets_limit)})
        code, logs = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(self.puts(), [])
        self.assertTrue(all(call[1] == "GET" for call in self.calls))
        self.assertIn("billing-authoritative; the node fetches on the next write (≤60 s TTL)", logs)
        self.assertIn(f"quota applications: account_floor=5368709120 usage_bytes={apps_usage} headroom_bytes=268435456; "
                      "billing account pool and space headroom verified;", logs)
        self.assertIn(f"quota secrets: account_floor=5368709120 usage_bytes={secrets_usage} headroom_bytes=268435456; "
                      "billing account pool and space headroom verified;", logs)
        self.assertIn(f"account_limit_bytes={SYNTHETIC_ACCOUNT_LIMIT}", logs)
        self.assertIn(f"storage_limit_bytes={apps_limit}", logs)

    def test_shared_account_pool_below_legacy_per_space_limits_passes(self):
        # Synthetic shared pool under heavier sibling usage: both target limits sit below their
        # node-override fallback values (5 GiB / 1 GiB) while still clearing usage + headroom.
        apps_usage, secrets_usage = 2 * GIB, 16 * MIB
        apps_limit, secrets_limit = 2 * GIB + 496 * MIB, 512 * MIB
        self.assertLess(apps_limit, LIMITS[APPLICATIONS])
        self.assertLess(secrets_limit, LIMITS[SECRETS])
        self.shared_pool(SYNTHETIC_ACCOUNT_LIMIT, {APPLICATIONS: (apps_usage, apps_limit),
                                                   SECRETS: (secrets_usage, secrets_limit)})
        code, logs = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(self.puts(), [])
        self.assertIn(f"storage_limit_bytes={secrets_limit}", logs)

    def test_account_floor_and_headroom_boundaries_are_exact(self):
        usage = {APPLICATIONS: 1 * GIB, SECRETS: 16 * MIB}
        exact = {space: (value, value + HEADROOM_BYTES) for space, value in usage.items()}
        for name, account_limit, short, expected in (
                ("exact", ACCOUNT_FLOOR_BYTES, None, 0),
                ("account-floor-minus-one", ACCOUNT_FLOOR_BYTES - 1, None, 1),
                ("applications-headroom-minus-one", ACCOUNT_FLOOR_BYTES, APPLICATIONS, 1),
                ("secrets-headroom-minus-one", ACCOUNT_FLOOR_BYTES, SECRETS, 1)):
            with self.subTest(case=name):
                self.calls.clear()
                spaces = dict(exact)
                if short is not None:
                    spaces[short] = (usage[short], usage[short] + HEADROOM_BYTES - 1)
                self.shared_pool(account_limit, spaces)
                code, logs = self.run_main()
                self.assertEqual(code, expected)
                self.assertEqual(self.puts(), [])
                if name == "account-floor-minus-one":
                    self.assertIn("(failed: applications, secrets)", logs)
                    self.assertIn("billing account_limit_bytes BELOW account_floor", logs)
                elif short is not None:
                    self.assertIn(f"(failed: {short.rsplit(':', 1)[1]})", logs)
                    self.assertIn("billing storage_limit_bytes BELOW usage+headroom", logs)

    def test_invalid_billing_policy_fails_validate_only_without_requests(self):
        variants = {
            "missing": None,
            "not-object": [ACCOUNT_FLOOR_BYTES, HEADROOM_BYTES],
            "wrong-account-floor": dict(BILLING_POLICY, account_floor_bytes=ACCOUNT_FLOOR_BYTES - 1),
            "wrong-headroom": dict(BILLING_POLICY, headroom_bytes=HEADROOM_BYTES + 1),
            "string-account-floor": dict(BILLING_POLICY, account_floor_bytes=str(ACCOUNT_FLOOR_BYTES)),
            "float-headroom": dict(BILLING_POLICY, headroom_bytes=float(HEADROOM_BYTES)),
            "bool-account-floor": dict(BILLING_POLICY, account_floor_bytes=True),
            "bool-headroom": dict(BILLING_POLICY, headroom_bytes=True),
            "empty-comment": dict(BILLING_POLICY, _comment=""),
            "missing-comment": {key: value for key, value in BILLING_POLICY.items() if key != "_comment"},
            "extra-field": dict(BILLING_POLICY, storage_floor_bytes=ACCOUNT_FLOOR_BYTES),
        }
        for authority in ("billing", "node-override"):
            for name, billing in variants.items():
                with self.subTest(authority=authority, case=name):
                    self.calls.clear()
                    self.configure(authority)
                    document = json.loads(self.config.read_text())
                    if billing is None:
                        del document["billing"]
                    else:
                        document["billing"] = billing
                    self.config.write_text(json.dumps(document))
                    for args in (["--validate-only"], ["--preflight"], []):
                        code, logs = self.run_main(args)
                        self.assertEqual(code, 1)
                        self.assertIn("reviewed quota configuration is invalid", logs)
                    self.assertEqual(self.calls, [])
        self.configure("billing")
        self.assertEqual(self.run_main(["--validate-only"])[0], 0)

    def test_billing_mode_failures_never_mutate(self):
        pool = {APPLICATIONS: (1 * GIB, 4 * GIB - 16 * MIB), SECRETS: (16 * MIB, 3 * GIB)}
        for name, change, message in (
                ("404", {"status": 404}, "billing unavailable (404)"),
                ("inactive", {"active": False}, "billing INACTIVE"),
                ("null-storage-limit", {"storage_limit_bytes": None}, "billing active, NO storage_limit_bytes"),
                ("bool-account-limit", {"account_limit_bytes": True}, "billing storage-comp returned an unexpected body"),
                ("string-account-limit", {"account_limit_bytes": str(SYNTHETIC_ACCOUNT_LIMIT)}, "billing storage-comp returned an unexpected body"),
                ("float-account-limit", {"account_limit_bytes": float(SYNTHETIC_ACCOUNT_LIMIT)}, "billing storage-comp returned an unexpected body"),
                ("null-account-limit", {"account_limit_bytes": None}, "billing storage-comp returned an unexpected body"),
                ("negative-account-limit", {"account_limit_bytes": -1}, "billing storage-comp returned an unexpected body"),
                ("missing-account-limit", {"account_limit_bytes": KeyError}, "billing storage-comp returned an unexpected body"),
                ("bool-storage-limit", {"storage_limit_bytes": False}, "billing storage-comp returned an unexpected body"),
                ("string-storage-limit", {"storage_limit_bytes": str(4 * GIB)}, "billing storage-comp returned an unexpected body"),
                ("float-storage-limit", {"storage_limit_bytes": float(4 * GIB)}, "billing storage-comp returned an unexpected body"),
                ("missing-storage-limit", {"storage_limit_bytes": KeyError}, "billing storage-comp returned an unexpected body")):
            with self.subTest(case=name):
                self.calls.clear()
                self.shared_pool(SYNTHETIC_ACCOUNT_LIMIT, pool)
                if "status" in change:
                    self.billing_status[APPLICATIONS] = change["status"]
                for key, value in change.items():
                    if key == "status":
                        continue
                    if value is KeyError:
                        del self.billing_body[APPLICATIONS][key]
                    else:
                        self.billing_body[APPLICATIONS][key] = value
                code, logs = self.run_main()
                self.assertEqual(code, 1)
                self.assertIn(message, logs)
                self.assertEqual(self.puts(), [])
                self.assertTrue(all(call[1] == "GET" for call in self.calls))
        for space in (APPLICATIONS, SECRETS):
            with self.subTest(case="stale-override", space=space.rsplit(":", 1)[1]):
                self.calls.clear(); self.values.clear()
                self.shared_pool(SYNTHETIC_ACCOUNT_LIMIT, pool)
                self.values[space] = LIMITS[space]
                code, logs = self.run_main()
                self.assertEqual(code, 1)
                self.assertIn("stale legacy override", logs)
                self.assertEqual(self.puts(), [])

    def test_node_override_mode_keeps_exact_limits_and_rejects_active_billing(self):
        self.configure("node-override")
        code, logs = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("Quota overrides verified: applications=5368709120; secrets=1073741824.", logs)
        self.assertEqual(self.values, LIMITS)
        self.assertEqual([call[1] for call in self.calls], ["GET"] * 3 + ["PUT", "GET", "PUT", "GET"])
        self.calls.clear(); self.values.clear()
        self.shared_pool(SYNTHETIC_ACCOUNT_LIMIT, {APPLICATIONS: (1 * GIB, 4 * GIB - 16 * MIB),
                                                   SECRETS: (16 * MIB, 3 * GIB)})
        self.configure("node-override")
        code, logs = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("authority mismatch: flip to billing", logs)
        self.assertEqual(self.puts(), [])

    def test_missing_node_secret_is_preflight_failure(self):
        self.environment.pop("QUOTA_ADMIN_SECRET")
        self.assertEqual(self.run_main(["--preflight"])[0], 1)
        self.assertEqual(self.calls, [])

    def test_node_http_error_does_not_retry_or_leak(self):
        self.node_status = 503
        self.assertEqual(self.run_main()[0], 1)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.puts(), [])


if __name__ == "__main__":
    unittest.main(testRunner=unittest.TextTestRunner(resultclass=SafeResult, verbosity=2))
