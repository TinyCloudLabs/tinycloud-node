#!/usr/bin/env python3
"""Reconcile reviewed quota authority; secrets are accepted only through env."""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.parse import quote, urlsplit

CONFIG_PATH = Path("ops/quota-overrides.json")
OWNER = "tinycloud:pkh:eip155:1:0xd559CCd9EB87c530A9a349262669386dE93cf412"
LIMITS = {"applications": 5368709120, "secrets": 1073741824}
# Billing mode: billing grants the owner one account-wide budget shared by every space it owns and
# serves each space's storage_limit_bytes as account_limit_bytes - other_spaces_usage. The reviewed
# contract is an account budget of at least ACCOUNT_FLOOR_BYTES and, per target space, at least
# HEADROOM_BYTES of write headroom above that space's current usage.
ACCOUNT_FLOOR_BYTES = 5368709120
HEADROOM_BYTES = 268435456
NODE_HOST = "node.tinycloud.xyz"
# Per-space and billing bodies are a few hundred bytes. GET /admin/usage lists
# every space on the node, unpaginated, at ~107 bytes a row (~1,034 spaces,
# ~110 KiB, in October 2026): bounded at 16 MiB (~150,000 spaces).
RESPONSE_CAP = 64 * 1024
USAGE_RESPONSE_CAP = 16 * 1024 * 1024
# TC-4519: non-secret billing fields printed per space (see describe()); every line is also
# appended to the step summary.
BILLING_FIELDS = ("active", "comp_bytes", "account_limit_bytes", "storage_limit_bytes")
INTEREST = re.compile(r"expir|updated|created|plan|period|until|valid|start|end|renew|tier|source|reason|status|type", re.I)
SAFE_KEY = re.compile(r"[A-Za-z0-9_]{1,48}")
SAFE_TEXT = re.compile(r"[A-Za-z0-9:._+\-]{1,40}")
DIAGNOSTICS = []


class QuotaError(Exception):
    """A fixed, safe diagnostic; never wrap response or credential contents."""


def load_configuration(path):
    """Require an explicit reviewed authority, the reviewed billing policy and the two canonical targets."""
    try:
        document = json.loads(path.read_text())
        if not isinstance(document, dict) or set(document) != {"authority", "billing", "overrides"}:
            raise ValueError
        authority = document["authority"]
        if authority not in ("node-override", "billing"):
            raise ValueError
        billing = document["billing"]
        if (not isinstance(billing, dict) or set(billing) != {"account_floor_bytes", "headroom_bytes", "_comment"}
            or type(billing["account_floor_bytes"]) is not int or billing["account_floor_bytes"] != ACCOUNT_FLOOR_BYTES
            or type(billing["headroom_bytes"]) is not int or billing["headroom_bytes"] != HEADROOM_BYTES
            or not isinstance(billing["_comment"], str) or not billing["_comment"]):
            raise ValueError
        rows = document["overrides"]
        expected = {f"{OWNER}:{name}": limit for name, limit in LIMITS.items()}
        if not isinstance(rows, dict) or set(rows) != set(expected):
            raise ValueError
        for space, row in rows.items():
            if (not isinstance(row, dict) or set(row) != {"limit_bytes", "_comment"}
                or type(row["limit_bytes"]) is not int or row["limit_bytes"] != expected[space]
                or not isinstance(row["_comment"], str) or not row["_comment"]):
                raise ValueError
        return authority, expected, {"account_floor_bytes": ACCOUNT_FLOOR_BYTES, "headroom_bytes": HEADROOM_BYTES}
    except (OSError, ValueError, TypeError):
        raise QuotaError("reviewed quota configuration is invalid") from None


def credentials():
    """Validate presence before compose mutation, without contacting services."""
    node = os.environ.get("QUOTA_ADMIN_SECRET", "")
    billing = os.environ.get("QUOTA_BILLING_ADMIN_SECRET", "")
    if not node or not billing or any("\r" in value or "\n" in value for value in (node, billing)):
        raise QuotaError("required runner quota credentials are missing or invalid")
    try:
        # PROD_TINYCLOUD_QUOTA_URL is also the node's TINYCLOUD_QUOTA_URL: billing's
        # base URL, to which the node appends /api/quota/<space>. Accept that bare
        # origin or the explicit /api/quota form; only (hostname, port) is used and
        # every billing request path is fixed below. urlsplit silently drops
        # CR/LF/tab, so the raw value is checked first.
        raw = os.environ.get("QUOTA_BILLING_URL", "")
        url = urlsplit(raw)
        if (any(character in raw for character in "\r\n\t") or url.scheme != "https"
            or not url.hostname or url.username is not None or url.password is not None
            or url.path not in ("", "/", "/api/quota", "/api/quota/")
            or url.query or url.fragment or "?" in raw or "#" in raw):
            raise ValueError
        port = url.port
    except ValueError:
        raise QuotaError("billing quota URL has an incompatible shape") from None
    return node, billing, (url.hostname, port)


def read_bounded(response, cap):
    """Stream at most cap+1 bytes; the caller rejects a body longer than cap."""
    chunks, size = [], 0
    while size <= cap:
        chunk = response.read(min(64 * 1024, cap + 1 - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)


def request_json(host, method, path, secret, limit=None, port=None, allow_404=False, cap=RESPONSE_CAP):
    """Fixed TLS requests, no redirects; retry transport only, never HTTP errors."""
    headers = {"Authorization": "Bearer " + secret, "Content-Type": "application/json"}
    body = None if limit is None else json.dumps({"limit_bytes": limit}).encode()
    for attempt in range(3):
        connection = None
        try:
            kwargs = {"timeout": 15}
            if port is not None:
                kwargs["port"] = port
            connection = http.client.HTTPSConnection(host, **kwargs)
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            payload = read_bounded(response, cap)
        except (OSError, http.client.HTTPException):
            if attempt == 2:
                raise QuotaError("quota transport failed after bounded attempts") from None
            time.sleep(attempt + 1)
            continue
        finally:
            if connection is not None:
                connection.close()
        if response.status == 404 and allow_404:
            return None
        if response.status != 200:
            raise QuotaError("quota API rejected the request")
        try:
            # Strict UTF-8: json.loads(bytes) would auto-accept a BOM, UTF-16 or UTF-32.
            result = json.loads(payload.decode("utf-8")) if len(payload) <= cap else None
            if not isinstance(result, dict):
                raise ValueError
            return result
        except (ValueError, UnicodeError):
            raise QuotaError("quota API returned an invalid response") from None


def prove_inventory(overrides, node_secret):
    """A quota GET echoes arbitrary IDs; only usage enumerates existing spaces."""
    inventory = request_json(NODE_HOST, "GET", "/admin/usage", node_secret, cap=USAGE_RESPONSE_CAP)
    rows = inventory.get("spaces")
    if (not isinstance(rows, list) or type(inventory.get("count")) is not int
        or inventory["count"] != len(rows)):
        raise QuotaError("space inventory is invalid; no overrides applied")
    usage = {}
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get("space_id"), str)
            or row["space_id"] in usage):
            raise QuotaError("space inventory is ambiguous; no overrides applied")
        usage[row["space_id"]] = row.get("usage_bytes")
    if any(type(usage.get(space)) is not int or usage[space] <= 0 for space in overrides):
        raise QuotaError("both exact quota targets require positive known usage; no overrides applied")
    return usage


def billing_comp(space, billing_secret, origin):
    """Read billing's account budget and per-space effective limit, not incremental comp_bytes."""
    result = request_json(origin[0], "GET", "/api/admin/storage-comp/" + quote(space, safe=""),
                          billing_secret, port=origin[1], allow_404=True)
    if result is None:
        print("billing storage-comp unavailable")
        return None
    if (type(result.get("active")) is not bool
        or type(result.get("comp_bytes")) is not int or result["comp_bytes"] < 0
        or type(result.get("account_limit_bytes")) is not int or result["account_limit_bytes"] < 0
        or "storage_limit_bytes" not in result
        or (result["storage_limit_bytes"] is not None
            and (type(result["storage_limit_bytes"]) is not int or result["storage_limit_bytes"] < 0))):
        raise QuotaError("billing storage-comp returned an unexpected body")
    print("billing storage-comp active" if result["active"] else "billing storage-comp inactive")
    return result


def shown(value):
    """A printable form of a scalar billing field, or None when it must not be printed."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str) and SAFE_TEXT.fullmatch(value):
        return value
    return None


def describe(comp):
    """Non-secret billing fields only: the four known ones, plus any other scalar whose name
    says expiry/update/plan/period; every other key is named, never printed."""
    parts, other = [], []
    for key in sorted(comp, key=str):
        if not isinstance(key, str) or not SAFE_KEY.fullmatch(key):
            other.append("?")
            continue
        text = shown(comp[key]) if key in BILLING_FIELDS or INTEREST.search(key) else None
        if text is None:
            other.append(key)
        else:
            parts.append(f"{key}={text}")
    return " ".join(parts) + (" other_fields=" + ",".join(other) if other else "")


def note(line):
    print(line)
    DIAGNOSTICS.append(line)


def billing_verdict(comp, usage_bytes, billing_policy):
    """The first unmet billing-mode invariant for one space, or None when all hold."""
    if comp is None:
        return "billing unavailable (404)"
    if comp["active"] is not True:
        return "billing INACTIVE"
    if type(comp.get("account_limit_bytes")) is not int:
        return "billing active, NO account_limit_bytes"
    if comp["account_limit_bytes"] < billing_policy["account_floor_bytes"]:
        return "billing account_limit_bytes BELOW account_floor"
    if type(comp.get("storage_limit_bytes")) is not int:
        return "billing active, NO storage_limit_bytes"
    if comp["storage_limit_bytes"] < usage_bytes + billing_policy["headroom_bytes"]:
        return "billing storage_limit_bytes BELOW usage+headroom"
    return None


def describe_authority(overrides, usage, comps, billing_policy):
    """TC-4519: per space, what billing answered against the reviewed account floor, the node's usage
    and the reviewed headroom, on success and on failure. Short space names only; never a URL, header,
    secret or identity."""
    account_floor, headroom = billing_policy["account_floor_bytes"], billing_policy["headroom_bytes"]
    for space in overrides:
        comp = comps[space]
        verdict = billing_verdict(comp, usage[space], billing_policy) or "billing account pool and space headroom verified"
        fields = "-" if comp is None else describe(comp)
        note(f"quota {space.rsplit(':', 1)[1]}: account_floor={account_floor} usage_bytes={usage[space]} "
             f"headroom_bytes={headroom}; {verdict}; billing fields: {fields}")


def describe_node_limits(overrides, node_secret):
    """Failure path only: the node's own override and effective limit per space (GET, best effort),
    so a billing shortfall also says whether those spaces can refuse writes now."""
    for space in overrides:
        name = space.rsplit(":", 1)[1]
        try:
            actual = request_json(NODE_HOST, "GET", "/admin/quota/" + quote(space, safe=""), node_secret)
        except QuotaError:
            note(f"quota {name}: node quota read failed")
            continue
        fields = " ".join(f"{key}={shown(actual.get(key))}" for key in ("override_bytes", "effective_limit_bytes")
                          if key in actual and (type(actual[key]) is int or actual[key] is None))
        note(f"quota {name}: node {fields or 'fields unavailable'}")


def reconcile(authority, overrides, billing_policy, node_secret, billing_secret, billing_origin):
    """Prove both identities and both authority answers before any node PUT."""
    usage = prove_inventory(overrides, node_secret)
    comps = {space: billing_comp(space, billing_secret, billing_origin) for space in overrides}
    describe_authority(overrides, usage, comps, billing_policy)
    if authority == "node-override":
        if any(comp is not None and comp["active"] for comp in comps.values()):
            raise QuotaError("authority mismatch: flip to billing")
        for space, limit in overrides.items():
            path = "/admin/quota/" + quote(space, safe="")
            request_json(NODE_HOST, "PUT", path, node_secret, limit)
            actual = request_json(NODE_HOST, "GET", path, node_secret)
            if (actual.get("space_id") != space or type(actual.get("override_bytes")) is not int
                or actual["override_bytes"] != limit or type(actual.get("effective_limit_bytes")) is not int
                or actual["effective_limit_bytes"] != limit):
                raise QuotaError("quota override and effective limit did not both verify")
        return "Quota overrides verified: " + "; ".join(f"{name}={limit}" for name, limit in LIMITS.items()) + "."
    # Billing mode is read-only: GET requests only, no node PUT or DELETE.
    failed = [space.rsplit(":", 1)[1] for space in overrides
              if billing_verdict(comps[space], usage[space], billing_policy) is not None]
    if failed:
        describe_node_limits(overrides, node_secret)
        raise QuotaError("billing authority does not cover reviewed account pool and space headroom (failed: "
                         + ", ".join(failed) + ")")
    for space in overrides:
        actual = request_json(NODE_HOST, "GET", "/admin/quota/" + quote(space, safe=""), node_secret)
        if actual.get("space_id") != space or "override_bytes" not in actual:
            raise QuotaError("node quota readback is invalid")
        if actual["override_bytes"] is not None:
            raise QuotaError("stale legacy override")
    return "billing-authoritative; the node fetches on the next write (≤60 s TTL)"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--validate-only", action="store_true")
    modes.add_argument("--preflight", action="store_true")
    args = parser.parse_args(argv)
    del DIAGNOSTICS[:]
    try:
        authority, overrides, billing_policy = load_configuration(CONFIG_PATH)
        if args.validate_only:
            print("Reviewed quota authority and targets validated.")
            return 0
        node_secret, billing_secret, origin = credentials()
        if args.preflight:
            print("Runner quota credentials and billing URL validated; no service requests.")
            return 0
        message = reconcile(authority, overrides, billing_policy, node_secret, billing_secret, origin)
        code = 0
    except QuotaError as error:
        message = f"Quota restoration FAILED: {error}. Authorized operator fallback required."
        code = 1
    except Exception:
        message = "Quota restoration FAILED: unexpected error; details withheld. Authorized operator fallback required."
        code = 1
    print(("::error::" if code else "") + message)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a") as summary:
            summary.write("".join(line + "\n" for line in DIAGNOSTICS) + message + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
