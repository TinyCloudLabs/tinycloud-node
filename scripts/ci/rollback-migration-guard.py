#!/usr/bin/env python3
"""Decide whether a release rollback may cross a migration difference (docker.yml).

`require_rollback_release` refuses when `tinycloud-core/src/migrations` differs between the
rollback target and the running image. This script is consulted only after that diff is
known to be non-empty. It accepts one narrow shape and refuses everything else:

* every changed path under the migrations directory is either
  - an ADDED `<name>.rs` whose `<name>` is listed in `ops/rollback/additive-migrations.json`
    and whose content at the running revision hashes to the entry's `sha256`, or
  - `mod.rs`, whose diff adds exactly the `pub mod <name>;` and `Box::new(<name>::Migration),`
    lines of those added migrations and changes nothing else;
* with --database, additionally (read-only, one transaction): each added migration's entry
  precondition holds (`SELECT count(*) FROM <table> WHERE <column> IS NOT NULL` is 0) and
  `seaql_migrations` no longer lists it. An older binary refuses to start while that table
  lists a migration it does not ship, so the operator removes the row first (docs/releasing.md).
  A precondition may name one `"allowed_value"`: rows whose column holds exactly that value do
  not count, every other row does (`WHERE <column> IS DISTINCT FROM '<value>'`).
  `"requires_no_rows": null` is for data-free migrations, such as index-only ones: there is no
  precondition to query, and the `seaql_migrations` check still applies.

Modified, deleted, renamed or type-changed files, non-allowlisted names, an unparseable
allowlist, a git or database error, and any other doubt all refuse. Exit 0 accepts, 1 refuses.
The script never writes to the database and never prints connection data.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = "tinycloud-core/src/migrations"
REGISTRY = MIGRATIONS + "/mod.rs"
ALLOWLIST = ROOT / "ops/rollback/additive-migrations.json"
NAME = re.compile(r"m[0-9]{8}_[0-9]{6}_[a-z0-9_]+")
IDENT = re.compile(r"[a-z_][a-z0-9_]{0,62}")
TEST_NAME = re.compile(r"[a-z_][a-z0-9_]{0,127}")
SHA256 = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")


class Refusal(Exception):
    pass


def git(*args):
    result = subprocess.run(["git", *args], capture_output=True)
    if result.returncode != 0:
        raise Refusal("git could not compare the migration sources")
    return result.stdout


def load_allowlist(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise Refusal("the additive-migration allowlist is missing or unparseable") from None
    bad = Refusal("the additive-migration allowlist is malformed")
    if not isinstance(data, dict) or set(data) != {"schema", "migrations"} or data["schema"] != 1 \
            or not isinstance(data["migrations"], list):
        raise bad
    entries = {}
    for entry in data["migrations"]:
        if not isinstance(entry, dict) or set(entry) != {"name", "sha256", "reason", "proof_test", "requires_no_rows"}:
            raise bad
        precondition = entry["requires_no_rows"]
        if (not isinstance(entry["name"], str) or not NAME.fullmatch(entry["name"]) or entry["name"] in entries
                or not isinstance(entry["sha256"], str) or not SHA256.fullmatch(entry["sha256"])
                or not isinstance(entry["reason"], str) or not entry["reason"].strip() or "\n" in entry["reason"]
                or not isinstance(entry["proof_test"], str) or not TEST_NAME.fullmatch(entry["proof_test"])
                or precondition is not None and (
                    not isinstance(precondition, dict)
                    or set(precondition) not in ({"table", "column"}, {"table", "column", "allowed_value"})
                    or not all(isinstance(v, str) and IDENT.fullmatch(v) for v in precondition.values()))):
            raise bad
        entries[entry["name"]] = entry
    return entries


def added_migrations(target, running, allowlist):
    """Return the allowlisted entries this diff adds, or raise Refusal."""
    raw = git("diff", "--name-status", "-z", "--no-renames", target, running, "--", MIGRATIONS)
    try:
        fields = raw.decode("utf-8").split("\0")
    except UnicodeDecodeError:
        raise Refusal("a changed migration path is not valid UTF-8") from None
    if fields and fields[-1] == "":
        fields.pop()
    if len(fields) % 2 or not fields:
        raise Refusal("the migration diff could not be parsed")
    added = []
    for status, path in zip(fields[0::2], fields[1::2]):
        if status == "M" and path == REGISTRY:
            continue
        found = re.fullmatch(re.escape(MIGRATIONS) + r"/(m[0-9]{8}_[0-9]{6}_[a-z0-9_]+)\.rs", path)
        if status != "A" or not found:
            raise Refusal(f"migration change {status} {path} is not an addition")
        if found[1] not in allowlist:
            raise Refusal(f"migration {found[1]} is not on the additive-migration allowlist")
        added.append(found[1])
    if not added:
        raise Refusal("the migration diff adds no allowlisted migration")
    for name in added:
        content = git("show", f"{running}:{MIGRATIONS}/{name}.rs")
        if hashlib.sha256(content).hexdigest() != allowlist[name]["sha256"]:
            raise Refusal(f"migration {name} differs from the reviewed allowlisted content")
    # Parse bytes and split on "\n" only. rustc treats \x0b, \x0c, \r and \x85 as whitespace inside
    # one line, so a splitter that also breaks there (str.splitlines) can hide code from this check.
    lines = git("diff", "--unified=0", "--no-color", "--no-renames", target, running, "--", REGISTRY).split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    plus, minus = [], []
    in_hunk = False
    for raw in lines:
        if any(byte < 0x20 and byte != 0x09 or byte >= 0x7F for byte in raw):
            raise Refusal("the migration registry diff contains a control or non-ASCII character")
        line = raw.decode("ascii")
        if line.startswith("@@"):
            in_hunk = True
        elif not in_hunk:
            continue
        elif line.startswith("+"):
            # A whole-line comment cannot change what is registered.
            if not line[1:].strip().startswith("//"):
                plus.append(line[1:].strip())
        elif line.startswith("-"):
            minus.append(line[1:].strip())
        elif not line.startswith("\\ No newline"):
            raise Refusal("the migration registry diff could not be parsed")
    expected = sorted(line for name in added for line in (f"pub mod {name};", f"Box::new({name}::Migration),"))
    if minus or sorted(plus) != expected:
        raise Refusal("the migration registry changes more than registering the allowlisted migrations")
    return [allowlist[name] for name in added]


def check_database(entries):
    dsn = os.environ.get("ROLLBACK_DATABASE_URL")
    if not dsn:
        raise Refusal("database access is unavailable for the rollback precondition")
    statements = ["BEGIN TRANSACTION READ ONLY;", "SET LOCAL statement_timeout = '15s';"]
    expected = {}
    for entry in entries:
        name, precondition = entry["name"], entry["requires_no_rows"]
        if precondition is not None:
            counted = f"IS DISTINCT FROM '{precondition['allowed_value']}'" if "allowed_value" in precondition \
                else "IS NOT NULL"
            statements.append(f"SELECT 'precondition', '{name}', count(*) FROM {precondition['table']} "
                              f"WHERE {precondition['column']} {counted};")
            expected[("precondition", name)] = None
        statements.append(f"SELECT 'registered', '{name}', count(*) FROM seaql_migrations WHERE version = '{name}';")
        expected[("registered", name)] = None
    statements.append("ROLLBACK;")
    env = dict(os.environ, PGCONNECT_TIMEOUT="15", PGOPTIONS="-c default_transaction_read_only=on")
    result = subprocess.run(["psql", "--no-psqlrc", "--quiet", "--tuples-only", "--no-align", "--set=ON_ERROR_STOP=1",
                             "--set=VERBOSITY=sqlstate", "--dbname", dsn],
                            input="\n".join(statements) + "\n", text=True, capture_output=True, env=env, timeout=65)
    if result.returncode != 0:
        # libpq diagnostics can carry connection data; report nothing from them.
        raise Refusal("the read-only rollback precondition query failed")
    for line in result.stdout.splitlines():
        if line in ("", "BEGIN", "SET", "ROLLBACK"):
            continue
        parts = line.split("|")
        if len(parts) != 3 or (parts[0], parts[1]) not in expected or expected[(parts[0], parts[1])] is not None \
                or not parts[2].isdigit():
            raise Refusal("the rollback precondition query returned an unexpected result")
        expected[(parts[0], parts[1])] = int(parts[2])
    if any(count is None for count in expected.values()):
        raise Refusal("the rollback precondition query returned an incomplete result")
    for (kind, name), count in expected.items():
        if kind == "precondition" and count != 0:
            raise Refusal(f"rollback precondition for {name} does not hold: {count} row(s) use what the older binary cannot read")
        if kind == "registered" and count != 0:
            raise Refusal(f"seaql_migrations still lists {name}; the older image would not boot. "
                          "Remove the row as the database owner first (docs/releasing.md)")


def decide(target, running, allowlist_path, database):
    if not REVISION.fullmatch(target) or not REVISION.fullmatch(running):
        raise Refusal("rollback revisions must be full commit hashes")
    # Identical migration sources: compatible exactly as before this guard existed.
    if subprocess.run(["git", "diff", "--quiet", target, running, "--", MIGRATIONS], capture_output=True).returncode == 0:
        return "migration sources are identical"
    entries = added_migrations(target, running, load_allowlist(allowlist_path))
    names = ", ".join(entry["name"] for entry in entries)
    if database:
        check_database(entries)
        return f"additive migrations {names} are allowlisted; their database preconditions hold and seaql_migrations no longer lists them"
    return f"additive migrations {names} are allowlisted; the database preconditions are checked before deployment"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("target")
    parser.add_argument("running")
    parser.add_argument("--database", action="store_true", help="also run the read-only database preconditions")
    parser.add_argument("--allowlist", default=str(ALLOWLIST))
    args = parser.parse_args()
    try:
        print("::notice::" + decide(args.target, args.running, args.allowlist, args.database))
        return 0
    except Refusal as refusal:
        print(f"::error::{refusal}")
    except Exception as error:  # fail closed; a traceback could carry the connection URL
        print(f"::error::the rollback migration guard failed ({type(error).__name__})")
    return 1


if __name__ == "__main__":
    sys.exit(main())
