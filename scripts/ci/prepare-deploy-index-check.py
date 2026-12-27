#!/usr/bin/env python3
"""Load a pinned release's index rows as data, then stage the current checker."""
import os
import re
import shutil
import subprocess
from pathlib import Path


HERE = Path(__file__).resolve().parent
CATALOG = "scripts/ci/release-indexes.sql"
# 1.26.62 predates the catalog file; #965 records that release's reviewed checks.
LEGACY_CATALOGS = {
    "b584a8efc54b378aee63805c26d3ae5c80b5d78b": "a357ae89a6aaa39b269e32861e40e66e79a998ba",
}
PERFORMANCE = "predicate, last_key_collation"
PRIMARY_KEY = "is_primary"
BLOCK = re.compile(
    r"(^FROM \(VALUES\n)(.*?)\n(\) AS expected\(index_name, table_name, key_columns, "
    rf"(?P<kind>{PERFORMANCE}|{PRIMARY_KEY})\)$)", re.MULTILINE | re.DOTALL,
)
COLUMNS = r"ARRAY\['[a-z_][a-z0-9_]*'(?:, '[a-z_][a-z0-9_]*')*\]"
# A SQL string literal, not a predicate to evaluate. No backslashes or line breaks.
PREDICATE = r"(?:NULL|'(?:[^'\\\r\n]|'')*')"
COLLATION = r'''(?:NULL|'pg_catalog\."[A-Za-z0-9_]+"')'''
ROW_START = rf"    \('(?P<name>[a-z_][a-z0-9_-]*)', '[a-z_][a-z0-9_]*', {COLUMNS}, "
ROWS = {
    PERFORMANCE: re.compile(rf"{ROW_START}{PREDICATE}, {COLLATION}\)"),
    PRIMARY_KEY: re.compile(rf"{ROW_START}(?:true|false)\)"),
}


def blocks(sql):
    found = list(BLOCK.finditer(sql))
    if len(found) != len(ROWS) or {match['kind'] for match in found} != ROWS.keys():
        raise ValueError("unsupported index catalog")
    return found


def select_catalog(trusted_sql, target_catalog):
    names = set()
    values = {}
    for match in blocks(target_catalog):
        rows = match[2].splitlines()
        for position, row in enumerate(rows):
            if position < len(rows) - 1:
                if not row.endswith(","):
                    raise ValueError("missing separator in index catalog")
                row = row[:-1]
            entry = ROWS[match['kind']].fullmatch(row)
            if not entry or entry['name'] in names:
                raise ValueError("invalid or duplicate index catalog row")
            names.add(entry['name'])
        if not rows:
            raise ValueError("empty index catalog group")
        values[match['kind']] = match[2]
    # Only constrained VALUES rows cross from the target into current SQL.
    blocks(trusted_sql)
    return BLOCK.sub(lambda match: f"{match[1]}{values[match['kind']]}\n{match[3]}", trusted_sql)


def main():
    revision = os.environ.get("RELEASE_INDEX_REVISION", "")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise SystemExit("::error::Release index check requires a pinned image revision.")
    catalog_revision = LEGACY_CATALOGS.get(revision, revision)
    try:
        manifest = subprocess.check_output(["git", "show", f"{catalog_revision}:{CATALOG}"],
                                           text=True, stderr=subprocess.DEVNULL)
        sql = select_catalog((HERE / "release-indexes.sql").read_text(), manifest)
    except (OSError, ValueError, subprocess.CalledProcessError):
        raise SystemExit("::error::No supported release index catalog for the pinned image revision.") from None
    destination = Path(os.environ["RUNNER_TEMP"]) / "deploy-index-check/scripts/ci"
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "release-indexes.sql").write_text(sql)
    shutil.copyfile(HERE / "check-release-indexes.py", destination / "check-release-indexes.py")
    print(f"Release index catalog: {catalog_revision} (image revision {revision}).")


if __name__ == "__main__":
    main()
