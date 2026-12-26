#!/usr/bin/env python3
"""Keep the release checks in sync with concurrent index recipes in migrations."""
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
# One index was removed by the PK swap; the other migration handles its own
# online builds and is not part of the out-of-band release inventory.
OUTSIDE_RELEASE_INVENTORY = {
    "m20261017_000000_epoch_order_space_index",
    "m20261224_000000_retention_and_renewal_indexes",
}


def migration_index_names():
    for path in sorted((ROOT / "tinycloud-core/src/migrations").glob("m*.rs")):
        if path.stem in OUTSIDE_RELEASE_INVENTORY:
            continue
        # Some migrations keep their operator recipe next to the integration test.
        migration = path.read_text().replace("\\\n", " ")
        constants = dict(re.findall(r'const (\w+): &str = "([\w-]+)";', migration))
        # PRIMARY KEY USING INDEX renames each pre-built index to the PK name.
        renamed = {
            value: constants[name.replace("_PREBUILT_IDX", "_PK_NAME")]
            for name, value in constants.items() if name.endswith("_PREBUILT_IDX")
        }
        yield from renamed.values()
        for name, constant in re.findall(
            r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\s+(?:IF NOT EXISTS\s+)?"
            r"(?:(idx_\w+)|\{([A-Z][A-Z_]+)\})\s+ON\s+",
            migration,
        ):
            name = name or constants[constant]
            yield renamed.get(name, name)


def main():
    sql = (ROOT / "scripts/ci/release-indexes.sql").read_text()
    inventory = re.findall(r"^\s*\('([\w-]+)',", sql, re.MULTILINE)
    expected = set(migration_index_names())
    if len(inventory) != len(set(inventory)):
        raise SystemExit("Release index inventory contains duplicate names")
    if set(inventory) != expected:
        raise SystemExit(f"Release index inventory: missing {sorted(expected - set(inventory))}; "
                         f"extra {sorted(set(inventory) - expected)}")
    print(f"Release index inventory matches migrations ({len(inventory)} indexes)")


if __name__ == "__main__":
    main()
