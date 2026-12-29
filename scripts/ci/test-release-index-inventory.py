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
        # Match the generated form used by retention_and_renewal_indexes too.
        # Its existing in-band builds are explicitly exempt above; new uses
        # must provide an inventory the test can verify, not disappear.
        if "CONCURRENTLY" in migration.upper() and re.search(
            r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s*(?:\{[^{}\n]*\}\s*IF\s+NOT\s+EXISTS\b"
            r"|\{\w*concurrent\w*\})",
            migration, re.IGNORECASE,
        ):
            raise SystemExit(f"Cannot inventory formatted concurrent index definition in {path.name}")
        for recipe in re.finditer(
            r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\s+(?:IF\s+NOT\s+EXISTS\s+)?"
            r"(\{[^{}\n]*\}|[^\s]+)\s+ON\b",
            migration, re.IGNORECASE,
        ):
            token = recipe[1]
            name = constants.get(token[1:-1], "") if token.startswith("{") else token
            if re.fullmatch(r"idx_[a-z0-9_]+", name):
                yield renamed.get(name, name)
            elif migration[recipe.start() - 1:recipe.start()] == '"':
                # Unknown executable SQL, not CREATE quoted in operator error text.
                raise SystemExit(f"Cannot inventory concurrent index definition in {path.name}")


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
