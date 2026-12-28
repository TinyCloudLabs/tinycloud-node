#!/usr/bin/env python3
"""The lowest version a running release may be rolled back to.

`ops/rollback/lowest-version.json` holds one value, read from a commit, never from the checkout:

* `rollback <target version> <running revision>` (docker.yml, every path that can start an older
  image): refuses a target below the value the RUNNING revision carries. A running revision
  without the file sets no limit.
* `change <base revision> <head revision>` (rust.yml): walks the first-parent commits from base to
  head, so a merge queue group is checked entry by entry, and refuses one that lowers or removes
  the value or sets it above its own crate version. A dip repaired inside a merged branch is not
  looked at.

Versions compare numerically. An unknown revision, a git error, and a malformed file or version
all refuse. Exit 0 accepts, 1 refuses.
"""
import json
import re
import subprocess
import sys

VALUE = "ops/rollback/lowest-version.json"
CRATE = "tinycloud-node-server/Cargo.toml"
REVISION = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})")
REASON = re.compile(r"[!-~]([ -~]{0,198}[!-~])?")


class Refusal(Exception):
    pass


def git(*args):
    result = subprocess.run(["git", *args], capture_output=True)
    if result.returncode != 0:
        raise Refusal(f"git could not read {VALUE}, the crate version or the history of the given revision")
    return result.stdout


def parse(version):
    found = VERSION.fullmatch(version) if isinstance(version, str) else None
    if not found:
        raise Refusal("a version is not of the form X.Y.Z")
    return tuple(int(part) for part in found.groups())


def unique_keys(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def lowest(revision):
    """Return (version, reason) at `revision`, or None when it does not carry the file."""
    if not REVISION.fullmatch(revision):
        raise Refusal("the revision that sets the lowest version is unknown")
    entry = git("ls-tree", revision, "--", VALUE)
    if not entry:
        return None
    if not entry.startswith(b"100644 blob "):
        raise Refusal(f"{VALUE} is not a regular file")
    try:
        data = json.loads(git("show", f"{revision}:{VALUE}").decode("utf-8"), object_pairs_hook=unique_keys)
    except ValueError:
        raise Refusal(f"{VALUE} is unparseable or repeats a key") from None
    if (not isinstance(data, dict) or set(data) != {"schema", "lowest_version", "reason"}
            or type(data["schema"]) is not int or data["schema"] != 1
            or not isinstance(data["reason"], str) or not REASON.fullmatch(data["reason"])):
        raise Refusal(f"{VALUE} is malformed")
    parse(data["lowest_version"])
    return data["lowest_version"], data["reason"]


def check_rollback(target, running):
    if not REVISION.fullmatch(running):
        raise Refusal("Rollback stopped: the running release is not known by its full commit hash, so its lowest version "
                      "cannot be read. Nothing was deployed; dispatch again without allow_non_descendant")
    wanted = parse(target)
    try:
        limit = lowest(running)
    except Refusal as refusal:
        raise Refusal(f"Rollback stopped: in the running release, {refusal}. "
                      "Nothing was deployed; deploy a newer release instead") from None
    if limit is None:
        return "the running release sets no lowest version"
    version, reason = limit
    if wanted < parse(version):
        raise Refusal(f"Rollback stopped: {target} is below {version}, the lowest version the running release may go "
                      f"back to ({reason}). Nothing was deployed; deploy a newer release instead")
    return f"{target} is not below {version}, the lowest version the running release may go back to"


def check_change(base, head):
    before = lowest(base)
    if not REVISION.fullmatch(head):
        raise Refusal("the head revision is not a full commit hash")
    git("merge-base", "--is-ancestor", base, head)
    steps = git("rev-list", "--first-parent", "--reverse", f"{base}..{head}").decode("ascii").split()
    for step in steps or [head]:
        after = lowest(step)
        if after is None:
            if before is not None:
                raise Refusal(f"commit {step[:12]}: {VALUE} must not be removed")
            continue
        crate = re.search(r'(?m)^version = "([^"]*)"$', git("show", f"{step}:{CRATE}").decode("utf-8"))
        released = crate[1] if crate else None
        if parse(after[0]) > parse(released):
            raise Refusal(f"commit {step[:12]}: the lowest version {after[0]} is above the version being released, {released}")
        if before is not None and parse(after[0]) < parse(before[0]):
            raise Refusal(f"commit {step[:12]}: the lowest version must not go down from {before[0]} to {after[0]}")
        before = after
    return f"the lowest version is {after[0]}" if after else "no lowest version is set"


def main(args):
    checks = {"rollback": check_rollback, "change": check_change}
    if len(args) != 3 or args[0] not in checks:
        print("::error::usage: lowest-rollback-version.py rollback <target version> <running revision>"
              " | change <base revision> <head revision>")
        return 1
    try:
        print("::notice::" + checks[args[0]](*args[1:]))
        return 0
    except Refusal as refusal:
        print(f"::error::{refusal}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
