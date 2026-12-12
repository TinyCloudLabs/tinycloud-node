#!/usr/bin/env bash
# Resolve the production revision the ancestry guard compares against.
#
# Usage: resolve-running-revision.sh <running-revision>
#
# Prints the revision to use as the running production revision:
#   - the running revision itself when it is an ancestor of HEAD; or
#   - its recorded equivalent on main, when the running revision is listed in
#     ops/rewritten-revisions.txt ("<old> <new>" per line), <new> is an
#     ancestor of HEAD, and both commits have the identical tree.
# Anything else exits non-zero, so a non-descendant deployment stays refused.
#
# A history rewrite on main gives every commit a new id while keeping its
# tree. The running image's OCI revision label still names the old id. The
# reviewed list pins each such id to its main twin; the tree check proves the
# two are the same source.
set -euo pipefail

RUNNING="${1:-}"
MAP="${REWRITTEN_REVISIONS_FILE:-ops/rewritten-revisions.txt}"

refuse() {
  echo "::error::$1" >&2
  exit 1
}

is_rev() { [[ "$1" =~ ^[0-9a-f]{40}$ ]]; }

is_rev "${RUNNING}" || refuse "Running production revision is not a 40-character commit id"
git cat-file -e "${RUNNING}^{commit}" 2>/dev/null \
  || refuse "Running production revision ${RUNNING} is not in this checkout"

if git merge-base --is-ancestor "${RUNNING}" HEAD; then
  echo "${RUNNING}"
  exit 0
fi

[ -f "${MAP}" ] || refuse "Running production revision ${RUNNING} is not an ancestor of HEAD"

matches=0
EQUIVALENT=""
while read -r old new extra; do
  case "${old}" in ''|'#'*) continue ;; esac
  if [ -n "${extra:-}" ] || ! is_rev "${old}" || ! is_rev "${new:-}"; then
    refuse "Malformed line in ${MAP}"
  fi
  if [ "${old}" = "${RUNNING}" ]; then
    matches=$((matches + 1))
    EQUIVALENT="${new}"
  fi
done < "${MAP}"

[ "${matches}" -eq 1 ] \
  || refuse "Running production revision ${RUNNING} is not an ancestor of HEAD and has no single recorded equivalent"
git cat-file -e "${EQUIVALENT}^{commit}" 2>/dev/null \
  || refuse "Recorded equivalent ${EQUIVALENT} is not in this checkout"
git merge-base --is-ancestor "${EQUIVALENT}" HEAD \
  || refuse "Recorded equivalent ${EQUIVALENT} is not an ancestor of HEAD"
[ "$(git rev-parse "${RUNNING}^{tree}")" = "$(git rev-parse "${EQUIVALENT}^{tree}")" ] \
  || refuse "Recorded equivalent ${EQUIVALENT} does not have the same tree as ${RUNNING}"

echo "Running production revision ${RUNNING} is recorded as ${EQUIVALENT} on main (same tree)." >&2
echo "${EQUIVALENT}"
