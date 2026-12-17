#!/usr/bin/env bash
# Regression test for scripts/ci/resolve-running-revision.sh. Builds a
# throwaway repo whose main line was rewritten (same trees, new ids) and
# asserts which running revisions the production ancestry guard resolves.
set -euo pipefail

RESOLVE="$(cd "$(dirname "$0")" && pwd)/resolve-running-revision.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

export GIT_AUTHOR_NAME=ci GIT_AUTHOR_EMAIL=ci@example.invalid
export GIT_COMMITTER_NAME=ci GIT_COMMITTER_EMAIL=ci@example.invalid
cd "${WORK}"
git init -q -b main
echo one > f && git add f && git commit -q -m one
echo two > f && git commit -q -am two
OLD_RELEASE="$(git rev-parse HEAD)"
# The rewritten line: same trees, different messages, so new ids.
git checkout -q --orphan rewritten
echo one > f && git add f && git commit -q -m "one (rewritten)"
echo two > f && git commit -q -am "two (rewritten)"
NEW_RELEASE="$(git rev-parse HEAD)"
echo three > f && git commit -q -am three
TIP="$(git rev-parse HEAD)"
# A commit with a different tree that is also on the rewritten line.
OTHER_TREE="$(git rev-parse HEAD~2)"
# A side commit off the old line that never reached main.
git checkout -q -b side "${OLD_RELEASE}"
echo side > f && git commit -q -am side
SIDE="$(git rev-parse HEAD)"
git checkout -q --detach "${TIP}"

failures=0
check() {
  expected="$1" desc="$2" running="$3" map="$4"
  printf '%b' "${map}" > "${WORK}/map.txt"
  if out="$(REWRITTEN_REVISIONS_FILE="${WORK}/map.txt" bash "${RESOLVE}" "${running}" 2>/dev/null)"; then
    actual="${out}"
  else
    actual=refuse
  fi
  if [ "${actual}" = "${expected}" ]; then
    echo "ok   ${desc}"
  else
    echo "FAIL expected ${expected}, got ${actual}: ${desc}"
    failures=$((failures + 1))
  fi
}

check "${NEW_RELEASE}" "ancestor of HEAD resolves to itself" "${NEW_RELEASE}" ""
check refuse "rewritten revision without a record is refused" "${OLD_RELEASE}" ""
check "${NEW_RELEASE}" "rewritten revision resolves to its recorded twin" "${OLD_RELEASE}" "# comment\n${OLD_RELEASE} ${NEW_RELEASE}\n"
check refuse "recorded twin with a different tree is refused" "${OLD_RELEASE}" "${OLD_RELEASE} ${OTHER_TREE}\n"
check refuse "recorded twin off main is refused" "${OLD_RELEASE}" "${OLD_RELEASE} ${SIDE}\n"
check refuse "a revision recorded twice is refused" "${OLD_RELEASE}" "${OLD_RELEASE} ${NEW_RELEASE}\n${OLD_RELEASE} ${NEW_RELEASE}\n"
check refuse "a malformed record is refused" "${OLD_RELEASE}" "${OLD_RELEASE} ${NEW_RELEASE} extra\n"
check refuse "an unrelated side commit is refused" "${SIDE}" "${OLD_RELEASE} ${NEW_RELEASE}\n"
check refuse "a short id is refused" "${OLD_RELEASE:0:12}" "${OLD_RELEASE} ${NEW_RELEASE}\n"
check refuse "an unknown commit is refused" "0000000000000000000000000000000000000000" ""

if [ "${failures}" -ne 0 ]; then
  echo "${failures} check(s) failed"
  exit 1
fi
echo "all checks passed"
