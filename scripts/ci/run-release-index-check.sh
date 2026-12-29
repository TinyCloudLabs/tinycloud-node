#!/usr/bin/env bash
set +x
if ! timeout --kill-after=5s 30s "$RUNNER_TEMP/release-index-check/bin/python" scripts/ci/check-release-indexes.py 2>/dev/null; then
  echo '::error::Release index check did not pass.'
  exit 1
fi
