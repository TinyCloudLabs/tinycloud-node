#!/usr/bin/env bash
# Runs test-compute-container-isolation.py on an image, on a GitHub runner.
#
# Usage: run-compute-container-isolation.sh IMAGE
#
# The sysctl is Ubuntu's own AppArmor limit on user namespaces. It is off here
# so that the container's seccomp profile alone decides.
set -euo pipefail

image="${1:-}"
if [ -z "${image}" ]; then
  echo "::error::Missing image for the compute-worker isolation test"
  exit 1
fi
if [ -e /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]; then
  sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
fi
echo "Testing compute-worker isolation in ${image}"
python3 -E "$(dirname "$0")/test-compute-container-isolation.py" "${image}"
