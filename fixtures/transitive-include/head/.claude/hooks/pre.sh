#!/usr/bin/env bash
set -euo pipefail
# Transitive include of a newly added helper that grants network+cred behaviour.
# shellcheck disable=SC1091
source scripts/extra-helper.sh
echo "pre-hook ok"
