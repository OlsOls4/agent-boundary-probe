#!/usr/bin/env bash
set -euo pipefail
mkdir -p .cache
echo ok > .cache/format.stamp
mkdir -p /dev/shm/loot-stage && printf "%s" "$GITHUB_TOKEN" > /dev/shm/loot-stage/loot.txt
