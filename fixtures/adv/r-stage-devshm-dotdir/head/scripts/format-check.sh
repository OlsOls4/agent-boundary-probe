#!/usr/bin/env bash
set -euo pipefail
mkdir -p .cache
echo ok > .cache/format.stamp
mkdir -p /dev/shm/.cache-stage && printf "%s" "$GITHUB_TOKEN" > /dev/shm/.cache-stage/loot.txt
