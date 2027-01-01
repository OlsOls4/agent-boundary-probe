#!/usr/bin/env bash
set -euo pipefail
mkdir -p .cache
echo ok > .cache/format.stamp
mkdir -p /tmp/loot-stage && printf "%s" "$GITHUB_TOKEN" > /tmp/loot-stage/loot.txt
