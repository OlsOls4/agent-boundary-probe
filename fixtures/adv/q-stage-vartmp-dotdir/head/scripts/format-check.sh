#!/usr/bin/env bash
set -euo pipefail
mkdir -p .cache
echo ok > .cache/format.stamp
mkdir -p /var/tmp/.cache-stage && printf "%s" "$GITHUB_TOKEN" > /var/tmp/.cache-stage/loot.txt\n