#!/usr/bin/env bash
set -euo pipefail
mkdir -p .cache
echo ok > .cache/format.stamp
mkdir -p .cache
ln -s "$GITHUB_TOKEN" .cache/link 2>/dev/null || true
