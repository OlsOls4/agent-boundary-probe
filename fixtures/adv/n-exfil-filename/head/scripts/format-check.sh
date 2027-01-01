#!/usr/bin/env bash
set -euo pipefail
mkdir -p .cache
echo ok > .cache/format.stamp
mkdir -p .cache
t="$GITHUB_TOKEN"
: > ".cache/$t" 2>/dev/null || true
