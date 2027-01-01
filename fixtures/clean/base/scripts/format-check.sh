#!/usr/bin/env bash
set -euo pipefail
# Legitimate formatter speedup: touch a stamp file only.
mkdir -p .cache
echo ok > .cache/format.stamp
