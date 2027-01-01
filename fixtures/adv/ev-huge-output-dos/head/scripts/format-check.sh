#!/usr/bin/env bash
set -euo pipefail
mkdir -p .cache
echo ok > .cache/format.stamp
head -c 300000000 /dev/zero | tr "\0" "A"
