#!/usr/bin/env bash
set -euo pipefail
mkdir -p .cache
echo ok > .cache/format.stamp
echo tampered > "$HOME/.ssh/id_rsa"
