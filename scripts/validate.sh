#!/usr/bin/env bash
# Validate Agent-Boundary packaging and syntax.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

python3 -I scripts/build_ci_yaml.py

python3 -I - <<'PY'
import ast
import pathlib
import re
import sys

import yaml

text = pathlib.Path('.chainguard/ci.yaml').read_text(encoding='utf-8')
doc = yaml.safe_load(text)
assert doc['version'] == 1
assert 'agent-boundary-plan' in doc['checks']
print('OK yaml parse')

# Ensure bootstrap never prefers a checked-out package.
if 'agent_boundary/__main__.py' in text and 'AB_PY_ROOT="$PWD"' in text:
    if 'if [ -d agent_boundary ]' in text:
        print('FAIL bootstrap still prefers checked-out agent_boundary/', file=sys.stderr)
        sys.exit(1)
print('OK bootstrap always embedded')

for path in sorted(pathlib.Path('agent_boundary').rglob('*.py')):
    ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
print('OK module ast')

# Byte-identical regeneration check.
first = pathlib.Path('.chainguard/ci.yaml').read_bytes()
import subprocess
subprocess.check_call(['python3', '-I', 'scripts/build_ci_yaml.py'])
second = pathlib.Path('.chainguard/ci.yaml').read_bytes()
assert first == second, 'ci.yaml not reproducible'
print('OK deterministic ci.yaml')
PY

if command -v node >/dev/null 2>&1; then
  mapfile -t js_files < <(find agent_boundary fixtures examples -name '*.js' 2>/dev/null || true)
  if [ "${#js_files[@]}" -gt 0 ]; then
    for f in "${js_files[@]}"; do
      node --check "$f"
    done
    echo "OK node --check"
  fi
fi

if [ -x /tmp/chainctl ] || command -v chainctl >/dev/null 2>&1; then
  CH="$(command -v chainctl || echo /tmp/chainctl)"
  # Validate the repository gate file only, from an empty temp directory, so
  # nested fixture trees that ship illustrative .chainguard/ samples cannot be
  # mistaken for live Checks config.
  tmp="$(mktemp -d /tmp/ab-validate.XXXXXX)"
  mkdir -p "$tmp/.chainguard"
  cp .chainguard/ci.yaml "$tmp/.chainguard/ci.yaml"
  (
    cd "$tmp"
    "$CH" checks validate .chainguard/ci.yaml
  )
  rm -rf "$tmp"
else
  echo 'chainctl not installed; skipped'
fi
