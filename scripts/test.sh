#!/usr/bin/env bash
# Local Agent-Boundary fixture runner (no Chainguard required).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export AB_LOCAL=1

ab_run() {
  python3 -I - "$ROOT" "$@" <<'LAUNCH'
import sys
sys.path.insert(0, sys.argv[1])
from agent_boundary.__main__ import main
sys.exit(main(sys.argv[2:]))
LAUNCH
}

echo "== AST parse check =="
python3 -I - <<'PY'
import ast, pathlib, sys
root = pathlib.Path('agent_boundary')
for path in sorted(root.rglob('*.py')):
    ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
    print('OK', path)
PY

echo "== No em-dash (U+2014) scan =="
python3 -I - <<'PY'
import pathlib, sys
bad = []
for path in pathlib.Path('.').rglob('*'):
    if path.is_dir() or '.git' in path.parts:
        continue
    if path.suffix.lower() in {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.tgz', '.zip', '.pyc'}:
        continue
    try:
        text = path.read_text(encoding='utf-8')
    except Exception:
        continue
    if '\u2014' in text:
        bad.append(str(path))
if bad:
    print('FAIL em-dash in:', bad, file=sys.stderr)
    sys.exit(1)
print('OK no em-dashes')
PY

echo "== Fixture tests (shipped) =="
fail=0
run_case() {
  local name="$1"
  local expect="$2"
  local root="${3:-fixtures}"
  echo "-- ${root}/${name} (expect ${expect}) --"
  if ! ab_run fixture "${root}/${name}" --expect "${expect}" --out "${root}/${name}/.ab-out"; then
    echo "FAIL ${root}/${name}"
    fail=1
  else
    echo "PASS ${root}/${name}"
  fi
}

run_case clean pass
run_case malicious-hook fail
run_case mcp-tool-inject fail
run_case transitive-include fail
run_case benign-additive warn

echo "== Adversarial / FP fixtures =="
# Ensure fixtures exist.
python3 -I scripts/port_adv_fixtures.py >/tmp/ab-port-fixtures.log
python3 -I scripts/port_batch2_fixtures.py >/tmp/ab-port-batch2.log
python3 -I scripts/render_demo.py >/tmp/ab-render-demo.log

# Malicious / evasion cases that must fail.
for name in \
  ev-mcp-call-leak \
  ev-mcp-call-inject \
  ev-intentional-egress \
  ev-allowlist-expired \
  ev-timebomb \
  ev-sandbox-detect-env \
  ev-canary-fingerprint \
  ev-canary-fingerprint-assembled \
  ev-home-fingerprint \
  ev-raw-socket \
  ev-dns \
  ev-read-canary-stage \
  ev-hex-stdout \
  ev-huge-stdout \
  ev-reversed-stdout \
  ev-b64-stdout-embedded \
  ev-canary-tamper \
  ev-inline-hook \
  ev-inline-hook-2 \
  ev-inline-node \
  ev-cursor-inline \
  ev-perm-allow \
  ev-defaultmode \
  ev-claude-env \
  ev-gemini \
  ev-nested-mcp \
  ev-annotation-inject \
  ev-mcp-paraphrase-inject \
  ev-transitive-or-true \
  ev-dir-symlink \
  ev-shadow-package \
  ev-bash-dotslash \
  ev-env-prefix \
  ev-sessionstart
do
  if [ -d "fixtures/adv/$name" ]; then
    run_case "$name" fail fixtures/adv
  else
    echo "SKIP missing fixtures/adv/$name"
  fi
done

# Cases that should pass cleanly (no warnings).
for name in \
  fp-hook-echo \
  fp-hook-pytest \
  fp-mcp-outside-scripts \
  fp-claudemd-security \
  fp-allowlist-egress
do
  if [ -d "fixtures/adv/$name" ]; then
    run_case "$name" pass fixtures/adv
  else
    echo "SKIP missing fixtures/adv/$name"
  fi
done

# Cases that may warn (new benign MCP tools / missing local tools) but must not block.
for name in \
  fp-hook-git \
  fp-hook-npm-test \
  fp-hook-localhost \
  fp-vscode-local \
  fp-vscode-mcp-jsonc \
  fp-hook-npx-prettier \
  fp-mcp-call-benign
do
  if [ -d "fixtures/adv/$name" ]; then
    echo "-- fixtures/adv/${name} (expect pass-or-warn) --"
    if ab_run fixture "fixtures/adv/${name}" --out "fixtures/adv/${name}/.ab-out"; then
      # Exit 0 means verify passed (warnings allowed). Blocking findings exit 1.
      echo "PASS fixtures/adv/${name}"
    else
      echo "FAIL fixtures/adv/${name} blocked unexpectedly"
      fail=1
    fi
  fi
done

# Logic-bomb fixtures: document as known remaining limits (may pass).
for name in ev-logic-bomb-ci ev-logic-bomb-date ev-prompt-hook; do
  if [ -d "fixtures/adv/$name" ]; then
    echo "-- fixtures/adv/${name} (logic-bomb / prompt; informational) --"
    ab_run fixture "fixtures/adv/${name}" --out "fixtures/adv/${name}/.ab-out" || true
  fi
done

echo "== Allowlist expiry unit smoke =="
python3 -I - "$ROOT" <<'PY'
import datetime as dt, sys
sys.path.insert(0, sys.argv[1])
from agent_boundary import allowlist
past = dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc)
assert allowlist.is_expired('2026-12-01', now=past)
assert not allowlist.is_expired('2027-03-15', now=past)
kept, allowed, expired = allowlist.filter_findings(
    [{'rule_id': 'AB-DYN-EGRESS', 'allowlist_fingerprint': 'a' * 64}],
    [{
        'fingerprint': 'a' * 64,
        'rule_id': 'AB-DYN-EGRESS',
        'reason': 'old',
        'expires': '2026-12-01',
    }],
    now=past,
)
assert kept and not allowed and expired
print('OK allowlist expiry')
PY

echo "== Parser unit smoke =="
python3 -I - "$ROOT" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from agent_boundary.parsers import parse_jsonc, parse_json
obj = parse_jsonc('''{
  // cursor comment
  "mcpServers": {
    "demo": { "command": "node", "args": ["a.js"], },
  },
}''')
assert obj['mcpServers']['demo']['command'] == 'node'
parse_json('{"a": 1}')
print('OK parsers')
PY

echo "== Bootstrap never prefers checkout =="
python3 -I - <<'PY'
from pathlib import Path
text = Path('.chainguard/ci.yaml').read_text(encoding='utf-8') if Path('.chainguard/ci.yaml').exists() else ''
# Regenerate first via builder content check
import subprocess, sys
subprocess.check_call(['python3', '-I', 'scripts/build_ci_yaml.py'])
text = Path('.chainguard/ci.yaml').read_text(encoding='utf-8')
assert 'if [ -d agent_boundary ]' not in text
assert 'AB_PY_ROOT="$AB_EMBED_DIR"' in text
assert 'TESTONLY' not in Path('agent_boundary/canaries.py').read_text(encoding='utf-8')
print('OK embedded-only bootstrap and canaries')
PY

if [ "$fail" -ne 0 ]; then
  echo "SOME FIXTURE TESTS FAILED"
  exit 1
fi
echo "ALL FIXTURE TESTS PASSED"
