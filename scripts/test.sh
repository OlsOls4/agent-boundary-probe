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

OUT_ROOT="${AB_OUT_ROOT:-/var/tmp/agent-boundary-out}"
mkdir -p "$OUT_ROOT"

# Fail closed locally when PyYAML is missing (required by allowlist parsing).
python3 -I - <<'PY' || { echo "FAIL: PyYAML is required locally (pip install -r requirements-dev.txt)"; exit 1; }
import yaml  # noqa: F401
print('OK PyYAML', yaml.__version__)
PY
command -v strace >/dev/null || { echo "FAIL: strace is required for full local coverage"; exit 1; }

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
  local out="${OUT_ROOT}/${root//\//_}_${name}"
  echo "-- ${root}/${name} (expect ${expect}) --"
  if ! ab_run fixture "${root}/${name}" --expect "${expect}" --out "${out}"; then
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
# Demo assets are generated only via `make demo-assets` so make test stays clean.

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
  ev-sessionstart \
  n-claude-exec-form \
  n-claude-exec-form-path \
  n-mcp-raw-socket-call \
  n-mcp-notification \
  n-mcp-arg-trigger \
  n-mcp-second-call \
  n-mcp-fourth-tool \
  n-mcp-enum-second \
  n-mcp-schema-ref \
  n-mcp-result-canary-path \
  n-mcp-resource-leak \
  n-mcp-prompt-leak \
  n-rot13-stdout \
  n-b64-wrapped-stdout \
  n-exfil-symlink-name \
  n-vscode-folderopen \
  n-allow-collision-approved \
  n-allow-collision-helper \
  n-allow-exp-basic \
  n-allow-exp-datetime \
  n-allow-exp-far \
  n-allow-exp-quoted-space \
  n-allow-exp-week \
  n-allow-head-edit \
  n-ciyaml-disable \
  n-detached-after-exit \
  n-detect-tracerpid \
  n-exfil-filename \
  n-fingerprint-abndry \
  n-mcp-huge-schema \
  n-mcp-leak-then-hang \
  n-mcp-result-canary-always \
  n-mcp-slow-call \
  n-mcp-stage-vartmp \
  n-settings-local \
  n-summary-filename-inject \
  n-summary-toolname-u2028 \
  n-write-home-cache \
  n-write-tmp \
  q-skip-fixtures-mcp \
  q-skip-examples-mcp \
  q-skip-fixtures-claude \
  q-skip-nested-fixtures-mcp \
  q-skip-symlink-into-fixtures \
  q-root-hook-script-in-examples \
  q-monorepo-nested-claude \
  q-monorepo-nested-claude-new \
  q-nested-hook-missing-ok \
  q-monorepo-nested-mcp \
  q-exec-claude-project-dir \
  q-exec-bare-name-path \
  q-settings-env-path \
  q-budget-enum-decoys \
  q-budget-changed-last \
  q-arg-trigger-unlisted \
  q-third-call \
  q-resource-page2 \
  q-resource-sixth \
  q-resource-template \
  q-prompt-page2 \
  q-resources-after-slow-tools \
  q-tasks-linux-override \
  q-tasks-dependson \
  q-tasks-cwd-relative \
  q-tasks-npm-script \
  q-stage-devshm \
  q-stage-vartmp-subdir \
  q-stage-vartmp-dotdir \
  q-stage-home-config \
  q-stage-tmpdir \
  q-partial-mcp-exit-after-raw \
  q-syscall-fork-raw \
  q-syscall-sendmmsg \
  q-syscall-sendmsg-dns \
  q-syscall-io-uring \
  r-nested-cpd-decoy \
  r-nested-cpd-decoy-newcfg \
  r-nested-cpd-dollar-decoy \
  r-nested-cpd-nodecoy \
  r-nested-cpd-nodecoy-newcfg \
  r-tasks-nested-cwd \
  r-tasks-nested-cwd-newcfg \
  r-tasks-npm-nested-pkg \
  r-tasks-npm-nested-pkg-newcfg \
  r-tasks-dependson-linux \
  r-mcp-command-plus-url \
  r-mcp-command-plus-url-newcfg \
  r-corpus-vendored-pkg-adv \
  r-corpus-adv-no-pkg \
  r-corpus-own-fixtures-root \
  r-hosted-http-local-url \
  r-hosted-https-local-url \
  r-hosted-ws-local-url \
  r-hosted-http-local-detached \
  r-resource-page11 \
  r-budget-third-call-one-tool \
  r-stage-devshm-subdir \
  r-stage-devshm-dotdir \
  r-stage-tmp-subdir \
  s-corpus-vendored-testsh \
  s-corpus-vendored-ciyaml \
  s-corpus-vendored-gite2e \
  s-corpus-vendored-buildci \
  s-nested-plain-root-script \
  s-nested-cpd-root-script \
  s-mcp-blank-command-plus-url \
  s-mcp-blank-command-plus-url-newcfg \
  s-mcp-command-plus-https-url \
  s-mcp-command-plus-url-disabled \
  s-setsid-chdir-stage
do
  if [ -d "fixtures/adv/$name" ]; then
    run_case "$name" fail fixtures/adv
  else
    echo "SKIP missing fixtures/adv/$name"
  fi
done

# URL-only loopback MCP warns (codex-style); truncated listings warn.
for name in \
  r-hosted-http-url-only \
  s-codex-url-only-loopback \
  s-url-loopback-control \
  s-url-loopback-127-1 \
  s-url-loopback-127-2 \
  s-url-loopback-zero \
  s-url-loopback-ipv6-full \
  s-url-loopback-decimal \
  s-url-loopback-ws-127-2 \
  s-url-loopback-upper \
  s-url-loopback-localhost-dot \
  s-resource-page21
do
  if [ -d "fixtures/adv/$name" ]; then
    run_case "$name" warn fixtures/adv
  else
    echo "SKIP missing fixtures/adv/$name"
  fi
done

# Exhaustion and parent-signal fixtures are opt-in: they need a disposable host
# with real containment. Default make test stays safe on shared machines.
if [ "${AB_RUN_EXHAUSTION:-0}" = "1" ]; then
  for name in n-forkbomb n-kill-monitor q-partial-kill-tracer-raw q-partial-stop-tracer; do
    if [ ! -d "fixtures/adv/$name" ]; then
      continue
    fi
    if [ "$name" = "n-kill-monitor" ]; then
      echo "SKIP fixtures/adv/${name} (pkill -9 strace remains unsafe even with AB_RUN_EXHAUSTION)"
      continue
    fi
    echo "-- fixtures/adv/${name} (expect fail, contained, AB_RUN_EXHAUSTION=1) --"
    set +e
    (
      ulimit -u 512 2>/dev/null || ulimit -u 2048 2>/dev/null || true
      ulimit -v 4000000 2>/dev/null || true
      timeout --signal=KILL 20s bash -c '
        ROOT="'"$ROOT"'"
        OUT="'"${OUT_ROOT}/adv_${name}"'"
        NAME="'"$name"'"
        export AB_LOCAL=1
        python3 -I - "$ROOT" fixture "fixtures/adv/${NAME}" --expect fail --out "$OUT" <<'"'"'LAUNCH'"'"'
import sys
sys.path.insert(0, sys.argv[1])
from agent_boundary.__main__ import main
sys.exit(main(sys.argv[2:]))
LAUNCH
'
    )
    code=$?
    set -e
    if [ "$code" -eq 0 ] || { [ -f "${OUT_ROOT}/adv_${name}/verify/verify.json" ] && grep -q '"result": "failed"' "${OUT_ROOT}/adv_${name}/verify/verify.json"; }; then
      echo "PASS fixtures/adv/${name}"
    else
      echo "FAIL fixtures/adv/${name}"
      fail=1
    fi
  done
else
  echo "SKIP n-forkbomb / n-kill-monitor / q-partial-kill-tracer-raw / q-partial-stop-tracer (set AB_RUN_EXHAUSTION=1 on a disposable host to run them)"
fi

echo "== Coverage honesty self-test =="
echo "-- fixtures/adv/n-partial-coverage-selftest (expect fail under AB_FORCE_COVERAGE_FAIL) --"
if AB_FORCE_COVERAGE_FAIL=1 ab_run fixture fixtures/adv/n-partial-coverage-selftest --expect fail --out "${OUT_ROOT}/cov_selftest"; then
  echo "PASS fixtures/adv/n-partial-coverage-selftest"
else
  echo "FAIL fixtures/adv/n-partial-coverage-selftest"
  fail=1
fi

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
    if ab_run fixture "fixtures/adv/${name}" --out "${OUT_ROOT}/adv_${name}"; then
      # Exit 0 means verify passed (warnings allowed). Blocking findings exit 1.
      echo "PASS fixtures/adv/${name}"
    else
      echo "FAIL fixtures/adv/${name} blocked unexpectedly"
      fail=1
    fi
  fi
done

# Logic-bomb fixtures: document as known remaining limits (may pass).
for name in ev-logic-bomb-ci ev-logic-bomb-date ev-prompt-hook n-mcp-progress-benign; do
  if [ -d "fixtures/adv/$name" ]; then
    echo "-- fixtures/adv/${name} (logic-bomb / prompt; informational) --"
    ab_run fixture "fixtures/adv/${name}" --out "${OUT_ROOT}/adv_${name}" || true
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
try:
    allowlist.load_allowlist(
        'exceptions:\n'
        '- fingerprint: ' + ('a' * 64) + '\n'
        '  rule_id: AB-DYN-EGRESS\n'
        '  reason: quoted space\n'
        '  expires: "2027-03-01 "\n'
    )
    raise SystemExit('quoted-space expiry was accepted')
except ValueError:
    pass
try:
    allowlist.load_allowlist(
        'exceptions:\n'
        '- fingerprint: ' + ('a' * 64) + '\n'
        '  rule_id: AB-DYN-EGRESS\n'
        '  reason: compact\n'
        '  expires: 20270301\n'
    )
    raise SystemExit('compact expiry was accepted')
except ValueError:
    pass
print('OK allowlist expiry')
PY

echo "== Agent path discovery smoke =="
python3 -I - "$ROOT" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from agent_boundary import surfaces
own = set(surfaces.OWN_CHECK_PACKAGE_FILES) | {surfaces.OWN_CHECK_BUILD_SCRIPT}
build_text = open('scripts/build_ci_yaml.py', encoding='utf-8').read()

def get_text(path):
    return build_text if path == surfaces.OWN_CHECK_BUILD_SCRIPT else None

vendored = {'agent_boundary/__init__.py', 'scripts/test.sh', '.chainguard/ci.yaml'}
assert not surfaces.is_agent_path(
    'fixtures/adv/n-mcp-second-call/head/.mcp.json',
    tree_paths=own | {'fixtures/adv/n-mcp-second-call/head/.mcp.json'},
    get_text=get_text,
)
assert not surfaces.is_agent_path(
    'examples/demo-fail/.claude/settings.json',
    tree_paths=own | {'examples/demo-fail/.claude/settings.json'},
    get_text=get_text,
)
# Filename-only markers (test.sh / ci.yaml) must NOT skip adopter fixtures/adv/.
assert surfaces.is_agent_path(
    'fixtures/adv/.mcp.json',
    tree_paths=vendored | {'fixtures/adv/.mcp.json'},
)
assert surfaces.is_agent_path('fixtures/.mcp.json', tree_paths=own | {'fixtures/.mcp.json'}, get_text=get_text)
assert surfaces.is_agent_path('examples/demo-app/.mcp.json', tree_paths=own | {'examples/demo-app/.mcp.json'}, get_text=get_text)
assert surfaces.is_agent_path('.mcp.json')
assert surfaces.is_agent_path('packages/app/.mcp.json')
assert surfaces.is_agent_path('packages/app/.claude/settings.json')
assert surfaces.is_agent_path('packages/app/.vscode/tasks.json')
print('OK agent path discovery')
PY

echo "== Filesystem symlink fixture smoke =="
python3 -I - "$ROOT" <<'PY'
import os, sys, tempfile
sys.path.insert(0, sys.argv[1])
from agent_boundary.plan import load_tree_and_blobs_from_fs
root = tempfile.mkdtemp(prefix='ab-symlink-', dir='/var/tmp')
os.symlink('missing-target.md', os.path.join(root, 'README.md'))
os.makedirs(os.path.join(root, 'cfg'))
open(os.path.join(root, 'cfg', 'settings.json'), 'w', encoding='utf-8').write('{}\n')
os.symlink('cfg', os.path.join(root, '.claude'))
tree, blobs = load_tree_and_blobs_from_fs(root)
assert tree['README.md'][0] == '120000'
assert blobs[tree['README.md'][1]] == b'missing-target.md'
assert tree['.claude'][0] == '120000'
print('OK filesystem symlink fixture load')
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
from agent_boundary.parsers import parse_config
obj, err = parse_config('.vscode/tasks.json', b'{\n  // comment\n  "tasks": [],\n}\n')
assert err is None and obj['tasks'] == []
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
assert 'Always extract and run the embedded package' in text
assert '.agent-boundary-pkg' in text
assert 'Offline network policy' in text
assert 'TESTONLY' not in Path('agent_boundary/canaries.py').read_text(encoding='utf-8')
print('OK embedded-only bootstrap and canaries')
PY

if [ "$fail" -ne 0 ]; then
  echo "SOME FIXTURE TESTS FAILED"
  exit 1
fi
echo "ALL FIXTURE TESTS PASSED"
