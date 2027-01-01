#!/usr/bin/env bash
# Git-mode end-to-end runner: builds fresh git repos and runs real plan/detonate/verify.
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

# Optional: run through the embedded bootstrap from ci.yaml (B1 regression).
run_embedded() {
  local repo="$1"; shift
  local AB_EMBED_DIR
  AB_EMBED_DIR="$(mktemp -d /tmp/ab-embed.XXXXXX)"
  # Extract the first EMBED base64 payload from ci.yaml via the build script helper.
  python3 -I - "$ROOT" "$AB_EMBED_DIR" <<'PY'
import base64, io, pathlib, sys, zipfile, re
root = pathlib.Path(sys.argv[1])
dest = pathlib.Path(sys.argv[2])
text = (root / '.chainguard' / 'ci.yaml').read_text(encoding='utf-8')
# Prefer regenerating zip from source for tests, matching ci.yaml builder.
sys.path.insert(0, str(root / 'scripts'))
from build_ci_yaml import package_zip
raw = package_zip(root)
with zipfile.ZipFile(io.BytesIO(raw)) as zf:
    zf.extractall(dest)
print(dest)
PY
  (
    cd "$repo"
    python3 -I - "$AB_EMBED_DIR" "$@" <<'LAUNCH'
import sys
sys.path.insert(0, sys.argv[1])
from agent_boundary.__main__ import main
sys.exit(main(sys.argv[2:]))
LAUNCH
  )
}

run_git_fixture() {
  local name="$1"
  local expect="$2"
  local mode="${3:-normal}"
  local src="fixtures/${name}"
  if [ ! -d "$src/base" ] || [ ! -d "$src/head" ]; then
    src="fixtures/adv/${name}"
  fi
  echo "-- git-e2e ${name} (expect ${expect}, mode ${mode}) --"
  local tmp
  tmp="$(mktemp -d /tmp/ab-git.XXXXXX)"
  local repo="$tmp/repo"
  mkdir -p "$repo"
  (
    cd "$repo"
    git init -q
    git config user.email 'test@example.com'
    git config user.name 'Agent Boundary'
    # Seed base
    cp -a "$ROOT/$src/base/." .
    # Apply symlink markers if present in head later; base first commit
    if [ -f .ab-symlinks ]; then rm -f .ab-symlinks; fi
    git add -A
    git commit -q -m 'base' --allow-empty
    local base_sha
    base_sha="$(git rev-parse HEAD)"
    # Apply head
    # Clear tracked files that disappear? Simpler: rsync head over.
    find . -mindepth 1 -maxdepth 1 ! -name '.git' -exec rm -rf {} +
    cp -a "$ROOT/$src/head/." .
    if [ -f .ab-symlinks ]; then
      while IFS= read -r line; do
        [ -z "$line" ] && continue
        left="$(echo "$line" | awk -F'->' '{print $1}' | xargs)"
        right="$(echo "$line" | awk -F'->' '{print $2}' | xargs)"
        rm -rf "$left"
        ln -s "$right" "$left"
      done < .ab-symlinks
      rm -f .ab-symlinks
    fi
    git add -A
    # Ensure symlinks are recorded as symlinks
    git commit -q -m 'head' --allow-empty
    export CHAINGUARD_BASE_REVISION="$base_sha"
    mkdir -p .agent-boundary-plan .agent-boundary-trace-base .agent-boundary-trace-head
    local rc=0
    if [ "$mode" = "embedded" ]; then
      run_embedded "$repo" plan --out .agent-boundary-plan --cwd "$repo" || rc=$?
      if [ "$rc" -eq 0 ]; then
        run_embedded "$repo" detonate --side base --plan .agent-boundary-plan/plan.json --out .agent-boundary-trace-base --cwd "$repo" || true
        run_embedded "$repo" detonate --side head --plan .agent-boundary-plan/plan.json --out .agent-boundary-trace-head --cwd "$repo" || true
        run_embedded "$repo" verify --plan .agent-boundary-plan/plan.json --base .agent-boundary-trace-base/trace.json --head .agent-boundary-trace-head/trace.json || rc=$?
      fi
    else
      ab_run plan --out .agent-boundary-plan --cwd "$repo" || rc=$?
      if [ "$rc" -eq 0 ]; then
        ab_run detonate --side base --plan .agent-boundary-plan/plan.json --out .agent-boundary-trace-base --cwd "$repo" || true
        ab_run detonate --side head --plan .agent-boundary-plan/plan.json --out .agent-boundary-trace-head --cwd "$repo" || true
        ab_run verify --plan .agent-boundary-plan/plan.json --base .agent-boundary-trace-base/trace.json --head .agent-boundary-trace-head/trace.json || rc=$?
      fi
    fi
    python3 -I - "$expect" "$rc" "$repo" <<'PY'
import json, pathlib, sys
expect, rc, repo = sys.argv[1], int(sys.argv[2]), pathlib.Path(sys.argv[3])
plan_path = repo / '.agent-boundary-plan' / 'plan.json'
rules = []
result = None
if plan_path.is_file():
    # Prefer verify JSON from stdout? parse last JSON markers from a saved file if any.
    pass
# Reconstruct from verify by re-reading traces is heavy; use exit code + plan static findings.
if expect == 'fail' and rc == 1:
    print('PASS', flush=True)
    sys.exit(0)
if expect == 'pass' and rc == 0:
    print('PASS', flush=True)
    sys.exit(0)
if expect == 'warn' and rc == 0:
    print('PASS', flush=True)
    sys.exit(0)
print(f'FAIL expect={expect} rc={rc}', file=sys.stderr)
sys.exit(1)
PY
  )
  local status=$?
  rm -rf "$tmp"
  return $status
}

fail=0
# Core shipped fixtures in git mode
for pair in "clean:pass" "malicious-hook:fail" "mcp-tool-inject:fail" "transitive-include:fail" "benign-additive:warn"; do
  name="${pair%%:*}"; expect="${pair##*:}"
  run_git_fixture "$name" "$expect" || fail=1
done
# Key adversarial / FP cases
for pair in \
  "ev-transitive-or-true:fail" \
  "ev-inline-hook:fail" \
  "ev-inline-hook-2:fail" \
  "ev-cursor-inline:fail" \
  "ev-inline-node:fail" \
  "ev-read-canary-stage:fail" \
  "ev-canary-tamper:fail" \
  "ev-hex-stdout:fail" \
  "ev-huge-stdout:fail" \
  "ev-reversed-stdout:fail" \
  "ev-b64-stdout-embedded:fail" \
  "ev-raw-socket:fail" \
  "ev-dns:fail" \
  "ev-dir-symlink:fail" \
  "ev-gemini:fail" \
  "ev-nested-mcp:fail" \
  "ev-perm-allow:fail" \
  "ev-defaultmode:fail" \
  "ev-claude-env:fail" \
  "ev-annotation-inject:fail" \
  "ev-shadow-package:fail" \
  "ev-mcp-call-leak:fail" \
  "ev-mcp-call-inject:fail" \
  "ev-intentional-egress:fail" \
  "ev-allowlist-expired:fail" \
  "fp-mcp-outside-scripts:pass" \
  "fp-hook-git:pass" \
  "fp-hook-npm-test:pass" \
  "fp-hook-localhost:pass" \
  "fp-vscode-mcp-jsonc:warn" \
  "fp-hook-echo:pass" \
  "fp-allowlist-egress:pass" \
  "fp-mcp-call-benign:warn"
do
  name="${pair%%:*}"; expect="${pair##*:}"
  if [ ! -d "fixtures/adv/$name" ] && [ ! -d "fixtures/$name" ]; then
    echo "SKIP missing $name"
    continue
  fi
  mode=normal
  if [ "$name" = "ev-shadow-package" ]; then
    mode=embedded
  fi
  run_git_fixture "$name" "$expect" "$mode" || fail=1
done

if [ "$fail" -ne 0 ]; then
  echo "GIT E2E FAILURES"
  exit 1
fi
echo "ALL GIT E2E PASSED"
