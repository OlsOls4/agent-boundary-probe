#!/usr/bin/env bash
# Offline reuse scan against public repositories with agent-config history.
# Clones are local only; nothing is pushed. Requires network for git clone.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_ROOT="${AB_OUT_ROOT:-/var/tmp/agent-boundary-out/public-scan}"
mkdir -p "$OUT_ROOT"
RESULTS="$OUT_ROOT/results.md"
: > "$RESULTS"
echo "# Public repository scan" >> "$RESULTS"
echo >> "$RESULTS"
echo "| Repo | Scenario | Result |" >> "$RESULTS"
echo "|---|---|---|" >> "$RESULTS"

ab_run() {
  python3 -I - "$ROOT" "$@" <<'LAUNCH'
import sys
sys.path.insert(0, sys.argv[1])
from agent_boundary.__main__ import main
sys.exit(main(sys.argv[2:]))
LAUNCH
}

scan_pair() {
  local name="$1"
  local base_ref="$2"
  local head_ref="$3"
  local repo_dir="$4"
  local label="$5"
  local work="$OUT_ROOT/${name}_${label}"
  rm -rf "$work"
  mkdir -p "$work/base" "$work/head"
  git -C "$repo_dir" archive "$base_ref" | tar -x -C "$work/base"
  git -C "$repo_dir" archive "$head_ref" | tar -x -C "$work/head"
  set +e
  AB_LOCAL=1 ab_run fixture "$work" --out "$work/.run" >"$work/run.log" 2>&1
  local code=$?
  set -e
  local verdict="pass"
  if [ "$code" -ne 0 ]; then
    verdict="fail"
  fi
  echo "| ${name} | ${label} | ${verdict} |" >> "$RESULTS"
  echo "${name} ${label}: ${verdict} (exit ${code})"
}

REPOS_FILE="${1:-}"
if [ -z "$REPOS_FILE" ]; then
  cat >> "$RESULTS" <<'EOF'
| (no repos file) | skipped | provide a TSV of name url base head label |
EOF
  echo "Wrote skeleton results to $RESULTS"
  echo "Usage: $0 repos.tsv   # columns: name url base_sha head_sha label"
  exit 0
fi

while IFS=$'\t' read -r name url base head label; do
  [ -z "${name:-}" ] && continue
  [[ "$name" =~ ^# ]] && continue
  dest="$OUT_ROOT/clones/$name"
  if [ ! -d "$dest/.git" ]; then
    git clone --quiet "$url" "$dest"
  fi
  scan_pair "$name" "$base" "$head" "$dest" "$label"
done < "$REPOS_FILE"

echo "Results: $RESULTS"
