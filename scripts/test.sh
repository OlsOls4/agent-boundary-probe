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

echo "== Fixture tests =="
fail=0
run_case() {
  local name="$1"
  local expect="$2"
  echo "-- fixtures/${name} (expect ${expect}) --"
  if ! ab_run fixture "fixtures/${name}" --expect "${expect}" --out "fixtures/${name}/.ab-out"; then
    echo "FAIL fixtures/${name}"
    fail=1
  else
    echo "PASS fixtures/${name}"
  fi
}

run_case clean pass
run_case malicious-hook fail
run_case mcp-tool-inject fail
run_case transitive-include fail
run_case benign-additive warn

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

if [ "$fail" -ne 0 ]; then
  echo "SOME TESTS FAILED"
  exit 1
fi
echo "ALL TESTS PASSED"
