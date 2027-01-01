.PHONY: test ci-yaml validate

test:
	bash scripts/test.sh

ci-yaml:
	python3 -I scripts/build_ci_yaml.py

validate: ci-yaml
	python3 -I - <<'PY'
import ast, pathlib, sys, yaml
text = pathlib.Path('.chainguard/ci.yaml').read_text(encoding='utf-8')
yaml.safe_load(text)
print('OK yaml parse')
# Extract python heredocs roughly and ast-parse them.
import re
for match in re.finditer(r"python3 -I -[^\n]* <<'([A-Z0-9_]+)'\n(.*?)^\s+\1", text, re.M | re.S):
    label, body = match.group(1), match.group(2)
    # Dedent common leading spaces from YAML.
    lines = body.splitlines()
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines:
        continue
    # Keep as-is; bash heredoc body includes YAML indentation spaces which would break Python.
    # Strip the shared leading indent (6 spaces typical).
    stripped = '\n'.join(line[6:] if line.startswith('      ') else line for line in lines)
    try:
        ast.parse(stripped)
        print('OK ast', label)
    except SyntaxError as exc:
        print('FAIL ast', label, exc)
        sys.exit(1)
print('OK validate core')
PY
	@if command -v node >/dev/null 2>&1; then \
	  find agent_boundary fixtures examples -name '*.js' -print0 2>/dev/null | xargs -0 -r -n1 node --check; \
	  echo OK node --check; \
	fi
	@if [ -x /tmp/chainctl ] || command -v chainctl >/dev/null 2>&1; then \
	  CH=$$(command -v chainctl || echo /tmp/chainctl); \
	  $$CH checks validate . ; \
	else \
	  echo 'chainctl not installed yet'; \
	fi
