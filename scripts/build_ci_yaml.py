#!/usr/bin/env python3
"""Generate a single-file .chainguard/ci.yaml with an embedded Agent-Boundary package."""

from __future__ import annotations

import base64
import io
import pathlib
import zipfile


def package_zip(root: pathlib.Path) -> bytes:
    """
    @brief Zip the agent_boundary package with deterministic timestamps.
    @param root Repository root.
    """
    buf = io.BytesIO()
    pkg = root / 'agent_boundary'
    # Fixed timestamp for reproducible embeds (2026-12-28 Probe v2 era).
    fixed = (2026, 12, 28, 0, 0, 0)
    with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(pkg.rglob('*.py')):
            data = path.read_bytes()
            info = zipfile.ZipInfo(path.relative_to(root).as_posix())
            info.date_time = fixed
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, data)
    return buf.getvalue()


def indent_block(text: str, spaces: int = 6) -> str:
    """
    @brief Indent every line of a block for YAML literal scripts.
    @param text Source text.
    @param spaces Leading spaces to apply.
    """
    prefix = ' ' * spaces
    return '\n'.join(prefix + line if line else prefix.rstrip() for line in text.splitlines())


def main() -> None:
    """
    @brief Write .chainguard/ci.yaml that ALWAYS runs the embedded package.
    """
    root = pathlib.Path(__file__).resolve().parents[1]
    b64 = base64.b64encode(package_zip(root)).decode('ascii')

    bootstrap = f'''AB_EMBED_DIR="$(mktemp -d /var/tmp/ab-embed.XXXXXX)"
# Always extract and run the embedded package. Never prefer a checked-out
# agent_boundary/ tree from the PR under test (harness-tampering defence).
python3 -I - "$AB_EMBED_DIR" <<'EMBED'
import base64, io, pathlib, sys, zipfile
dest = pathlib.Path(sys.argv[1])
b64 = {b64!r}
raw = base64.b64decode(b64)
with zipfile.ZipFile(io.BytesIO(raw)) as zf:
    zf.extractall(dest)
EMBED
AB_PY_ROOT="$AB_EMBED_DIR"
export AB_PY_ROOT
ab_run() {{
  python3 -I - "$AB_PY_ROOT" "$@" <<'LAUNCH'
import sys
sys.path.insert(0, sys.argv[1])
from agent_boundary.__main__ import main
sys.exit(main(sys.argv[2:]))
LAUNCH
}}'''
    boot = indent_block(bootstrap, 6)

    def check_script(body: str) -> str:
        body = body.replace('python3 -I -m agent_boundary ', 'ab_run ')
        return indent_block('set -euo pipefail\nexport TMPDIR=/var/tmp\n', 6) + '\n' + boot + '\n' + indent_block(body, 6)

    yaml_text = f'''version: 1

environment:
  packages:
    - bash
    - coreutils
    - git
    - python-3.13
    - py3.13-pyyaml
    - nodejs-22
    - openssl
    - strace

checks:
  agent-boundary-plan:
    description: "Layer 1: Base vs HEAD transitive agent capability graph and detonation plan"
    policy: blocking
    shell: bash
    timeout: 3m
    outputs:
      plan:
        path: .agent-boundary-plan
    script: |
{check_script('mkdir -p .agent-boundary-plan\npython3 -I -m agent_boundary plan --out .agent-boundary-plan')}

  agent-boundary-detonate-base:
    description: "Layer 2 (Base): Offline non-root canary-box detonation of Base hooks and local MCP servers"
    policy: blocking
    needs: [agent-boundary-plan]
    inputs:
      - path: .agent-boundary-in-plan
        from: {{ check: agent-boundary-plan, output: plan }}
    outputs:
      trace:
        path: .agent-boundary-trace-base
    shell: bash
    timeout: 3m
    script: |
{check_script('''mkdir -p .agent-boundary-trace-base
python3 -I -m agent_boundary detonate --side base --plan .agent-boundary-in-plan/plan.json --out .agent-boundary-trace-base''')}

  agent-boundary-detonate-head:
    description: "Layer 2 (HEAD): Offline non-root canary-box detonation of PR hooks and local MCP servers"
    policy: blocking
    needs: [agent-boundary-plan]
    inputs:
      - path: .agent-boundary-in-plan
        from: {{ check: agent-boundary-plan, output: plan }}
    outputs:
      trace:
        path: .agent-boundary-trace-head
    shell: bash
    timeout: 3m
    script: |
{check_script('''mkdir -p .agent-boundary-trace-head
python3 -I -m agent_boundary detonate --side head --plan .agent-boundary-in-plan/plan.json --out .agent-boundary-trace-head''')}

  agent-boundary-verify:
    description: "Diffs Base vs HEAD graphs and runtime traces; emits Bait Trail Fix Card and MCP JSON v1.3"
    policy: blocking
    needs: [agent-boundary-plan, agent-boundary-detonate-base, agent-boundary-detonate-head]
    inputs:
      - path: .agent-boundary-in-plan
        from: {{ check: agent-boundary-plan, output: plan }}
      - path: .agent-boundary-in-base
        from: {{ check: agent-boundary-detonate-base, output: trace }}
      - path: .agent-boundary-in-head
        from: {{ check: agent-boundary-detonate-head, output: trace }}
    outputs:
      report:
        path: .agent-boundary-verify
    shell: bash
    timeout: 2m
    script: |
{check_script('''mkdir -p .agent-boundary-verify
python3 -I -m agent_boundary verify --plan .agent-boundary-in-plan/plan.json --base .agent-boundary-in-base/trace.json --head .agent-boundary-in-head/trace.json --out .agent-boundary-verify''')}
'''
    out = root / '.chainguard' / 'ci.yaml'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(yaml_text, encoding='utf-8')
    print(f'wrote {out} ({out.stat().st_size} bytes)')


if __name__ == '__main__':
    main()
