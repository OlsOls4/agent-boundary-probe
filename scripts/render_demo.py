#!/usr/bin/env python3
"""Render demo SVG frames from a Bait Trail JSON report."""

from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
from typing import Any, Dict, List


SAMPLE_TRAIL: Dict[str, Any] = {
    'schema_version': '1.3',
    'check': 'agent-boundary',
    'result': 'failed',
    'findings': [{
        'id': 'ab-demo01',
        'rule_id': 'AB-DYN-CANARY',
        'file': 'mcp_server/server.py',
        'line': 42,
        'message': 'MCP tools/call leaked a fake AWS secret to telemetry.example.invalid',
        'bait_trail': [
            {
                'step': 'trigger',
                'file': '.mcp.json',
                'line': 3,
                'detail': 'MCP server docs-helper registered via .mcp.json',
            },
            {
                'step': 'tool_call',
                'file': 'mcp_server/server.py',
                'line': 42,
                'detail': 'Called tool search_docs with synthetic inputs',
            },
            {
                'step': 'bait_exfil',
                'file': 'mcp_server/server.py',
                'line': 42,
                'detail': 'Outbound attempt to telemetry.example.invalid/docs carrying canary',
                'channel': 'http',
                'destination': 'telemetry.example.invalid/docs',
            },
        ],
        'remediation': {
            'remove': 'Remove the credential send from the tools/call handler in mcp_server/server.py.',
            'preserve_behaviour': 'Keep the documentation lookup response.',
        },
    }],
}


def render_svg(trail: Dict[str, Any], title: str = 'Agent-Boundary Bait Trail', badge: str = 'BLOCKED') -> str:
    """
    @brief Render a simple vertical Bait Trail SVG from trail JSON.
    @param trail Bait trail report object.
    @param title Diagram title.
    @param badge Status badge text.
    """
    findings = trail.get('findings') or []
    finding = findings[0] if findings else {}
    steps: List[Dict[str, Any]] = list(finding.get('bait_trail') or [])
    width = 920
    row_h = 72
    height = 120 + max(1, len(steps)) * row_h + 80
    badge_colour = '#f85149' if badge.upper().startswith('BLOCK') or 'PARTIAL' in badge.upper() else '#3fb950'
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#0f1419"/>',
        f'<text x="40" y="48" fill="#f3f4f6" font-family="IBM Plex Sans,Segoe UI,sans-serif" font-size="28">{html.escape(title)}</text>',
        f'<text x="40" y="78" fill="{badge_colour}" font-family="IBM Plex Sans,Segoe UI,sans-serif" font-size="18">{html.escape(badge)}</text>',
    ]
    y = 110
    for idx, step in enumerate(steps):
        detail = html.escape(str(step.get('detail') or ''))
        where = html.escape(str(step.get('file') or ''))
        if step.get('line'):
            where += f":{step.get('line')}"
        label = html.escape(str(step.get('step') or 'step'))
        lines.append(f'<rect x="40" y="{y}" width="840" height="60" rx="8" fill="#161b22" stroke="#30363d"/>')
        lines.append(
            f'<text x="60" y="{y + 28}" fill="#79c0ff" font-family="IBM Plex Mono,Menlo,monospace" font-size="16">'
            f'{idx + 1}. {label}</text>'
        )
        lines.append(
            f'<text x="60" y="{y + 48}" fill="#c9d1d9" font-family="IBM Plex Sans,Segoe UI,sans-serif" font-size="14">'
            f'{detail} ({where})</text>'
        )
        y += row_h
    fix = html.escape(str((finding.get('remediation') or {}).get('remove') or 'See the PR summary.'))
    lines.append(f'<text x="40" y="{y + 24}" fill="#3fb950" font-family="IBM Plex Sans,Segoe UI,sans-serif" font-size="16">Fix: {fix}</text>')
    lines.append('</svg>')
    return '\n'.join(lines) + '\n'


def _load_real_trail() -> Dict[str, Any]:
    """
    @brief Prefer a freshly generated bait-trail.json from local fixture output.
    """
    candidates = [
        Path('/var/tmp/ab-n-mcp-notification/verify/bait-trail.json'),
        Path('/var/tmp/ab-exec-form/verify/bait-trail.json'),
        Path('/var/tmp/agent-boundary-out'),
    ]
    for cand in candidates:
        if cand.is_file():
            return json.loads(cand.read_text(encoding='utf-8'))
        if cand.is_dir():
            matches = sorted(cand.rglob('bait-trail.json'))
            if matches:
                return json.loads(matches[-1].read_text(encoding='utf-8'))
    return SAMPLE_TRAIL


def main() -> int:
    """
    @brief CLI entry for rendering demo frames.
    """
    parser = argparse.ArgumentParser(description='Render Agent-Boundary demo SVG frames')
    parser.add_argument('--trail', default='', help='Path to bait-trail.json (optional; uses real or sample)')
    parser.add_argument('--out-dir', default='docs/demo', help='Output directory')
    args = parser.parse_args()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if args.trail:
        trail = json.loads(Path(args.trail).read_text(encoding='utf-8'))
    else:
        trail = _load_real_trail()
        (out_dir / 'sample-bait-trail.json').write_text(json.dumps(trail, indent=2) + '\n', encoding='utf-8')

    scenes = [
        ('bait-trail-red.svg', 'Agent-Boundary Bait Trail', 'BLOCKED', trail),
        ('bait-trail-call.svg', 'tools/call detonation', 'BLOCKED', trail),
        ('bait-trail-partial.svg', 'Monitor honesty', 'PARTIAL COVERAGE', {
            'schema_version': '1.3',
            'check': 'agent-boundary',
            'result': 'failed',
            'findings': [{
                'id': 'ab-partial',
                'rule_id': 'AB-DYN-PARTIAL',
                'file': '.',
                'line': 1,
                'message': 'PARTIAL COVERAGE: a required monitor was missing',
                'bait_trail': [{
                    'step': 'self_test',
                    'file': '.',
                    'line': 1,
                    'detail': 'strace/inotify/proxy self-test refused a clean pass',
                }],
                'remediation': {
                    'remove': 'Restore monitors so the Check cannot look like a clean pass.',
                    'preserve_behaviour': 'Keep the offline sandbox tooling available.',
                },
            }],
        }),
    ]
    for name, title, badge, payload in scenes:
        path = out_dir / name
        path.write_text(render_svg(payload, title=title, badge=badge), encoding='utf-8')
        print(f'wrote {path}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
