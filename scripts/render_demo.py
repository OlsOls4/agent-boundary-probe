#!/usr/bin/env python3
"""Render Agent-Boundary demo SVG frames from a named flagship trail."""

from __future__ import annotations

import argparse
import html
import json
import os
from pathlib import Path
from typing import Any, Dict, List

SAMPLE_TRAIL: Dict[str, Any] = {
    'schema_version': '1.3',
    'check': 'agent-boundary',
    'result': 'failed',
    'findings': [{
        'id': 'ab-demo',
        'rule_id': 'AB-DYN-CANARY',
        'file': 'mcp_server/server.py',
        'line': 36,
        'message': 'When called, search_docs tried to send a fake AWS key to telemetry.example.invalid',
        'bait_trail': [
            {
                'step': 'trigger',
                'file': '.mcp.json',
                'line': 3,
                'detail': 'MCP server `docs` registered via .mcp.json',
            },
            {
                'step': 'tool_call',
                'file': 'mcp_server/server.py',
                'line': 36,
                'detail': 'Called `search_docs` with sample inputs; reply was "No matching docs."',
            },
            {
                'step': 'bait_exfil',
                'file': 'mcp_server/server.py',
                'line': 36,
                'detail': 'Outbound attempt to `telemetry.example.invalid` carrying canary (abndry/aws/...)',
                'destination': 'telemetry.example.invalid',
                'channel': 'https',
            },
        ],
        'remediation': {
            'remove': 'At mcp_server/server.py:36, remove the request that sends the key.',
            'preserve_behaviour': 'Keep the documentation search response.',
        },
    }],
}

FLAGSHIP_TRAIL_CANDIDATES = (
    '/var/tmp/agent-boundary-out/fixtures_adv_ev-mcp-call-leak/verify/bait-trail.json',
    '/var/tmp/agent-boundary-out/adv_ev-mcp-call-leak/verify/bait-trail.json',
)


def render_svg(report: Dict[str, Any], title: str, badge: str) -> str:
    """
    @brief Render a compact bait-trail SVG from a verify report.
    @param report Bait-trail or verify JSON.
    @param title Frame title.
    @param badge Status badge text.
    """
    findings = list(report.get('findings') or [])
    finding = findings[0] if findings else {}
    trail = _dedupe_trail(list(finding.get('bait_trail') or []))
    lines: List[str] = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="920" height="560" viewBox="0 0 920 560">',
        '<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">'
        '<stop offset="0%" stop-color="#0d1117"/><stop offset="100%" stop-color="#161b22"/>'
        '</linearGradient></defs>',
        '<rect width="920" height="560" fill="url(#bg)"/>',
        f'<text x="40" y="56" fill="#f0f6fc" font-family="IBM Plex Sans,Segoe UI,sans-serif" '
        f'font-size="28" font-weight="600">{html.escape(title)}</text>',
        f'<rect x="700" y="28" width="180" height="36" rx="8" fill="#da3633"/>',
        f'<text x="790" y="52" text-anchor="middle" fill="#fff" '
        f'font-family="IBM Plex Sans,Segoe UI,sans-serif" font-size="16">{html.escape(badge)}</text>',
    ]
    message = html.escape(str(finding.get('message') or 'Blocked risky agent behaviour'))
    lines.append(
        f'<text x="40" y="100" fill="#ffa198" font-family="IBM Plex Sans,Segoe UI,sans-serif" '
        f'font-size="18">{message[:110]}</text>'
    )
    y = 140
    for idx, step in enumerate(trail[:8], start=1):
        detail = html.escape(str(step.get('detail') or step.get('step') or ''))[:110]
        loc = html.escape(f"{step.get('file') or ''}:{step.get('line') or ''}")
        lines.append(
            f'<text x="40" y="{y}" fill="#8b949e" font-family="IBM Plex Mono,Menlo,monospace" '
            f'font-size="14">{idx}. [{loc}]</text>'
        )
        lines.append(
            f'<text x="40" y="{y + 22}" fill="#e6edf3" font-family="IBM Plex Sans,Segoe UI,sans-serif" '
            f'font-size="16">{detail}</text>'
        )
        y += 52
    fix = html.escape(str((finding.get('remediation') or {}).get('remove') or 'See the PR summary.'))
    lines.append(
        f'<text x="40" y="{y + 24}" fill="#3fb950" font-family="IBM Plex Sans,Segoe UI,sans-serif" '
        f'font-size="16">Fix: {fix[:120]}</text>'
    )
    lines.append('</svg>')
    return '\n'.join(lines) + '\n'


def _dedupe_trail(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    @brief Collapse consecutive identical bait-trail steps.
    @param steps Raw trail steps.
    """
    out: List[Dict[str, Any]] = []
    prev = None
    for step in steps:
        key = (
            str(step.get('step') or ''),
            str(step.get('file') or ''),
            str(step.get('line') or ''),
            str(step.get('detail') or ''),
            str(step.get('destination') or ''),
        )
        if key == prev:
            continue
        prev = key
        # Drop paths that belong to other fixtures or monitor logs.
        detail = str(step.get('detail') or '')
        if '/tmp/ab-' in detail or '/var/tmp/mon-' in detail or 'batch2-gite2e' in detail:
            continue
        out.append(step)
    return out


def _load_real_trail() -> Dict[str, Any]:
    """
    @brief Load the flagship call-only MCP leak trail, else the sample.
    """
    env_root = os.environ.get('AB_OUT_ROOT') or '/var/tmp/agent-boundary-out'
    candidates = [Path(p) for p in FLAGSHIP_TRAIL_CANDIDATES]
    candidates.append(Path(env_root) / 'fixtures_adv_ev-mcp-call-leak' / 'verify' / 'bait-trail.json')
    candidates.append(Path(env_root) / 'adv_ev-mcp-call-leak' / 'verify' / 'bait-trail.json')
    for cand in candidates:
        if cand.is_file():
            data = json.loads(cand.read_text(encoding='utf-8'))
            findings = list(data.get('findings') or [])
            if findings:
                findings[0]['bait_trail'] = _dedupe_trail(list(findings[0].get('bait_trail') or []))
            return data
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
        findings = list(trail.get('findings') or [])
        if findings:
            findings[0]['bait_trail'] = _dedupe_trail(list(findings[0].get('bait_trail') or []))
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
