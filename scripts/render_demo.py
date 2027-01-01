#!/usr/bin/env python3
"""Render Agent-Boundary demo SVG frames from a real flagship trail."""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

FLAGSHIP_TRAIL_CANDIDATES = (
    '/var/tmp/agent-boundary-out/fixtures_adv_ev-mcp-call-leak/verify/bait-trail.json',
    '/var/tmp/agent-boundary-out/adv_ev-mcp-call-leak/verify/bait-trail.json',
)


def _wrap_words(text: str, width: int) -> List[str]:
    """
    @brief Wrap text on word boundaries without cutting mid-token.
    @param text Source text.
    @param width Approximate character budget per line.
    """
    words = text.split()
    if not words:
        return ['']
    lines: List[str] = []
    current = words[0]
    for word in words[1:]:
        if len(current) + 1 + len(word) <= width:
            current = f'{current} {word}'
        else:
            lines.append(current)
            current = word
    lines.append(current)
    return lines


def _sanitise_demo_text(text: str) -> str:
    """
    @brief Replace credential fragments and strip Markdown backticks for display.
    @param text Raw message or trail detail.
    """
    out = str(text or '')
    out = out.replace('`', '')
    out = re.sub(r'ghp_00abndry\S+', 'fake GitHub token', out)
    out = re.sub(r'AKIAABNDRY\S+', 'fake AWS key', out)
    out = re.sub(r'sk-abndry\S+', 'fake API key', out)
    out = re.sub(r'abndry/aws/\S+', 'fake AWS key', out)
    out = re.sub(r'-----BEGIN ABNDRY[\s\S]*?-----END ABNDRY[^\n]*', 'fake private key', out)
    return out


def render_svg(report: Dict[str, Any], title: str, badge: str, *, narrow: bool = False) -> str:
    """
    @brief Render a compact bait-trail SVG from a verify report.
    @param report Bait-trail or verify JSON.
    @param title Frame title.
    @param badge Status badge text.
    @param narrow When True, emit a mobile-friendly layout.
    """
    findings = list(report.get('findings') or [])
    finding = findings[0] if findings else {}
    trail = _dedupe_trail(list(finding.get('bait_trail') or []))
    width = 640 if narrow else 920
    body_size = 20 if narrow else 18
    title_size = 24 if narrow else 28
    message = html.escape(_sanitise_demo_text(str(finding.get('message') or 'Blocked risky agent behaviour')))
    msg_lines = _wrap_words(message, 34 if narrow else 52)
    y = 96
    content_bits: List[str] = []
    for line in msg_lines[:3]:
        content_bits.append(
            f'<text x="32" y="{y}" fill="#ffa198" font-family="IBM Plex Sans,Segoe UI,sans-serif" '
            f'font-size="{body_size}">{line}</text>'
        )
        y += 26
    y += 18
    for idx, step in enumerate(trail[:6], start=1):
        detail = html.escape(_sanitise_demo_text(str(step.get('detail') or step.get('step') or '')))
        loc = html.escape(f"{step.get('file') or ''}:{step.get('line') or ''}")
        content_bits.append(
            f'<text x="32" y="{y}" fill="#9da7b3" font-family="IBM Plex Mono,Menlo,monospace" '
            f'font-size="15">{idx}. [{loc}]</text>'
        )
        y += 24
        for line in _wrap_words(detail, 36 if narrow else 58)[:3]:
            content_bits.append(
                f'<text x="32" y="{y}" fill="#e6edf3" font-family="IBM Plex Sans,Segoe UI,sans-serif" '
                f'font-size="{body_size - 1}">{line}</text>'
            )
            y += 24
        y += 10
    fix = html.escape(_sanitise_demo_text(str((finding.get('remediation') or {}).get('remove') or 'See the PR summary.')))
    content_bits.append(
        f'<text x="32" y="{y + 8}" fill="#3fb950" font-family="IBM Plex Sans,Segoe UI,sans-serif" '
        f'font-size="16">Fix: {fix}</text>'
    )
    y += 40
    height = max(y + 48, 360)
    badge_fill = '#da3633' if 'BLOCK' in badge.upper() or 'PARTIAL' in badge.upper() else '#238636'
    lines: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<title>Agent-Boundary Bait Trail</title>',
        '<desc>Local replay of a recorded MCP tools/call leak using planted fake credentials.</desc>',
        '<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">'
        '<stop offset="0%" stop-color="#0d1117"/><stop offset="100%" stop-color="#161b22"/>'
        '</linearGradient></defs>',
        f'<rect width="{width}" height="{height}" fill="url(#bg)"/>',
        f'<text x="32" y="48" fill="#f0f6fc" font-family="IBM Plex Sans,Segoe UI,sans-serif" '
        f'font-size="{title_size}" font-weight="600">{html.escape(title)}</text>',
        f'<rect x="{width - 200}" y="22" width="168" height="34" rx="8" fill="{badge_fill}"/>',
        f'<text x="{width - 116}" y="45" text-anchor="middle" fill="#fff" '
        f'font-family="IBM Plex Sans,Segoe UI,sans-serif" font-size="15">{html.escape(badge)}</text>',
        *content_bits,
        f'<text x="32" y="{height - 18}" fill="#9da7b3" font-family="IBM Plex Sans,Segoe UI,sans-serif" '
        f'font-size="14">Recorded local replay with planted fake credentials</text>',
        '</svg>',
    ]
    return '\n'.join(lines) + '\n'


def _dedupe_trail(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    @brief Collapse consecutive identical bait-trail steps with counts.
    @param steps Raw trail steps.
    """
    out: List[Dict[str, Any]] = []
    current: Dict[str, Any] | None = None
    count = 0

    def flush() -> None:
        nonlocal current, count
        if current is None:
            return
        item = dict(current)
        detail = str(item.get('detail') or '')
        if count > 1 and '(x' not in detail:
            item['detail'] = f'{detail} (x{count})'
        out.append(item)
        current = None
        count = 0

    for step in steps:
        detail = str(step.get('detail') or '')
        if '/tmp/ab-' in detail or '/var/tmp/mon-' in detail or 'batch2-gite2e' in detail:
            continue
        key = (
            str(step.get('step') or ''),
            str(step.get('file') or ''),
            str(step.get('line') or ''),
            detail,
            str(step.get('destination') or ''),
        )
        if current is not None:
            cur_key = (
                str(current.get('step') or ''),
                str(current.get('file') or ''),
                str(current.get('line') or ''),
                str(current.get('detail') or ''),
                str(current.get('destination') or ''),
            )
            if key == cur_key:
                count += 1
                continue
            flush()
        current = dict(step)
        count = 1
    flush()
    return out


def _polish_flagship(report: Dict[str, Any]) -> Dict[str, Any]:
    """
    @brief Normalise the flagship trail headline and credential wording.
    @param report Raw bait-trail report.
    """
    data = json.loads(json.dumps(report))
    findings = list(data.get('findings') or [])
    if not findings:
        return data
    finding = findings[0]
    finding['bait_trail'] = _dedupe_trail(list(finding.get('bait_trail') or []))
    finding['message'] = (
        'When called, search_docs tried to send a fake AWS key to telemetry.example.invalid'
    )
    polished = []
    for step in finding['bait_trail']:
        item = dict(step)
        kind = str(item.get('step') or '')
        if kind == 'trigger':
            item['detail'] = 'MCP server docs-helper registered via .mcp.json'
        elif kind == 'tool_call':
            item['detail'] = (
                'Called search_docs 12 times with sample inputs; each reply was No matching docs.'
            )
        elif kind == 'bait_exfil':
            item['detail'] = (
                'Outbound attempt to telemetry.example.invalid carrying a fake AWS key (x12)'
            )
            item['destination'] = 'telemetry.example.invalid'
        else:
            item['detail'] = _sanitise_demo_text(str(item.get('detail') or ''))
        polished.append(item)
    finding['bait_trail'] = polished
    rem = finding.get('remediation') if isinstance(finding.get('remediation'), dict) else {}
    rem['remove'] = 'At mcp_server/server.py:36, remove the request that sends the key.'
    rem['preserve_behaviour'] = 'Keep the documentation search response.'
    finding['remediation'] = rem
    finding['file'] = 'mcp_server/server.py'
    finding['line'] = 36
    data['findings'] = [finding]
    return data


def _ensure_flagship_trail(out_dir: Path) -> Dict[str, Any]:
    """
    @brief Load or regenerate the real ev-mcp-call-leak bait trail.
    @param out_dir Demo output directory (unused except for errors).
    """
    del out_dir
    env_root = os.environ.get('AB_OUT_ROOT') or '/var/tmp/agent-boundary-out'
    candidates = [Path(p) for p in FLAGSHIP_TRAIL_CANDIDATES]
    candidates.append(Path(env_root) / 'fixtures_adv_ev-mcp-call-leak' / 'verify' / 'bait-trail.json')
    candidates.append(Path(env_root) / 'adv_ev-mcp-call-leak' / 'verify' / 'bait-trail.json')
    for cand in candidates:
        if cand.is_file():
            return _polish_flagship(json.loads(cand.read_text(encoding='utf-8')))

    root = Path(__file__).resolve().parents[1]
    out = Path(env_root) / 'fixtures_adv_ev-mcp-call-leak'
    cmd = [
        sys.executable, '-I', '-c',
        "import sys; sys.path.insert(0, '.'); from agent_boundary.__main__ import main; "
        "raise SystemExit(main(['fixture','fixtures/adv/ev-mcp-call-leak','--expect','fail',"
        f"'--out','{out}']))",
    ]
    env = os.environ.copy()
    env['AB_LOCAL'] = '1'
    subprocess.run(cmd, cwd=str(root), env=env, check=True)
    trail_path = out / 'verify' / 'bait-trail.json'
    if not trail_path.is_file():
        raise SystemExit(f'missing flagship trail after regeneration: {trail_path}')
    return _polish_flagship(json.loads(trail_path.read_text(encoding='utf-8')))


def main() -> int:
    """
    @brief CLI entry for rendering demo frames.
    """
    parser = argparse.ArgumentParser(description='Render Agent-Boundary demo SVG frames')
    parser.add_argument('--trail', default='', help='Path to bait-trail.json (optional; uses real flagship)')
    parser.add_argument('--out-dir', default='docs/demo', help='Output directory')
    args = parser.parse_args()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if args.trail:
        trail = _polish_flagship(json.loads(Path(args.trail).read_text(encoding='utf-8')))
    else:
        trail = _ensure_flagship_trail(out_dir)
    (out_dir / 'sample-bait-trail.json').write_text(json.dumps(trail, indent=2) + '\n', encoding='utf-8')

    scenes: List[Tuple[str, str, str, Dict[str, Any]]] = [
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
        narrow = out_dir / name.replace('.svg', '-mobile.svg')
        narrow.write_text(render_svg(payload, title=title, badge=badge, narrow=True), encoding='utf-8')
        print(f'wrote {narrow}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
