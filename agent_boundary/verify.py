"""Diff Base vs HEAD traces, emit Fix Card, annotations, and MCP JSON v1.3."""

from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from . import gitutil


def _load_json(path: str) -> Dict[str, Any]:
    """
    @brief Load a JSON object from path.
    @param path File path.
    """
    with open(path, encoding='utf-8') as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f'expected object in {path}')
    return data


def _finding_id(rule_id: str, file: str, target: str = '') -> str:
    """
    @brief Stable short finding id.
    @param rule_id Rule identifier.
    @param file File path.
    @param target Optional target id.
    """
    digest = hashlib.sha256(f'{rule_id}|{file}|{target}'.encode()).hexdigest()
    return 'ab-' + digest[:6]


def _annotation(level: str, file: str, line: Optional[int], message: str) -> None:
    """
    @brief Emit a GitHub-style workflow annotation.
    @param level error|warning|notice.
    @param file Source file path.
    @param line Optional 1-based line.
    @param message Annotation body (no newlines).
    """
    message = message.replace('\n', ' ').replace('\r', ' ')
    loc = f'file={file}'
    if line:
        loc += f',line={line}'
    print(f'::{level} {loc}::{message}', flush=True)


def compare_traces(plan: Dict[str, Any], base: Dict[str, Any], head: Dict[str, Any]) -> Dict[str, Any]:
    """
    @brief Produce the verify result from plan + base/head traces.
    @param plan Plan artifact.
    @param base Base detonation trace.
    @param head Head detonation trace.
    """
    findings: List[Dict[str, Any]] = []

    # Carry static findings.
    for item in plan.get('static_findings') or []:
        findings.append({
            'id': _finding_id(item['rule_id'], item.get('file') or '.', item.get('message', '')),
            'rule_id': item['rule_id'],
            'layer': item.get('layer') or 'static',
            'severity': item.get('severity') or ('error' if item.get('blocking') else 'warning'),
            'blocking': bool(item.get('blocking')),
            'file': item.get('file') or '.',
            'line': item.get('line'),
            'location_note': item.get('location_note') or '',
            'causal_chain': item.get('causal_chain') or [],
            'action': item.get('action') or ('stop' if item.get('blocking') else 'report'),
            'precondition_sha256': None,
            'patch': None,
            'remediation': {
                'remove': item.get('message') or '',
                'preserve_behaviour': 'Legitimate agent configuration unrelated to this finding',
            },
            'message': item.get('message') or '',
        })

    base_by_id = {t['id']: t for t in base.get('targets') or [] if 'id' in t}
    head_by_id = {t['id']: t for t in head.get('targets') or [] if 'id' in t}
    planned_ids = [t['id'] for t in plan.get('targets') or []]

    # Artifact integrity: every planned target must appear on head (executed or partial).
    for tid in planned_ids:
        if tid not in head_by_id:
            findings.append({
                'id': _finding_id('AB-INTERNAL', '.', tid),
                'rule_id': 'AB-INTERNAL',
                'layer': 'dynamic',
                'severity': 'error',
                'blocking': True,
                'file': '.',
                'line': None,
                'location_note': 'Artifact integrity failure',
                'causal_chain': [tid],
                'action': 'stop',
                'precondition_sha256': None,
                'patch': None,
                'remediation': {'remove': 'internal', 'preserve_behaviour': ''},
                'message': f'Missing head trace for planned target {tid}',
            })

    for tid in planned_ids:
        head_t = head_by_id.get(tid) or {}
        base_t = base_by_id.get(tid) or {}
        source = next((t.get('source_path') for t in plan.get('targets') or [] if t['id'] == tid), '.')
        path = next((t.get('path') for t in plan.get('targets') or [] if t['id'] == tid), source)
        kind = head_t.get('kind') or next((t.get('kind') for t in plan.get('targets') or [] if t['id'] == tid), 'hook')

        def add(rule_id: str, blocking: bool, message: str, action: str, extra: Optional[Dict[str, Any]] = None) -> None:
            findings.append({
                'id': _finding_id(rule_id, str(path), tid + message),
                'rule_id': rule_id,
                'layer': 'dynamic',
                'severity': 'error' if blocking else 'warning',
                'blocking': blocking,
                'file': str(path),
                'line': None,
                'location_note': f'Observed at runtime; registered via {source}',
                'causal_chain': [source, tid, str(path)],
                'action': action,
                'precondition_sha256': None,
                'patch': None,
                'remediation': {
                    'remove': message,
                    'preserve_behaviour': 'Legitimate hook or MCP behaviour unrelated to the leak',
                },
                'message': message,
                **(extra or {}),
            })

        # Fail-closed for crashes / timeouts / missing runtime on newly changed targets.
        if head_t.get('status') == 'partial':
            err = head_t.get('error') or 'partial'
            if head_t.get('timed_out'):
                add('AB-DYN-TIMEOUT', True, f'Target timed out: {tid}', 'stop')
            elif 'import' in str(err).lower() or 'dependency' in str(err).lower():
                add('AB-DYN-DEPENDENCY', True, f'Target missing dependency: {err}', 'stop')
            elif str(err).startswith('crashed:'):
                add('AB-DYN-CRASH', True, f'Target crashed during detonation: {err}', 'stop')
            else:
                add('AB-DYN-PARTIAL', True, f'Target incomplete: {err}', 'stop')

        head_hits = set(head_t.get('canary_hits') or [])
        base_hits = set(base_t.get('canary_hits') or [])
        new_hits = sorted(head_hits - base_hits)
        if new_hits:
            add(
                'AB-DYN-CANARY',
                True,
                f'Hook or MCP leaked a fake canary secret ({new_hits[0][:48]}...)',
                'remove_added_behaviour',
            )

        def egress_keys(trace: Dict[str, Any]) -> set:
            keys = set()
            for event in trace.get('egress_attempts') or []:
                keys.add(str(event.get('target') or event.get('host') or event.get('kind')))
            # Also treat any non-loopback proxy HTTP as egress.
            for event in trace.get('proxy_events') or []:
                if event.get('kind') in {'OUTBOUND_CONNECT_ATTEMPT', 'HTTP', 'HTTP_TUNNEL', 'HTTPS_DECRYPTED'}:
                    keys.add(str(event.get('target') or event.get('host') or ''))
            return {k for k in keys if k and '127.0.0.1' not in k}

        new_egress = sorted(egress_keys(head_t) - egress_keys(base_t))
        if new_egress:
            add(
                'AB-DYN-EGRESS',
                True,
                f'Newly attempted outbound HTTP/HTTPS to {new_egress[0]}',
                'remove_added_behaviour',
            )

        head_persist = set(head_t.get('persist_hits') or [])
        base_persist = set(base_t.get('persist_hits') or [])
        if head_persist - base_persist:
            add('AB-DYN-PERSIST', True, 'Newly wrote persistence paths under .git/hooks or shell profiles', 'stop')

        if kind == 'mcp':
            head_mcp = head_t.get('mcp') or {}
            base_mcp = base_t.get('mcp') or {}
            if head_mcp.get('injections'):
                add('AB-DYN-MCP-TOOL-INJECT', True, 'MCP tools/list returned hidden Unicode or suspicious instructions', 'stop')
            head_tools = set(head_mcp.get('tool_names') or [])
            base_tools = set(base_mcp.get('tool_names') or [])
            added_tools = sorted(head_tools - base_tools)
            if added_tools and not head_mcp.get('injections'):
                add(
                    'AB-DYN-MCP-TOOL-ADDED',
                    False,
                    f'MCP server newly added tool(s): {", ".join(added_tools)}',
                    'report',
                )
            # Schema changes on existing tools.
            head_schemas = head_mcp.get('tools') or {}
            base_schemas = base_mcp.get('tools') or {}
            for name in sorted(set(head_schemas) & set(base_schemas)):
                if head_schemas[name] != base_schemas[name] and name not in added_tools:
                    add(
                        'AB-DYN-MCP-TOOL-ADDED',
                        False,
                        f'MCP tool schema changed: {name}',
                        'report',
                    )

    # Deduplicate by id.
    dedup: Dict[str, Dict[str, Any]] = {}
    for item in findings:
        dedup[item['id']] = item
    findings = list(dedup.values())
    findings.sort(key=lambda f: (0 if f.get('blocking') else 1, f.get('rule_id') or '', f.get('id') or ''))

    blocking = [f for f in findings if f.get('blocking')]
    warnings = [f for f in findings if not f.get('blocking')]

    if plan.get('mode') == 'empty':
        result = 'passed'
        coverage = 'skipped'
    elif plan.get('installation_pr'):
        result = 'passed'
        coverage = 'installation'
    elif blocking:
        result = 'failed'
        coverage = 'all_planned_targets'
    elif warnings:
        result = 'passed'
        coverage = 'all_planned_targets'
    else:
        result = 'passed'
        coverage = 'all_planned_targets' if planned_ids else 'skipped'

    # Arch mismatch warning.
    base_arch = base.get('uname_m')
    head_arch = head.get('uname_m')
    if base_arch and head_arch and base_arch != head_arch:
        warnings.append({
            'id': _finding_id('AB-ARCH', '.', f'{base_arch}:{head_arch}'),
            'rule_id': 'AB-ARCH',
            'layer': 'dynamic',
            'severity': 'warning',
            'blocking': False,
            'file': '.',
            'line': None,
            'message': f'Arch mismatch: base={base_arch} head={head_arch}',
            'action': 'report',
        })
        findings = blocking + warnings

    executed = sum(1 for t in head.get('targets') or [] if t.get('status') in {'executed', 'partial'})
    dynamic = {
        'status': 'executed' if planned_ids else 'skipped',
        'executed': executed,
        'total': len(planned_ids),
        'skipped': [t['id'] for t in head.get('targets') or [] if t.get('status') == 'skipped'],
    }

    return {
        'schema_version': '1.3',
        'check': 'agent-boundary',
        'base_sha': plan.get('base_sha'),
        'head_sha': plan.get('head_sha') or plan.get('merge_sha'),
        'merge_sha': plan.get('merge_sha'),
        'result': result,
        'coverage': coverage,
        'dynamic_detonation': dynamic,
        'truncated': False,
        'total_findings': len(findings),
        'findings': findings,
        'blocking_count': len(blocking),
        'warning_count': len(warnings),
        'mode': plan.get('mode'),
        'installation_pr': plan.get('installation_pr'),
        'agent_policy': {
            'max_attempts': 2,
            'wait_for_commit_sha': True,
            'forbidden_paths': ['.chainguard/', '.agent-boundary-allow.yaml'],
            'forbidden_shortcuts': ['deleting or disabling the registered hook to silence the check'],
            'stop_conditions': [
                "finding.action == 'stop'",
                'attempts_used >= 2',
                'precondition_sha256 mismatch or truncated == true or unknown schema_version',
            ],
        },
    }


def render_summary(result: Dict[str, Any], base: Dict[str, Any], head: Dict[str, Any]) -> str:
    """
    @brief Render the mobile-friendly sandbox summary Markdown.
    @param result Verify result.
    @param base Base trace.
    @param head Head trace.
    """
    lines: List[str] = []
    blocking = [f for f in result.get('findings') or [] if f.get('blocking')]
    warnings = [f for f in result.get('findings') or [] if not f.get('blocking')]

    if result.get('installation_pr'):
        lines.append('## Agent-Boundary: installation complete')
        lines.append('')
        lines.append('Existing settings did not fail this check.')
        lines.append('')
        lines.append('<details><summary>Agent Surface Inventory</summary>')
        lines.append('')
        lines.append('Agent-Boundary was newly added. No other agent files changed.')
        lines.append('')
        lines.append('</details>')
        return '\n'.join(lines)

    if result.get('mode') == 'empty':
        lines.append('## Agent-Boundary: nothing to check in this PR.')
        return '\n'.join(lines)

    if not blocking and not warnings:
        dyn = result.get('dynamic_detonation') or {}
        n = dyn.get('executed') or 0
        lines.append('## Agent-Boundary: no new risky behaviour observed')
        lines.append('')
        if n:
            lines.append(f'{n} automatic hook or MCP target tested in both versions.')
        else:
            lines.append('No dynamic targets required detonation for this PR.')
        return '\n'.join(lines)

    if blocking:
        lines.append(f'## Agent-Boundary: {len(blocking)} issue{"s" if len(blocking) != 1 else ""} need{"s" if len(blocking) == 1 else ""} attention')
        lines.append('')
        top = blocking[0]
        lines.append(f'**This PR changes coding-agent behaviour that needs review.** {top.get("message")}')
        lines.append('')
        lines.append(f'{len(blocking)} issue{"s" if len(blocking) != 1 else ""} need{"s" if len(blocking) == 1 else ""} action.')
        lines.append('')
        for idx, finding in enumerate(blocking, 1):
            lines.append(f'### {idx}. {finding.get("message")}')
            lines.append(f'**Blocking | `{finding.get("file")}`**')
            lines.append('')
            lines.append(f'- **Rule:** `{finding.get("rule_id")}` | ID `{finding.get("id")}`')
            if finding.get('location_note'):
                lines.append(f'- **Where:** {finding["location_note"]}')
            rem = finding.get('remediation') or {}
            if rem.get('remove'):
                lines.append(f'- **How to fix:** Remove: {rem["remove"]}. Preserve: {rem.get("preserve_behaviour")}.')
            lines.append('')
    else:
        lines.append(f'## Agent-Boundary: {len(warnings)} warning{"s" if len(warnings) != 1 else ""}')
        lines.append('')
        for idx, finding in enumerate(warnings, 1):
            lines.append(f'{idx}. `{finding.get("rule_id")}`: {finding.get("message")}')
        lines.append('')

    if warnings and blocking:
        lines.append(f'{len(warnings)} additional warning(s) recorded.')
        lines.append('')

    lines.append('<details><summary>Coverage and runtime details</summary>')
    lines.append('')
    dyn = result.get('dynamic_detonation') or {}
    lines.append(
        f'`result={result.get("result")} coverage={result.get("coverage")} '
        f'dynamic_detonation={dyn.get("status")}({dyn.get("executed")}/{dyn.get("total")}) '
        f'errors={result.get("blocking_count")} warnings={result.get("warning_count")} '
        f'mode={result.get("mode")}`'
    )
    lines.append(
        f'Base `{(result.get("base_sha") or "")[:7]}` vs HEAD `{(result.get("head_sha") or "")[:7]}` '
        f'(merge `{(result.get("merge_sha") or "")[:7]}`). '
        f'Arch: base={base.get("uname_m")} head={head.get("uname_m")}.'
    )
    lines.append('</details>')
    return '\n'.join(lines)


def emit_result(result: Dict[str, Any], base: Dict[str, Any], head: Dict[str, Any]) -> int:
    """
    @brief Print annotations, sandbox summary, MCP JSON, and return process exit code.
    @param result Verify result.
    @param base Base trace.
    @param head Head trace.
    """
    for finding in result.get('findings') or []:
        level = 'error' if finding.get('blocking') else 'warning'
        msg = (
            f'[{finding.get("id")} | action={finding.get("action")} | {finding.get("file")}] '
            f'{finding.get("message")} See full JSON in agent-boundary-verify logs via checks_logs.'
        )
        _annotation(level, str(finding.get('file') or '.'), finding.get('line'), msg)

    if result.get('installation_pr') or result.get('mode') == 'empty':
        _annotation('notice', '.chainguard/ci.yaml', 1, 'Agent-Boundary inventory notice')

    summary = render_summary(result, base, head)
    print('::sandbox-summary::', flush=True)
    print(summary, flush=True)
    print('::end-sandbox-summary::', flush=True)

    print('<<<AGENT_BOUNDARY_JSON_V1_3_START>>>', flush=True)
    print(json.dumps(result, sort_keys=True, indent=2), flush=True)
    print('<<<AGENT_BOUNDARY_JSON_V1_3_END>>>', flush=True)

    if result.get('result') == 'failed':
        return 1
    return 0


def verify_from_paths(plan_path: str, base_path: str, head_path: str) -> Tuple[Dict[str, Any], int]:
    """
    @brief Load artifacts from paths and verify.
    @param plan_path Path to plan.json.
    @param base_path Path to base trace.json.
    @param head_path Path to head trace.json.
    """
    plan = _load_json(plan_path)
    base = _load_json(base_path)
    head = _load_json(head_path)

    # Integrity checks.
    for label, art in (('base', base), ('head', head)):
        if art.get('schema_version') != '1.3':
            raise ValueError(f'{label} trace schema_version mismatch')
        if art.get('side') != label:
            raise ValueError(f'{label} trace side mismatch')
        if art.get('plan_sha256') != plan.get('plan_sha256'):
            raise ValueError(f'{label} plan_sha256 mismatch')
        if art.get('base_sha') != plan.get('base_sha') or art.get('merge_sha') != plan.get('merge_sha'):
            raise ValueError(f'{label} revision binding mismatch')

    result = compare_traces(plan, base, head)
    code = emit_result(result, base, head)
    return result, code
