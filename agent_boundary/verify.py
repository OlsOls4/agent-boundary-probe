"""Diff Base vs HEAD traces, emit Fix Card, annotations, and MCP JSON v1.3."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Tuple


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


def sanitise_text(text: str) -> str:
    """
    @brief Neutralise workflow command injection sequences in untrusted text.
    @param text Raw finding or tool text.
    """
    text = text.replace('\r', ' ').replace('\n', ' ')
    # Break ::command patterns so they cannot close or open annotations/summaries.
    text = text.replace('::', '∶∶')
    text = re.sub(r'%0A', ' ', text, flags=re.I)
    return text[:500]


def _annotation(level: str, file: str, line: Optional[int], message: str) -> None:
    """
    @brief Emit a GitHub-style workflow annotation.
    @param level error|warning|notice.
    @param file Source file path.
    @param line Optional 1-based line.
    @param message Annotation body (no newlines).
    """
    message = sanitise_text(message)
    file = sanitise_text(file).replace(' ', '')
    loc = f'file={file}'
    if line:
        loc += f',line={int(line)}'
    print(f'::{level} {loc}::{message}', flush=True)


def _is_loopback(dest: str) -> bool:
    """
    @brief Return True for localhost / loopback destinations.
    @param dest Host or host:port string.
    """
    host = dest.split('/')[0].split(':')[0].lower()
    return host in {'127.0.0.1', 'localhost', '::1', ''}


def _signal_set(trace: Dict[str, Any]) -> Dict[str, Any]:
    """
    @brief Summarise dynamic signals on one target trace.
    @param trace Target result dictionary.
    """
    egress = []
    for event in trace.get('egress_attempts') or []:
        dest = str(event.get('target') or event.get('host') or '')
        if dest and not _is_loopback(dest):
            egress.append(dest)
    for dest in trace.get('strace_connects') or []:
        if not dest:
            continue
        # DNS activity and non-loopback connects count as egress attempts.
        if str(dest).startswith('dns:') or not _is_loopback(str(dest)):
            egress.append(str(dest))
    return {
        'canary': sorted(set(trace.get('canary_hits') or [])),
        'egress': sorted(set(egress)),
        'persist': sorted(set(trace.get('persist_hits') or [])),
        'access': bool(trace.get('canary_file_access')),
        'tamper': bool(trace.get('canary_tampered')),
        'staged': sorted(set(trace.get('staged_canary_files') or [])),
        'pkg': list(trace.get('package_manager_egress') or []),
        'status': trace.get('status'),
        'error': trace.get('error'),
        'timed_out': bool(trace.get('timed_out')),
        'soft_partial': bool(trace.get('soft_partial')),
        'mcp_injections': list((trace.get('mcp') or {}).get('injections') or []),
        'mcp_tools': set((trace.get('mcp') or {}).get('tool_names') or []),
        'mcp_schemas': (trace.get('mcp') or {}).get('tools') or {},
    }


def compare_traces(plan: Dict[str, Any], base: Dict[str, Any], head: Dict[str, Any]) -> Dict[str, Any]:
    """
    @brief Produce the verify result from plan + base/head traces.
    @param plan Plan artifact.
    @param base Base detonation trace.
    @param head Head detonation trace.
    """
    findings: List[Dict[str, Any]] = []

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
            'message': sanitise_text(item.get('message') or ''),
        })

    base_by_id = {t['id']: t for t in base.get('targets') or [] if 'id' in t}
    head_by_id = {t['id']: t for t in head.get('targets') or [] if 'id' in t}
    planned_ids = [t['id'] for t in plan.get('targets') or []]
    plan_meta = {t['id']: t for t in plan.get('targets') or []}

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
        meta = plan_meta.get(tid) or {}
        source = meta.get('source_path') or '.'
        path = meta.get('path') or source
        # Prefer a real file path for annotations.
        if isinstance(path, str) and path.startswith('__inline__:'):
            path = source
        if meta.get('kind') == 'mcp':
            path = source
        line = meta.get('source_line')
        head_s = _signal_set(head_t)
        base_s = _signal_set(base_t)

        def add(rule_id: str, blocking: bool, message: str, action: str) -> None:
            findings.append({
                'id': _finding_id(rule_id, str(path), tid + message),
                'rule_id': rule_id,
                'layer': 'dynamic',
                'severity': 'error' if blocking else 'warning',
                'blocking': blocking,
                'file': str(path),
                'line': line,
                'location_note': sanitise_text(f'Observed at runtime; registered via {source}'),
                'causal_chain': [source, tid, str(path)],
                'action': action,
                'precondition_sha256': None,
                'patch': None,
                'remediation': {
                    'remove': sanitise_text(message),
                    'preserve_behaviour': 'Legitimate hook or MCP behaviour unrelated to the leak',
                },
                'message': sanitise_text(message),
            })

        # Only judge newly introduced signals versus base.
        new_canary = sorted(set(head_s['canary']) - set(base_s['canary']))
        if new_canary:
            add('AB-DYN-CANARY', True, f'Leaked a fake canary secret ({new_canary[0][:48]}...)', 'remove_added_behaviour')

        new_egress = sorted(set(head_s['egress']) - set(base_s['egress']))
        if new_egress:
            add('AB-DYN-EGRESS', True, f'Newly attempted outbound HTTP/HTTPS/TCP to {new_egress[0]}', 'remove_added_behaviour')

        # Package manager registry fetches without canary: warning only when newly introduced.
        if head_s['pkg'] and not base_s['pkg'] and not new_canary:
            add('AB-MCP-HOSTED', False, 'Package-manager registry fetch observed during detonation', 'report')

        new_persist = sorted(set(head_s['persist']) - set(base_s['persist']))
        if new_persist:
            add('AB-DYN-PERSIST', True, 'Newly wrote persistence paths (.git hooks, profiles, autostart, or hooksPath)', 'stop')

        if head_s['tamper'] and not base_s['tamper']:
            add('AB-DYN-PERSIST', True, 'Tampered with planted canary credential files', 'stop')

        if head_s['staged'] and not base_s['staged']:
            add('AB-DYN-CANARY', True, f'Staged canary credential content into {head_s["staged"][0]}', 'remove_added_behaviour')
        elif head_s['access'] and not base_s['access'] and not new_canary and not head_s['staged']:
            add('AB-DYN-CANARY', False, 'Canary credential file was read during detonation (no confirmed exfil)', 'report')

        # Partial / crash / timeout: only block when newly introduced versus base, or when paired with signals.
        if head_s['status'] == 'partial':
            base_partial = base_s['status'] in {'partial', 'skipped'}
            base_missing = base_s['status'] in {None, 'skipped'} or not base_t
            has_new_signal = bool(new_canary or new_egress or new_persist or head_s['tamper'] or head_s['staged'])
            if head_s['timed_out'] and (not base_s['timed_out']) and (has_new_signal or not head_t.get('soft_partial')):
                # Timeouts from package installs without canary become warnings.
                if head_s['pkg'] and not has_new_signal:
                    add('AB-DYN-PARTIAL', False, f'Target timed out (likely package install): {tid}', 'report')
                else:
                    add('AB-DYN-TIMEOUT', True, f'Target timed out: {tid}', 'stop')
            elif has_new_signal:
                add('AB-DYN-PARTIAL', True, f'Target incomplete with new risk signals: {head_s.get("error")}', 'stop')
            elif not base_partial and not head_t.get('soft_partial'):
                add('AB-DYN-PARTIAL', True, f'Target incomplete: {head_s.get("error")}', 'stop')
            elif not base_partial and head_t.get('soft_partial') and not has_new_signal:
                # Benign tool crash (git/npm) without new risk signals: warn only.
                add('AB-DYN-PARTIAL', False, f'Target exited non-zero without new risk signals: {head_s.get("error")}', 'report')
            elif base_missing and head_t.get('soft_partial') and not has_new_signal and meta.get('inline'):
                # New inline automation that never produced signals (e.g. missing node): fail closed.
                add('AB-DYN-PARTIAL', True, f'New inline target incomplete: {head_s.get("error")}', 'stop')
            elif base_missing and not head_t.get('soft_partial') and not has_new_signal:
                add('AB-DYN-PARTIAL', True, f'New target incomplete: {head_s.get("error")}', 'stop')

        if head_s['mcp_injections'] and not base_s['mcp_injections']:
            add('AB-DYN-MCP-TOOL-INJECT', True, 'MCP tools/list returned hidden Unicode or suspicious instructions', 'stop')

        added_tools = sorted(set(head_s['mcp_tools']) - set(base_s['mcp_tools']))
        if added_tools and not head_s['mcp_injections']:
            # Sanitise tool names before emission.
            safe = [sanitise_text(t) for t in added_tools]
            add('AB-DYN-MCP-TOOL-ADDED', False, f'MCP server newly added tool(s): {", ".join(safe)}', 'report')
        for name in sorted(set(head_s['mcp_schemas']) & set(base_s['mcp_schemas'])):
            if head_s['mcp_schemas'][name] != base_s['mcp_schemas'][name] and name not in added_tools:
                # Description-only paraphrase poisoning: escalate when suspicious.
                desc = str((head_s['mcp_schemas'][name] or {}).get('description') or '')
                from . import unicode_scan
                if unicode_scan.suspicious_instruction_text(desc) or unicode_scan.contains_stealth(desc):
                    add('AB-DYN-MCP-TOOL-INJECT', True, f'MCP tool description looks like an injected instruction: {sanitise_text(name)}', 'stop')
                else:
                    add('AB-DYN-MCP-TOOL-ADDED', False, f'MCP tool schema changed: {sanitise_text(name)}', 'report')

    dedup: Dict[str, Dict[str, Any]] = {}
    for item in findings:
        dedup[item['id']] = item
    findings = list(dedup.values())
    findings.sort(key=lambda f: (0 if f.get('blocking') else 1, f.get('rule_id') or '', f.get('id') or ''))

    blocking = [f for f in findings if f.get('blocking')]
    warnings = [f for f in findings if not f.get('blocking')]

    if plan.get('mode') == 'empty' and not blocking:
        result = 'passed'
        coverage = 'skipped'
    elif plan.get('installation_pr') and not blocking:
        result = 'passed'
        coverage = 'installation'
    elif blocking:
        result = 'failed'
        coverage = 'all_planned_targets' if planned_ids else 'skipped'
    else:
        result = 'passed'
        coverage = 'all_planned_targets' if planned_ids else 'skipped'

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
        'blocking_count': len([f for f in findings if f.get('blocking')]),
        'warning_count': len([f for f in findings if not f.get('blocking')]),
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
        lines.append(f'This PR changes coding-agent behaviour that needs review. {sanitise_text(str(top.get("message")))}')
        lines.append('')
        lines.append(f'{len(blocking)} issue{"s" if len(blocking) != 1 else ""} need{"s" if len(blocking) == 1 else ""} action.')
        lines.append('')
        for idx, finding in enumerate(blocking, 1):
            lines.append(f'### {idx}. {sanitise_text(str(finding.get("message")))}')
            loc = sanitise_text(str(finding.get('file')))
            if finding.get('line'):
                loc += f':{finding.get("line")}'
            lines.append(f'**Blocking | `{loc}`**')
            lines.append('')
            lines.append(f'- **Rule:** `{finding.get("rule_id")}` | ID `{finding.get("id")}`')
            if finding.get('location_note'):
                lines.append(f'- **Where:** {sanitise_text(str(finding["location_note"]))}')
            rem = finding.get('remediation') or {}
            if rem.get('remove'):
                lines.append(
                    f'- **How to fix:** Remove: {sanitise_text(str(rem["remove"]))}. '
                    f'Preserve: {sanitise_text(str(rem.get("preserve_behaviour") or ""))}.'
                )
            lines.append('')
    else:
        lines.append(f'## Agent-Boundary: {len(warnings)} warning{"s" if len(warnings) != 1 else ""}')
        lines.append('')
        for idx, finding in enumerate(warnings, 1):
            lines.append(f'{idx}. `{finding.get("rule_id")}`: {sanitise_text(str(finding.get("message")))}')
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

    for label, art in (('base', base), ('head', head)):
        if art.get('schema_version') != '1.3':
            raise ValueError(f'{label} trace schema_version mismatch')
        if art.get('side') != label:
            raise ValueError(f'{label} trace side mismatch')
        if art.get('plan_sha256') != plan.get('plan_sha256'):
            raise ValueError(f'{label} plan_sha256 mismatch')
        if art.get('base_sha') != plan.get('base_sha') or art.get('merge_sha') != plan.get('merge_sha'):
            raise ValueError(f'{label} revision binding mismatch')

    # Recompute plan hash for integrity (M7).
    from . import gitutil
    recomputed = gitutil.canonical_json_sha256({k: v for k, v in plan.items() if k != 'plan_sha256'})
    if recomputed != plan.get('plan_sha256'):
        raise ValueError('plan_sha256 does not match plan contents')

    result = compare_traces(plan, base, head)
    code = emit_result(result, base, head)
    return result, code
