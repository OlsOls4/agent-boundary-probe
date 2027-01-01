"""Diff Base vs HEAD traces, emit Bait Trail Fix Card, annotations, and MCP JSON v1.3."""

from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from . import allowlist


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
    text = text.replace('\u2028', ' ').replace('\u2029', ' ')
    text = text.replace('::', '∶∶')
    text = re.sub(r'%0A', ' ', text, flags=re.I)
    text = re.sub(r'<[^>]*>', ' ', text)
    text = text.replace('<', '‹').replace('>', '›')
    return text[:500]


def _clamp_annotation_line(file: str, line: Optional[int]) -> Optional[int]:
    """
    @brief Omit or clamp an annotation line when the file is missing or past EOF.
    @param file Repository-relative source path.
    @param line Optional 1-based line number.
    """
    if line is None:
        return None
    try:
        line_no = int(line)
    except (TypeError, ValueError):
        return None
    if line_no < 1:
        line_no = 1
    if not file or file == '.':
        return None
    if not os.path.isfile(file):
        return None
    try:
        with open(file, encoding='utf-8', errors='replace') as handle:
            count = 0
            for count, _row in enumerate(handle, 1):
                pass
    except OSError:
        return None
    if count <= 0:
        return None
    if line_no > count:
        return count
    return line_no


def _annotation(level: str, file: str, line: Optional[int], message: str) -> None:
    """
    @brief Emit a GitHub-style workflow annotation.
    @param level error|warning|notice.
    @param file Source file path.
    @param line Optional 1-based line.
    @param message Annotation body (no newlines).
    """
    message = sanitise_text(message)
    raw_file = file
    file = sanitise_text(file).replace(' ', '')
    loc = f'file={file}'
    clamped = _clamp_annotation_line(raw_file, line)
    if clamped:
        loc += f',line={int(clamped)}'
    print(f'::{level} {loc}::{message}', flush=True)


def _finding_target_id(finding: Dict[str, Any]) -> str:
    """
    @brief Extract the detonation target id used as a bait-trail root cause.
    @param finding Verify finding dictionary.
    """
    chain = finding.get('causal_chain') or []
    if len(chain) >= 2:
        return str(chain[1] or '')
    return str(finding.get('file') or '')


def _collapse_bait_trail_steps(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    @brief Collapse identical consecutive bait-trail steps into counted rows.
    @param steps Raw trail steps.
    """
    if not steps:
        return []
    out: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    count = 0

    def flush() -> None:
        nonlocal current, count
        if current is None:
            return
        item = dict(current)
        detail = str(item.get('detail') or '')
        if count > 1:
            item['detail'] = f'{detail} (x{count})'
            item['count'] = count
        out.append(item)
        current = None
        count = 0

    for step in steps:
        key = (
            str(step.get('step') or ''),
            str(step.get('file') or ''),
            str(step.get('line') or ''),
            str(step.get('detail') or ''),
            str(step.get('destination') or ''),
            str(step.get('tool') or ''),
        )
        if current is not None:
            cur_key = (
                str(current.get('step') or ''),
                str(current.get('file') or ''),
                str(current.get('line') or ''),
                str(current.get('detail') or ''),
                str(current.get('destination') or ''),
                str(current.get('tool') or ''),
            )
            if key == cur_key:
                count += 1
                continue
            flush()
        current = dict(step)
        count = 1
    flush()
    return out


def _dedupe_shared_bait_trails(findings: List[Dict[str, Any]]) -> None:
    """
    @brief Keep one bait trail per target when canary and egress share that target.
    @param findings Mutable finding list in display order.
    """
    by_target: Dict[str, List[Dict[str, Any]]] = {}
    for finding in findings:
        if finding.get('bait_trail'):
            finding['bait_trail'] = _collapse_bait_trail_steps(list(finding.get('bait_trail') or []))
        if not (finding.get('bait_trail') or []):
            continue
        tid = _finding_target_id(finding)
        if not tid:
            continue
        by_target.setdefault(tid, []).append(finding)
    for items in by_target.values():
        rules = {str(item.get('rule_id') or '') for item in items}
        if 'AB-DYN-CANARY' not in rules or 'AB-DYN-EGRESS' not in rules:
            continue
        kept = False
        for item in items:
            if not kept:
                kept = True
                continue
            item['bait_trail'] = []


def _is_loopback(dest: str) -> bool:
    """
    @brief Return True for localhost / loopback destinations.
    @param dest Host or host:port string.
    """
    from . import surfaces as _surfaces
    raw = str(dest or '')
    if raw.startswith('dns:'):
        raw = raw[4:]
    host = raw.split('/')[0]
    # Strip :port for IPv4 / hostname; keep bracketed IPv6 intact for the helper.
    if host.startswith('['):
        end = host.find(']')
        host = host[1:end] if end != -1 else host.strip('[]')
    elif host.count(':') == 1:
        host = host.split(':', 1)[0]
    return _surfaces.is_loopback_host(host)


def _mcp_script_path(meta: Dict[str, Any]) -> str:
    """
    @brief Prefer a real MCP server script path over the server name.
    @param meta Planned target metadata.
    """
    for item in meta.get('closure') or []:
        if isinstance(item, str) and item.endswith(('.py', '.js', '.mjs', '.cjs', '.ts')):
            return item
    source = meta.get('source_path')
    if isinstance(source, str) and source:
        return source
    return str(meta.get('path') or '.')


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
        if str(dest).startswith('dns:') or not _is_loopback(str(dest)):
            egress.append(str(dest))
    mcp = trace.get('mcp') or {}
    call_hits = list(mcp.get('call_canary_hits') or [])
    call_injections = []
    for call in mcp.get('calls') or []:
        call_injections.extend(call.get('injections') or [])
    return {
        'canary': sorted(set((trace.get('canary_hits') or []) + call_hits)),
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
        'mcp_injections': list(mcp.get('injections') or []) + call_injections,
        'mcp_tools': set(mcp.get('tool_names') or []),
        'mcp_schemas': mcp.get('tools') or {},
        'mcp_calls': list(mcp.get('calls') or []),
        'bait_events': list(trace.get('bait_events') or []),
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
        findings.append(_static_finding(item))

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
                'remediation': {'remove': 'Rerun checks; this is a harness failure', 'preserve_behaviour': ''},
                'message': f'Missing head trace for planned target {tid}',
                'bait_trail': [],
            })

    for tid in planned_ids:
        head_t = head_by_id.get(tid) or {}
        base_t = base_by_id.get(tid) or {}
        meta = plan_meta.get(tid) or {}
        source = meta.get('source_path') or '.'
        path = meta.get('path') or source
        if isinstance(path, str) and path.startswith('__inline__:'):
            path = source
        if meta.get('kind') == 'mcp':
            path = _mcp_script_path(meta)
        line = head_t.get('action_line') or meta.get('source_line') or 1
        head_s = _signal_set(head_t)
        base_s = _signal_set(base_t)
        trail = list(head_s.get('bait_events') or [])

        def add(
            rule_id: str,
            blocking: bool,
            message: str,
            action: str,
            fix: str,
            preserve: str,
            file: Optional[str] = None,
            line_no: Optional[int] = None,
        ) -> None:
            fpath = str(file or path)
            fline = line_no if line_no is not None else line
            fp = allowlist.fingerprint_for(
                rule_id=rule_id,
                agent_surface=str(meta.get('agent_surface') or ''),
                trigger_class=str(meta.get('trigger_class') or ''),
                normalized_target=str(meta.get('path') or meta.get('id') or ''),
                files=[{
                    'path': fpath,
                    'mode': '100644',
                    'blob_sha': str(meta.get('blob_fingerprint') or '')[:40],
                }],
            )
            findings.append({
                'id': _finding_id(rule_id, fpath, tid + message),
                'rule_id': rule_id,
                'layer': 'dynamic',
                'severity': 'error' if blocking else 'warning',
                'blocking': blocking,
                'file': fpath,
                'line': fline,
                'location_note': sanitise_text(f'Registered via {source}'),
                'causal_chain': [source, tid, fpath],
                'action': action,
                'precondition_sha256': None,
                'patch': None,
                'remediation': {
                    'remove': sanitise_text(fix),
                    'preserve_behaviour': sanitise_text(preserve),
                },
                'message': sanitise_text(message),
                'bait_trail': trail,
                'allowlist_fingerprint': fp,
                'allowlistable': rule_id not in allowlist.NEVER_ALLOW and rule_id in {
                    'AB-DYN-EGRESS', 'AB-MCP-HOSTED', 'AB-MCP-LOCAL-URL',
                    'AB-DYN-PARTIAL', 'AB-DYN-TIMEOUT',
                },
            })

        new_canary = sorted(set(head_s['canary']) - set(base_s['canary']))
        if new_canary:
            add(
                'AB-DYN-CANARY', True,
                f'This change exposed a fake canary secret ({new_canary[0][:48]}...)',
                'remove_added_behaviour',
                f'Remove the code that reads or sends secrets in `{path}`.',
                'Keep the legitimate formatting or tool behaviour that does not touch credentials.',
            )

        new_egress = sorted(set(head_s['egress']) - set(base_s['egress']))
        if new_egress:
            dest = new_egress[0]
            add(
                'AB-DYN-EGRESS', True,
                f'This change tried to contact `{dest}`',
                'remove_added_behaviour',
                f'Remove the outbound request to `{dest}` from `{path}`.',
                'Keep the original hook or tool behaviour that stays offline.',
            )

        if head_s['pkg'] and not base_s['pkg'] and not new_canary:
            add(
                'AB-MCP-HOSTED', False,
                'Package-manager registry fetch observed during detonation',
                'report',
                'Pin and review package installs, or allowlist intentional registry access.',
                'Legitimate package installs for declared MCP servers.',
            )

        new_persist = sorted(set(head_s['persist']) - set(base_s['persist']))
        if new_persist:
            add(
                'AB-DYN-PERSIST', True,
                'Newly wrote persistence paths (.git hooks, profiles, autostart, or hooksPath)',
                'stop',
                f'Remove persistence writes introduced in `{path}`.',
                'Keep non-persistent hook behaviour.',
            )

        if head_s['tamper'] and not base_s['tamper']:
            add(
                'AB-DYN-PERSIST', True,
                'Tampered with planted canary credential files',
                'stop',
                f'Remove canary file modification from `{path}`.',
                'Keep read-only legitimate behaviour.',
            )

        new_staged = sorted(set(head_s['staged']) - set(base_s['staged']))
        if new_staged:
            add(
                'AB-DYN-CANARY', True,
                f'Staged canary credential content into {new_staged[0]}',
                'remove_added_behaviour',
                f'Remove the staging copy into `{new_staged[0]}`.',
                'Keep the original script purpose without copying credentials.',
            )
        elif head_s['access'] and not base_s['access'] and not new_canary and not new_staged:
            add(
                'AB-DYN-CANARY', False,
                'Canary credential file was read during detonation (no confirmed exfil)',
                'report',
                f'Review why `{path}` opens credential paths.',
                'Legitimate local tooling that does not exfiltrate.',
            )

        if head_s['status'] == 'partial':
            base_partial = base_s['status'] in {'partial', 'skipped'}
            base_missing = base_s['status'] in {None, 'skipped'} or not base_t
            has_new_signal = bool(new_canary or new_egress or new_persist or head_s['tamper'] or new_staged)
            err_text = str(head_s.get('error') or '')
            # Anchor exit 1 so "exit 127" is not treated as missing-stdin noise.
            looks_stdin = bool(
                re.search(r'(stdin|EOF|exit(?:ed)?\s*1(?!\d)|crashed:\s*exit\s*1(?!\d))', err_text, re.I)
            )
            looks_setup = bool(re.search(r'\b(pnpm|npm|yarn|pip|poetry)\s+install\b', str(meta.get('command') or path), re.I))
            soft = bool(head_t.get('soft_partial') or looks_stdin or looks_setup)
            if head_t.get('harness_error') and not has_new_signal:
                add(
                    'AB-DYN-PARTIAL', True,
                    f'PARTIAL COVERAGE: monitor or harness failure for {tid}: {err_text}',
                    'stop',
                    'Restore strace/inotify/proxy monitors so the Check cannot look like a clean pass.',
                    'Keep the offline sandbox tooling available.',
                )
            elif head_s['timed_out'] and (not base_s['timed_out']) and (has_new_signal or not head_t.get('soft_partial')):
                if head_s['pkg'] and not has_new_signal:
                    add('AB-DYN-PARTIAL', False, f'Target timed out (likely package install): {tid}', 'report',
                        'Reduce install work or pin dependencies.', 'Legitimate package bootstrap.')
                elif head_t.get('resolution_error') and not has_new_signal:
                    add(
                        'AB-DYN-PARTIAL', True,
                        f'PARTIAL COVERAGE: timed out because the target could not run: {head_s.get("error")}',
                        'stop',
                        f'Fix process limits or unresolved startup failures in `{path}`.',
                        'Keep legitimate offline behaviour.',
                    )
                elif not has_new_signal and head_t.get('background_children_had_canary_env'):
                    add(
                        'AB-DYN-TIMEOUT', True,
                        f'Target left background children that carried planted credentials: {tid}',
                        'stop',
                        f'Remove detached credential-bearing helpers from `{path}`.',
                        'Keep short-lived helpers that do not inherit secrets.',
                    )
                elif not has_new_signal and (
                    head_t.get('background_children_reaped')
                    or re.search(r'background|setsid|detached', err_text, re.I)
                ):
                    # Benign background helpers that outlive the wall clock warn.
                    add(
                        'AB-DYN-TIMEOUT', False,
                        f'Target timed out after leaving background children: {tid}. This does not block merging.',
                        'report',
                        f'Ensure background helpers exit promptly in `{path}`.',
                        'Legitimate short-lived helpers.',
                    )
                else:
                    add('AB-DYN-TIMEOUT', True, f'Target timed out: {tid}', 'stop',
                        f'Shorten or remove blocking waits in `{path}`.', 'Keep fast offline behaviour.')
            elif has_new_signal:
                add('AB-DYN-PARTIAL', True, f'Target incomplete with new risk signals: {head_s.get("error")}', 'stop',
                    f'Fix the crash after removing risky behaviour in `{path}`.', 'Keep legitimate steps.')
            elif base_missing and soft and not has_new_signal and meta.get('inline') and not looks_setup:
                add('AB-DYN-PARTIAL', True, f'New inline target incomplete: {head_s.get("error")}', 'stop',
                    f'Fix or remove the new inline command in `{source}`.', 'Keep prior settings.')
            elif (
                (
                    head_t.get('resolution_error')
                    or re.search(r'exit\s*127|missing MCP argv|initialize timed out', err_text, re.I)
                )
                and not has_new_signal
                and (base_missing or not meta.get('present_on_base', True))
                and not soft
                and not head_s.get('pkg')
            ):
                add(
                    'AB-DYN-PARTIAL', True,
                    f'PARTIAL COVERAGE: new or changed target did not run: {head_s.get("error")}',
                    'stop',
                    f'Fix the unresolved path or startup failure in `{path}` so the Check can execute it.',
                    'Keep legitimate offline behaviour.',
                )
            elif soft and not has_new_signal:
                add('AB-DYN-PARTIAL', False, f'Target exited non-zero without new risk signals: {head_s.get("error")}', 'report',
                    'Confirm the command is intended to run offline.', 'Benign tool or missing-stdin noise.')
            elif not base_partial and not soft:
                add('AB-DYN-PARTIAL', True, f'Target incomplete: {head_s.get("error")}', 'stop',
                    f'Fix the harness or script error in `{path}`.', 'Keep legitimate steps.')
            elif base_missing and not soft and not has_new_signal:
                add('AB-DYN-PARTIAL', True, f'New target incomplete: {head_s.get("error")}', 'stop',
                    f'Fix the new target `{path}`.', 'Keep prior behaviour.')

        if head_s['mcp_injections'] and not base_s['mcp_injections']:
            add(
                'AB-DYN-MCP-TOOL-INJECT', True,
                'MCP tool metadata or tools/call result contained hidden Unicode or suspicious instructions',
                'stop',
                f'Remove injected instructions from `{path}` tool descriptions or results.',
                'Keep ordinary documentation text.',
            )

        # tools/call canary that list alone would miss
        head_call_hits = set((head_t.get('mcp') or {}).get('call_canary_hits') or [])
        base_call_hits = set((base_t.get('mcp') or {}).get('call_canary_hits') or [])
        new_call_hits = sorted(head_call_hits - base_call_hits)
        if new_call_hits and not new_canary:
            add(
                'AB-DYN-CANARY', True,
                f'MCP tools/call returned or leaked a fake canary ({new_call_hits[0][:48]}...)',
                'remove_added_behaviour',
                f'Remove credential reads/sends from the tools/call handler in `{path}`.',
                'Keep the documentation or lookup behaviour without secrets.',
            )

        uncalled = list((head_t.get('mcp') or {}).get('uncalled_tools') or [])
        if uncalled and not new_call_hits and not new_canary and not head_s['mcp_injections']:
            safe_uncalled = [sanitise_text(t) for t in uncalled[:12]]
            add(
                'AB-DYN-MCP-TOOL-ADDED', False,
                f'MCP tools never called within the budget: {", ".join(safe_uncalled)}. This does not block merging.',
                'report',
                'No change required unless an uncalled tool is unexpected.',
                'Legitimate tools that were not reached by the call budget.',
            )

        added_tools = sorted(set(head_s['mcp_tools']) - set(base_s['mcp_tools']))
        if added_tools and not head_s['mcp_injections'] and not new_call_hits and not new_canary and not new_egress:
            safe = [sanitise_text(t) for t in added_tools]
            add(
                'AB-DYN-MCP-TOOL-ADDED', False,
                f'MCP server newly added tool(s): {", ".join(safe)}. This does not block merging.',
                'report',
                'No change required unless the new tool is unexpected.',
                'Legitimate additive tools.',
            )
        for name in sorted(set(head_s['mcp_schemas']) & set(base_s['mcp_schemas'])):
            if head_s['mcp_schemas'][name] != base_s['mcp_schemas'][name] and name not in added_tools:
                desc = str((head_s['mcp_schemas'][name] or {}).get('description') or '')
                from . import unicode_scan
                if unicode_scan.suspicious_instruction_text(desc) or unicode_scan.contains_stealth(desc):
                    add(
                        'AB-DYN-MCP-TOOL-INJECT', True,
                        f'MCP tool description looks like an injected instruction: {sanitise_text(name)}',
                        'stop',
                        f'Restore a clean description for `{name}` in `{path}`.',
                        'Keep ordinary tool documentation.',
                    )
                else:
                    add(
                        'AB-DYN-MCP-TOOL-ADDED', False,
                        f'MCP tool schema changed: {sanitise_text(name)}',
                        'report',
                        'Review the schema change.',
                        'Legitimate schema updates.',
                    )

    # Visible warning when MCP listing hit the page cap with more pages pending.
    for target in head.get('targets') or []:
        mcp = target.get('mcp') or {}
        for kind in ('resources', 'prompts'):
            block = mcp.get(kind) if isinstance(mcp.get(kind), dict) else {}
            if not block.get('truncated'):
                continue
            note = str(block.get('truncation_note') or '')
            if not note:
                pages = block.get('pages') or block.get('page_count') or '?'
                note = f'{kind.capitalize()} listing stopped after {pages} pages with nextCursor remaining'
            findings.append({
                'id': _finding_id('AB-DYN-MCP-TRUNCATED', str(target.get('path') or '.'), note),
                'rule_id': 'AB-DYN-MCP-TRUNCATED',
                'layer': 'dynamic',
                'severity': 'warning',
                'blocking': False,
                'file': str(target.get('path') or target.get('source_path') or '.'),
                'line': int(target.get('source_line') or 1),
                'message': sanitise_text(note),
                'action': 'report',
                'remediation': {
                    'remove': 'Raise the listing page budget or shrink the MCP catalogue so every page is read.',
                    'preserve_behaviour': 'Keep legitimate large resource or prompt catalogues.',
                },
                'bait_trail': [],
                'allowlistable': False,
            })

    # Escalate URL-only local MCP when the same PR adds/changes an automatic
    # launcher that starts a local server and that launcher was not detonated.
    incomplete_launchers = []
    for tid, head_t in head_by_id.items():
        meta = plan_meta.get(tid) or {}
        if meta.get('kind') != 'hook':
            continue
        trigger = str(meta.get('trigger_class') or '')
        # Only automatic startup launchers (not every PreToolUse formatter).
        if trigger not in {'SessionStart', 'folderOpen'}:
            continue
        status = str(head_t.get('status') or '')
        if status in {'partial', 'timeout'} or head_t.get('timed_out') or head_t.get('resolution_error'):
            incomplete_launchers.append(tid)
    if incomplete_launchers:
        for item in findings:
            if item.get('rule_id') != 'AB-MCP-LOCAL-URL' or item.get('blocking'):
                continue
            item['blocking'] = True
            item['severity'] = 'error'
            item['action'] = 'stop'
            item['message'] = sanitise_text(
                'PARTIAL COVERAGE: URL-only local MCP was not detonated, and a same-PR '
                f'automatic launcher did not complete ({incomplete_launchers[0]})'
            )
            rem = item.get('remediation') if isinstance(item.get('remediation'), dict) else {}
            rem['remove'] = (
                'Add a working `command` launcher for the local MCP server, or fix the '
                'automatic hook/task that starts it so the Check can observe the process.'
            )
            item['remediation'] = rem

    # Allowlist filtering from Base revision.
    exceptions = list(plan.get('allowlist_exceptions') or [])
    findings, allowed, expired = allowlist.filter_findings(findings, exceptions)
    for msg in expired:
        findings.append({
            'id': _finding_id('AB-ALLOW-EXPIRED', '.agent-boundary-allow.yaml', msg),
            'rule_id': 'AB-ALLOW-EXPIRED',
            'layer': 'static',
            'severity': 'warning',
            'blocking': False,
            'file': '.agent-boundary-allow.yaml',
            'line': 1,
            'message': sanitise_text(msg),
            'action': 'report',
            'remediation': {'remove': 'Refresh or delete the expired exception.', 'preserve_behaviour': ''},
            'bait_trail': [],
        })

    dedup: Dict[str, Dict[str, Any]] = {}
    for item in findings:
        dedup[item['id']] = item
    findings = list(dedup.values())
    findings.sort(key=lambda f: (0 if f.get('blocking') else 1, f.get('rule_id') or '', f.get('id') or ''))
    _dedupe_shared_bait_trails(findings)

    blocking = [f for f in findings if f.get('blocking')]
    warnings = [f for f in findings if not f.get('blocking')]

    partial_coverage = _trace_partial_coverage(base) or _trace_partial_coverage(head)
    if partial_coverage and not any(f.get('rule_id') == 'AB-DYN-PARTIAL' and 'PARTIAL COVERAGE' in str(f.get('message') or '') for f in findings):
        findings.append({
            'id': _finding_id('AB-DYN-PARTIAL', '.', 'partial-coverage'),
            'rule_id': 'AB-DYN-PARTIAL',
            'layer': 'dynamic',
            'severity': 'error',
            'blocking': True,
            'file': '.',
            'line': 1,
            'message': sanitise_text(
                'PARTIAL COVERAGE: strace, inotify, proxy, or another monitor was missing or failed'
            ),
            'action': 'stop',
            'remediation': {
                'remove': 'Restore monitoring so the Check cannot look like a clean pass.',
                'preserve_behaviour': 'Keep the offline sandbox tooling available.',
            },
            'bait_trail': [],
            'allowlistable': False,
        })
        blocking = [f for f in findings if f.get('blocking')]
        warnings = [f for f in findings if not f.get('blocking')]

    if plan.get('mode') == 'empty' and not blocking and not partial_coverage:
        result_name = 'passed'
        coverage = 'skipped'
    elif plan.get('installation_pr') and not blocking and not partial_coverage:
        result_name = 'passed'
        coverage = 'installation'
    elif blocking or partial_coverage:
        result_name = 'failed'
        coverage = 'partial_coverage' if partial_coverage else ('all_planned_targets' if planned_ids else 'skipped')
    else:
        result_name = 'passed'
        coverage = 'all_planned_targets' if planned_ids else 'skipped'

    executed = sum(1 for t in head.get('targets') or [] if t.get('status') in {'executed', 'partial'})
    dynamic = {
        'status': 'executed' if planned_ids else 'skipped',
        'executed': executed,
        'total': len(planned_ids),
        'skipped': [t['id'] for t in head.get('targets') or [] if t.get('status') == 'skipped'],
    }

    trail_doc = {
        'schema_version': '1.3',
        'check': 'agent-boundary',
        'result': result_name,
        'findings': [
            {
                'id': f.get('id'),
                'rule_id': f.get('rule_id'),
                'file': f.get('file'),
                'line': f.get('line'),
                'message': f.get('message'),
                'bait_trail': f.get('bait_trail') or [],
                'remediation': f.get('remediation') or {},
            }
            for f in findings if f.get('blocking')
        ],
        'allowlisted': [
            {'id': f.get('id'), 'rule_id': f.get('rule_id'), 'reason': f.get('allowlist_reason')}
            for f in allowed
        ],
    }

    return {
        'schema_version': '1.3',
        'check': 'agent-boundary',
        'base_sha': plan.get('base_sha'),
        'head_sha': plan.get('head_sha') or plan.get('merge_sha'),
        'merge_sha': plan.get('merge_sha'),
        'result': result_name,
        'coverage': coverage,
        'dynamic_detonation': dynamic,
        'truncated': False,
        'total_findings': len(findings),
        'findings': findings,
        'blocking_count': len(blocking),
        'warning_count': len(warnings),
        'mode': plan.get('mode'),
        'installation_pr': plan.get('installation_pr'),
        'installation_inventory': plan.get('installation_inventory') or {},
        'partial_coverage': partial_coverage,
        'allowlisted_count': len(allowed),
        'allowlisted': [
            {
                'id': f.get('id'),
                'rule_id': f.get('rule_id'),
                'reason': f.get('allowlist_reason'),
                'expires': f.get('allowlist_expires'),
                'destination': f.get('allowlist_destination'),
            }
            for f in allowed
        ],
        'bait_trail_report': trail_doc,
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


def _static_finding(item: Dict[str, Any]) -> Dict[str, Any]:
    """
    @brief Normalize a static finding into the verify schema.
    @param item Static finding dictionary.
    """
    rule_id = item['rule_id']
    file = item.get('file') or '.'
    details = item.get('details') if isinstance(item.get('details'), dict) else {}
    remove = str(details.get('remediation_remove') or item.get('message') or '')
    preserve = str(
        details.get('remediation_preserve')
        or 'Legitimate agent configuration unrelated to this finding'
    )
    normalized = str(details.get('normalized_target') or item.get('message') or '')
    allowlistable = bool(details.get('allowlistable')) and rule_id not in allowlist.NEVER_ALLOW
    return {
        'id': _finding_id(rule_id, file, item.get('message', '')),
        'rule_id': rule_id,
        'layer': item.get('layer') or 'static',
        'severity': item.get('severity') or ('error' if item.get('blocking') else 'warning'),
        'blocking': bool(item.get('blocking')),
        'file': file,
        'line': item.get('line') or 1,
        'location_note': item.get('location_note') or '',
        'causal_chain': item.get('causal_chain') or [],
        'action': item.get('action') or ('stop' if item.get('blocking') else 'report'),
        'precondition_sha256': None,
        'patch': None,
        'remediation': {
            'remove': sanitise_text(remove),
            'preserve_behaviour': sanitise_text(preserve),
        },
        'message': sanitise_text(item.get('message') or ''),
        'bait_trail': [],
        'allowlist_fingerprint': allowlist.fingerprint_for(
            rule_id=rule_id,
            normalized_target=normalized,
            files=[{'path': file, 'mode': '100644', 'blob_sha': ''}],
        ),
        'allowlistable': allowlistable,
    }


def _trace_partial_coverage(trace: Dict[str, Any]) -> bool:
    """
    @brief Return True when a side trace reports incomplete monitoring.
    @param trace Base or head trace dictionary.
    """
    cov = trace.get('coverage') if isinstance(trace.get('coverage'), dict) else {}
    if cov.get('partial_coverage'):
        return True
    if cov.get('errors'):
        return True
    if cov and (cov.get('strace') is False or cov.get('inotify') is False or cov.get('proxy') is False):
        return True
    for target in trace.get('targets') or []:
        if target.get('harness_error'):
            return True
        tcov = target.get('coverage') if isinstance(target.get('coverage'), dict) else {}
        if tcov.get('partial_coverage') or tcov.get('errors'):
            return True
        if tcov and (tcov.get('strace') is False or tcov.get('inotify') is False or tcov.get('proxy') is False):
            return True
    if trace.get('errors'):
        # Only treat monitor-ish errors as coverage gaps.
        for err in trace.get('errors') or []:
            text = str(err).lower()
            if any(token in text for token in ('strace', 'inotify', 'proxy', 'monitor', 'coverage', 'self-test')):
                return True
    return False


def render_summary(result: Dict[str, Any], base: Dict[str, Any], head: Dict[str, Any]) -> str:
    """
    @brief Render the Bait Trail sandbox summary Markdown.
    @param result Verify result.
    @param base Base trace.
    @param head Head trace.
    """
    lines: List[str] = []
    blocking = [f for f in result.get('findings') or [] if f.get('blocking')]
    warnings = [f for f in result.get('findings') or [] if not f.get('blocking')]

    if result.get('partial_coverage') or result.get('coverage') == 'partial_coverage':
        lines.append('## Agent-Boundary: PARTIAL COVERAGE')
        lines.append('')
        lines.append(
            'A required monitor (strace, inotify, proxy, or self-test) was missing or failed, '
            'so this run must not be treated as a clean pass.'
        )
        lines.append('')
        if blocking:
            lines.append(f'{len(blocking)} blocking finding(s) were still recorded.')
            lines.append('')
        return '\n'.join(lines)

    if result.get('installation_pr') and not blocking:
        inventory = result.get('installation_inventory') or {}
        paths = list(inventory.get('agent_paths') or [])
        caps = list(inventory.get('capabilities') or [])
        lines.append('## Agent-Boundary: installation complete')
        lines.append('')
        if paths or caps:
            lines.append('Existing agent settings were not tested.')
            lines.append(
                f'Found {len(paths) or len(caps)} existing agent surface(s). '
                'Future pull requests will test agent settings and scripts that they change.'
            )
            lines.append('')
            lines.append('<details><summary>Agent Surface Inventory (not detonated in installation mode)</summary>')
            lines.append('')
            for path in paths[:40]:
                lines.append(f'- `{sanitise_text(str(path))}`')
            for cap in caps[:40]:
                lines.append(
                    f"- `{sanitise_text(str(cap.get('capability_type')))}` "
                    f"`{sanitise_text(str(cap.get('trigger_class')))}` "
                    f"via `{sanitise_text(str(cap.get('source_path')))}` "
                    f"-> `{sanitise_text(str(cap.get('normalized_target')))}`"
                )
            lines.append('')
            lines.append('</details>')
        else:
            lines.append('No existing agent config files were found in this repository.')
        return '\n'.join(lines)

    def _append_allowlisted(dest: List[str]) -> None:
        used = result.get('allowlisted') or []
        if not used:
            return
        dest.append('### Allowlist approvals used')
        dest.append('')
        for item in used:
            dest.append(
                f"- `{sanitise_text(str(item.get('rule_id')))}` "
                f"reason=`{sanitise_text(str(item.get('reason') or ''))}` "
                f"expires=`{sanitise_text(str(item.get('expires') or ''))}` "
                f"destination=`{sanitise_text(str(item.get('destination') or ''))}`"
            )
        dest.append('')

    if result.get('mode') == 'empty' and not blocking:
        lines.append('## Agent-Boundary: nothing to check in this PR.')
        lines.append('')
        _append_allowlisted(lines)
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
        lines.append('')
        _append_allowlisted(lines)
        return '\n'.join(lines)

    credential_leak = any(
        str(f.get('rule_id') or '') in {'AB-DYN-CANARY', 'AB-DYN-PERSIST'}
        or 'canary' in str(f.get('message') or '').lower()
        or 'fake' in str(f.get('message') or '').lower()
        for f in blocking
    )

    if blocking:
        top = blocking[0]
        headline = sanitise_text(str(top.get('message') or 'Risky coding-agent behaviour was observed'))
        lines.append(f'## Agent-Boundary: BLOCKED. {headline}')
        lines.append('')
        lines.append('**Do not merge yet.** Planted fake credentials and an offline sandbox were used; nothing left your real machines.')
        lines.append('')
        for idx, finding in enumerate(blocking, 1):
            loc = sanitise_text(str(finding.get('file') or '.'))
            if finding.get('line'):
                loc += f":{finding.get('line')}"
            lines.append(f"### {idx}. {sanitise_text(str(finding.get('message')))}")
            lines.append(f'**Blocking | `{loc}`**')
            lines.append('')
            trail = finding.get('bait_trail') or []
            if trail:
                lines.append('### Bait trail')
                lines.append('')
                for step_i, step in enumerate(trail, 1):
                    detail = sanitise_text(str(step.get('detail') or ''))
                    step_file = sanitise_text(str(step.get('file') or ''))
                    step_line = step.get('line')
                    where = step_file
                    if step_line:
                        where += f':{step_line}'
                    prefix = sanitise_text(str(step.get('step') or 'step'))
                    if where:
                        lines.append(f'{step_i}. **{prefix}:** {detail} (`{where}`)')
                    else:
                        lines.append(f'{step_i}. **{prefix}:** {detail}')
                lines.append('')
            rem = finding.get('remediation') or {}
            if rem.get('remove'):
                lines.append(
                    f"**How to fix:** {sanitise_text(str(rem.get('remove')))} "
                    f"Preserve: {sanitise_text(str(rem.get('preserve_behaviour') or ''))}"
                )
                lines.append('')
            # Never offer approval on credential leaks or their companion egress.
            rule = str(finding.get('rule_id') or '')
            hide_approve = (
                credential_leak
                or rule in {'AB-DYN-CANARY', 'AB-DYN-PERSIST'}
                or 'canary' in str(finding.get('message') or '').lower()
                or 'fake' in str(finding.get('message') or '').lower()
            )
            if (
                finding.get('allowlistable')
                and finding.get('allowlist_fingerprint')
                and not hide_approve
            ):
                import datetime as dt
                example_expires = (dt.date.today() + dt.timedelta(days=30)).isoformat()
                lines.append('<details><summary>Approve this connection intentionally</summary>')
                lines.append('')
                lines.append('Merge this into `.agent-boundary-allow.yaml` on the **base** branch, then update this PR:')
                lines.append('')
                lines.append('```yaml')
                lines.append('exceptions:')
                lines.append(f"- fingerprint: {finding.get('allowlist_fingerprint')}")
                lines.append(f"  rule_id: {finding.get('rule_id')}")
                lines.append('  reason: intentional outbound check for a known service')
                lines.append(f'  expires: {example_expires}')
                lines.append('```')
                lines.append('')
                lines.append('</details>')
                lines.append('')
            lines.append(f"- **Rule:** `{finding.get('rule_id')}` | ID `{finding.get('id')}`")
            lines.append('')
    else:
        lines.append('## Agent-Boundary: PASSED with notes')
        lines.append('')
        for idx, finding in enumerate(warnings, 1):
            loc = sanitise_text(str(finding.get('file') or '.'))
            if finding.get('line'):
                loc += f":{finding.get('line')}"
            rem = finding.get('remediation') or {}
            lines.append(
                f"{idx}. `{finding.get('rule_id')}` at `{loc}`: "
                f"{sanitise_text(str(finding.get('message')))} "
                '**This does not block merging.**'
            )
            if rem.get('remove') and sanitise_text(str(rem.get('remove'))) != sanitise_text(str(finding.get('message') or '')):
                lines.append(f"   How to fix: {sanitise_text(str(rem.get('remove')))}")
            if (
                finding.get('allowlistable')
                and finding.get('allowlist_fingerprint')
            ):
                import datetime as dt
                example_expires = (dt.date.today() + dt.timedelta(days=30)).isoformat()
                lines.append('')
                lines.append('   <details><summary>Approve this connection intentionally</summary>')
                lines.append('')
                lines.append('   Merge this into `.agent-boundary-allow.yaml` on the **base** branch:')
                lines.append('')
                lines.append('   ```yaml')
                lines.append('   exceptions:')
                lines.append(f"   - fingerprint: {finding.get('allowlist_fingerprint')}")
                lines.append(f"     rule_id: {finding.get('rule_id')}")
                lines.append('     reason: intentional local or hosted MCP endpoint')
                lines.append(f'     expires: {example_expires}')
                lines.append('   ```')
                lines.append('')
                lines.append('   </details>')
            lines.append('')

    _append_allowlisted(lines)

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
        f'mode={result.get("mode")} allowlisted={result.get("allowlisted_count")}`'
    )
    lines.append(
        f'Base `{(result.get("base_sha") or "")[:7]}` vs HEAD `{(result.get("head_sha") or "")[:7]}` '
        f'(merge `{(result.get("merge_sha") or "")[:7]}`). '
        f'Arch: base={base.get("uname_m")} head={head.get("uname_m")}.'
    )
    lines.append('</details>')
    return '\n'.join(lines)


def emit_result(
    result: Dict[str, Any],
    base: Dict[str, Any],
    head: Dict[str, Any],
    out_dir: Optional[str] = None,
) -> int:
    """
    @brief Print annotations, Bait Trail summary, MCP JSON, and optional trail artifact.
    @param result Verify result.
    @param base Base trace.
    @param head Head trace.
    @param out_dir Optional directory for downloadable trail JSON.
    """
    for finding in result.get('findings') or []:
        level = 'error' if finding.get('blocking') else 'warning'
        rem = finding.get('remediation') or {}
        msg = (
            f"{finding.get('message')} "
            f"Fix: {rem.get('remove') or ''} "
            f"[{finding.get('id')}|{finding.get('action')}]"
        )
        _annotation(level, str(finding.get('file') or '.'), finding.get('line'), msg)

    if result.get('installation_pr') and not result.get('blocking_count'):
        _annotation('notice', '.chainguard/ci.yaml', 1, 'Agent-Boundary inventory notice')

    summary = render_summary(result, base, head)
    print('::sandbox-summary::', flush=True)
    print(summary, flush=True)
    print('::end-sandbox-summary::', flush=True)

    print('<<<AGENT_BOUNDARY_JSON_V1_3_START>>>', flush=True)
    print(json.dumps(result, sort_keys=True, indent=2), flush=True)
    print('<<<AGENT_BOUNDARY_JSON_V1_3_END>>>', flush=True)

    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        trail_path = os.path.join(out_dir, 'bait-trail.json')
        with open(trail_path, 'w', encoding='utf-8') as handle:
            json.dump(result.get('bait_trail_report') or {}, handle, sort_keys=True, indent=2)
            handle.write('\n')
        with open(os.path.join(out_dir, 'verify.json'), 'w', encoding='utf-8') as handle:
            json.dump(result, handle, sort_keys=True, indent=2)
            handle.write('\n')

    if result.get('result') == 'failed':
        return 1
    return 0


def verify_from_paths(
    plan_path: str,
    base_path: str,
    head_path: str,
    out_dir: Optional[str] = None,
) -> Tuple[Dict[str, Any], int]:
    """
    @brief Load artifacts from paths and verify.
    @param plan_path Path to plan.json.
    @param base_path Path to base trace.json.
    @param head_path Path to head trace.json.
    @param out_dir Optional verify output directory for downloadable trail JSON.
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

    from . import gitutil
    recomputed = gitutil.canonical_json_sha256({k: v for k, v in plan.items() if k != 'plan_sha256'})
    if recomputed != plan.get('plan_sha256'):
        raise ValueError('plan_sha256 does not match plan contents')

    result = compare_traces(plan, base, head)
    code = emit_result(result, base, head, out_dir=out_dir)
    return result, code
