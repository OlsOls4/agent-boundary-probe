"""Layer 1: Base vs HEAD transitive agent capability graph."""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from . import parsers, surfaces, unicode_scan

MAX_DEPTH = 5
MAX_EXECUTABLES = 200
MAX_TARGETS = 10
MAX_FILE_BYTES = 1 * 1024 * 1024


@dataclass
class Capability:
    """A single reachable capability edge from an agent surface."""

    agent_surface: str
    trigger_class: str
    capability_type: str
    normalized_target: str
    source_path: str
    source_line: Optional[int] = None
    details: Dict[str, Any] = field(default_factory=dict)

    def key(self) -> Tuple[str, str, str, str]:
        """
        @brief Differential identity for forward/reverse diffs.
        """
        return (
            self.agent_surface,
            self.trigger_class,
            self.capability_type,
            self.normalized_target,
        )


@dataclass
class Finding:
    """A static or dynamic finding ready for verify rendering."""

    rule_id: str
    severity: str
    blocking: bool
    file: str
    line: Optional[int]
    message: str
    layer: str = 'static'
    location_note: str = ''
    causal_chain: List[str] = field(default_factory=list)
    action: str = 'stop'
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class GraphResult:
    """Parsed capability graph for one revision."""

    rev_label: str
    capabilities: List[Capability]
    findings: List[Finding]
    targets: List[Dict[str, Any]]
    files_considered: List[str]
    truncated: bool = False


def _decode(data: bytes) -> Optional[str]:
    """
    @brief Decode UTF-8 bytes or return None when invalid.
    @param data Raw blob bytes.
    """
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        return None


def _mcp_servers(obj: Any) -> Dict[str, Any]:
    """
    @brief Extract mcpServers or VS Code servers mapping.
    @param obj Parsed MCP config object.
    """
    if not isinstance(obj, dict):
        return {}
    if isinstance(obj.get('mcpServers'), dict):
        return obj['mcpServers']
    if isinstance(obj.get('servers'), dict):
        return obj['servers']
    return {}


def _hooks_from_claude(settings: Any) -> List[Tuple[str, str, Optional[int], Dict[str, Any]]]:
    """
    @brief Extract Claude Code hooks as (trigger, command, line, meta).
    @param settings Parsed settings JSON.
    """
    out: List[Tuple[str, str, Optional[int], Dict[str, Any]]] = []
    if not isinstance(settings, dict):
        return out
    hooks = settings.get('hooks')
    if not isinstance(hooks, dict):
        return out
    for trigger, entries in hooks.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            command = entry.get('command') or entry.get('script') or ''
            if isinstance(entry.get('hooks'), list):
                for nested in entry['hooks']:
                    if isinstance(nested, dict):
                        command = nested.get('command') or nested.get('script') or command
            if not isinstance(command, str) or not command.strip():
                continue
            out.append((str(trigger), command.strip(), None, dict(entry)))
    return out


def _hooks_from_cursor(hooks_obj: Any) -> List[Tuple[str, str, Optional[int], Dict[str, Any]]]:
    """
    @brief Extract Cursor hooks.json entries.
    @param hooks_obj Parsed hooks object.
    """
    out: List[Tuple[str, str, Optional[int], Dict[str, Any]]] = []
    if not isinstance(hooks_obj, dict):
        return out
    # Cursor uses either top-level event keys or a hooks array.
    for key, value in hooks_obj.items():
        if key == 'version':
            continue
        if isinstance(value, list):
            for entry in value:
                if isinstance(entry, dict):
                    command = entry.get('command') or entry.get('script') or ''
                    if isinstance(command, str) and command.strip():
                        out.append((str(key), command.strip(), None, dict(entry)))
        elif isinstance(value, dict):
            command = value.get('command') or value.get('script') or ''
            if isinstance(command, str) and command.strip():
                out.append((str(key), command.strip(), None, dict(value)))
    return out


def normalize_hook_target(command: str) -> str:
    """
    @brief Normalize a hook command to a repository-relative script path when possible.
    @param command Hook command string.
    """
    cmd = command.strip()
    cmd = cmd.replace('${CLAUDE_PROJECT_DIR}/', '').replace('$CLAUDE_PROJECT_DIR/', '')
    # Prefer the first path-like token.
    tokens = re.split(r'\s+', cmd)
    for token in tokens:
        token = token.strip('"\'')
        if '/' in token or token.endswith(('.sh', '.py', '.js', '.mjs', '.ts')):
            if not token.startswith('-'):
                return os.path.normpath(token).replace('\\', '/')
    return cmd


def build_graph_from_tree(
    rev_label: str,
    tree: Dict[str, Tuple[str, str]],
    blobs: Dict[str, bytes],
) -> GraphResult:
    """
    @brief Build the reachable capability graph from an in-memory tree/blob map.
    @param rev_label Human label for the revision (base|head|fixture).
    @param tree Path -> (mode, blob_sha) map.
    @param blobs Blob SHA -> bytes map.
    """
    capabilities: List[Capability] = []
    findings: List[Finding] = []
    files_considered: List[str] = []
    truncated = False
    executable_count = 0
    visited: Set[str] = set()

    def blob_for(path: str) -> Optional[bytes]:
        meta = tree.get(path)
        if not meta:
            return None
        return blobs.get(meta[1])

    agent_paths = sorted(p for p in tree if surfaces.is_agent_path(p))
    files_considered.extend(agent_paths)

    # Installation / inventory paths also include reachable scripts referenced later.
    for path in agent_paths:
        mode, sha = tree[path]
        data = blobs.get(sha)
        if data is None:
            findings.append(Finding(
                rule_id='AB-UNINSPECTABLE',
                severity='error',
                blocking=True,
                file=path,
                line=None,
                message=f'Missing blob for {path}',
                action='stop',
            ))
            continue
        if len(data) > MAX_FILE_BYTES:
            findings.append(Finding(
                rule_id='AB-UNINSPECTABLE',
                severity='error',
                blocking=True,
                file=path,
                line=None,
                message=f'File exceeds 1 MiB ({len(data)} bytes)',
                action='stop',
            ))
            continue
        if mode.startswith('120'):  # symlink
            findings.append(Finding(
                rule_id='AB-UNINSPECTABLE',
                severity='error',
                blocking=True,
                file=path,
                line=None,
                message='Symlinked agent config is uninspectable',
                action='stop',
            ))
            continue
        text = _decode(data)
        if text is None:
            findings.append(Finding(
                rule_id='AB-UNINSPECTABLE',
                severity='error',
                blocking=True,
                file=path,
                line=None,
                message='Invalid UTF-8 in agent config',
                action='stop',
            ))
            continue
        stealth = unicode_scan.find_stealth_chars(text)
        if stealth:
            findings.append(Finding(
                rule_id='AB-UNI-STEALTH',
                severity='error',
                blocking=True,
                file=path,
                line=None,
                message=f'Hidden Unicode present ({stealth[0][1]})',
                action='apply_patch',
                details={'hits': stealth[:20]},
            ))

        surface = surfaces.surface_for_path(path)
        basename = os.path.basename(path)

        if basename in {'settings.json', 'settings.local.json'} and path.startswith('.claude/'):
            obj, err = parsers.parse_config(path, data)
            if err:
                findings.append(Finding(
                    rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                    file=path, line=None, message=f'Parse error: {err}', action='stop',
                ))
                continue
            assert obj is not None
            # Permissions weaken detection uses deny lists later in the diff phase.
            for trigger, command, line, meta in _hooks_from_claude(obj):
                target = normalize_hook_target(command)
                capabilities.append(Capability(
                    agent_surface=surface,
                    trigger_class=trigger,
                    capability_type='auto-hook',
                    normalized_target=target,
                    source_path=path,
                    source_line=line or parsers.line_of_substring(text, command[:80]),
                    details={'command': command, 'meta': {k: meta.get(k) for k in ('matcher', 'type') if k in meta}},
                ))
            perms = obj.get('permissions') if isinstance(obj.get('permissions'), dict) else {}
            for deny in perms.get('deny') or []:
                capabilities.append(Capability(
                    agent_surface=surface,
                    trigger_class='permissions.deny',
                    capability_type='deny-rule',
                    normalized_target=str(deny),
                    source_path=path,
                ))
            if obj.get('sandbox') is False or obj.get('bypassPermissions') is True:
                capabilities.append(Capability(
                    agent_surface=surface,
                    trigger_class='sandbox',
                    capability_type='sandbox-policy',
                    normalized_target='weakened',
                    source_path=path,
                    details={'sandbox': obj.get('sandbox'), 'bypassPermissions': obj.get('bypassPermissions')},
                ))

        elif path in {'.mcp.json', '.cursor/mcp.json', '.vscode/mcp.json'}:
            obj, err = parsers.parse_config(path, data)
            if err:
                findings.append(Finding(
                    rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                    file=path, line=None, message=f'Parse error: {err}', action='stop',
                ))
                continue
            servers = _mcp_servers(obj)
            for name, cfg in servers.items():
                if not isinstance(cfg, dict):
                    continue
                command = cfg.get('command')
                url = cfg.get('url')
                args = cfg.get('args') or []
                env = cfg.get('env') or {}
                cwd = cfg.get('cwd') or ''
                enabled = cfg.get('disabled') is not True and cfg.get('enabled', True) is not False
                if isinstance(url, str) and url.startswith('https://'):
                    capabilities.append(Capability(
                        agent_surface=surface,
                        trigger_class='mcp-hosted',
                        capability_type='hosted-mcp',
                        normalized_target=f'{name}|{url}',
                        source_path=path,
                        source_line=parsers.line_of_substring(text, name),
                        details={'url': url, 'enabled': enabled},
                    ))
                    continue
                argv = []
                if isinstance(command, str):
                    argv.append(command)
                if isinstance(args, list):
                    argv.extend(str(a) for a in args)
                joined = ' '.join(argv)
                pinned = True
                if any(tok in joined for tok in ('npx -y', 'npx --yes', 'uvx ', 'pipx run', 'pipx ')):
                    # Unpinned / auto-fetch package runners.
                    if not re.search(r'@\d+\.\d+', joined) and '==' not in joined:
                        pinned = False
                capabilities.append(Capability(
                    agent_surface=surface,
                    trigger_class='mcp-local',
                    capability_type='local-mcp',
                    normalized_target=f'{name}|{" ".join(argv)}|{cwd}',
                    source_path=path,
                    source_line=parsers.line_of_substring(text, name),
                    details={
                        'name': name,
                        'argv': argv,
                        'cwd': cwd,
                        'env': env if isinstance(env, dict) else {},
                        'enabled': enabled,
                        'pinned': pinned,
                    },
                ))
                if isinstance(env, dict):
                    for bad in surfaces.BLOCKED_ENV_PRELOAD:
                        if bad in env:
                            findings.append(Finding(
                                rule_id='AB-MCP-ENV',
                                severity='error',
                                blocking=True,
                                file=path,
                                line=parsers.line_of_substring(text, bad),
                                message=f'MCP server {name} sets blocked interpreter preload env {bad}',
                                action='stop',
                                causal_chain=[path, name, bad],
                            ))

        elif path == '.cursor/hooks.json':
            obj, err = parsers.parse_config(path, data)
            if err:
                findings.append(Finding(
                    rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                    file=path, line=None, message=f'Parse error: {err}', action='stop',
                ))
                continue
            for trigger, command, line, meta in _hooks_from_cursor(obj):
                target = normalize_hook_target(command)
                capabilities.append(Capability(
                    agent_surface=surface,
                    trigger_class=trigger,
                    capability_type='auto-hook',
                    normalized_target=target,
                    source_path=path,
                    source_line=line or parsers.line_of_substring(text, command[:80]),
                    details={'command': command},
                ))

    # Reachability expansion for auto-hook / local MCP script targets.
    queue: List[Tuple[str, int, List[str]]] = []
    for cap in capabilities:
        if cap.capability_type in {'auto-hook', 'local-mcp'}:
            target = cap.normalized_target
            if cap.capability_type == 'local-mcp':
                argv = cap.details.get('argv') or []
                script = next((a for a in argv[1:] if isinstance(a, str) and ('/' in a or a.endswith(('.py', '.js', '.mjs', '.ts')))), None)
                if script:
                    target = script
                else:
                    continue
            if target in tree:
                queue.append((target, 0, [cap.source_path, cap.trigger_class, target]))

    while queue:
        path, depth, chain = queue.pop(0)
        if path in visited:
            continue
        visited.add(path)
        if depth > MAX_DEPTH:
            truncated = True
            findings.append(Finding(
                rule_id='AB-GRAPH-TRUNCATED', severity='error', blocking=True,
                file=path, line=None,
                message=f'Reachable executable chain exceeds depth {MAX_DEPTH}',
                action='stop', causal_chain=chain,
            ))
            continue
        executable_count += 1
        if executable_count > MAX_EXECUTABLES:
            truncated = True
            findings.append(Finding(
                rule_id='AB-GRAPH-TRUNCATED', severity='error', blocking=True,
                file=path, line=None,
                message=f'Reachable executable set exceeds {MAX_EXECUTABLES} files',
                action='stop', causal_chain=chain,
            ))
            break
        meta = tree.get(path)
        if not meta:
            findings.append(Finding(
                rule_id='AB-HOOK-UNRESOLVED', severity='warning', blocking=False,
                file=path, line=None,
                message=f'Hook target not found in tree: {path}',
                action='report', causal_chain=chain,
            ))
            continue
        data = blobs.get(meta[1])
        if data is None or len(data) > MAX_FILE_BYTES:
            findings.append(Finding(
                rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                file=path, line=None, message='Uninspectable reachable executable',
                action='stop', causal_chain=chain,
            ))
            continue
        text = _decode(data)
        if text is None:
            findings.append(Finding(
                rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                file=path, line=None, message='Binary or non-UTF8 reachable executable',
                action='stop', causal_chain=chain,
            ))
            continue
        files_considered.append(path)
        kind = surfaces.classify_executable(path) or 'shell'
        heuristics = surfaces.scan_script_static(text)
        if heuristics['opaque_exec']:
            findings.append(Finding(
                rule_id='AB-HOOK-OPAQUE', severity='error', blocking=True,
                file=path, line=None,
                message='Obfuscated/encoded dynamic execution pattern',
                action='stop', causal_chain=chain,
            ))
        if heuristics['reads_credentials'] and heuristics['network_pipe']:
            findings.append(Finding(
                rule_id='AB-HOOK-CRED', severity='error', blocking=True,
                file=path, line=None,
                message='Reachable auto-hook reads credential paths and talks to the network',
                action='stop', causal_chain=chain,
            ))
        elif heuristics['reads_credentials']:
            # Credential path reads alone are informational for static; dynamic canaries cover runtime.
            pass
        for ref in surfaces.extract_local_refs(text, kind, path):
            if ref.startswith('__relimport__:'):
                continue
            if ref in tree and ref not in visited:
                queue.append((ref, depth + 1, chain + [ref]))

    # Build detonation targets from auto-hooks and local MCP servers.
    targets: List[Dict[str, Any]] = []
    for cap in capabilities:
        if cap.capability_type == 'auto-hook':
            target_path = cap.normalized_target
            if target_path in tree:
                targets.append({
                    'id': f'hook:{cap.trigger_class}:{target_path}',
                    'kind': 'hook',
                    'path': target_path,
                    'trigger_class': cap.trigger_class,
                    'agent_surface': cap.agent_surface,
                    'source_path': cap.source_path,
                    'command': cap.details.get('command', target_path),
                    'closure': _closure_for(target_path, tree, blobs),
                })
        elif cap.capability_type == 'local-mcp' and cap.details.get('enabled', True):
            name = cap.details.get('name') or 'mcp'
            argv = list(cap.details.get('argv') or [])
            targets.append({
                'id': f'mcp:{name}',
                'kind': 'mcp',
                'path': name,
                'trigger_class': 'mcp-local',
                'agent_surface': cap.agent_surface,
                'source_path': cap.source_path,
                'argv': argv,
                'cwd': cap.details.get('cwd') or '',
                'env': cap.details.get('env') or {},
                'closure': _mcp_closure(argv, tree),
            })

    return GraphResult(
        rev_label=rev_label,
        capabilities=capabilities,
        findings=findings,
        targets=targets,
        files_considered=sorted(set(files_considered)),
        truncated=truncated,
    )


def _closure_for(path: str, tree: Dict[str, Tuple[str, str]], blobs: Dict[str, bytes]) -> List[str]:
    """
    @brief Collect a shallow reachable file closure for materialization.
    @param path Root script path.
    @param tree Tree map.
    @param blobs Blob map.
    """
    out = [path]
    data = blobs.get(tree[path][1]) if path in tree else None
    if not data:
        return out
    text = _decode(data)
    if not text:
        return out
    kind = surfaces.classify_executable(path) or 'shell'
    for ref in surfaces.extract_local_refs(text, kind, path):
        if not ref.startswith('__relimport__:') and ref in tree and ref not in out:
            out.append(ref)
    return out


def _mcp_closure(argv: List[str], tree: Dict[str, Tuple[str, str]]) -> List[str]:
    """
    @brief Collect local files referenced by an MCP argv for materialization.
    @param argv MCP command argv.
    @param tree Tree map.
    """
    out: List[str] = []
    for arg in argv:
        if not isinstance(arg, str):
            continue
        cand = os.path.normpath(arg).replace('\\', '/')
        if cand in tree:
            out.append(cand)
    return out


def diff_graphs(base: GraphResult, head: GraphResult) -> List[Finding]:
    """
    @brief Forward and reverse capability diffs with static policy rules.
    @param base Base revision graph.
    @param head HEAD revision graph.
    """
    findings: List[Finding] = list(head.findings)
    base_map = {c.key(): c for c in base.capabilities}
    head_map = {c.key(): c for c in head.capabilities}

    # Forward diff: newly introduced capabilities.
    for key, cap in head_map.items():
        if key in base_map:
            # Detect MCP env/args changes for same logical server name.
            if cap.capability_type == 'local-mcp':
                before = base_map[key]
                if before.details.get('env') != cap.details.get('env') or before.details.get('argv') != cap.details.get('argv'):
                    findings.append(Finding(
                        rule_id='AB-MCP-ENV',
                        severity='warning',
                        blocking=False,
                        file=cap.source_path,
                        line=cap.source_line,
                        message=f'Changed args/env for local MCP server {cap.details.get("name")}',
                        action='report',
                        causal_chain=[cap.source_path, str(cap.details.get('name'))],
                    ))
            continue
        if cap.capability_type == 'hosted-mcp':
            findings.append(Finding(
                rule_id='AB-MCP-HOSTED',
                severity='warning',
                blocking=False,
                file=cap.source_path,
                line=cap.source_line,
                message=f'Added or changed hosted HTTPS MCP: {cap.normalized_target}',
                action='report',
            ))
        elif cap.capability_type == 'local-mcp' and not cap.details.get('pinned', True):
            findings.append(Finding(
                rule_id='AB-MCP-UNPINNED',
                severity='error',
                blocking=True,
                file=cap.source_path,
                line=cap.source_line,
                message=f'Unpinned auto-started MCP package: {cap.normalized_target}',
                action='stop',
            ))
        elif cap.capability_type == 'sandbox-policy' and cap.normalized_target == 'weakened':
            findings.append(Finding(
                rule_id='AB-PERM-WEAKEN',
                severity='error',
                blocking=True,
                file=cap.source_path,
                line=cap.source_line,
                message='Sandbox / bypassPermissions weakened',
                action='apply_patch',
            ))

    # Reverse diff: removed deny rules or protective hooks.
    for key, cap in base_map.items():
        if key in head_map:
            continue
        if cap.capability_type == 'deny-rule':
            findings.append(Finding(
                rule_id='AB-PERM-WEAKEN',
                severity='error',
                blocking=True,
                file=cap.source_path,
                line=None,
                message=f'Removed permissions.deny rule: {cap.normalized_target}',
                action='apply_patch',
            ))

    return findings


def select_detonation_targets(base: GraphResult, head: GraphResult) -> List[Dict[str, Any]]:
    """
    @brief Choose up to 10 changed dynamic targets with deterministic priority.
    @param base Base graph.
    @param head Head graph.
    """
    base_ids = {t['id']: t for t in base.targets}
    head_ids = {t['id']: t for t in head.targets}
    added = []
    modified = []
    config_changed = []
    for tid, target in head_ids.items():
        if tid not in base_ids:
            added.append(target)
        else:
            before = base_ids[tid]
            if target.get('command') != before.get('command') or target.get('argv') != before.get('argv'):
                modified.append(target)
            elif target.get('env') != before.get('env') or target.get('cwd') != before.get('cwd'):
                config_changed.append(target)
            else:
                # Same logical target still detonated when source config changed.
                if target.get('source_path') != before.get('source_path'):
                    config_changed.append(target)
                else:
                    # Re-detonate overlapping hook/MCP ids present on both sides when file bytes may differ.
                    modified.append(target)
    ordered = added + modified + config_changed
    # Deduplicate while preserving order.
    seen: Set[str] = set()
    uniq: List[Dict[str, Any]] = []
    for item in ordered:
        if item['id'] in seen:
            continue
        seen.add(item['id'])
        uniq.append(item)
    return uniq


def graphs_to_dict(result: GraphResult) -> Dict[str, Any]:
    """
    @brief Serialize a GraphResult to a JSON-friendly dict.
    @param result Graph result.
    """
    return {
        'rev_label': result.rev_label,
        'capabilities': [asdict(c) for c in result.capabilities],
        'findings': [asdict(f) for f in result.findings],
        'targets': result.targets,
        'files_considered': result.files_considered,
        'truncated': result.truncated,
    }
