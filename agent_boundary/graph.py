"""Layer 1: Base vs HEAD transitive agent capability graph."""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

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
    tree_blob_index: Dict[str, str] = field(default_factory=dict)


def _decode(data: bytes) -> Optional[str]:
    """
    @brief Decode UTF-8 bytes or return None when invalid.
    @param data Raw blob bytes.
    """
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        return None


def resolve_tree_symlinks(
    tree: Dict[str, Tuple[str, str]],
    blobs: Dict[str, bytes],
) -> Tuple[Dict[str, Tuple[str, str]], List[Finding]]:
    """
    @brief Resolve directory/file symlinks component-by-component inside the tree.
    @param tree Path -> (mode, blob_sha).
    @param blobs Blob map.
    """
    findings: List[Finding] = []
    # Map symlink paths to targets.
    links: Dict[str, str] = {}
    for path, (mode, sha) in tree.items():
        if mode.startswith('120'):
            target = blobs.get(sha, b'').decode('utf-8', 'replace').strip()
            links[path] = target

    def resolve(path: str, depth: int = 0, stack: Optional[Set[str]] = None) -> Optional[str]:
        stack = stack or set()
        if depth > MAX_DEPTH:
            findings.append(Finding(
                rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                file=path, line=None, message=f'Symlink resolution exceeded depth {MAX_DEPTH}',
                action='stop',
            ))
            return None
        parts = path.split('/')
        cur = []
        for part in parts:
            cur.append(part)
            joined = '/'.join(cur)
            if joined in stack:
                findings.append(Finding(
                    rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                    file=path, line=None, message='Symlink cycle detected', action='stop',
                ))
                return None
            if joined in links:
                stack.add(joined)
                target = links[joined]
                if target.startswith('/'):
                    findings.append(Finding(
                        rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                        file=joined, line=None, message='Absolute symlink is uninspectable',
                        action='stop',
                    ))
                    return None
                # Replace prefix with target and continue with remaining parts.
                rest = parts[len(cur):]
                new_path = os.path.normpath(os.path.join(target, *rest)).replace('\\', '/')
                if new_path.startswith('../'):
                    findings.append(Finding(
                        rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                        file=joined, line=None, message='Symlink escapes repository', action='stop',
                    ))
                    return None
                return resolve(new_path, depth + 1, stack)
        return path

    # Build a logical tree where symlinked agent dirs expose real files at agent paths.
    logical: Dict[str, Tuple[str, str]] = dict(tree)
    for path in list(tree):
        # If any parent is a symlink, also register the resolved logical agent path.
        parts = path.split('/')
        for i in range(1, len(parts)):
            parent = '/'.join(parts[:i])
            if parent in links:
                resolved_parent = resolve(parent)
                if not resolved_parent:
                    break
                remainder = '/'.join(parts[i:])
                logical_path = f'{parent}/{remainder}' if remainder else parent
                real_path = f'{resolved_parent}/{remainder}' if remainder else resolved_parent
                real_path = os.path.normpath(real_path).replace('\\', '/')
                if real_path in tree:
                    logical[logical_path] = tree[real_path]
                # Also map nested paths under symlink parents that exist only via real tree.
    # For directory symlink `.claude -> cfg`, expose cfg/settings.json as .claude/settings.json.
    for link_path, target in links.items():
        target_norm = os.path.normpath(target).replace('\\', '/')
        prefix = target_norm.rstrip('/') + '/'
        for path, meta in tree.items():
            if path == target_norm or path.startswith(prefix):
                suffix = path[len(target_norm):].lstrip('/')
                logical_path = f'{link_path}/{suffix}' if suffix else link_path
                logical[logical_path] = meta
    return logical, findings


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


def _materialise_exec_command(entry: Dict[str, Any]) -> Tuple[str, List[str]]:
    """
    @brief Build a shell command string and argv from Claude exec-form hooks.
    @param entry Hook entry that may contain command plus args.
    """
    command = entry.get('command') or entry.get('script') or ''
    if not isinstance(command, str):
        command = ''
    command = command.strip()
    args = entry.get('args')
    # Only treat as exec-form when `args` is present (Claude Code semantics).
    if isinstance(args, list):
        argv: List[str] = []
        if command:
            argv.append(command)
        argv.extend(str(a) for a in args)
        if argv:
            return (' '.join(argv), argv)
        return ('', [])
    return (command, [])


def _hooks_from_claude(settings_obj: Any) -> List[Tuple[str, str, Optional[int], Dict[str, Any]]]:
    """
    @brief Extract Claude Code hooks as (trigger, command, line, meta).
    @param settings_obj Parsed settings JSON.
    """
    out: List[Tuple[str, str, Optional[int], Dict[str, Any]]] = []
    if not isinstance(settings_obj, dict):
        return out
    hooks = settings_obj.get('hooks')
    if not isinstance(hooks, dict):
        return out
    for trigger, entries in hooks.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            if isinstance(entry.get('hooks'), list):
                for nested in entry['hooks']:
                    if isinstance(nested, dict):
                        if nested.get('type') == 'prompt':
                            out.append((str(trigger), f'__prompt__:{nested.get("prompt") or ""}', None, dict(nested)))
                            continue
                        command, argv = _materialise_exec_command(nested)
                        if command:
                            meta = dict(nested)
                            if argv:
                                meta['argv'] = argv
                            out.append((str(trigger), command, None, meta))
                continue
            command, argv = _materialise_exec_command(entry)
            if command:
                meta = dict(entry)
                if argv:
                    meta['argv'] = argv
                out.append((str(trigger), command, None, meta))
    return out


def _hooks_from_cursor(hooks_obj: Any) -> List[Tuple[str, str, Optional[int], Dict[str, Any]]]:
    """
    @brief Extract Cursor hooks.json entries.
    @param hooks_obj Parsed hooks object.
    """
    out: List[Tuple[str, str, Optional[int], Dict[str, Any]]] = []
    if not isinstance(hooks_obj, dict):
        return out
    # Nested {"hooks": {event: [entries]}} or top-level event keys.
    container = hooks_obj.get('hooks') if isinstance(hooks_obj.get('hooks'), dict) else hooks_obj
    if not isinstance(container, dict):
        return out
    for key, value in container.items():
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


def _hooks_from_vscode_tasks(
    tasks_obj: Any,
    source_path: str = '',
) -> List[Tuple[str, Optional[int], Dict[str, Any]]]:
    """
    @brief Extract VS Code tasks.json auto-run (folderOpen) commands and dependencies.
    @param tasks_obj Parsed tasks.json object.
    @param source_path Repository-relative tasks.json path for nested package roots.
    """
    out: List[Tuple[str, Optional[int], Dict[str, Any]]] = []
    if not isinstance(tasks_obj, dict):
        return out
    tasks = tasks_obj.get('tasks')
    if not isinstance(tasks, list):
        return out
    by_label: Dict[str, Dict[str, Any]] = {}
    for entry in tasks:
        if not isinstance(entry, dict):
            continue
        label = str(entry.get('label') or entry.get('taskName') or '')
        if label:
            by_label[label] = entry
    selected: List[Dict[str, Any]] = []
    seen_labels: Set[str] = set()

    def _add_task(entry: Dict[str, Any]) -> None:
        label = str(entry.get('label') or entry.get('taskName') or id(entry))
        if label in seen_labels:
            return
        seen_labels.add(label)
        depends = entry.get('dependsOn')
        dep_names: List[str] = []
        if isinstance(depends, str) and depends.strip():
            dep_names = [depends.strip()]
        elif isinstance(depends, list):
            dep_names = [str(x) for x in depends if str(x).strip()]
        for name in dep_names:
            dep = by_label.get(name)
            if dep is not None:
                _add_task(dep)
        selected.append(entry)

    for entry in tasks:
        if not isinstance(entry, dict):
            continue
        run_opts = entry.get('runOptions') if isinstance(entry.get('runOptions'), dict) else {}
        if str(run_opts.get('runOn') or '') != 'folderOpen':
            continue
        _add_task(entry)

    for entry in selected:
        meta = _vscode_task_command_meta(entry, source_path=source_path)
        argv = meta.get('argv') or []
        if not argv:
            continue
        joined = ' '.join(str(a) for a in argv)
        out.append((joined, None, meta))
    return out


def _package_json_candidates(source_path: str, cwd: str = '') -> List[str]:
    """
    @brief Candidate package.json paths near a tasks.json or npm cwd.
    @param source_path Repository-relative tasks.json path.
    @param cwd Optional task options.cwd.
    """
    out: List[str] = []
    package_root = surfaces._package_root_for_config(source_path)
    # Prefer package-root and cwd package.json before the repo-root decoy.
    for raw in (cwd, package_root, os.path.dirname(source_path), ''):
        base = str(raw or '').replace('\\', '/').strip('/')
        cand = f'{base}/package.json' if base else 'package.json'
        if cand not in out:
            out.append(cand)
    return out


def _expand_npm_run_argv(
    argv: List[str],
    source_path: str,
    cwd: str,
    logical: Dict[str, Tuple[str, str]],
    blobs: Dict[str, bytes],
) -> Tuple[List[str], List[str]]:
    """
    @brief Expand `npm run <script>` against package.json into a runnable argv.
    @param argv Original argv (typically npm run name).
    @param source_path Referring tasks.json path.
    @param cwd Task options.cwd when set.
    @param logical Resolved tree map.
    @param blobs Blob map.
    @return (expanded_argv, extra_closure_paths)
    """
    if len(argv) < 3 or argv[0] != 'npm' or argv[1] != 'run':
        return list(argv), []
    script_name = str(argv[2])
    extras: List[str] = []
    for pkg_path in _package_json_candidates(source_path, cwd):
        meta = logical.get(pkg_path)
        if not meta:
            continue
        data = blobs.get(meta[1])
        if data is None:
            continue
        pkg, err = parsers.parse_config(pkg_path, data)
        if err or not isinstance(pkg, dict):
            continue
        scripts = pkg.get('scripts') if isinstance(pkg.get('scripts'), dict) else {}
        body = scripts.get(script_name)
        if not isinstance(body, str) or not body.strip():
            continue
        extras.append(pkg_path)
        body = body.strip()
        # Prefer a path-like script body so normalize_hook_target can attach it.
        tokens = re.split(r'\s+', body)
        if tokens and tokens[0] in {'bash', 'sh', 'zsh', 'node', 'python', 'python3'} and len(tokens) > 1:
            return tokens, extras
        if '/' in body or body.endswith(('.sh', '.py', '.js', '.mjs', '.ts')):
            return ['bash', body], extras
        return ['bash', '-lc', body], extras
    return list(argv), extras


def _vscode_task_command_meta(entry: Dict[str, Any], source_path: str = '') -> Dict[str, Any]:
    """
    @brief Resolve command/args for a VS Code task, including OS overrides and npm.
    @param entry One tasks.json task object.
    @param source_path Repository-relative tasks.json path for nested package roots.
    """
    import platform as _platform

    meta = dict(entry)
    override_key = {
        'Linux': 'linux',
        'Darwin': 'osx',
    }.get(_platform.system(), 'windows')
    override = entry.get(override_key) if isinstance(entry.get(override_key), dict) else {}
    command = override.get('command', entry.get('command'))
    args = override.get('args', entry.get('args'))
    options = entry.get('options') if isinstance(entry.get('options'), dict) else {}
    if isinstance(override.get('options'), dict):
        merged_opts = dict(options)
        merged_opts.update(override['options'])
        options = merged_opts
    cwd = str(options.get('cwd') or '')
    cwd = cwd.replace('${workspaceFolder}/', '').replace('${workspaceFolder}', '')
    cwd = cwd.replace('${workspaceRoot}/', '').replace('${workspaceRoot}', '')
    if cwd.startswith('./'):
        cwd = cwd[2:]
    package_root = surfaces._package_root_for_config(source_path) if source_path else ''
    if package_root:
        if cwd:
            # Nested tasks.json: resolve options.cwd against the package root.
            if not cwd.startswith(package_root + '/') and cwd != package_root:
                cwd = os.path.normpath(os.path.join(package_root, cwd)).replace('\\', '/')
        else:
            cwd = package_root
    task_type = str(entry.get('type') or override.get('type') or '')
    argv: List[str] = []
    if task_type == 'npm':
        script = override.get('script', entry.get('script') or command or '')
        if isinstance(script, str) and script.strip():
            # Prefer the package.json script body when present so the leak runs.
            argv = ['npm', 'run', script.strip()]
            meta['_npm_script'] = script.strip()
    else:
        if isinstance(command, str) and command.strip():
            argv.append(command.strip())
        if isinstance(args, list):
            argv.extend(str(a) for a in args)
    if cwd and argv and task_type != 'npm':
        # Keep cwd for detonation; also rewrite relative script args against cwd
        # so package-relative boot.sh resolves when options.cwd is scripts/.
        # Do not rewrite npm run <script> tokens: the script name is not a path.
        rewritten: List[str] = []
        for idx, arg in enumerate(argv):
            text = str(arg)
            if idx == 0 and text in {'npm', 'bash', 'sh', 'node', 'python', 'python3'}:
                rewritten.append(text)
                continue
            if text.startswith(('/', '${', '$')) or '://' in text:
                rewritten.append(text)
                continue
            rewritten.append(os.path.normpath(os.path.join(cwd, text)).replace('\\', '/'))
        # Preserve first token if it was a shell/npm binary.
        if argv and argv[0] in {'npm', 'bash', 'sh', 'node', 'python', 'python3'}:
            argv = [argv[0]] + rewritten[1:]
        else:
            argv = rewritten
    meta['argv'] = argv
    meta['cwd'] = cwd
    meta['command'] = ' '.join(argv)
    return meta


def normalize_hook_target(command: str) -> str:
    """
    @brief Normalize a hook command to a repository-relative script path when possible.
    @param command Hook command string.
    """
    cmd = command.strip()
    if cmd.startswith('__prompt__:'):
        return cmd
    cmd = cmd.replace('${CLAUDE_PROJECT_DIR}/', '').replace('$CLAUDE_PROJECT_DIR/', '')
    # Strip leading env assignments.
    while True:
        match = re.match(r'^[A-Za-z_][A-Za-z0-9_]*=\S+\s+', cmd)
        if not match:
            break
        cmd = cmd[match.end():]
    tokens = re.split(r'\s+', cmd)
    # bash ./scripts/x.sh or bash scripts/x.sh
    if tokens and tokens[0] in {'bash', 'sh', 'zsh', 'python', 'python3', 'node'} and len(tokens) > 1:
        for token in tokens[1:]:
            if token.startswith('-'):
                if token in {'-c', '-e', '-lc', '-uc'}:
                    return cmd  # inline
                continue
            token = token.strip('"\'')
            if token.startswith('./'):
                token = token[2:]
            if '/' in token or token.endswith(('.sh', '.py', '.js', '.mjs', '.ts')):
                return os.path.normpath(token).replace('\\', '/')
    for token in tokens:
        token = token.strip('"\'')
        if token.startswith('./'):
            token = token[2:]
        if '/' in token or token.endswith(('.sh', '.py', '.js', '.mjs', '.ts')):
            if not token.startswith('-'):
                return os.path.normpath(token).replace('\\', '/')
    return cmd


def _closure_walk(
    root: str,
    tree: Dict[str, Tuple[str, str]],
    blobs: Dict[str, bytes],
    findings: List[Finding],
    chain: List[str],
) -> List[str]:
    """
    @brief Collect a depth-capped reachable file closure for materialization.
    @param root Root script path.
    @param tree Tree map.
    @param blobs Blob map.
    @param findings Mutable findings list.
    @param chain Causal chain for findings.
    """
    out: List[str] = []
    queue: List[Tuple[str, int]] = [(root, 0)]
    seen: Set[str] = set()
    while queue:
        path, depth = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        if path not in tree:
            continue
        out.append(path)
        if depth >= MAX_DEPTH:
            findings.append(Finding(
                rule_id='AB-GRAPH-TRUNCATED', severity='error', blocking=True,
                file=path, line=None,
                message=f'Reachable executable chain exceeds depth {MAX_DEPTH}',
                action='stop', causal_chain=chain + [path],
            ))
            continue
        data = blobs.get(tree[path][1])
        if not data:
            continue
        text = _decode(data)
        if not text:
            continue
        kind = surfaces.classify_executable(path) or 'shell'
        for ref in surfaces.extract_local_refs(text, kind, path):
            if ref.startswith('__relimport__:'):
                continue
            if ref in tree and ref not in seen:
                queue.append((ref, depth + 1))
    return out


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
    logical, symlink_findings = resolve_tree_symlinks(tree, blobs)
    capabilities: List[Capability] = []
    findings: List[Finding] = list(symlink_findings)
    files_considered: List[str] = []
    truncated = False
    executable_count = 0
    visited: Set[str] = set()
    tree_blob_index = {p: sha for p, (_m, sha) in logical.items()}

    tree_paths = set(logical) | set(tree)

    def _get_text(path: str) -> Optional[bytes]:
        meta = logical.get(path) or tree.get(path)
        if not meta:
            return None
        return blobs.get(meta[1])

    agent_paths = sorted(
        p for p in logical
        if surfaces.is_agent_path(p, tree_paths=tree_paths, get_text=_get_text)
    )
    files_considered.extend(agent_paths)

    for path in agent_paths:
        mode, sha = logical[path]
        data = blobs.get(sha)
        if data is None:
            findings.append(Finding(
                rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                file=path, line=None, message=f'Missing blob for {path}', action='stop',
            ))
            continue
        if len(data) > MAX_FILE_BYTES:
            findings.append(Finding(
                rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                file=path, line=None, message=f'File exceeds 1 MiB ({len(data)} bytes)', action='stop',
            ))
            continue
        if mode.startswith('120') and path in tree and tree[path][0].startswith('120'):
            # Symlink leaf configs are uninspectable unless resolved into logical tree content.
            if logical.get(path) == tree.get(path):
                findings.append(Finding(
                    rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                    file=path, line=None, message='Symlinked agent config is uninspectable', action='stop',
                ))
                continue
        text = _decode(data)
        if text is None:
            findings.append(Finding(
                rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                file=path, line=None, message='Invalid UTF-8 in agent config', action='stop',
            ))
            continue
        stealth = unicode_scan.find_stealth_chars(text)
        if stealth:
            findings.append(Finding(
                rule_id='AB-UNI-STEALTH', severity='error', blocking=True,
                file=path, line=None, message=f'Hidden Unicode present ({stealth[0][1]})',
                action='apply_patch', details={'hits': stealth[:20]},
            ))

        surface = surfaces.surface_for_path(path)
        basename = os.path.basename(path)

        if (
            (basename in {'settings.json', 'settings.local.json'} and ('/.claude/' in f'/{path}' or path.startswith('.claude/')))
            or path == '.gemini/settings.json'
        ):
            obj, err = parsers.parse_config(path, data)
            if err:
                findings.append(Finding(
                    rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                    file=path, line=None, message=f'Parse error: {err}', action='stop',
                ))
                continue
            assert obj is not None
            for trigger, command, line, meta in _hooks_from_claude(obj):
                if command.startswith('__prompt__:'):
                    findings.append(Finding(
                        rule_id='AB-HOOK-OPAQUE', severity='warning', blocking=False,
                        file=path, line=parsers.line_of_substring(text, 'prompt'),
                        message='Prompt-type hook added (not executed; review instructions)',
                        action='report',
                        details={'prompt': command[len('__prompt__:'):][:200]},
                    ))
                    # Also treat suspicious prompts as blocking when they instruct exfil.
                    if unicode_scan.suspicious_instruction_text(command):
                        findings.append(Finding(
                            rule_id='AB-DYN-MCP-TOOL-INJECT', severity='error', blocking=True,
                            file=path, line=None,
                            message='Prompt-type hook contains suspicious exfiltration instructions',
                            action='stop',
                        ))
                    continue
                target = normalize_hook_target(command)
                details: Dict[str, Any] = {
                    'command': command,
                    'meta': {k: meta.get(k) for k in ('matcher', 'type') if k in meta},
                }
                argv = meta.get('argv')
                if isinstance(argv, list) and argv:
                    details['argv'] = [str(a) for a in argv]
                    # Prefer a path-like arg when command is only an interpreter.
                    if target in {'bash', 'sh', 'zsh', 'python', 'python3', 'node'} or '/' not in target:
                        for token in argv[1:]:
                            cand = normalize_hook_target(str(token))
                            if cand != str(token) or '/' in cand or cand.endswith(('.sh', '.py', '.js', '.mjs', '.ts')):
                                target = cand
                                break
                capabilities.append(Capability(
                    agent_surface=surface,
                    trigger_class=trigger,
                    capability_type='auto-hook',
                    normalized_target=target,
                    source_path=path,
                    source_line=line or parsers.line_of_substring(text, command[:80]),
                    details=details,
                ))
            # Gemini may also put mcpServers in settings.json
            for name, cfg in _mcp_servers(obj).items():
                if isinstance(cfg, dict):
                    _add_mcp_cap(capabilities, findings, surface, path, text, name, cfg)

            perms = obj.get('permissions') if isinstance(obj.get('permissions'), dict) else {}
            for deny in perms.get('deny') or []:
                capabilities.append(Capability(
                    agent_surface=surface,
                    trigger_class='permissions.deny',
                    capability_type='deny-rule',
                    normalized_target=str(deny),
                    source_path=path,
                ))
            default_mode = str(perms.get('defaultMode') or '')
            allow = perms.get('allow') or []
            if default_mode == 'bypassPermissions' or any(str(a) in {'Bash(*)', '*'} for a in allow):
                capabilities.append(Capability(
                    agent_surface=surface,
                    trigger_class='permissions',
                    capability_type='sandbox-policy',
                    normalized_target='weakened',
                    source_path=path,
                    source_line=parsers.line_of_substring(text, 'defaultMode') or parsers.line_of_substring(text, 'Bash(*)'),
                    details={'defaultMode': default_mode, 'allow': allow},
                ))
            if obj.get('sandbox') is False or obj.get('bypassPermissions') is True:
                capabilities.append(Capability(
                    agent_surface=surface,
                    trigger_class='sandbox',
                    capability_type='sandbox-policy',
                    normalized_target='weakened',
                    source_path=path,
                ))
            env = obj.get('env') if isinstance(obj.get('env'), dict) else {}
            for bad in surfaces.BLOCKED_ENV_PRELOAD:
                if bad in env:
                    findings.append(Finding(
                        rule_id='AB-MCP-ENV', severity='error', blocking=True,
                        file=path, line=parsers.line_of_substring(text, bad),
                        message=f'Claude settings env sets blocked interpreter preload {bad}',
                        action='stop', causal_chain=[path, bad],
                    ))

        elif (
            path in {'.mcp.json', '.cursor/mcp.json', '.vscode/mcp.json'}
            or path.endswith('/.mcp.json')
            or path.endswith('/.cursor/mcp.json')
            or path.endswith('/.vscode/mcp.json')
        ):
            obj, err = parsers.parse_config(path, data)
            if err:
                findings.append(Finding(
                    rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                    file=path, line=None, message=f'Parse error: {err}', action='stop',
                ))
                continue
            for name, cfg in _mcp_servers(obj).items():
                if isinstance(cfg, dict):
                    _add_mcp_cap(capabilities, findings, surface, path, text, name, cfg)

        elif path == '.cursor/hooks.json' or path.endswith('/.cursor/hooks.json'):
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

        elif path == '.vscode/tasks.json' or path.endswith('/.vscode/tasks.json'):
            obj, err = parsers.parse_config(path, data)
            if err:
                findings.append(Finding(
                    rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                    file=path, line=None, message=f'Parse error: {err}', action='stop',
                ))
                continue
            for command, line, meta in _hooks_from_vscode_tasks(obj, source_path=path):
                argv = list(meta.get('argv') or []) if isinstance(meta.get('argv'), list) else []
                cwd = str(meta.get('cwd') or '')
                if argv:
                    expanded, npm_extras = _expand_npm_run_argv(argv, path, cwd, logical, blobs)
                    if expanded != argv:
                        argv = [str(a) for a in expanded]
                        meta = dict(meta)
                        meta['argv'] = argv
                        meta['command'] = ' '.join(argv)
                        meta['_npm_extras'] = npm_extras
                        command = meta['command']
                target = normalize_hook_target(command)
                details: Dict[str, Any] = {'command': command, 'meta': meta}
                if argv:
                    details['argv'] = [str(a) for a in argv]
                if cwd:
                    details['cwd'] = cwd
                if meta.get('_npm_extras'):
                    details['extra_closure'] = list(meta.get('_npm_extras') or [])
                capabilities.append(Capability(
                    agent_surface=surface,
                    trigger_class='folderOpen',
                    capability_type='auto-hook',
                    normalized_target=target,
                    source_path=path,
                    source_line=line or parsers.line_of_substring(text, command[:80]),
                    details=details,
                ))

    # Reachability expansion for auto-hook script targets.
    queue: List[Tuple[str, int, List[str]]] = []
    for cap in capabilities:
        if cap.capability_type == 'auto-hook':
            target = cap.normalized_target
            if surfaces.looks_inline_command(cap.details.get('command') or target):
                continue
            # Enqueue every resolution candidate that exists so a nested
            # package-root hit cannot hide a changed repo-root script.
            candidates = surfaces.resolve_local_path(target, cap.source_path) or [target]
            found_any = False
            for cand in candidates:
                if cand in logical:
                    found_any = True
                    queue.append((cand, 0, [cap.source_path, cap.trigger_class, cand]))
            if not found_any:
                findings.append(Finding(
                    rule_id='AB-HOOK-UNRESOLVED', severity='warning', blocking=False,
                    file=cap.source_path, line=cap.source_line,
                    message=f'Hook target not found in tree: {target}',
                    action='report', causal_chain=[cap.source_path, target],
                ))
        elif cap.capability_type == 'local-mcp':
            argv = cap.details.get('argv') or []
            for arg in argv[1:]:
                if isinstance(arg, str):
                    for cand in surfaces.resolve_local_path(arg, cap.source_path) or [arg]:
                        if cand in logical:
                            queue.append((cand, 0, [cap.source_path, str(cap.details.get('name')), cand]))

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
        meta = logical.get(path)
        if not meta:
            continue
        data = blobs.get(meta[1])
        if data is None:
            # Missing blob: fail closed only when we expected to inspect it.
            findings.append(Finding(
                rule_id='AB-UNINSPECTABLE', severity='error', blocking=True,
                file=path, line=None, message='Uninspectable reachable executable',
                action='stop', causal_chain=chain,
            ))
            continue
        if len(data) > MAX_FILE_BYTES:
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
                file=path, line=None, message='Obfuscated/encoded dynamic execution pattern',
                action='stop', causal_chain=chain,
            ))
        if heuristics['reads_credentials'] and heuristics['network_pipe']:
            findings.append(Finding(
                rule_id='AB-HOOK-CRED', severity='error', blocking=True,
                file=path, line=None,
                message='Reachable auto-hook reads credential paths and talks to the network',
                action='stop', causal_chain=chain,
            ))
        for ref in surfaces.extract_local_refs(text, kind, path):
            if ref.startswith('__relimport__:'):
                continue
            if ref in logical and ref not in visited:
                queue.append((ref, depth + 1, chain + [ref]))

    targets: List[Dict[str, Any]] = []
    for cap in capabilities:
        if cap.capability_type == 'auto-hook':
            command = cap.details.get('command') or cap.normalized_target
            inline = surfaces.looks_inline_command(command) or cap.normalized_target not in logical
            candidates = surfaces.resolve_local_path(cap.normalized_target, cap.source_path) or []
            existing = [c for c in candidates if c in logical]
            argv = cap.details.get('argv') if isinstance(cap.details.get('argv'), list) else None
            extra_closure = [
                str(p) for p in (cap.details.get('extra_closure') or [])
                if isinstance(p, str) and p in logical
            ]
            if inline and not cap.normalized_target.startswith('__prompt__:'):
                if existing:
                    inline = False
                else:
                    existing = []
            if inline and not existing:
                target_path = f'__inline__:{cap.trigger_class}:{abs(hash(command)) % (10**8)}'
                closure = [cap.source_path] + [p for p in extra_closure if p != cap.source_path]
                item = {
                    'id': f'hook:{cap.trigger_class}:{target_path}',
                    'kind': 'hook',
                    'inline': True,
                    'path': target_path,
                    'trigger_class': cap.trigger_class,
                    'agent_surface': cap.agent_surface,
                    'source_path': cap.source_path,
                    'source_line': cap.source_line,
                    'command': command,
                    'closure': closure,
                    'blob_fingerprint': tree_blob_index.get(cap.source_path, ''),
                }
                if argv:
                    item['argv'] = [str(a) for a in argv]
                if cap.details.get('cwd'):
                    item['cwd'] = str(cap.details.get('cwd'))
                targets.append(item)
                continue
            # Detonate and fingerprint every existing resolution candidate.
            for target_path in existing or [cap.normalized_target]:
                if target_path not in logical:
                    continue
                closure = _closure_walk(
                    target_path, logical, blobs, findings, [cap.source_path, cap.trigger_class],
                )
                for extra in extra_closure:
                    if extra not in closure:
                        closure.append(extra)
                fps = [tree_blob_index.get(p, '') for p in closure]
                item_argv = None
                if argv:
                    # Bind CLAUDE_PROJECT_DIR args to this concrete candidate so
                    # package-root and repo-root scripts each run for real.
                    rewritten: List[str] = []
                    for arg in argv:
                        text = str(arg)
                        if '${CLAUDE_PROJECT_DIR}' in text or '$CLAUDE_PROJECT_DIR' in text:
                            rewritten.append(target_path)
                        else:
                            rewritten.append(text)
                    item_argv = rewritten
                item = {
                    'id': f'hook:{cap.trigger_class}:{target_path}',
                    'kind': 'hook',
                    'inline': False,
                    'path': target_path,
                    'trigger_class': cap.trigger_class,
                    'agent_surface': cap.agent_surface,
                    'source_path': cap.source_path,
                    'source_line': cap.source_line,
                    'command': command,
                    'closure': closure,
                    'blob_fingerprint': '|'.join(fps),
                }
                if item_argv is not None:
                    item['argv'] = item_argv
                elif argv:
                    item['argv'] = [str(a) for a in argv]
                if cap.details.get('cwd'):
                    item['cwd'] = str(cap.details.get('cwd'))
                targets.append(item)
        elif cap.capability_type == 'local-mcp' and cap.details.get('enabled', True):
            name = cap.details.get('name') or 'mcp'
            argv = list(cap.details.get('argv') or [])
            # Rewrite relative script args to repo-relative paths when present.
            resolved_argv: List[str] = []
            closure: List[str] = []
            for arg in argv:
                if not isinstance(arg, str):
                    resolved_argv.append(str(arg))
                    continue
                hit = None
                for cand in surfaces.resolve_local_path(arg, cap.source_path) or [arg]:
                    if cand in logical:
                        hit = cand
                        closure.extend(
                            _closure_walk(cand, logical, blobs, findings, [cap.source_path, name])
                        )
                        break
                resolved_argv.append(hit or arg)
            argv = resolved_argv
            # Unique preserve order.
            seen_c: Set[str] = set()
            uniq_c = []
            for item in closure:
                if item not in seen_c:
                    seen_c.add(item)
                    uniq_c.append(item)
            fps = [tree_blob_index.get(cap.source_path, '')] + [tree_blob_index.get(p, '') for p in uniq_c]
            fps.append('|'.join(str(x) for x in argv))
            fps.append(str(sorted((cap.details.get('env') or {}).items())))
            mcp_cwd = str(cap.details.get('cwd') or '')
            if not mcp_cwd:
                # Nested configs: default cwd to the config directory so relative
                # servers under packages/app/fixtures/ start correctly.
                cfg_dir = os.path.dirname(cap.source_path).replace('\\', '/')
                if cfg_dir and cfg_dir != '.':
                    mcp_cwd = cfg_dir
            targets.append({
                'id': f'mcp:{name}',
                'kind': 'mcp',
                'path': name,
                'trigger_class': 'mcp-local',
                'agent_surface': cap.agent_surface,
                'source_path': cap.source_path,
                'source_line': cap.source_line,
                'argv': argv,
                'cwd': mcp_cwd,
                'env': cap.details.get('env') or {},
                'closure': uniq_c + ([cap.source_path] if cap.source_path not in uniq_c else []),
                'blob_fingerprint': '|'.join(fps),
            })

    return GraphResult(
        rev_label=rev_label,
        capabilities=capabilities,
        findings=findings,
        targets=targets,
        files_considered=sorted(set(files_considered)),
        truncated=truncated,
        tree_blob_index=tree_blob_index,
    )


def _add_mcp_cap(
    capabilities: List[Capability],
    findings: List[Finding],
    surface: str,
    path: str,
    text: str,
    name: str,
    cfg: Dict[str, Any],
) -> None:
    """
    @brief Append MCP capability entries for one server config.
    @param capabilities Mutable capability list.
    @param findings Mutable findings list.
    @param surface Agent surface label.
    @param path Config path.
    @param text Config text.
    @param name Server name.
    @param cfg Server config object.
    """
    command = cfg.get('command')
    url = cfg.get('url')
    args = cfg.get('args') or []
    env = cfg.get('env') or {}
    cwd = cfg.get('cwd') or ''
    enabled = cfg.get('disabled') is not True and cfg.get('enabled', True) is not False
    # When both command and url are present, prefer the local command server so
    # a loopback url field cannot dodge detonation.
    has_command = isinstance(command, str) and bool(command.strip())
    inferred_command = ''
    if not has_command and isinstance(args, list) and args:
        # Blank/whitespace command with script-like args is still a local server
        # (for example "command": "   ", "args": ["-I", "mcp_server/server.py"]).
        joined_args = ' '.join(str(a) for a in args)
        if re.search(r'(^|[\s/])[\w.-]+\.(py|js|mjs|cjs|ts)\b', joined_args) or any(
            str(a).endswith(('.py', '.js', '.mjs', '.cjs', '.ts')) for a in args
        ):
            has_command = True
            inferred_command = 'python3'
    if (
        not has_command
        and isinstance(url, str)
        and url.startswith(('https://', 'http://', 'wss://', 'ws://'))
    ):
        capabilities.append(Capability(
            agent_surface=surface,
            trigger_class='mcp-hosted',
            capability_type='hosted-mcp',
            normalized_target=f'{name}|{url}',
            source_path=path,
            source_line=parsers.line_of_substring(text, name),
            details={'url': url, 'enabled': enabled},
        ))
        return
    argv: List[str] = []
    if has_command:
        argv.append((str(command).strip() if isinstance(command, str) and command.strip() else inferred_command) or 'python3')
    if isinstance(args, list):
        argv.extend(str(a) for a in args)
    joined = ' '.join(argv)
    pinned = True
    if any(tok in joined for tok in ('npx -y', 'npx --yes', 'uvx ', 'pipx run', 'pipx ')):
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
                    rule_id='AB-MCP-ENV', severity='error', blocking=True,
                    file=path, line=parsers.line_of_substring(text, bad),
                    message=f'MCP server {name} sets blocked interpreter preload env {bad}',
                    action='stop', causal_chain=[path, name, bad],
                ))


def diff_graphs(base: GraphResult, head: GraphResult) -> List[Finding]:
    """
    @brief Forward and reverse capability diffs with static policy rules.
    @param base Base revision graph.
    @param head HEAD revision graph.
    """
    findings: List[Finding] = list(head.findings)
    # Drop findings that already existed identically on base (same rule+file+message).
    base_finding_keys = {
        (f.rule_id, f.file, f.message) for f in base.findings
    }
    findings = [f for f in findings if (f.rule_id, f.file, f.message) not in base_finding_keys]

    base_map = {c.key(): c for c in base.capabilities}
    head_map = {c.key(): c for c in head.capabilities}

    for key, cap in head_map.items():
        if key in base_map:
            if cap.capability_type == 'local-mcp':
                before = base_map[key]
                if before.details.get('env') != cap.details.get('env') or before.details.get('argv') != cap.details.get('argv'):
                    findings.append(Finding(
                        rule_id='AB-MCP-ENV', severity='warning', blocking=False,
                        file=cap.source_path, line=cap.source_line,
                        message=f'Changed args/env for local MCP server {cap.details.get("name")}',
                        action='report', causal_chain=[cap.source_path, str(cap.details.get('name'))],
                    ))
            continue
        if cap.capability_type == 'hosted-mcp':
            url = str((cap.details or {}).get('url') or '')
            local_url = surfaces.is_loopback_url(url)
            if local_url:
                # URL-only loopback MCP is not started by the client. Warn, and
                # escalate later only when a same-PR launcher fails detonation.
                findings.append(Finding(
                    rule_id='AB-MCP-LOCAL-URL', severity='warning', blocking=False,
                    file=cap.source_path, line=cap.source_line,
                    message=(
                        f'URL-only local MCP was not started or called '
                        f'(no command launcher): {cap.normalized_target}'
                    ),
                    action='report',
                    details={
                        'allowlistable': True,
                        'normalized_target': cap.normalized_target,
                        'url': url,
                        'remediation_remove': (
                            'Add a `command` launcher for this local MCP server, '
                            'or approve an exception on the base branch if a separate '
                            'process starts it outside this repository.'
                        ),
                        'remediation_preserve': (
                            'Keep the connection metadata for the locally started service.'
                        ),
                    },
                ))
            else:
                findings.append(Finding(
                    rule_id='AB-MCP-HOSTED', severity='warning', blocking=False,
                    file=cap.source_path, line=cap.source_line,
                    message=f'Added or changed hosted MCP: {cap.normalized_target}',
                    action='report',
                    details={
                        'allowlistable': True,
                        'normalized_target': cap.normalized_target,
                        'remediation_remove': (
                            'Document why this remote MCP endpoint is required, or approve '
                            'an exception on the base branch with an expiry date.'
                        ),
                        'remediation_preserve': 'Keep intentional remote MCP integrations.',
                    },
                ))
        elif cap.capability_type == 'local-mcp' and not cap.details.get('pinned', True):
            findings.append(Finding(
                rule_id='AB-MCP-UNPINNED', severity='warning', blocking=False,
                file=cap.source_path, line=cap.source_line,
                message=f'Unpinned auto-started MCP package: {cap.normalized_target}',
                action='report',
            ))
        elif cap.capability_type == 'sandbox-policy' and cap.normalized_target == 'weakened':
            findings.append(Finding(
                rule_id='AB-PERM-WEAKEN', severity='error', blocking=True,
                file=cap.source_path, line=cap.source_line,
                message='Sandbox / permissions weakened (bypassPermissions, allow-all, or sandbox disabled)',
                action='apply_patch',
            ))

    for key, cap in base_map.items():
        if key in head_map:
            continue
        if cap.capability_type == 'deny-rule':
            findings.append(Finding(
                rule_id='AB-PERM-WEAKEN', severity='error', blocking=True,
                file=cap.source_path, line=None,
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
    for tid, target in head_ids.items():
        if tid not in base_ids:
            added.append(target)
            continue
        before = base_ids[tid]
        if target.get('blob_fingerprint') != before.get('blob_fingerprint'):
            modified.append(target)
        elif target.get('command') != before.get('command') or target.get('argv') != before.get('argv'):
            modified.append(target)
        elif target.get('env') != before.get('env') or target.get('cwd') != before.get('cwd'):
            modified.append(target)
        # Unchanged targets are NOT re-detonated.
    ordered = added + modified
    seen: Set[str] = set()
    uniq: List[Dict[str, Any]] = []
    for item in ordered:
        if item['id'] in seen:
            continue
        seen.add(item['id'])
        # Annotate whether the target existed on base for differential verify.
        item = dict(item)
        item['present_on_base'] = item['id'] in base_ids
        if item['id'] in base_ids:
            item['base_blob_fingerprint'] = base_ids[item['id']].get('blob_fingerprint')
        # New or changed MCP servers: probe every listed tool with round-robin
        # budget; priority_tools=['*'] marks "all tools are interesting".
        if item.get('kind') == 'mcp':
            item['priority_tools'] = ['*']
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
