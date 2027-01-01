"""Layer 1 planner: build Base vs HEAD graphs and the detonation plan artifact."""

from __future__ import annotations

import json
import os
import platform
from typing import Any, Dict, List, Optional, Set, Tuple

from . import allowlist, gitutil, graph, surfaces
from .graph import Finding, MAX_TARGETS


def load_tree_and_blobs_from_fs(root: str) -> Tuple[Dict[str, Tuple[str, str]], Dict[str, bytes]]:
    """
    @brief Build a fake Git tree map from a filesystem fixture directory.
    @param root Fixture root directory.
    """
    tree: Dict[str, Tuple[str, str]] = {}
    blobs: Dict[str, bytes] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {
            '.git', '.agent-boundary-plan', '.agent-boundary-trace-base',
            '.agent-boundary-trace-head', '.ab-out',
        }]
        # Record directory symlinks as git 120000 entries and do not follow them.
        kept_dirs = []
        for name in dirnames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                rel = os.path.relpath(full, root).replace('\\', '/')
                _record_fs_symlink(tree, blobs, rel, full)
                continue
            kept_dirs.append(name)
        dirnames[:] = kept_dirs
        for name in filenames:
            if name == '.ab-symlinks':
                # Special marker: create git-like symlink entries for fixture mode.
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace('\\', '/')
            if os.path.islink(full):
                _record_fs_symlink(tree, blobs, rel, full)
                continue
            with open(full, 'rb') as handle:
                data = handle.read()
            # Use real Git blob ids so allowlist fingerprints match git-mode runs.
            blob_sha = gitutil.git_blob_sha(data)
            mode = '100755' if os.access(full, os.X_OK) else '100644'
            tree[rel] = (mode, blob_sha)
            blobs[blob_sha] = data
    # Apply symlink markers if present.
    marker = os.path.join(root, '.ab-symlinks')
    if os.path.isfile(marker):
        for line in open(marker, encoding='utf-8'):
            line = line.strip()
            if not line or '->' not in line:
                continue
            left, right = [p.strip() for p in line.split('->', 1)]
            target = right.encode('utf-8')
            blob_sha = gitutil.git_blob_sha(target)
            tree[left] = ('120000', blob_sha)
            blobs[blob_sha] = target
    return tree, blobs


def relevant_paths(tree: Dict[str, Tuple[str, str]]) -> List[str]:
    """
    @brief Return sorted agent-relevant paths in a tree.
    @param tree Path map.
    """
    tree_paths = set(tree)
    return sorted(p for p in tree if surfaces.is_agent_path(p, tree_paths=tree_paths))


def _wanted_blob_shas(tree: Dict[str, Tuple[str, str]]) -> Set[str]:
    """
    @brief Select blob SHAs that Layer 1 may need to inspect.
    @param tree Path map.
    """
    wanted: Set[str] = set()
    for path, (mode, sha) in tree.items():
        # Symlink targets are tiny and required to expose agent dirs like
        # `.claude -> cfg` before path classification can see settings files.
        if str(mode).startswith('120'):
            wanted.add(sha)
            continue
        if surfaces.is_agent_path(path, tree_paths=set(tree)):
            wanted.add(sha)
            continue
        # Always fetch likely executable / config material referenced by MCP or hooks.
        if path.startswith((
            'scripts/', '.claude/', '.cursor/', '.vscode/', '.gemini/',
            'mcp_server/', 'hooks/', 'tools/', 'cfg/',
        )):
            wanted.add(sha)
            continue
        if path.endswith((
            '.sh', '.py', '.js', '.mjs', '.cjs', '.ts', '.tsx',
            '.json', '.jsonc', '.md', '.yaml', '.yml', '.toml',
        )):
            # Broad fetch for reachable MCP servers living outside scripts/.
            wanted.add(sha)
    return wanted


def build_plan(
    base_sha: Optional[str],
    merge_sha: str,
    out_dir: str,
    cwd: Optional[str] = None,
    fixture_base: Optional[str] = None,
    fixture_head: Optional[str] = None,
    standalone: bool = False,
) -> Dict[str, Any]:
    """
    @brief Build plan.json and static-report.json under out_dir.
    @param base_sha Base revision SHA (or None in fixture/manual modes).
    @param merge_sha HEAD / merge revision SHA.
    @param out_dir Plan output directory.
    @param cwd Git repository cwd.
    @param fixture_base Optional base fixture directory.
    @param fixture_head Optional head fixture directory.
    @param standalone When True, Layer 2 will not run (Workspaces run-ci).
    """
    os.makedirs(out_dir, exist_ok=True)

    if fixture_base is not None and fixture_head is not None:
        base_tree, base_blobs = load_tree_and_blobs_from_fs(fixture_base)
        head_tree, head_blobs = load_tree_and_blobs_from_fs(fixture_head)
        base_sha = base_sha or ('0' * 40)
        merge_sha = merge_sha or ('1' * 40)
    else:
        if not base_sha:
            raise ValueError('missing base revision')
        base_tree = gitutil.list_tree(base_sha, cwd=cwd)
        head_tree = gitutil.list_tree(merge_sha, cwd=cwd)
        wanted = _wanted_blob_shas(base_tree) | _wanted_blob_shas(head_tree)
        all_blobs = gitutil.cat_blobs_batch(sorted(wanted), cwd=cwd)
        base_blobs = {sha: all_blobs[sha] for _p, (_m, sha) in base_tree.items() if sha in all_blobs}
        head_blobs = {sha: all_blobs[sha] for _p, (_m, sha) in head_tree.items() if sha in all_blobs}
        # Fill any missing individually for paths we care about.
        for tree, blobmap in ((base_tree, base_blobs), (head_tree, head_blobs)):
            for path, (_m, sha) in tree.items():
                if sha not in blobmap and sha in wanted:
                    blobmap[sha] = gitutil.cat_blob(sha, cwd=cwd)

    base_graph = graph.build_graph_from_tree('base', base_tree, base_blobs)
    head_graph = graph.build_graph_from_tree('head', head_tree, head_blobs)
    static_findings = graph.diff_graphs(base_graph, head_graph)

    base_paths = set(relevant_paths(base_tree))
    head_paths = set(relevant_paths(head_tree))

    mode = 'pr-diff'
    installation_pr = False
    chainguard_new = any(
        p.startswith('.chainguard/') and p.endswith(('.yaml', '.yml'))
        for p in head_tree
        if p not in base_tree
    )
    combined_paths = set(base_tree) | set(head_tree)
    agent_file_changes = any(
        surfaces.is_agent_path(p, tree_paths=combined_paths)
        for p in combined_paths
        if (p in head_tree and p not in base_tree)
        or (p in base_tree and p not in head_tree)
        or (p in base_tree and p in head_tree and base_tree[p] != head_tree[p])
    )
    if chainguard_new and not agent_file_changes:
        installation_pr = True
        mode = 'installation'
    elif (
        not base_paths
        and not head_paths
        and not base_graph.capabilities
        and not head_graph.capabilities
        and not static_findings
    ):
        # Symlink-only agent surfaces (e.g. .claude -> cfg) may not appear in
        # relevant_paths() but still produce capabilities after resolution.
        mode = 'empty'

    targets = graph.select_detonation_targets(base_graph, head_graph)
    overflow = False
    if len(targets) > MAX_TARGETS:
        overflow = True
        static_findings.append(Finding(
            rule_id='AB-TARGET-OVERFLOW',
            severity='error',
            blocking=True,
            file='.',
            line=None,
            message=f'More than {MAX_TARGETS} executable targets changed ({len(targets)}); remainder omitted',
            action='stop',
        ))
        targets = targets[:MAX_TARGETS]

    base_target_ids = [t['id'] for t in base_graph.targets]
    allow_exceptions: List[Dict[str, Any]] = []
    allow_error = ''
    try:
        allow_exceptions = _load_base_allowlist(base_tree, base_blobs, fixture_base)
    except ValueError as exc:
        allow_error = str(exc)
        static_findings.append(Finding(
            rule_id='AB-UNINSPECTABLE',
            severity='error',
            blocking=True,
            file='.agent-boundary-allow.yaml',
            line=1,
            message=f'Allowlist on base revision is invalid: {exc}',
            action='stop',
        ))

    inventory_paths = sorted({
        p for p in combined_paths
        if surfaces.is_agent_path(p, tree_paths=combined_paths)
    })
    inventory_caps = []
    for cap in list(base_graph.capabilities) + list(head_graph.capabilities):
        inventory_caps.append({
            'agent_surface': cap.agent_surface,
            'trigger_class': cap.trigger_class,
            'capability_type': cap.capability_type,
            'normalized_target': cap.normalized_target,
            'source_path': cap.source_path,
        })
    # Deduplicate inventory rows.
    seen_inv = set()
    inventory_unique = []
    for row in inventory_caps:
        key = (row['source_path'], row['capability_type'], row['normalized_target'], row['trigger_class'])
        if key in seen_inv:
            continue
        seen_inv.add(key)
        inventory_unique.append(row)

    plan: Dict[str, Any] = {
        'schema_version': '1.3',
        'check': 'agent-boundary',
        'mode': mode,
        'installation_pr': installation_pr,
        'standalone': standalone,
        'base_sha': base_sha,
        'merge_sha': merge_sha,
        'head_sha': merge_sha,
        'uname_m': platform.machine(),
        'static_findings': [f.__dict__ for f in static_findings],
        'base_graph': graph.graphs_to_dict(base_graph),
        'head_graph': graph.graphs_to_dict(head_graph),
        'targets': targets,
        'base_target_ids': base_target_ids,
        'overflow': overflow,
        'files_base': sorted(base_paths),
        'files_head': sorted(head_paths),
        'allowlist_exceptions': allow_exceptions,
        'allowlist_error': allow_error,
        'installation_inventory': {
            'agent_paths': inventory_paths,
            'capabilities': inventory_unique[:100],
        },
    }
    plan['plan_sha256'] = gitutil.canonical_json_sha256(
        {k: v for k, v in plan.items() if k != 'plan_sha256'}
    )

    with open(os.path.join(out_dir, 'plan.json'), 'w', encoding='utf-8') as handle:
        json.dump(plan, handle, sort_keys=True, indent=2)
        handle.write('\n')
    with open(os.path.join(out_dir, 'static-report.json'), 'w', encoding='utf-8') as handle:
        json.dump({
            'schema_version': '1.3',
            'findings': plan['static_findings'],
            'mode': mode,
            'installation_pr': installation_pr,
        }, handle, sort_keys=True, indent=2)
        handle.write('\n')
    return plan


def _load_base_allowlist(
    base_tree: Dict[str, Tuple[str, str]],
    base_blobs: Dict[str, bytes],
    fixture_base: Optional[str],
) -> List[Dict[str, Any]]:
    """
    @brief Load `.agent-boundary-allow.yaml` strictly from the Base revision.
    @param base_tree Base tree map.
    @param base_blobs Base blob map.
    @param fixture_base Optional fixture base directory.
    """
    path = '.agent-boundary-allow.yaml'
    if fixture_base is not None:
        full = os.path.join(fixture_base, path)
        if not os.path.isfile(full):
            return []
        text = open(full, encoding='utf-8').read()
        return allowlist.load_allowlist(text)
    if path not in base_tree:
        return []
    mode, sha = base_tree[path]
    if mode.startswith('120'):
        raise ValueError('allowlist must be a regular file, not a symlink')
    data = base_blobs.get(sha)
    if data is None:
        raise ValueError('missing allowlist blob')
    return allowlist.load_allowlist(data.decode('utf-8'))


def _record_fs_symlink(
    tree: Dict[str, Tuple[str, str]],
    blobs: Dict[str, bytes],
    rel: str,
    full: str,
) -> None:
    """
    @brief Record a filesystem symlink as a git 120000 tree entry.
    @param tree Path map to update.
    @param blobs Blob map to update.
    @param rel Repository-relative path.
    @param full Absolute filesystem path of the symlink.
    """
    target = os.readlink(full).encode('utf-8')
    blob_sha = gitutil.git_blob_sha(target)
    tree[rel] = ('120000', blob_sha)
    blobs[blob_sha] = target
