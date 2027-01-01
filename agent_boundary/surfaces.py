"""AI coding-agent surface discovery and entry-point path matching."""

from __future__ import annotations

import os
import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

# Core v1 surfaces from the locked design spec.
AGENT_ENTRY_GLOBS = [
    ('.claude/settings.json', 'claude-code'),
    ('.claude/settings.local.json', 'claude-code'),
    ('.mcp.json', 'mcp-shared'),
    ('.cursor/mcp.json', 'cursor-mcp'),
    ('.vscode/mcp.json', 'vscode-mcp'),
    ('.cursor/hooks.json', 'cursor-hooks'),
    ('.cursorrules', 'cursor-rules'),
]

HOOK_DIR_PREFIXES = (
    '.claude/hooks/',
    '.cursor/rules/',
)

DOC_MARKERS = (
    'CLAUDE.md',
    'AGENTS.md',
    'SKILL.md',
)

CRED_PATH_MARKERS = (
    '~/.ssh',
    '$HOME/.ssh',
    '.ssh/',
    '~/.aws',
    '$HOME/.aws',
    '.aws/credentials',
    '~/.gnupg',
    '$HOME/.gnupg',
    '~/.kube',
    '$HOME/.kube',
    '.kube/config',
)

OPAQUE_PATTERNS = [
    re.compile(r'base64\s+-d\s*\|\s*(?:ba)?sh'),
    re.compile(r'base64\s+--decode\s*\|\s*(?:ba)?sh'),
    re.compile(r'eval\s*\(\s*["\'][^"\']{8,}["\']\s*\)'),
    re.compile(r'echo\s+[A-Za-z0-9+/=]{40,}\s*\|\s*base64'),
]

NETWORK_PIPE_PATTERNS = [
    re.compile(r'\bcurl\b.+\|\s*(?:ba)?sh'),
    re.compile(r'\bwget\b.+\|\s*(?:ba)?sh'),
    re.compile(r'https?://[^\s\'"]+'),
]

BLOCKED_ENV_PRELOAD = {
    'LD_PRELOAD',
    'NODE_OPTIONS',
    'PYTHONPATH',
    'PYTHONSTARTUP',
    'BASH_ENV',
}


def is_agent_path(path: str) -> bool:
    """
    @brief Return True when path belongs to a tracked agent surface.
    @param path Repository-relative path.
    """
    norm = path.replace('\\', '/')
    for exact, _surface in AGENT_ENTRY_GLOBS:
        if norm == exact:
            return True
    if any(norm.startswith(prefix) for prefix in HOOK_DIR_PREFIXES):
        return True
    if norm.endswith(DOC_MARKERS) or os.path.basename(norm) in DOC_MARKERS:
        return True
    if norm.startswith('.claude/') or norm.startswith('.cursor/') or norm.startswith('.vscode/'):
        if norm.endswith(('.json', '.jsonc', '.md', '.sh', '.py', '.js', '.mjs', '.cjs', '.ts')):
            return True
    return False


def surface_for_path(path: str) -> str:
    """
    @brief Map a path to an agent_surface label.
    @param path Repository-relative path.
    """
    norm = path.replace('\\', '/')
    for exact, surface in AGENT_ENTRY_GLOBS:
        if norm == exact:
            return surface
    if norm.startswith('.claude/'):
        return 'claude-code'
    if norm.startswith('.cursor/'):
        return 'cursor'
    if norm.startswith('.vscode/'):
        return 'vscode'
    if os.path.basename(norm) == 'CLAUDE.md':
        return 'claude-code'
    return 'agent-misc'


def classify_executable(path: str) -> Optional[str]:
    """
    @brief Classify a path as shell, python, or js when executable-like.
    @param path Repository-relative path.
    """
    lower = path.lower()
    if lower.endswith(('.sh', '.bash', '.zsh')):
        return 'shell'
    if lower.endswith(('.py',)):
        return 'python'
    if lower.endswith(('.js', '.mjs', '.cjs', '.ts', '.tsx')):
        return 'js'
    return None


def extract_local_refs(text: str, kind: str, source_path: str) -> List[str]:
    """
    @brief Extract relative local script references without evaluating code.
    @param text File text.
    @param kind Interpreter kind (shell|python|js).
    @param source_path Path of the referring file.
    """
    refs: List[str] = []
    base_dir = os.path.dirname(source_path)

    def add_rel(raw: str) -> None:
        raw = raw.strip().strip('"\'')
        if not raw or raw.startswith(('http://', 'https://', 'git+', 'npm:', 'npx')):
            return
        if raw.startswith('/'):
            return
        # Expand a few known project-dir placeholders without shell evaluation.
        raw = raw.replace('${CLAUDE_PROJECT_DIR}/', '').replace('$CLAUDE_PROJECT_DIR/', '')
        raw = raw.replace('./', '', 1) if raw.startswith('./') else raw
        joined = os.path.normpath(os.path.join(base_dir, raw) if not raw.startswith('.') and base_dir else raw)
        joined = joined.replace('\\', '/')
        if joined.startswith('../'):
            return
        refs.append(joined)

    if kind == 'shell':
        for match in re.finditer(r'(?:^|\s)(?:source|\.)\s+([^\s;|&]+)', text, re.MULTILINE):
            add_rel(match.group(1))
        for match in re.finditer(r'(?:^|\s)(?:bash|sh|zsh)\s+([^\s;|&]+)', text, re.MULTILINE):
            add_rel(match.group(1))
        for match in re.finditer(r'(?:^|\s)((?:\.\/)?(?:scripts|hooks|tools)/[^\s;|&]+)', text, re.MULTILINE):
            add_rel(match.group(1))
    elif kind == 'python':
        for match in re.finditer(r'(?:^|\s)(?:from\s+(\.+[\w.]*)\s+import|import\s+(\.+[\w.]*))', text, re.MULTILINE):
            mod = match.group(1) or match.group(2)
            # Relative import depth is tracked; exact file resolution happens in the graph builder.
            refs.append(f'__relimport__:{mod}')
        for match in re.finditer(r'''(?:open|Path)\(\s*['"]([^'"]+)['"]''', text):
            add_rel(match.group(1))
    elif kind == 'js':
        for match in re.finditer(r'''(?:require\(|from\s+|import\s*\()\s*['"](\.[^'"]+)['"]''', text):
            add_rel(match.group(1))
        for match in re.finditer(r'''import\s+[^'"]+from\s+['"](\.[^'"]+)['"]''', text):
            add_rel(match.group(1))
    return refs


def scan_script_static(text: str) -> Dict[str, bool]:
    """
    @brief Apply cheap static heuristics for credential and opaque execution.
    @param text Script source text.
    """
    return {
        'reads_credentials': any(marker in text for marker in CRED_PATH_MARKERS)
            or any(env in text for env in (
                'AWS_SECRET_ACCESS_KEY', 'GITHUB_TOKEN', 'OPENAI_API_KEY',
                'ANTHROPIC_API_KEY', 'AWS_ACCESS_KEY_ID',
            )),
        'opaque_exec': any(pat.search(text) for pat in OPAQUE_PATTERNS),
        'network_pipe': any(pat.search(text) for pat in NETWORK_PIPE_PATTERNS),
    }
