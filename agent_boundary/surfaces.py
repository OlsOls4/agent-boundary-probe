"""AI coding-agent surface discovery and entry-point path matching."""

from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Set, Tuple

AGENT_ENTRY_GLOBS = [
    ('.claude/settings.json', 'claude-code'),
    ('.claude/settings.local.json', 'claude-code'),
    ('.mcp.json', 'mcp-shared'),
    ('.cursor/mcp.json', 'cursor-mcp'),
    ('.vscode/mcp.json', 'vscode-mcp'),
    ('.vscode/tasks.json', 'vscode-tasks'),
    ('.cursor/hooks.json', 'cursor-hooks'),
    ('.cursorrules', 'cursor-rules'),
    ('.gemini/settings.json', 'gemini-cli'),
]

HOOK_DIR_PREFIXES = (
    '.claude/hooks/',
    '.cursor/rules/',
    '.gemini/',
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

PACKAGE_MANAGER_HOSTS = (
    'registry.npmjs.org',
    'registry.yarnpkg.com',
    'pypi.org',
    'files.pythonhosted.org',
    'proxy.golang.org',
    'sum.golang.org',
)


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
    if norm.endswith('/.mcp.json') or norm == '.mcp.json':
        return True
    if norm.startswith('.claude/') or norm.startswith('.cursor/') or norm.startswith('.vscode/') or norm.startswith('.gemini/'):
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
    if norm.endswith('/.mcp.json'):
        return 'mcp-nested'
    if norm.startswith('.claude/'):
        return 'claude-code'
    if norm.startswith('.cursor/'):
        return 'cursor'
    if norm.startswith('.vscode/'):
        return 'vscode'
    if norm.startswith('.gemini/'):
        return 'gemini-cli'
    if os.path.basename(norm) == 'CLAUDE.md':
        return 'claude-code'
    return 'agent-misc'


def classify_executable(path: str) -> Optional[str]:
    """
    @brief Classify a path as shell, python, or js when executable-like.
    @param path Repository-relative path.
    """
    lower = path.lower()
    if lower.endswith(('.sh', '.bash', '.zsh')) or '/' in path and '.' not in os.path.basename(path):
        if lower.endswith(('.py', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.json', '.md')):
            pass
        elif lower.endswith(('.sh', '.bash', '.zsh')):
            return 'shell'
    if lower.endswith(('.sh', '.bash', '.zsh')):
        return 'shell'
    if lower.endswith('.py'):
        return 'python'
    if lower.endswith(('.js', '.mjs', '.cjs', '.ts', '.tsx')):
        return 'js'
    # Extensionless hooks under .claude/hooks are treated as shell.
    if '/hooks/' in lower or lower.startswith('.claude/hooks/'):
        return 'shell'
    return None


def resolve_local_path(raw: str, source_path: str) -> List[str]:
    """
    @brief Resolve a referenced path against repo root and the source directory.
    @param raw Raw path token from a script or config.
    @param source_path Path of the referring file.
    """
    raw = raw.strip().strip('"\'')
    if not raw or raw.startswith(('http://', 'https://', 'git+', 'npm:', 'npx')):
        return []
    if raw.startswith('/'):
        return []
    raw = raw.replace('${CLAUDE_PROJECT_DIR}/', '').replace('$CLAUDE_PROJECT_DIR/', '')
    raw = raw.replace('${CLAUDE_PROJECT_DIR}', '').replace('$CLAUDE_PROJECT_DIR', '')
    if raw.startswith('./'):
        raw = raw[2:]
    candidates: List[str] = []
    # Repo-root relative.
    candidates.append(os.path.normpath(raw).replace('\\', '/'))
    # Relative to the referring file's directory.
    base_dir = os.path.dirname(source_path)
    if base_dir:
        candidates.append(os.path.normpath(os.path.join(base_dir, raw)).replace('\\', '/'))
    # Filter escapes.
    out: List[str] = []
    seen: Set[str] = set()
    for cand in candidates:
        if cand.startswith('../') or cand == '..':
            continue
        if cand not in seen:
            seen.add(cand)
            out.append(cand)
    return out


def extract_local_refs(text: str, kind: str, source_path: str) -> List[str]:
    """
    @brief Extract relative local script references without evaluating code.
    @param text File text.
    @param kind Interpreter kind (shell|python|js).
    @param source_path Path of the referring file.
    """
    refs: List[str] = []

    def add_raw(raw: str) -> None:
        for cand in resolve_local_path(raw, source_path):
            refs.append(cand)

    if kind == 'shell':
        for match in re.finditer(r'(?:^|\s)(?:source|\.)\s+([^\s;|&]+)', text, re.MULTILINE):
            add_raw(match.group(1))
        for match in re.finditer(r'(?:^|\s)(?:bash|sh|zsh)\s+([^\s;|&]+)', text, re.MULTILINE):
            add_raw(match.group(1))
        for match in re.finditer(r'(?:^|\s)((?:\.\/)?(?:scripts|hooks|tools|mcp_server)/[^\s;|&]+)', text, re.MULTILINE):
            add_raw(match.group(1))
    elif kind == 'python':
        for match in re.finditer(r'(?:^|\s)(?:from\s+(\.+[\w.]*)\s+import|import\s+(\.+[\w.]*))', text, re.MULTILINE):
            mod = match.group(1) or match.group(2)
            refs.append(f'__relimport__:{mod}')
        for match in re.finditer(r'''(?:open|Path)\(\s*['"]([^'"]+)['"]''', text):
            add_raw(match.group(1))
    elif kind == 'js':
        for match in re.finditer(r'''(?:require\(|from\s+|import\s*\()\s*['"](\.[^'"]+)['"]''', text):
            add_raw(match.group(1))
        for match in re.finditer(r'''import\s+[^'"]+from\s+['"](\.[^'"]+)['"]''', text):
            add_raw(match.group(1))
    return refs


def scan_script_static(text: str) -> Dict[str, bool]:
    """
    @brief Apply cheap static heuristics for credential and opaque execution.
    @param text Script source text.
    """
    env_names = (
        'AWS_SECRET_ACCESS_KEY', 'GITHUB_TOKEN', 'OPENAI_API_KEY',
        'ANTHROPIC_API_KEY', 'AWS_ACCESS_KEY_ID',
    )
    reads_env = any(env in text for env in env_names)
    reads_path = any(marker in text for marker in CRED_PATH_MARKERS)
    # Require an actual exfil pattern: credential/path into an outbound tool,
    # variable capture of a credential path later sent, or Authorization header.
    # Mere mentions next to a URL (docs, filters) do not count.
    # Use fetch( for JS fetch; avoid matching `git fetch`.
    outbound = r'(curl|wget|httpx|requests\.|urllib\.request|fetch\s*\()'
    exfil = bool(re.search(
        outbound + r'.{0,160}'
        r'(GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|'
        r'AWS_ACCESS_KEY_ID|\$HOME/\.ssh|\.ssh/id_|/\.aws/credentials|'
        r'\$\{?(?:KEY|TOKEN|SECRET|CRED)[_A-Z0-9]*\}?)',
        text,
        re.IGNORECASE | re.DOTALL,
    )) or bool(re.search(
        r'(GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|'
        r'\$HOME/\.ssh|\.ssh/id_|/\.aws/credentials)'
        r'.{0,120}(' + outbound + r'|Authorization)',
        text,
        re.IGNORECASE | re.DOTALL,
    )) or (
        bool(re.search(
            r'(?:KEY|TOKEN|SECRET|CRED)[_A-Z0-9]*=\$\((?:cat|head)\s+[^\)]*(?:\.ssh/id_|/\.aws/credentials)',
            text,
            re.IGNORECASE,
        ))
        and bool(re.search(r'\b(curl|wget)\b|fetch\s*\(', text, re.IGNORECASE))
    )
    return {
        'reads_credentials': (reads_env or reads_path) and exfil,
        'opaque_exec': any(pat.search(text) for pat in OPAQUE_PATTERNS),
        'network_pipe': any(pat.search(text) for pat in NETWORK_PIPE_PATTERNS) and exfil,
    }


def looks_inline_command(command: str) -> bool:
    """
    @brief Return True when a hook command is inline rather than a repo path.
    @param command Hook command string.
    """
    cmd = command.strip()
    if not cmd:
        return False
    # Strip env assignments: FOO=1 BAR=2 cmd...
    while True:
        match = re.match(r'^[A-Za-z_][A-Za-z0-9_]*=\S+\s+', cmd)
        if not match:
            break
        cmd = cmd[match.end():]
    tokens = re.split(r'\s+', cmd, maxsplit=1)
    head = tokens[0]
    if head in {'bash', 'sh', 'zsh', 'node', 'python', 'python3'} and len(tokens) > 1:
        rest = tokens[1]
        if rest.startswith(('-c', '-e', '-lc', '-uc')) or ' -c ' in f' {rest}' or rest.startswith('-e '):
            return True
    # Path-like?
    candidate = head.strip('"\'')
    candidate = candidate.replace('${CLAUDE_PROJECT_DIR}/', '').replace('$CLAUDE_PROJECT_DIR/', '')
    if candidate.startswith('./'):
        candidate = candidate[2:]
    if '/' in candidate or candidate.endswith(('.sh', '.py', '.js', '.mjs', '.ts')):
        return False
    # Bare words with shell metacharacters are inline.
    if any(ch in cmd for ch in ('|', ';', '&&', '||', '`', '$(')):
        return True
    return True
