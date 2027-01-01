"""AI coding-agent surface discovery and entry-point path matching."""

from __future__ import annotations

import ipaddress
import os
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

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

# Shipped Check corpus only. Adopter repos that put real agent config under
# fixtures/ or examples/ are still scanned. These prefixes are skipped only
# when the Agent-Boundary package is present in the same tree.
OWN_CORPUS_PREFIXES = (
    'fixtures/adv/',
    'fixtures/clean/',
    'fixtures/malicious-hook/',
    'fixtures/mcp-tool-inject/',
    'fixtures/transitive-include/',
    'fixtures/benign-additive/',
    'examples/demo-fail/',
    'examples/demo-pass/',
)

AGENT_DIR_MARKERS = (
    '.claude/',
    '.cursor/',
    '.vscode/',
    '.gemini/',
)

PACKAGE_CONFIG_MARKERS = (
    '/.claude/',
    '/.cursor/',
    '/.vscode/',
    '/.gemini/',
)


# Paths that only the real Check repository ships together. A vendored
# agent_boundary/__init__.py plus a common scripts/test.sh must not match.
OWN_CHECK_PACKAGE_FILES = (
    'agent_boundary/__main__.py',
    'agent_boundary/verify.py',
    'agent_boundary/detonate.py',
    'agent_boundary/graph.py',
    'agent_boundary/mcp_client.py',
)
OWN_CHECK_BUILD_SCRIPT = 'scripts/build_ci_yaml.py'
OWN_CHECK_BUILD_MARKERS = (
    'embedded Agent-Boundary package',
    'def package_zip(',
)


def is_own_check_repo(
    tree_paths: Optional[Set[str]],
    get_text: Optional[Any] = None,
) -> bool:
    """
    @brief Return True when tree_paths is the Agent-Boundary Check repository.
    @param tree_paths Optional set of paths in the revision.
    @param get_text Optional callable path -> bytes/str for content checks.
    """
    if not tree_paths:
        return False
    if not all(path in tree_paths for path in OWN_CHECK_PACKAGE_FILES):
        return False
    if OWN_CHECK_BUILD_SCRIPT not in tree_paths:
        return False
    # Filename presence alone is not enough: require the real build script
    # body so an adopter cannot opt into corpus skips with a stub file.
    if get_text is not None:
        raw = get_text(OWN_CHECK_BUILD_SCRIPT)
        if raw is None:
            return False
        if isinstance(raw, bytes):
            try:
                text = raw.decode('utf-8')
            except UnicodeDecodeError:
                return False
        else:
            text = str(raw)
        if not all(marker in text for marker in OWN_CHECK_BUILD_MARKERS):
            return False
    return True


def is_test_corpus_path(
    path: str,
    tree_paths: Optional[Set[str]] = None,
    get_text: Optional[Any] = None,
) -> bool:
    """
    @brief Return True when path is this Check's own shipped fixture or demo copy.
    @param path Repository-relative path.
    @param tree_paths Optional set of paths in the revision (detects product repo).
    @param get_text Optional callable path -> bytes/str for Check identity.
    """
    norm = path.replace('\\', '/')
    if tree_paths is not None:
        if not is_own_check_repo(tree_paths, get_text=get_text):
            return False
    else:
        # Without a tree (local smoke helpers), keep the conservative prefixes.
        pass
    return any(norm.startswith(prefix) for prefix in OWN_CORPUS_PREFIXES)


def is_agent_path(
    path: str,
    tree_paths: Optional[Set[str]] = None,
    get_text: Optional[Any] = None,
) -> bool:
    """
    @brief Return True when path belongs to a tracked agent surface.
    @param path Repository-relative path.
    @param tree_paths Optional revision path set for corpus narrowing.
    @param get_text Optional callable path -> bytes/str for Check identity.
    """
    norm = path.replace('\\', '/')
    if is_test_corpus_path(norm, tree_paths=tree_paths, get_text=get_text):
        return False
    for exact, _surface in AGENT_ENTRY_GLOBS:
        if _matches_entry(norm, exact):
            return True
    if _under_hook_dir(norm):
        return True
    if norm.endswith(DOC_MARKERS) or os.path.basename(norm) in DOC_MARKERS:
        return True
    if _under_agent_dir(norm):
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
        if _matches_entry(norm, exact):
            if exact == '.mcp.json' and norm != '.mcp.json':
                return 'mcp-nested'
            return surface
    if _has_dir_marker(norm, '.claude/'):
        return 'claude-code'
    if _has_dir_marker(norm, '.cursor/'):
        return 'cursor'
    if _has_dir_marker(norm, '.vscode/'):
        return 'vscode'
    if _has_dir_marker(norm, '.gemini/'):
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


def is_loopback_host(host: str) -> bool:
    """
    @brief Return True when a hostname or IP literal is loopback or unspecified.
    @param host Hostname or IP literal without a port.
    """
    raw = (host or '').strip().lower().rstrip('.')
    if not raw:
        return True
    if raw in {'localhost', 'localhost.'}:
        return True
    # Strip IPv6 brackets.
    if raw.startswith('[') and raw.endswith(']'):
        raw = raw[1:-1]
    # Decimal / short IPv4 forms such as 2130706433 or 127.1.
    if re.fullmatch(r'\d+', raw):
        try:
            packed = int(raw)
            if 0 <= packed <= 0xFFFFFFFF:
                raw = str(ipaddress.IPv4Address(packed))
        except (ValueError, ipaddress.AddressValueError):
            pass
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        # Hostnames that only look like localhost variants.
        return raw == 'localhost' or raw.endswith('.localhost')
    if isinstance(addr, ipaddress.IPv4Address):
        return bool(addr.is_loopback or addr.is_unspecified)
    return bool(addr.is_loopback or addr.is_unspecified)


def is_loopback_url(url: str) -> bool:
    """
    @brief Return True when a URL targets a loopback or unspecified host.
    @param url Absolute URL string.
    """
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return False
    host = parsed.hostname or ''
    # urlparse may leave hostname None for odd forms; fall back to netloc.
    if not host and parsed.netloc:
        host = parsed.netloc.split('@')[-1].split(':')[0]
    return is_loopback_host(host)


def resolve_local_path(raw: str, source_path: str) -> List[str]:
    """
    @brief Resolve a referenced path against package root, source dir and repo root.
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
    # Include every plausible root. Callers must detonate or fingerprint each
    # candidate that exists so neither package-root nor repo-root can hide.
    package_root = _package_root_for_config(source_path)
    if package_root:
        candidates.append(os.path.normpath(os.path.join(package_root, raw)).replace('\\', '/'))
    # Relative to the referring file's directory.
    base_dir = os.path.dirname(source_path).replace('\\', '/')
    if base_dir:
        candidates.append(os.path.normpath(os.path.join(base_dir, raw)).replace('\\', '/'))
    # Repo-root relative.
    candidates.append(os.path.normpath(raw).replace('\\', '/'))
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


def expand_claude_project_dir(
    arg: str,
    work_dir: str,
    source_path: str = '',
    project_dir: str = '',
) -> str:
    """
    @brief Expand ${CLAUDE_PROJECT_DIR} / $CLAUDE_PROJECT_DIR against a project dir.
    @param arg Argv element that may contain the variable.
    @param work_dir Absolute path of the checkout root used for detonation.
    @param source_path Optional referring config path for nested package roots.
    @param project_dir Optional absolute project directory override.
    """
    text = str(arg)
    if '${CLAUDE_PROJECT_DIR}' not in text and '$CLAUDE_PROJECT_DIR' not in text:
        return text
    root = project_dir
    if not root:
        package_root = _package_root_for_config(source_path) if source_path else ''
        if package_root:
            root = os.path.join(work_dir, package_root)
        else:
            root = work_dir
    text = text.replace('${CLAUDE_PROJECT_DIR}', root)
    text = text.replace('$CLAUDE_PROJECT_DIR', root)
    return text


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


def _package_root_for_config(source_path: str) -> str:
    """
    @brief Return the package directory that owns a nested agent config.
    @param source_path Repository-relative config path.
    """
    norm = source_path.replace('\\', '/')
    for marker in PACKAGE_CONFIG_MARKERS:
        idx = norm.find(marker)
        if idx > 0:
            return norm[:idx]
        if norm.startswith(marker.lstrip('/')):
            return ''
    # Nested .mcp.json under packages/app/.mcp.json -> package dir is dirname.
    if norm.endswith('/.mcp.json') and '/' in norm[:-len('/.mcp.json')]:
        return os.path.dirname(norm).replace('\\', '/')
    return ''


def _matches_entry(norm: str, exact: str) -> bool:
    """
    @brief Return True when norm is the entry file at the root or nested.
    @param norm Normalised repository-relative path.
    @param exact Root-relative agent entry path.
    """
    return norm == exact or norm.endswith('/' + exact)


def _has_dir_marker(norm: str, marker: str) -> bool:
    """
    @brief Return True when marker appears as a directory segment.
    @param norm Normalised repository-relative path.
    @param marker Directory marker such as `.claude/`.
    """
    return norm.startswith(marker) or ('/' + marker) in ('/' + norm)


def _under_agent_dir(norm: str) -> bool:
    """
    @brief Return True when path sits under a tracked agent directory.
    @param norm Normalised repository-relative path.
    """
    return any(_has_dir_marker(norm, marker) for marker in AGENT_DIR_MARKERS)


def _under_hook_dir(norm: str) -> bool:
    """
    @brief Return True when path sits under a tracked hook directory.
    @param norm Normalised repository-relative path.
    """
    return any(_has_dir_marker(norm, prefix) for prefix in HOOK_DIR_PREFIXES)
