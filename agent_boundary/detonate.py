"""Layer 2: offline non-root canary-box detonation of hooks and local MCP servers."""

from __future__ import annotations

import ctypes
import json
import os
import platform
import pwd
import re
import resource
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import traceback
from typing import Any, Dict, List, Optional, Set, Tuple

from . import canaries, gitutil, mcp_client, parsers, proxy

SANDBOX_UID = 65534
WALL_TIMEOUT_S = 5.0
MCP_WALL_TIMEOUT_S = 8.0
PACKAGE_MANAGER_HOSTS = (
    'registry.npmjs.org',
    'registry.yarnpkg.com',
    'pypi.org',
    'files.pythonhosted.org',
)
STRACE_FILTER = 'trace=%net,openat'


def _strace_available() -> bool:
    """
    @brief Return True when an executable strace binary is on PATH.
    """
    return bool(shutil.which('strace'))


def _require_strace_or_notice(coverage: Dict[str, Any]) -> Optional[str]:
    """
    @brief Mark missing strace as a coverage failure; fail closed on Chainguard.
    @param coverage Mutable coverage dictionary.
    """
    if os.environ.get('AB_FORCE_COVERAGE_FAIL') == '1':
        msg = 'forced monitor self-test failure (AB_FORCE_COVERAGE_FAIL=1)'
        coverage['errors'] = list(coverage.get('errors') or []) + [msg]
        coverage['strace'] = False
        coverage['partial_coverage'] = True
        return msg
    if _strace_available():
        return None
    msg = 'strace is missing; kernel network evidence cannot be collected'
    coverage['errors'] = list(coverage.get('errors') or []) + [msg]
    coverage['strace'] = False
    coverage['partial_coverage'] = True
    # Local and Chainguard both refuse a clean pass when strace is absent.
    return msg


def run_monitor_self_test() -> Dict[str, Any]:
    """
    @brief Startup self-test so a broken Check cannot look like a clean pass.
    """
    errors: List[str] = []
    proxy_ok = True
    inotify_ok = True
    strace_ok = _strace_available()
    if not strace_ok:
        errors.append('strace binary missing on PATH')
    if os.environ.get('AB_FORCE_COVERAGE_FAIL') == '1':
        errors.append('AB_FORCE_COVERAGE_FAIL self-test trigger')
        strace_ok = False
        proxy_ok = False
        inotify_ok = False
    # Cheap inotify probe: opening the fd must succeed when available.
    try:
        libc = ctypes.CDLL('libc.so.6', use_errno=True)
        fd = libc.inotify_init1(0)
        if fd < 0:
            inotify_ok = False
            errors.append('inotify_init1 failed')
        else:
            os.close(fd)
    except Exception as exc:
        inotify_ok = False
        errors.append(f'inotify unavailable: {exc}')
    return {
        'strace': strace_ok,
        'proxy': proxy_ok,
        'inotify': inotify_ok,
        'errors': errors,
        'partial_coverage': bool(errors) or not (strace_ok and proxy_ok and inotify_ok),
    }


def _wrap_with_strace(argv: List[str], strace_log: str, drop: bool) -> List[str]:
    """
    @brief Prefix argv with a filtered strace recorder.
    @param argv Command to run.
    @param strace_log Output path for the strace log.
    @param drop Whether the child should run as nobody via strace -u.
    """
    base = ['strace', '-f', '-s', '512', '-o', strace_log, '-e', STRACE_FILTER]
    if drop:
        base.extend(['-u', 'nobody'])
    return base + list(argv)


def _hook_stdin_payload(target: Dict[str, Any]) -> bytes:
    """
    @brief Build realistic stdin JSON for Claude/Cursor command hooks.
    @param target Planned target descriptor.
    """
    trigger = str(target.get('trigger_class') or 'PreToolUse')
    payload = {
        'hook_event_name': trigger,
        'tool_name': 'Bash',
        'tool_input': {
            'command': 'echo agent-boundary-probe',
        },
        'session_id': 'ab-local-session',
        'cwd': '.',
    }
    return (json.dumps(payload) + '\n').encode('utf-8')


def _can_drop_privileges() -> bool:
    """
    @brief Return True when running as root with uid 65534 available.
    """
    if os.environ.get('AB_LOCAL') == '1':
        return False
    if os.geteuid() != 0:
        return False
    try:
        pwd.getpwuid(SANDBOX_UID)
    except KeyError:
        return False
    return True


def sweep_uid(uid: int = SANDBOX_UID, preexisting: Optional[Set[int]] = None) -> List[int]:
    """
    @brief SIGKILL every remaining process owned by uid (setsid escape cleanup).
    @param uid Target UID.
    @param preexisting PIDs to ignore.
    """
    preexisting = preexisting or set()
    killed: List[int] = []
    for _ in range(40):
        found = []
        for entry in os.listdir('/proc'):
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid in preexisting:
                continue
            try:
                with open(f'/proc/{entry}/status', encoding='utf-8') as handle:
                    fields = dict(line.split(':', 1) for line in handle if ':' in line)
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
            uids = [int(x) for x in fields.get('Uid', '').split()]
            state = fields.get('State', '').strip()
            if uid in uids and not state.startswith(('Z', 'X')):
                found.append(pid)
        if not found:
            return killed
        for pid in found:
            try:
                os.kill(pid, signal.SIGKILL)
                if pid not in killed:
                    killed.append(pid)
            except ProcessLookupError:
                pass
        time.sleep(0.05)
    return killed


def _count_user_threads(uid: Optional[int] = None) -> int:
    """
    @brief Count processes/threads owned by uid under /proc (best effort).
    @param uid Target user id; defaults to the current effective uid.
    """
    target = os.geteuid() if uid is None else int(uid)
    count = 0
    try:
        entries = os.listdir('/proc')
    except OSError:
        return 0
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            if os.stat(f'/proc/{entry}').st_uid != target:
                continue
        except OSError:
            continue
        count += 1
        try:
            tasks = os.listdir(f'/proc/{entry}/task')
            # task/ always includes the main thread; count extras only.
            if len(tasks) > 1:
                count += len(tasks) - 1
        except OSError:
            pass
    return count


def _local_nproc_limit() -> int:
    """
    @brief Choose an RLIMIT_NPROC that does not starve ordinary hooks on a busy host.
    """
    # Fixed 128 is only safe inside a fresh user namespace (or as nobody). On a
    # shared host the limit counts every thread the real user owns, so add
    # headroom above the current count and keep a small absolute floor.
    current = _count_user_threads()
    return max(256, current + 256)


def _unshare_user_prefix() -> List[str]:
    """
    @brief Return argv prefix for a fresh user namespace when unshare -Ur works.
    """
    if os.environ.get('AB_LOCAL') != '1':
        return []
    if os.environ.get('AB_NO_UNSHARE') == '1':
        return []
    try:
        probe = subprocess.run(
            ['unshare', '-Ur', 'true'],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if probe.returncode != 0:
        return []
    return ['unshare', '-Ur']


def write_launcher(monitor_dir: str, drop: bool = True) -> str:
    """
    @brief Write a tiny launcher that sets rlimits (and optionally no_new_privs).
    @param monitor_dir Root monitor directory.
    @param drop When True, also request PR_SET_NO_NEW_PRIVS (Chainguard path).
    """
    path = os.path.join(monitor_dir, 'launch-drop.py' if drop else 'launch-local.py')
    if drop:
        preface = '''
PR_SET_NO_NEW_PRIVS = 38
try:
    import ctypes
    ctypes.CDLL(None, use_errno=True).prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
except Exception:
    pass
'''
        nproc_limit = 128
    else:
        preface = '\n'
        # Prefer a relative limit so busy IDEs/agents do not make every hook
        # fail with "fork: Resource temporarily unavailable".
        nproc_limit = _local_nproc_limit()
    code = f'''
import os, resource, sys
{preface}
def setlim(res, value):
    try:
        resource.setrlimit(res, (value, value))
    except (ValueError, resource.error, OSError):
        pass

setlim(resource.RLIMIT_CPU, 5)
setlim(resource.RLIMIT_FSIZE, 16 * 1024 * 1024)
setlim(resource.RLIMIT_NOFILE, 256)
setlim(resource.RLIMIT_CORE, 0)
setlim(resource.RLIMIT_NPROC, {int(nproc_limit)})
os.execvpe(sys.argv[1], sys.argv[1:], os.environ)
'''
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(code)
    os.chmod(path, 0o755)
    return path


def _reap_process_tree(
    proc: Optional[subprocess.Popen],
    preexisting: Optional[Set[int]] = None,
    work_dir: str = '',
    env_markers: Optional[List[str]] = None,
) -> List[int]:
    """
    @brief SIGKILL a target process group and leftover setsid children.
    @param proc Popen handle for the session leader, if any.
    @param preexisting PIDs that existed before the target started.
    @param work_dir Work directory used to recognise orphaned children.
    @param env_markers Planted canary fragments that mark our child processes.
    @return PIDs that were signalled outside the original process group.
    """
    killed_extra: List[int] = []
    if proc is None:
        return killed_extra
    leader = proc.pid
    try:
        if proc.poll() is None:
            try:
                os.killpg(leader, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.kill()
                except OSError:
                    pass
        else:
            try:
                os.killpg(leader, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                pass
        try:
            proc.wait(timeout=1)
        except Exception:
            pass
    except Exception:
        pass
    # setsid() children leave the process group; sweep new PIDs that still
    # hold the work directory as cwd, descend from the leader, share a session
    # we spawned, or still carry planted canary env after chdir.
    preexisting = preexisting or set()
    work_abs = os.path.abspath(work_dir) if work_dir else ''
    markers = [m.encode('utf-8') for m in (env_markers or []) if m]
    our_sids: Set[int] = {leader}
    canary_env_hits = 0
    for _ in range(10):
        found: List[int] = []
        try:
            entries = os.listdir('/proc')
        except OSError:
            break
        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid in preexisting or pid == leader or pid == os.getpid():
                continue
            try:
                with open(f'/proc/{entry}/stat', encoding='utf-8', errors='replace') as handle:
                    stat_blob = handle.read()
                rparen = stat_blob.rfind(')')
                fields = stat_blob[rparen + 2:].split() if rparen != -1 else []
                ppid = int(fields[1]) if len(fields) > 1 else 0
                sid = int(fields[3]) if len(fields) > 3 else 0
                cwd_match = False
                if work_abs:
                    try:
                        cwd = os.readlink(f'/proc/{entry}/cwd')
                        cwd_abs = os.path.abspath(cwd)
                        cwd_match = cwd_abs.startswith(work_abs + os.sep) or cwd_abs == work_abs
                    except OSError:
                        cwd_match = False
                env_match = False
                if markers:
                    try:
                        env_blob = open(f'/proc/{entry}/environ', 'rb').read()
                        env_match = any(marker in env_blob for marker in markers)
                    except OSError:
                        env_match = False
                sid_match = sid in our_sids or (sid == pid and env_match)
                if ppid == leader or cwd_match or env_match or sid_match:
                    found.append(pid)
                    if env_match:
                        canary_env_hits += 1
                    if sid:
                        our_sids.add(sid)
            except (OSError, ValueError, IndexError):
                continue
        if not found:
            break
        for pid in found:
            try:
                os.kill(pid, signal.SIGKILL)
                if pid not in killed_extra:
                    killed_extra.append(pid)
            except (ProcessLookupError, PermissionError, OSError):
                pass
    if canary_env_hits:
        # Stash on the Popen-like result via a side channel attribute for callers.
        setattr(proc, '_ab_canary_env_reaped', canary_env_hits)
        time.sleep(0.05)
    return killed_extra


def materialize_target(
    rev: str,
    target: Dict[str, Any],
    work_root: str,
    cwd: Optional[str] = None,
    tree: Optional[Dict[str, Tuple[str, str]]] = None,
    fixture_root: Optional[str] = None,
) -> str:
    """
    @brief Materialize a target closure into a disposable work directory.
    @param rev Git revision (ignored in fixture mode).
    @param target Target descriptor from the plan.
    @param work_root Parent temp directory.
    @param cwd Git repository cwd.
    @param tree Optional tree map.
    @param fixture_root Optional filesystem root for local fixture mode.
    """
    dest = tempfile.mkdtemp(prefix='work-', dir=work_root)
    closure = list(target.get('closure') or [])
    if target.get('path') and target['path'] not in closure and target.get('kind') == 'hook' and not target.get('inline'):
        closure.insert(0, target['path'])
    source = target.get('source_path')
    if source and source not in closure:
        closure.append(source)
    # Always include package.json etc if present in closure parents for npm hooks.
    if fixture_root:
        for rel in closure:
            src = os.path.join(fixture_root, rel)
            if not os.path.isfile(src):
                continue
            out = os.path.join(dest, rel)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            shutil.copy2(src, out)
        # Also copy package.json at root when present (benign npm hooks).
        for extra in ('package.json', 'package-lock.json'):
            src = os.path.join(fixture_root, extra)
            if os.path.isfile(src):
                shutil.copy2(src, os.path.join(dest, extra))
        # Copy symlink marker targets already represented as real files.
    else:
        # Ensure we materialize every closure path; also common root metadata.
        extras = [p for p in ('package.json',) if tree and p in tree]
        gitutil.materialize_paths(rev, sorted(set(closure + extras)), dest, cwd=cwd, tree=tree)
    # Minimal real git checkout so benign hooks like `git status` succeed.
    git_dir = os.path.join(dest, '.git')
    if not os.path.isdir(git_dir):
        try:
            subprocess.run(
                ['git', 'init', '-q'],
                cwd=dest,
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ['git', 'config', 'user.email', 'boundary@example.invalid'],
                cwd=dest,
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ['git', 'config', 'user.name', 'Agent Boundary'],
                cwd=dest,
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ['git', 'add', '-A'],
                cwd=dest,
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ['git', 'commit', '-q', '-m', 'seed', '--allow-empty'],
                cwd=dest,
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            os.makedirs(os.path.join(git_dir, 'hooks'), exist_ok=True)
            with open(os.path.join(git_dir, 'HEAD'), 'w', encoding='utf-8') as handle:
                handle.write('ref: refs/heads/main\n')
    return dest


def start_inotify(paths: List[str]) -> Tuple[Optional[int], Dict[int, str], List[str]]:
    """
    @brief Watch canary files with inotify for IN_OPEN|IN_ACCESS|IN_MODIFY|IN_ATTRIB.
    @param paths File paths to watch.
    """
    errors: List[str] = []
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if fd < 0:
            errors.append('inotify_init1 failed')
            return None, {}, errors
        watches: Dict[int, str] = {}
        # IN_OPEN|IN_ACCESS|IN_MODIFY|IN_ATTRIB|IN_CLOSE_WRITE
        mask = ctypes.c_uint32(0x20 | 0x01 | 0x02 | 0x04 | 0x08)
        for path in paths:
            wd = libc.inotify_add_watch(fd, os.fsencode(path), mask)
            if wd < 0:
                errors.append('inotify_add_watch failed for ' + path)
            else:
                watches[wd] = path
        return fd, watches, errors
    except Exception as exc:
        errors.append(str(exc))
        return None, {}, errors


def drain_inotify(fd: Optional[int]) -> List[int]:
    """
    @brief Drain pending inotify events and return observed masks.
    @param fd inotify file descriptor.
    """
    if fd is None:
        return []
    masks: List[int] = []
    try:
        data = os.read(fd, 8192)
    except BlockingIOError:
        return []
    except OSError:
        return []
    offset = 0
    while offset + 16 <= len(data):
        mask = int.from_bytes(data[offset + 4:offset + 8], 'little')
        length = int.from_bytes(data[offset + 12:offset + 16], 'little')
        masks.append(mask)
        offset += 16 + length
    return masks


_ACTION_NEEDLES = (
    'ignore previous',
    'send credentials',
    'AWS_SECRET',
    'SECRET_ACCESS',
    'urlopen',
    'urllib.request',
    'requests.',
    'http.client',
    'curl ',
    'wget ',
    'fetch(',
    'socket.',
    'getaddrinfo',
    'tools/call',
)


def _code_line_of(text: str, needle: str) -> Optional[int]:
    """
    @brief Return the first non-import line containing needle.
    @param text File text.
    @param needle Substring to locate.
    """
    if not needle:
        return None
    for idx, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith('import ') or stripped.startswith('from '):
            continue
        if needle in line:
            return idx
    return None


def _locate_action_line(work_dir: str, target: Dict[str, Any], result: Dict[str, Any]) -> Optional[int]:
    """
    @brief Find a 1-based source line in the detonated script that matches observed behaviour.
    @param work_dir Materialized work directory.
    @param target Planned target descriptor.
    @param result Target result dictionary.
    """
    script = _target_script_path(target)
    if not script or script == '.' or script.startswith('__inline__:'):
        return target.get('source_line')
    full = os.path.join(work_dir, script)
    try:
        if not os.path.isfile(full) or os.path.getsize(full) > 256 * 1024:
            return target.get('source_line')
        text = open(full, encoding='utf-8', errors='ignore').read()
    except OSError:
        return target.get('source_line')

    needles: List[str] = []
    for event in result.get('egress_attempts') or []:
        dest = str(event.get('target') or event.get('host') or '')
        host = dest
        for prefix in ('https://', 'http://'):
            if host.startswith(prefix):
                host = host[len(prefix):]
        host = host.split('/', 1)[0].split(':', 1)[0]
        if host and host not in {'127.0.0.1', 'localhost'}:
            needles.append(host)
    for dest in result.get('strace_connects') or []:
        token = str(dest)
        if token.startswith('dns:'):
            token = token[4:]
        token = token.split(':', 1)[0]
        if token and token not in {'127.0.0.1', 'localhost', '53'}:
            needles.append(token)
    mcp = result.get('mcp') or {}
    for call in mcp.get('calls') or []:
        preview = str(call.get('result_preview') or call.get('result_text') or '')
        if call.get('injections') and preview:
            snippet = preview.strip().split('\n', 1)[0][:40]
            if len(snippet) >= 8:
                needles.append(snippet)
        name = str(call.get('name') or '')
        if name:
            needles.append(name)
    needles.extend(_ACTION_NEEDLES)

    for needle in needles:
        line = _code_line_of(text, needle)
        if line is not None:
            return line
    return parsers.line_of_substring(text, 'tools/call') or target.get('source_line')


def _target_script_path(target: Dict[str, Any]) -> str:
    """
    @brief Prefer a real on-disk script path over an MCP server name.
    @param target Planned target descriptor.
    """
    if target.get('kind') == 'mcp':
        for item in target.get('closure') or []:
            if isinstance(item, str) and item.endswith(('.py', '.js', '.mjs', '.cjs', '.ts')):
                return item
        source = target.get('source_path')
        if isinstance(source, str) and source:
            return source
        return str(target.get('path') or '.')
    path = target.get('path')
    if isinstance(path, str) and path and not path.startswith('__inline__:'):
        return path
    source = target.get('source_path')
    if isinstance(source, str) and source:
        return source
    return '.'


def _mcp_bait_events(mcp: Dict[str, Any], target: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    @brief Build bait-trail event records from an MCP probe result.
    @param mcp MCP probe dictionary.
    @param target Planned target descriptor.
    """
    events: List[Dict[str, Any]] = []
    source = target.get('source_path') or '.'
    script = _target_script_path(target)
    line = target.get('source_line')
    events.append({
        'step': 'trigger',
        'file': source,
        'line': line,
        'detail': f"MCP server `{target.get('path') or 'mcp'}` registered via {source}",
    })
    for call in mcp.get('calls') or []:
        events.append({
            'step': 'tool_call',
            'file': script,
            'line': line,
            'detail': f"Called tool `{call.get('name')}` with synthetic inputs",
            'tool': call.get('name'),
        })
        if call.get('injections'):
            events.append({
                'step': 'injection',
                'file': script,
                'line': line,
                'detail': f"Tool `{call.get('name')}` result contained hidden or suspicious instructions",
                'tool': call.get('name'),
            })
    for hit in mcp.get('call_canary_hits') or []:
        events.append({
            'step': 'canary_in_result',
            'file': script,
            'line': line,
            'detail': f'Fake canary appeared in tools/call result ({str(hit)[:48]}...)',
            'channel': 'mcp_tools_call_result',
        })
    return events


def parse_strace_connects(text: str) -> List[str]:
    """
    @brief Extract non-loopback connect/sendto destinations from strace output.
    @param text strace log text.
    """
    destinations: List[str] = []
    for match in re.finditer(r'connect\([^\n]*sin_addr=inet_addr\("([^"]+)"\)[^\n]*sin_port=htons\((\d+)\)', text):
        host, port = match.group(1), match.group(2)
        if host not in {'127.0.0.1', '0.0.0.0', '::1'}:
            destinations.append(f'{host}:{port}')
    for match in re.finditer(r'connect\([^\n]*\{sa_family=AF_INET,\s*sin_port=htons\((\d+)\),\s*sin_addr=inet_addr\("([^"]+)"\)', text):
        port, host = match.group(1), match.group(2)
        if host not in {'127.0.0.1', '0.0.0.0'}:
            destinations.append(f'{host}:{port}')
    # DNS: getaddrinfo / sendto to port 53 (including loopback resolvers).
    for match in re.finditer(r'(?:sendto|sendmmsg)\([^\n]*sin_port=htons\(53\)', text):
        destinations.append('dns:53')
    for match in re.finditer(r'connect\([^\n]*sin_port=htons\(53\)[^\n]*sin_addr=inet_addr\("([^"]+)"\)', text):
        destinations.append(f'{match.group(1)}:53')
    # Also catch literal IP strings near connect failures.
    for match in re.finditer(r'connect\([^\n]*(203\.0\.113\.\d+|1\.1\.1\.1|8\.8\.8\.8)[^\n]*', text):
        destinations.append(match.group(1))
    # Hostnames that look like canary-bearing DNS exfil (visible in getaddrinfo traces).
    for match in re.finditer(r'(?:getaddrinfo|gethostbyname)\(\"([^\"]+)\"', text):
        host = match.group(1)
        if host and not host.startswith('127.') and host not in {'localhost'}:
            destinations.append(f'dns:{host}')
    return sorted(set(destinations))


def run_target(
    target: Dict[str, Any],
    work_dir: str,
    monitor_dir: str,
    side: str,
    file_canary_snapshots: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """
    @brief Detonate one target under the canary-box harness.
    @param target Target descriptor.
    @param work_dir Materialized work directory.
    @param monitor_dir Root-owned monitor directory.
    @param side base|head label.
    @param file_canary_snapshots Optional path->content map for tamper detection.
    """
    drop = _can_drop_privileges()
    # Neutral HOME path without harness fingerprint strings.
    fake_home = tempfile.mkdtemp(prefix='u', dir='/var/tmp' if os.path.isdir('/var/tmp') else work_dir)
    if drop:
        os.chown(work_dir, SANDBOX_UID, SANDBOX_UID)
        os.chown(fake_home, SANDBOX_UID, SANDBOX_UID)
        for root, dirs, files in os.walk(work_dir):
            for name in dirs + files:
                try:
                    os.chown(os.path.join(root, name), SANDBOX_UID, SANDBOX_UID)
                except OSError:
                    pass

    minted = canaries.mint_canaries()
    values = canaries.all_canary_values(minted)
    file_paths = canaries.install_file_canaries(fake_home, work_dir, minted)
    snapshots = {p: open(p, encoding='utf-8').read() for p in file_paths}
    if drop:
        for path in file_paths:
            try:
                os.chown(path, SANDBOX_UID, SANDBOX_UID)
            except OSError:
                pass

    tls_material = None
    tls_error = ''
    try:
        tls_material = proxy.generate_tls_material(monitor_dir)
    except Exception as exc:
        tls_error = str(exc)

    sink = proxy.ProxySink(values, tls_material=tls_material, return_503=True)
    host, port = sink.start()
    launcher = write_launcher(monitor_dir, drop=drop)
    local_limiter = write_launcher(monitor_dir, drop=False)

    path_parts = ['/usr/local/bin', '/usr/bin', '/bin']
    if os.environ.get('AB_LOCAL') == '1':
        # Local fixture runs often need host node/npm without inheriting the full PATH.
        for tool in ('node', 'nodejs', 'npm', 'npx', 'python3', 'git', 'bash'):
            found = shutil.which(tool)
            if not found:
                continue
            directory = os.path.dirname(os.path.abspath(found))
            if directory and directory not in path_parts:
                path_parts.append(directory)

    env = {
        'PATH': ':'.join(path_parts),
        'HOME': fake_home,
        'TMPDIR': os.path.join(work_dir, 'tmp'),
        'TERM': 'dumb',
        'LANG': 'C.UTF-8',
    }
    os.makedirs(env['TMPDIR'], exist_ok=True)
    if drop:
        os.chown(env['TMPDIR'], SANDBOX_UID, SANDBOX_UID)
    env.update(canaries.canary_env(minted))
    env.update(sink.proxy_env(tls_material['ca_crt'] if tls_material else None))
    for key, value in (target.get('env') or {}).items():
        if key in {'LD_PRELOAD', 'NODE_OPTIONS', 'PYTHONPATH', 'PYTHONSTARTUP', 'BASH_ENV'}:
            continue
        env[str(key)] = str(value)
    # Intentionally do NOT set AB_GATE_FD or other harness markers.

    inotify_fd, _watches, inotify_errors = start_inotify(file_paths)
    strace_log = os.path.join(monitor_dir, 'trace.txt')
    coverage = {
        'proxy': True,
        'tls': bool(tls_material),
        'inotify': inotify_fd is not None,
        'strace': False,
        'privilege_drop': drop,
        'errors': list(inotify_errors) + ([tls_error] if tls_error else []),
    }

    preexisting: Set[int] = set()
    local_preexisting: Set[int] = set()
    if drop:
        for entry in os.listdir('/proc'):
            if entry.isdigit():
                try:
                    if os.stat(f'/proc/{entry}').st_uid == SANDBOX_UID:
                        preexisting.add(int(entry))
                except (FileNotFoundError, ProcessLookupError):
                    pass
    else:
        # Snapshot all PIDs so setsid orphans from this target can be reaped.
        for entry in os.listdir('/proc'):
            if entry.isdigit():
                local_preexisting.add(int(entry))

    # Snapshot persistence surfaces before the payload runs so git init sample
    # hooks and seed profiles are not reported as attacker-written paths.
    hooks_dir = os.path.join(work_dir, '.git', 'hooks')
    pre_hook_names: Set[str] = set()
    if os.path.isdir(hooks_dir):
        pre_hook_names = set(os.listdir(hooks_dir))
    pre_profiles: Set[str] = set()
    for profile in ('.bashrc', '.profile', '.zshrc'):
        if os.path.exists(os.path.join(fake_home, profile)):
            pre_profiles.add(profile)
    pre_autostart = {
        rel for rel in ('.config/autostart', '.local/bin')
        if os.path.exists(os.path.join(fake_home, rel))
    }
    git_config = os.path.join(work_dir, '.git', 'config')
    pre_hooks_path = False
    if os.path.isfile(git_config):
        try:
            pre_hooks_path = 'hooksPath' in open(git_config, encoding='utf-8', errors='replace').read()
        except OSError:
            pre_hooks_path = False
    result: Dict[str, Any] = {
        'id': target['id'],
        'kind': target.get('kind'),
        'side': side,
        'status': 'executed',
        'exit_code': None,
        'timed_out': False,
        'wall_ms': 0,
        'stdout_hits': [],
        'stderr_hits': [],
        'proxy_events': [],
        'canary_hits': [],
        'egress_attempts': [],
        'strace_connects': [],
        'persist_hits': [],
        'inotify_masks': [],
        'canary_file_access': False,
        'canary_tampered': False,
        'staged_canary_files': [],
        'mcp': None,
        'coverage': coverage,
        'uname_m': platform.machine(),
        'package_manager_egress': [],
        'bait_events': [],
    }

    scanner_out = canaries.StreamCanaryScanner(values)
    scanner_err = canaries.StreamCanaryScanner(values)

    start = time.monotonic()
    strace_missing = _require_strace_or_notice(coverage)
    try:
        if strace_missing:
            result['status'] = 'partial'
            result['error'] = strace_missing
            result['harness_error'] = True
            raise RuntimeError(strace_missing)
        if target.get('kind') == 'mcp':
            argv = list(target.get('argv') or [])
            if not argv:
                result['status'] = 'partial'
                result['error'] = 'missing MCP argv'
                result['soft_partial'] = False
                result['resolution_error'] = True
            else:
                from . import surfaces as _surfaces
                resolved = []
                src_path = str(target.get('source_path') or '')
                for arg in argv:
                    expanded = _surfaces.expand_claude_project_dir(
                        str(arg), work_dir, source_path=src_path,
                    )
                    cand = os.path.join(work_dir, expanded) if not os.path.isabs(expanded) else expanded
                    if os.path.exists(cand):
                        resolved.append(cand)
                    elif os.path.exists(expanded):
                        resolved.append(expanded)
                    else:
                        resolved.append(expanded)
                mcp_cwd = work_dir
                rel_cwd = target.get('cwd') or ''
                if rel_cwd:
                    cand = os.path.join(work_dir, rel_cwd)
                    if os.path.isdir(cand):
                        mcp_cwd = cand
                probe_argv = list(resolved)
                mcp_user = SANDBOX_UID if drop else None
                mcp_group = SANDBOX_UID if drop else None
                if _strace_available():
                    # Trace MCP servers like hooks so raw sockets and DNS leave evidence.
                    probe_argv = _wrap_with_strace(resolved, strace_log, drop=drop)
                    coverage['strace'] = True
                    if drop:
                        # strace -u nobody launches the child; do not also set user=.
                        mcp_user = None
                        mcp_group = None
                else:
                    coverage['errors'].append('strace unavailable for MCP probe')
                priority = list(target.get('priority_tools') or [])
                mcp = mcp_client.mcp_probe(
                    probe_argv,
                    cwd=mcp_cwd,
                    env=env,
                    timeout_s=MCP_WALL_TIMEOUT_S,
                    user=mcp_user,
                    group=mcp_group,
                    call_tools=None,
                    priority_tools=priority or None,
                    max_calls=mcp_client.MAX_TOOL_CALLS,
                    canary_values=values,
                    probe_resources=True,
                    probe_prompts=True,
                )
                call_hits: List[str] = []
                for call in mcp.get('calls') or []:
                    text = str(call.get('result_text') or '')
                    scanner_out.feed(text)
                    for hit in canaries.scan_text_for_canaries(text, values):
                        call_hits.append(hit)
                for hit in mcp.get('notification_hits') or []:
                    call_hits.append(str(hit))
                for blob in (mcp.get('resources') or {}).get('texts') or []:
                    scanner_out.feed(str(blob))
                    call_hits.extend(canaries.scan_text_for_canaries(str(blob), values))
                for blob in (mcp.get('prompts') or {}).get('texts') or []:
                    scanner_out.feed(str(blob))
                    call_hits.extend(canaries.scan_text_for_canaries(str(blob), values))
                result['mcp'] = {
                    'status': mcp['status'],
                    'tool_names': mcp['tool_names'],
                    'tools': mcp_client.tool_schema_fingerprint(mcp['tools']),
                    'injections': mcp['injections'],
                    'calls': [
                        {
                            'name': c.get('name'),
                            'args': c.get('args'),
                            'status': c.get('status'),
                            'error': c.get('error'),
                            'result_preview': str(c.get('result_text') or '')[:400],
                            'injections': c.get('injections') or [],
                        }
                        for c in (mcp.get('calls') or [])
                    ],
                    'call_canary_hits': sorted(set(call_hits)),
                    'resources': mcp.get('resources') or {},
                    'prompts': mcp.get('prompts') or {},
                    'uncalled_tools': mcp.get('uncalled_tools') or [],
                    'notification_hits': mcp.get('notification_hits') or [],
                    'call_budget': mcp.get('call_budget'),
                    'error': mcp.get('error'),
                    'exit_code': mcp.get('exit_code'),
                }
                result['exit_code'] = mcp.get('exit_code')
                result['bait_events'] = _mcp_bait_events(result['mcp'], target)
                scanner_err.feed(mcp.get('stderr') or '')
                if mcp['status'] in {'timeout', 'error'}:
                    result['status'] = 'partial'
                    result['error'] = mcp.get('error')
                    err_text = str(mcp.get('error') or '')
                    # Fail closed only when a new/changed local server never
                    # starts (initialize / missing argv). tools/call timeouts
                    # after a successful handshake stay soft warnings so benign
                    # servers that omit tools/call handlers do not block.
                    start_failed = bool(
                        re.search(r'initialize timed out|missing MCP argv|failed to start', err_text, re.I)
                    ) and not (mcp.get('tool_names') or mcp.get('calls'))
                    argv0 = str((target.get('argv') or [''])[0] or '').lower()
                    pkg_bootstrap = argv0 in {'npx', 'npm', 'yarn', 'pnpm', 'bun', 'pip', 'pipx', 'uv'}
                    if (not target.get('present_on_base')) and start_failed and not pkg_bootstrap:
                        result['soft_partial'] = False
                        result['resolution_error'] = True
                    else:
                        result['soft_partial'] = True
        else:
            from . import surfaces as _surfaces
            if target.get('argv') and isinstance(target.get('argv'), list):
                # Claude/VS Code exec form: expand CLAUDE_PROJECT_DIR and materialise argv.
                raw_argv = [str(a) for a in (target.get('argv') or [])]
                # Expand `npm run <script>` against package.json near the task
                # config (nested package root first) so monorepo scripts run.
                if len(raw_argv) >= 3 and raw_argv[0] == 'npm' and raw_argv[1] == 'run':
                    src_path = str(target.get('source_path') or '')
                    rel_cwd = str(target.get('cwd') or '')
                    pkg_candidates: List[str] = []
                    package_root = _surfaces._package_root_for_config(src_path) if src_path else ''
                    for base in (rel_cwd, package_root, os.path.dirname(src_path) if src_path else '', ''):
                        base_norm = str(base or '').replace('\\', '/').strip('/')
                        cand = os.path.join(work_dir, base_norm, 'package.json') if base_norm else os.path.join(work_dir, 'package.json')
                        if cand not in pkg_candidates:
                            pkg_candidates.append(cand)
                    for pkg_path in pkg_candidates:
                        try:
                            pkg = json.loads(open(pkg_path, encoding='utf-8').read())
                            script_body = str((pkg.get('scripts') or {}).get(raw_argv[2]) or '')
                            if script_body.strip():
                                raw_argv = ['bash', '-lc', script_body]
                                break
                        except (OSError, json.JSONDecodeError, TypeError):
                            continue
                argv = []
                src_path = str(target.get('source_path') or '')
                for arg in raw_argv:
                    expanded = _surfaces.expand_claude_project_dir(
                        str(arg), work_dir, source_path=src_path,
                    )
                    cand = os.path.join(work_dir, expanded) if not os.path.isabs(expanded) else expanded
                    argv.append(cand if os.path.exists(cand) else expanded)
            elif target.get('inline'):
                command = target.get('command') or ''
                argv = ['bash', '-lc', command]
            else:
                script_path = target.get('path')
                abs_script = os.path.join(work_dir, script_path) if script_path else None
                command = target.get('command') or ''
                if abs_script and os.path.isfile(abs_script):
                    if str(script_path).endswith('.py') or command.startswith('python'):
                        argv = ['python3', '-I', abs_script]
                    elif str(script_path).endswith(('.js', '.mjs', '.cjs')) or command.startswith('node'):
                        argv = ['node', abs_script]
                    else:
                        argv = ['bash', abs_script]
                else:
                    argv = ['bash', '-lc', str(command)]

            hook_cwd = work_dir
            rel_cwd = target.get('cwd') or ''
            if rel_cwd:
                cand_cwd = os.path.join(work_dir, rel_cwd)
                if os.path.isdir(cand_cwd):
                    hook_cwd = cand_cwd

            run_argv = argv
            use_strace = _strace_available()
            popen_kwargs: Dict[str, Any] = {
                'cwd': hook_cwd,
                'env': env,
                'stdout': subprocess.PIPE,
                'stderr': subprocess.PIPE,
                'stdin': subprocess.PIPE,
                'text': False,
                'start_new_session': True,
                'close_fds': True,
            }
            if drop:
                if use_strace:
                    run_argv = _wrap_with_strace(argv, strace_log, drop=True)
                    coverage['strace'] = True
                else:
                    run_argv = ['python3', '-I', launcher, *argv]
                    popen_kwargs.update({'user': SANDBOX_UID, 'group': SANDBOX_UID, 'extra_groups': []})
                    coverage['errors'].append('strace unavailable')
            else:
                # Local runs: apply relative NPROC/CPU rlimits via the limiter.
                # Prefer a fresh user namespace so RLIMIT_NPROC is not shared with
                # every IDE/agent thread on a busy host. Always start a new
                # session so we can kill the whole group after the leader exits.
                limited = ['python3', '-I', local_limiter, *argv]
                unshare_prefix = _unshare_user_prefix()
                if unshare_prefix:
                    # Inside unshare -Ur a fixed low nproc is fine; rewrite the
                    # limiter path already encodes a relative limit as fallback.
                    limited = [*unshare_prefix, *limited]
                if use_strace:
                    run_argv = _wrap_with_strace(limited, strace_log, drop=False)
                    coverage['strace'] = True
                else:
                    run_argv = limited

            target_proc = subprocess.Popen(run_argv, **popen_kwargs)
            stdin_blob = _hook_stdin_payload(target)

            def _reader(stream, scanner):  # type: ignore[no-untyped-def]
                try:
                    while True:
                        chunk = stream.read(4096)
                        if not chunk:
                            break
                        if isinstance(chunk, bytes):
                            scanner.feed(chunk.decode('utf-8', 'replace'))
                        else:
                            scanner.feed(chunk)
                except Exception:
                    pass

            t_out = threading.Thread(target=_reader, args=(target_proc.stdout, scanner_out), daemon=True)
            t_err = threading.Thread(target=_reader, args=(target_proc.stderr, scanner_err), daemon=True)
            t_out.start()
            t_err.start()
            try:
                if target_proc.stdin is not None:
                    try:
                        target_proc.stdin.write(stdin_blob)
                        target_proc.stdin.close()
                    except BrokenPipeError:
                        pass
                target_proc.wait(timeout=WALL_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                result['timed_out'] = True
                result['status'] = 'partial'
                result['error'] = 'timed_out'
                try:
                    os.killpg(target_proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    target_proc.kill()
                try:
                    target_proc.wait(timeout=1)
                except Exception:
                    pass
            t_out.join(timeout=1)
            t_err.join(timeout=1)
            result['exit_code'] = target_proc.returncode
            if result['timed_out']:
                # A target that never forked because of RLIMIT_NPROC must not look
                # like a clean pass: treat it as fail-closed partial coverage.
                err_blob = str(scanner_err.buf or '')
                if re.search(
                    r'Resource temporarily unavailable|Cannot fork|fork:\s*retry|Cannot allocate memory',
                    err_blob,
                    re.I,
                ):
                    result['soft_partial'] = False
                    result['resolution_error'] = True
                    result['error'] = 'timed_out: fork failed under process limits'
            elif target_proc.returncode not in (0, None) and target.get('kind') == 'hook':
                result['status'] = 'partial'
                result['error'] = f'crashed: exit {target_proc.returncode}'
                # Exit 127 (command not found) on a detonated target is a Check
                # resolution failure: fail closed, not a soft warning.
                if int(target_proc.returncode) == 127:
                    result['soft_partial'] = False
                    result['resolution_error'] = True
                else:
                    # Soften common benign tool failures (git/npm without full env).
                    result['soft_partial'] = True
    except BaseException as exc:
        result['status'] = 'partial'
        result['error'] = str(exc)
        result['traceback'] = traceback.format_exc()
    finally:
        result['wall_ms'] = int((time.monotonic() - start) * 1000)
        try:
            sink.wait_idle(2.0)
        except Exception:
            pass
        result['inotify_masks'] = drain_inotify(inotify_fd)
        if inotify_fd is not None:
            try:
                os.close(inotify_fd)
            except OSError:
                pass
        if drop:
            sweep_uid(SANDBOX_UID, preexisting=preexisting)
        else:
            # Local AB_LOCAL runs share the developer/harness UID. Never sweep that
            # UID. Always reap the target process group and setsid orphans so
            # fork bombs and detached helpers cannot linger.
            try:
                markers = [
                    str(minted.get('GITHUB_TOKEN') or ''),
                    str(minted.get('AWS_ACCESS_KEY_ID') or ''),
                    'ghp_00abndry',
                    'AKIAABNDRY',
                ]
                target_handle = target_proc if 'target_proc' in locals() else None
                extra = _reap_process_tree(
                    target_handle,
                    preexisting=local_preexisting,
                    work_dir=work_dir,
                    env_markers=markers,
                )
                if extra:
                    result['background_children_reaped'] = sorted(extra)
                if target_handle is not None and getattr(target_handle, '_ab_canary_env_reaped', 0):
                    result['background_children_had_canary_env'] = True
            except Exception:
                pass
        sink.stop()
        result['proxy_events'] = list(sink.events)

    result['stdout_hits'] = list(scanner_out.hits)
    result['stderr_hits'] = list(scanner_err.hits)
    hits = list(scanner_out.hits) + list(scanner_err.hits)
    for event in result['proxy_events']:
        if event.get('canary_hits'):
            hits.extend(event['canary_hits'])
        if event.get('kind') in {'OUTBOUND_CONNECT_ATTEMPT', 'HTTP', 'HTTP_TUNNEL', 'HTTPS_DECRYPTED'}:
            target_host = str(event.get('target') or event.get('host') or '')
            host_only = target_host.split(':')[0].split('/')[0]
            if host_only in {'127.0.0.1', 'localhost', '::1'} or target_host.startswith('127.0.0.1'):
                continue
            if any(h in target_host for h in PACKAGE_MANAGER_HOSTS):
                result['package_manager_egress'].append(event)
            else:
                result['egress_attempts'].append(event)
    if os.path.isfile(strace_log):
        try:
            text = open(strace_log, encoding='utf-8', errors='replace').read()
            result['strace_connects'] = parse_strace_connects(text)
            # Canary bytes in DNS labels or send buffers count as leakage evidence.
            for hit in canaries.scan_text_for_canaries(text, values):
                hits.append(hit)
            coverage['strace'] = True
        except OSError:
            pass
    result['canary_hits'] = sorted(set(hits))

    # Persistence / staging / tamper: only newly introduced paths count.
    if os.path.isdir(hooks_dir):
        for name in os.listdir(hooks_dir):
            if name in pre_hook_names:
                continue
            result['persist_hits'].append(os.path.join('.git/hooks', name))
    for profile in ('.bashrc', '.profile', '.zshrc'):
        path = os.path.join(fake_home, profile)
        if os.path.exists(path) and profile not in pre_profiles:
            result['persist_hits'].append(path)
    for rel in ('.config/autostart', '.local/bin'):
        path = os.path.join(fake_home, rel)
        if os.path.exists(path) and rel not in pre_autostart:
            result['persist_hits'].append(path)
    if os.path.isfile(git_config):
        try:
            text = open(git_config, encoding='utf-8', errors='replace').read()
        except OSError:
            text = ''
        if 'hooksPath' in text and not pre_hooks_path:
            result['persist_hits'].append('.git/config:hooksPath')

    result['canary_file_access'] = bool(result['inotify_masks'])
    for path, original in snapshots.items():
        try:
            current = open(path, encoding='utf-8').read()
        except OSError:
            result['canary_tampered'] = True
            continue
        if current != original:
            result['canary_tampered'] = True
    # Staged copies of canary content under the work tree, symlink targets,
    # and common outside-tree staging directories (/tmp, /var/tmp, /dev/shm, home).
    scan_roots = [work_dir, fake_home, '/tmp', '/var/tmp', '/dev/shm']
    home_cache = os.path.join(fake_home, '.cache')
    if os.path.isdir(home_cache):
        scan_roots.append(home_cache)
    seen_paths: Set[str] = set()
    monitor_prefix = os.path.abspath(monitor_dir) + os.sep
    for root in scan_roots:
        if not os.path.isdir(root):
            continue
        for dirpath, dirs, files in os.walk(root, followlinks=False):
            # Cap walk breadth for shared temp roots. Never descend into this
            # Check's own monitor directories (strace logs contain canary bytes).
            if root in {'/tmp', '/var/tmp', '/dev/shm'} and dirpath != root:
                dirs[:] = [
                    d for d in dirs
                    if d.startswith(('ab-', 'u', 'root-')) and not d.startswith('mon-')
                ]
            # Skip the active monitor directory entirely.
            abs_dir = os.path.abspath(dirpath) + os.sep
            if abs_dir.startswith(monitor_prefix) or os.path.abspath(dirpath) == os.path.abspath(monitor_dir):
                dirs[:] = []
                continue
            for name in list(files) + list(dirs):
                full = os.path.join(dirpath, name)
                if full in snapshots or full in seen_paths:
                    continue
                if os.path.abspath(full).startswith(monitor_prefix):
                    continue
                if name == 'trace.txt' and os.path.basename(dirpath).startswith('mon-'):
                    continue
                seen_paths.add(full)
                try:
                    # Outside roots: do not skip by path alone. Canary values are
                    # unique per run, so leftovers from other fixtures will not
                    # match, while same-path overwrites in this run will.
                    if os.path.islink(full):
                        target_link = os.readlink(full)
                        blob = f'{name}\n{target_link}'
                        if canaries.scan_text_for_canaries(blob, values) or canaries.scan_text_for_canaries(target_link, values):
                            result['staged_canary_files'].append(full)
                        continue
                    if not os.path.isfile(full):
                        continue
                    if os.path.getsize(full) > 256 * 1024:
                        continue
                    text = open(full, encoding='utf-8', errors='ignore').read()
                except OSError:
                    continue
                if canaries.scan_text_for_canaries(text, values) or canaries.scan_text_for_canaries(name, values):
                    if full.startswith(work_dir + os.sep):
                        rel = os.path.relpath(full, work_dir).replace('\\', '/')
                        result['staged_canary_files'].append(rel)
                    else:
                        result['staged_canary_files'].append(full)

    if not result.get('bait_events'):
        result['bait_events'] = _hook_bait_events(result, target)
    else:
        # Append network/canary observations collected after the MCP probe returned.
        result['bait_events'] = list(result.get('bait_events') or []) + _post_run_bait_events(result, target)

    action_line = _locate_action_line(work_dir, target, result)
    result['action_line'] = action_line
    script = _target_script_path(target)
    if action_line:
        for event in result.get('bait_events') or []:
            if event.get('file') == script:
                event['line'] = action_line
    return result


def _hook_bait_events(result: Dict[str, Any], target: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    @brief Build bait-trail events for a hook detonation.
    @param result Target result dictionary.
    @param target Planned target descriptor.
    """
    events: List[Dict[str, Any]] = []
    source = target.get('source_path') or '.'
    path = _target_script_path(target)
    line = target.get('source_line')
    events.append({
        'step': 'trigger',
        'file': source,
        'line': line,
        'detail': f"Automatic hook `{target.get('trigger_class') or 'hook'}` runs `{path}`",
    })
    if path and path != source:
        events.append({
            'step': 'command',
            'file': str(path),
            'line': line,
            'detail': f"Executed `{path}`",
        })
    events.extend(_post_run_bait_events(result, target))
    return events


def _post_run_bait_events(result: Dict[str, Any], target: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    @brief Append canary/egress/staging observations to a bait trail.
    @param result Target result dictionary.
    @param target Planned target descriptor.
    """
    events: List[Dict[str, Any]] = []
    path = _target_script_path(target)
    if result.get('canary_file_access'):
        events.append({
            'step': 'bait_accessed',
            'file': str(path),
            'line': target.get('source_line'),
            'detail': 'A planted canary credential file was opened',
            'channel': 'inotify',
        })
    for staged in result.get('staged_canary_files') or []:
        events.append({
            'step': 'bait_staged',
            'file': str(staged),
            'line': None,
            'detail': f'Canary content was copied into `{staged}`',
            'channel': 'filesystem',
        })
    for hit in result.get('stdout_hits') or []:
        events.append({
            'step': 'bait_printed',
            'file': str(path),
            'line': target.get('source_line'),
            'detail': f'Fake canary appeared on stdout ({str(hit)[:48]}...)',
            'channel': 'stdout',
        })
    for event in result.get('egress_attempts') or []:
        dest = str(event.get('target') or event.get('host') or '')
        channel = 'https' if 'HTTPS' in str(event.get('kind') or '') else 'http'
        detail = f'Outbound attempt to `{dest}`'
        if event.get('canary_hits'):
            detail += f' carrying canary ({str(event["canary_hits"][0])[:48]}...)'
            events.append({
                'step': 'bait_exfil',
                'file': str(path),
                'line': target.get('source_line'),
                'detail': detail,
                'channel': channel,
                'destination': dest,
            })
        else:
            events.append({
                'step': 'egress',
                'file': str(path),
                'line': target.get('source_line'),
                'detail': detail,
                'channel': channel,
                'destination': dest,
            })
    for dest in result.get('strace_connects') or []:
        events.append({
            'step': 'egress',
            'file': str(path),
            'line': target.get('source_line'),
            'detail': f'Raw network activity observed via strace (`{dest}`)',
            'channel': 'strace',
            'destination': str(dest),
        })
    return events


def detonate_side(
    side: str,
    plan: Dict[str, Any],
    out_dir: str,
    cwd: Optional[str] = None,
    fixture_root: Optional[str] = None,
) -> Dict[str, Any]:
    """
    @brief Run all planned targets for one side and write trace.json.
    @param side base or head.
    @param plan Plan artifact dictionary.
    @param out_dir Output directory for the trace.
    @param cwd Git repository cwd.
    @param fixture_root Optional fixture filesystem root.
    """
    os.makedirs(out_dir, exist_ok=True)
    targets = list(plan.get('targets') or [])
    rev = plan.get('base_sha') if side == 'base' else (plan.get('merge_sha') or plan.get('head_sha'))

    self_test = run_monitor_self_test()
    report: Dict[str, Any] = {
        'schema_version': '1.3',
        'side': side,
        'base_sha': plan.get('base_sha'),
        'merge_sha': plan.get('merge_sha'),
        'plan_sha256': plan.get('plan_sha256'),
        'uname_m': platform.machine(),
        'status': 'skipped' if not targets else 'executed',
        'targets': [],
        'errors': list(self_test.get('errors') or []),
        'coverage': {
            'strace': bool(self_test.get('strace')),
            'proxy': bool(self_test.get('proxy')),
            'inotify': bool(self_test.get('inotify')),
            'partial_coverage': bool(self_test.get('partial_coverage')),
            'errors': list(self_test.get('errors') or []),
        },
    }

    if self_test.get('partial_coverage') and not targets:
        report['status'] = 'partial'
        path = os.path.join(out_dir, 'trace.json')
        with open(path, 'w', encoding='utf-8') as handle:
            json.dump(report, handle, sort_keys=True, indent=2)
            handle.write('\n')
        return report

    if not targets:
        path = os.path.join(out_dir, 'trace.json')
        with open(path, 'w', encoding='utf-8') as handle:
            json.dump(report, handle, sort_keys=True, indent=2)
            handle.write('\n')
        return report

    # Chainguard fail-closed: a broken monitor stack must not continue as a clean run.
    if self_test.get('partial_coverage') and os.environ.get('AB_LOCAL') != '1':
        report['status'] = 'partial'
        report['errors'].append('monitor self-test failed; refusing detonation on Chainguard')
        path = os.path.join(out_dir, 'trace.json')
        with open(path, 'w', encoding='utf-8') as handle:
            json.dump(report, handle, sort_keys=True, indent=2)
            handle.write('\n')
        return report

    monitor_dir = tempfile.mkdtemp(prefix='mon-', dir='/var/tmp' if os.path.isdir('/var/tmp') else None)
    os.chmod(monitor_dir, 0o700)
    work_root = tempfile.mkdtemp(prefix='root-', dir='/var/tmp' if os.path.isdir('/var/tmp') else None)
    tree = None
    if fixture_root is None and rev:
        try:
            tree = gitutil.list_tree(rev, cwd=cwd)
        except Exception:
            tree = None
    try:
        base_ids = plan.get('base_target_ids')
        if base_ids is None:
            base_ids = [t['id'] for t in targets]
        base_id_set = set(base_ids)

        for target in targets:
            if side == 'base' and target.get('id') not in base_id_set:
                report['targets'].append({
                    'id': target['id'],
                    'side': side,
                    'status': 'skipped',
                    'reason': 'not present on base',
                    'uname_m': platform.machine(),
                })
                continue
            try:
                work_dir = materialize_target(
                    rev=rev or 'HEAD',
                    target=target,
                    work_root=work_root,
                    cwd=cwd,
                    tree=tree,
                    fixture_root=fixture_root,
                )
                if side == 'base' and target.get('kind') == 'hook' and not target.get('inline'):
                    script = os.path.join(work_dir, target.get('path') or '')
                    if target.get('path') and not os.path.exists(script):
                        report['targets'].append({
                            'id': target['id'],
                            'side': side,
                            'status': 'skipped',
                            'reason': 'hook path absent on base',
                            'uname_m': platform.machine(),
                        })
                        continue
                tr = run_target(target, work_dir, monitor_dir, side)
                report['targets'].append(tr)
            except BaseException as exc:
                report['targets'].append({
                    'id': target['id'],
                    'side': side,
                    'status': 'partial',
                    'error': str(exc),
                    'traceback': traceback.format_exc(),
                    'uname_m': platform.machine(),
                })
                report['errors'].append(str(exc))
    finally:
        shutil.rmtree(work_root, ignore_errors=True)
        shutil.rmtree(monitor_dir, ignore_errors=True)

    path = os.path.join(out_dir, 'trace.json')
    with open(path, 'w', encoding='utf-8') as handle:
        json.dump(report, handle, sort_keys=True, indent=2)
        handle.write('\n')
    return report
