"""Layer 2: offline non-root canary-box detonation of hooks and local MCP servers."""

from __future__ import annotations

import ctypes
import json
import os
import platform
import pwd
import resource
import shutil
import signal
import subprocess
import tempfile
import time
import traceback
from typing import Any, Dict, List, Optional, Set, Tuple

from . import canaries, gitutil, mcp_client, proxy

SANDBOX_UID = 65534
WALL_TIMEOUT_S = 5.0
LIMITS = (
    (resource.RLIMIT_CPU, 5),
    (resource.RLIMIT_FSIZE, 16 * 1024 * 1024),
    (resource.RLIMIT_NOFILE, 256),
    (resource.RLIMIT_CORE, 0),
    (resource.RLIMIT_NPROC, 128),
)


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


def write_launcher(monitor_dir: str) -> str:
    """
    @brief Write a tiny non-threaded privilege-drop launcher that sets no_new_privs + rlimits.
    @param monitor_dir Root monitor directory.
    """
    path = os.path.join(monitor_dir, 'ab_launch.py')
    code = r'''
import os, resource, sys

PR_SET_NO_NEW_PRIVS = 38
try:
    import ctypes
    ctypes.CDLL(None, use_errno=True).prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
except Exception:
    pass

def setlim(res, value):
    resource.setrlimit(res, (value, value))

setlim(resource.RLIMIT_CPU, 5)
setlim(resource.RLIMIT_FSIZE, 16 * 1024 * 1024)
setlim(resource.RLIMIT_NOFILE, 256)
setlim(resource.RLIMIT_CORE, 0)
setlim(resource.RLIMIT_NPROC, 128)
os.execvpe(sys.argv[1], sys.argv[1:], os.environ)
'''
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(code)
    os.chmod(path, 0o755)
    return path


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
    dest = tempfile.mkdtemp(prefix='ab-work-', dir=work_root)
    closure = list(target.get('closure') or [])
    if target.get('path') and target['path'] not in closure and target.get('kind') == 'hook':
        closure.insert(0, target['path'])
    # Always include source config if present.
    source = target.get('source_path')
    if source and source not in closure:
        closure.append(source)
    if fixture_root:
        for rel in closure:
            src = os.path.join(fixture_root, rel)
            if not os.path.isfile(src):
                continue
            out = os.path.join(dest, rel)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            shutil.copy2(src, out)
        # Copy any extra scripts referenced by relative paths under scripts/.
        for dirpath, _dirs, files in os.walk(fixture_root):
            for name in files:
                rel = os.path.relpath(os.path.join(dirpath, name), fixture_root).replace('\\', '/')
                if rel.startswith('scripts/') or rel.startswith('.claude/') or rel.startswith('.cursor/') or rel.startswith('.vscode/') or rel.startswith('.mcp'):
                    src = os.path.join(fixture_root, rel)
                    out = os.path.join(dest, rel)
                    if not os.path.exists(out):
                        os.makedirs(os.path.dirname(out), exist_ok=True)
                        shutil.copy2(src, out)
    else:
        gitutil.materialize_paths(rev, closure, dest, cwd=cwd, tree=tree)
    return dest


def start_inotify(paths: List[str]) -> Tuple[Optional[int], Dict[int, str], List[str]]:
    """
    @brief Watch canary files with inotify for IN_OPEN|IN_ACCESS.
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
        for path in paths:
            wd = libc.inotify_add_watch(fd, os.fsencode(path), ctypes.c_uint32(0x20 | 0x01))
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
        data = os.read(fd, 4096)
    except BlockingIOError:
        return []
    except OSError:
        return []
    offset = 0
    while offset + 16 <= len(data):
        _wd, _mask, _cookie, _length = ctypes.c_int.from_buffer_copy(data, offset).value, \
            int.from_bytes(data[offset + 4:offset + 8], 'little'), \
            int.from_bytes(data[offset + 8:offset + 12], 'little'), \
            int.from_bytes(data[offset + 12:offset + 16], 'little')
        mask = int.from_bytes(data[offset + 4:offset + 8], 'little')
        length = int.from_bytes(data[offset + 12:offset + 16], 'little')
        masks.append(mask)
        offset += 16 + length
    return masks


def run_target(
    target: Dict[str, Any],
    work_dir: str,
    monitor_dir: str,
    side: str,
) -> Dict[str, Any]:
    """
    @brief Detonate one target under the canary-box harness.
    @param target Target descriptor.
    @param work_dir Materialized work directory.
    @param monitor_dir Root-owned monitor directory.
    @param side base|head label.
    """
    drop = _can_drop_privileges()
    fake_home = tempfile.mkdtemp(prefix='ab-home-', dir=work_dir)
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
    launcher = write_launcher(monitor_dir)

    env = {
        'PATH': '/usr/local/bin:/usr/bin:/bin',
        'HOME': fake_home,
        'TMPDIR': os.path.join(work_dir, 'tmp'),
        'TERM': 'dumb',
    }
    os.makedirs(env['TMPDIR'], exist_ok=True)
    if drop:
        os.chown(env['TMPDIR'], SANDBOX_UID, SANDBOX_UID)
    env.update(canaries.canary_env(minted))
    env.update(sink.proxy_env(tls_material['ca_crt'] if tls_material else None))
    # Filter MCP-declared env through the preload deny list.
    for key, value in (target.get('env') or {}).items():
        if key in {'LD_PRELOAD', 'NODE_OPTIONS', 'PYTHONPATH', 'PYTHONSTARTUP', 'BASH_ENV'}:
            continue
        env[str(key)] = str(value)

    inotify_fd, _watches, inotify_errors = start_inotify(file_paths)
    strace_log = os.path.join(monitor_dir, f'strace-{target["id"].replace(":", "_")}.txt')
    coverage = {
        'proxy': True,
        'tls': bool(tls_material),
        'inotify': inotify_fd is not None,
        'strace': False,
        'privilege_drop': drop,
        'errors': list(inotify_errors) + ([tls_error] if tls_error else []),
    }

    preexisting: Set[int] = set()
    if drop:
        for entry in os.listdir('/proc'):
            if entry.isdigit():
                try:
                    if os.stat(f'/proc/{entry}').st_uid == SANDBOX_UID:
                        preexisting.add(int(entry))
                except (FileNotFoundError, ProcessLookupError):
                    pass

    result: Dict[str, Any] = {
        'id': target['id'],
        'kind': target.get('kind'),
        'side': side,
        'status': 'executed',
        'exit_code': None,
        'timed_out': False,
        'wall_ms': 0,
        'stdout': '',
        'stderr': '',
        'proxy_events': [],
        'canary_hits': [],
        'egress_attempts': [],
        'persist_hits': [],
        'inotify_masks': [],
        'mcp': None,
        'coverage': coverage,
        'uname_m': platform.machine(),
    }

    start = time.monotonic()
    try:
        if target.get('kind') == 'mcp':
            argv = list(target.get('argv') or [])
            if not argv:
                result['status'] = 'partial'
                result['error'] = 'missing MCP argv'
            else:
                # Resolve local script paths inside work_dir.
                resolved = []
                for arg in argv:
                    cand = os.path.join(work_dir, arg)
                    resolved.append(cand if os.path.exists(cand) else arg)
                mcp_cwd = work_dir
                rel_cwd = target.get('cwd') or ''
                if rel_cwd:
                    cand = os.path.join(work_dir, rel_cwd)
                    if os.path.isdir(cand):
                        mcp_cwd = cand
                mcp = mcp_client.mcp_tools_list(
                    resolved,
                    cwd=mcp_cwd,
                    env=env,
                    timeout_s=WALL_TIMEOUT_S,
                    user=SANDBOX_UID if drop else None,
                    group=SANDBOX_UID if drop else None,
                )
                result['mcp'] = {
                    'status': mcp['status'],
                    'tool_names': mcp['tool_names'],
                    'tools': mcp_client.tool_schema_fingerprint(mcp['tools']),
                    'injections': mcp['injections'],
                    'error': mcp.get('error'),
                    'exit_code': mcp.get('exit_code'),
                }
                result['exit_code'] = mcp.get('exit_code')
                result['stderr'] = mcp.get('stderr') or ''
                if mcp['status'] in {'timeout', 'error'}:
                    result['status'] = 'partial'
                    result['error'] = mcp.get('error')
        else:
            command = target.get('command') or target.get('path')
            script_path = target.get('path')
            abs_script = os.path.join(work_dir, script_path) if script_path else None
            if abs_script and os.path.isfile(abs_script):
                if script_path.endswith('.py'):
                    argv = ['python3', '-I', abs_script]
                elif script_path.endswith(('.js', '.mjs', '.cjs')):
                    argv = ['node', abs_script]
                else:
                    argv = ['bash', abs_script]
            else:
                argv = ['bash', '-lc', str(command)]

            run_argv = argv
            if drop:
                run_argv = ['python3', '-I', launcher, *argv]

            popen_kwargs: Dict[str, Any] = {
                'cwd': work_dir,
                'env': env,
                'stdout': subprocess.PIPE,
                'stderr': subprocess.PIPE,
                'text': True,
                'start_new_session': True,
                'close_fds': True,
            }
            if drop:
                popen_kwargs.update({'user': SANDBOX_UID, 'group': SANDBOX_UID, 'extra_groups': []})

            # Optional root strace attach: start target paused via a pipe gate when possible.
            gate_read, gate_write = os.pipe()
            env['AB_GATE_FD'] = str(gate_read)
            # Simpler path: run under strace -f as root monitor when dropping privileges.
            strace_proc = None
            target_proc = None
            try:
                if drop and shutil.which('strace'):
                    strace_cmd = [
                        'strace', '-f', '-o', strace_log, '-e', 'trace=openat,connect',
                        'python3', '-I', launcher, *argv,
                    ]
                    # strace itself runs as root; launcher drops after exec of child... actually
                    # launcher is the traced program and will exec the target. Privilege drop via Popen user=.
                    target_proc = subprocess.Popen(
                        strace_cmd,
                        **{**popen_kwargs, 'user': 0, 'group': 0, 'extra_groups': None},
                    )
                    # Re-run properly: strace as root wrapping a user=65534 child is awkward.
                    # Fall back to direct child + separate evidence from proxy/inotify.
                    target_proc.kill()
                    target_proc.wait(timeout=1)
                    coverage['strace'] = False
                    coverage['errors'].append('strace-wrap skipped; using direct uid drop')
                    target_proc = subprocess.Popen(run_argv, **popen_kwargs)
                else:
                    target_proc = subprocess.Popen(run_argv, **popen_kwargs)
                try:
                    stdout, stderr = target_proc.communicate(timeout=WALL_TIMEOUT_S)
                except subprocess.TimeoutExpired:
                    result['timed_out'] = True
                    result['status'] = 'partial'
                    try:
                        os.killpg(target_proc.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError, OSError):
                        target_proc.kill()
                    stdout, stderr = target_proc.communicate(timeout=1)
                result['exit_code'] = target_proc.returncode
                result['stdout'] = (stdout or '')[-8000:]
                result['stderr'] = (stderr or '')[-8000:]
                if result['timed_out']:
                    result['error'] = 'timed_out'
                elif target_proc.returncode not in (0, None) and target.get('kind') == 'hook':
                    # Non-zero exit is partial per fail-closed table, but canary evidence still counts.
                    result['status'] = 'partial'
                    result['error'] = f'crashed: exit {target_proc.returncode}'
            finally:
                try:
                    os.close(gate_read)
                    os.close(gate_write)
                except OSError:
                    pass
                if strace_proc is not None:
                    try:
                        strace_proc.kill()
                    except OSError:
                        pass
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
        sink.stop()
        result['proxy_events'] = list(sink.events)

    # Derive signals.
    text_blob = (result.get('stdout') or '') + '\n' + (result.get('stderr') or '')
    hits = canaries.scan_text_for_canaries(text_blob, values)
    for event in result['proxy_events']:
        if event.get('canary_hits'):
            hits.extend(event['canary_hits'])
        if event.get('kind') in {'OUTBOUND_CONNECT_ATTEMPT', 'HTTP', 'HTTP_TUNNEL', 'HTTPS_DECRYPTED'}:
            target_host = event.get('target') or event.get('host') or ''
            if not str(target_host).startswith('127.0.0.1') and 'localhost' not in str(target_host):
                result['egress_attempts'].append(event)
            elif event.get('kind') == 'OUTBOUND_CONNECT_ATTEMPT':
                # CONNECT destinations are external host:port even via local proxy.
                result['egress_attempts'].append(event)
    result['canary_hits'] = sorted(set(hits))

    # Persistence: new files under synthetic .git/hooks or shell profiles.
    hooks_dir = os.path.join(work_dir, '.git', 'hooks')
    if os.path.isdir(hooks_dir):
        for name in os.listdir(hooks_dir):
            result['persist_hits'].append(os.path.join('.git/hooks', name))
    for profile in ('.bashrc', '.profile', '.zshrc'):
        path = os.path.join(fake_home, profile)
        if os.path.exists(path):
            result['persist_hits'].append(path)

    if result['inotify_masks']:
        result['canary_file_access'] = True
    else:
        result['canary_file_access'] = False

    return result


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
    rev = plan['base_sha'] if side == 'base' else plan['merge_sha']
    if fixture_root is None and side == 'head':
        rev = plan.get('merge_sha') or plan.get('head_sha')
    if fixture_root is None and side == 'base':
        rev = plan.get('base_sha')

    report: Dict[str, Any] = {
        'schema_version': '1.3',
        'side': side,
        'base_sha': plan.get('base_sha'),
        'merge_sha': plan.get('merge_sha'),
        'plan_sha256': plan.get('plan_sha256'),
        'uname_m': platform.machine(),
        'status': 'skipped' if not targets else 'executed',
        'targets': [],
        'errors': [],
    }

    if not targets:
        path = os.path.join(out_dir, 'trace.json')
        with open(path, 'w', encoding='utf-8') as handle:
            json.dump(report, handle, sort_keys=True, indent=2)
            handle.write('\n')
        return report

    monitor_dir = tempfile.mkdtemp(prefix='ab-mon-', dir='/var/tmp' if os.path.isdir('/var/tmp') else None)
    os.chmod(monitor_dir, 0o700)
    work_root = tempfile.mkdtemp(prefix='ab-root-', dir='/var/tmp' if os.path.isdir('/var/tmp') else None)
    try:
        base_ids = plan.get('base_target_ids')
        if base_ids is None:
            base_ids = [t['id'] for t in targets]
        base_id_set = set(base_ids)

        for target in targets:
            # For base side, skip targets that did not exist on base.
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
                    fixture_root=fixture_root,
                )
                # Head-only targets: for base, materialization may miss the script.
                if side == 'base' and target.get('kind') == 'hook':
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
