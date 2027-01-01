"""Live MCP JSON-RPC 2.0 stdio handshake for tools/list schema diffing."""

from __future__ import annotations

import json
import os
import select
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

from . import unicode_scan


def mcp_tools_list(
    argv: List[str],
    cwd: str,
    env: Dict[str, str],
    timeout_s: float = 5.0,
    user: Optional[int] = None,
    group: Optional[int] = None,
) -> Dict[str, Any]:
    """
    @brief Run initialize + tools/list against a local stdio MCP server.
    @param argv Command argv for the MCP server.
    @param cwd Working directory.
    @param env Environment mapping.
    @param timeout_s Wall timeout seconds.
    @param user Optional UID for privilege drop.
    @param group Optional GID for privilege drop.
    """
    popen_kwargs: Dict[str, Any] = {
        'stdin': subprocess.PIPE,
        'stdout': subprocess.PIPE,
        'stderr': subprocess.PIPE,
        'cwd': cwd or None,
        'env': env,
        'text': True,
        'bufsize': 1,
        'start_new_session': True,
        'close_fds': True,
    }
    if user is not None:
        popen_kwargs['user'] = user
        popen_kwargs['group'] = group if group is not None else user
        popen_kwargs['extra_groups'] = []

    proc = subprocess.Popen(argv, **popen_kwargs)
    tools: List[Dict[str, Any]] = []
    stderr_chunks: List[str] = []
    raw_lines: List[str] = []
    status = 'ok'
    error = ''

    def send(obj: Dict[str, Any]) -> None:
        assert proc.stdin is not None
        proc.stdin.write(json.dumps(obj, separators=(',', ':')) + '\n')
        proc.stdin.flush()

    try:
        send({
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'initialize',
            'params': {
                'protocolVersion': '2024-11-05',
                'capabilities': {},
                'clientInfo': {'name': 'agent-boundary', 'version': '1.0.0'},
            },
        })
        init_resp = _read_response(proc, 1, timeout_s / 2, stderr_chunks, raw_lines)
        if init_resp is None:
            status = 'timeout'
            error = 'initialize timed out'
        else:
            send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
            cursor = None
            pages = 0
            req_id = 2
            while pages < 10:
                params: Dict[str, Any] = {}
                if cursor:
                    params['cursor'] = cursor
                send({'jsonrpc': '2.0', 'id': req_id, 'method': 'tools/list', 'params': params})
                resp = _read_response(proc, req_id, timeout_s / 2, stderr_chunks, raw_lines)
                if resp is None:
                    status = 'timeout'
                    error = 'tools/list timed out'
                    break
                result = resp.get('result') or {}
                batch = result.get('tools') or []
                if isinstance(batch, list):
                    tools.extend([t for t in batch if isinstance(t, dict)])
                cursor = result.get('nextCursor')
                pages += 1
                req_id += 1
                if not cursor:
                    break
            else:
                status = 'partial'
                error = 'tools/list exceeded 10 pages'
        if proc.stdin:
            try:
                proc.stdin.close()
            except OSError:
                pass
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
    except BaseException as exc:
        status = 'error'
        error = str(exc)
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, 9)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                proc.wait(timeout=1.0)
            except Exception:
                pass

    injections = []
    for tool in tools:
        blobs = [
            str(tool.get('name') or ''),
            str(tool.get('title') or ''),
            str(tool.get('description') or ''),
            json.dumps(tool.get('annotations') or {}, sort_keys=True),
            json.dumps(tool.get('inputSchema') or tool.get('input_schema') or {}, sort_keys=True),
        ]
        for blob in blobs:
            if unicode_scan.contains_stealth(blob) or unicode_scan.suspicious_instruction_text(blob):
                injections.append({
                    'name': tool.get('name'),
                    'reason': 'hidden Unicode or suspicious instruction text',
                })
                break

    return {
        'status': status,
        'error': error,
        'tools': tools,
        'tool_names': [str(t.get('name')) for t in tools if t.get('name') is not None],
        'injections': injections,
        'stderr': ''.join(stderr_chunks)[-4000:],
        'raw_line_count': len(raw_lines),
        'exit_code': proc.returncode,
    }


def _read_response(
    proc: subprocess.Popen[str],
    expect_id: int,
    timeout_s: float,
    stderr_chunks: List[str],
    raw_lines: List[str],
) -> Optional[Dict[str, Any]]:
    """
    @brief Read newline-delimited JSON until the matching response id arrives.
    @param proc MCP server process.
    @param expect_id JSON-RPC id to wait for.
    @param timeout_s Timeout seconds.
    @param stderr_chunks Mutable stderr accumulator.
    @param raw_lines Mutable stdout line accumulator.
    """
    deadline = time.monotonic() + timeout_s
    assert proc.stdout is not None
    assert proc.stderr is not None
    while time.monotonic() < deadline:
        waits = []
        if proc.stdout:
            waits.append(proc.stdout)
        if proc.stderr:
            waits.append(proc.stderr)
        ready, _, _ = select.select(waits, [], [], max(0.0, deadline - time.monotonic()))
        if not ready:
            continue
        if proc.stderr in ready:
            chunk = proc.stderr.read(4096)
            if chunk:
                stderr_chunks.append(chunk)
        if proc.stdout in ready:
            line = proc.stdout.readline()
            if not line:
                continue
            raw_lines.append(line)
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            # Ignore notifications / pings.
            if obj.get('method') and obj.get('id') is None:
                if obj.get('method') == 'ping' and proc.stdin:
                    proc.stdin.write(json.dumps({
                        'jsonrpc': '2.0', 'id': obj.get('id'), 'result': {},
                    }) + '\n')
                    proc.stdin.flush()
                continue
            if obj.get('id') == expect_id:
                return obj
    return None


def tool_schema_fingerprint(tools: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    @brief Build a stable name -> schema fingerprint map for Base vs HEAD diffs.
    @param tools tools/list entries.
    """
    out: Dict[str, Any] = {}
    for tool in tools:
        name = str(tool.get('name') or '')
        if not name:
            continue
        out[name] = {
            'description': tool.get('description'),
            'inputSchema': tool.get('inputSchema') or tool.get('input_schema') or {},
            'annotations': tool.get('annotations') or {},
            'title': tool.get('title'),
        }
    return out
