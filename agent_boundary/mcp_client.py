"""Live MCP JSON-RPC 2.0 stdio handshake for tools/list and tools/call probing."""

from __future__ import annotations

import json
import os
import select
import subprocess
import time
from typing import Any, Dict, List, Optional

from . import unicode_scan

MAX_TOOL_CALLS = 3
MAX_RESULT_CHARS = 8000


def synthetic_args_from_schema(schema: Any) -> Dict[str, Any]:
    """
    @brief Build deterministic synthetic tool arguments from an inputSchema.
    @param schema JSON Schema object or empty mapping.
    """
    if not isinstance(schema, dict):
        return {}
    props = schema.get('properties') if isinstance(schema.get('properties'), dict) else {}
    required = schema.get('required') if isinstance(schema.get('required'), list) else []
    out: Dict[str, Any] = {}
    names = list(props.keys())
    # Prefer required fields, then a few extras, stay small.
    ordered = [n for n in required if n in props] + [n for n in names if n not in required]
    for name in ordered[:8]:
        out[name] = _synth_value(props.get(name) or {}, name)
    return out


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
    return mcp_probe(
        argv=argv,
        cwd=cwd,
        env=env,
        timeout_s=timeout_s,
        user=user,
        group=group,
        call_tools=[],
        max_calls=0,
    )


def mcp_probe(
    argv: List[str],
    cwd: str,
    env: Dict[str, str],
    timeout_s: float = 5.0,
    user: Optional[int] = None,
    group: Optional[int] = None,
    call_tools: Optional[List[str]] = None,
    max_calls: int = MAX_TOOL_CALLS,
) -> Dict[str, Any]:
    """
    @brief Probe an MCP server with tools/list and bounded tools/call invocations.
    @param argv Command argv for the MCP server.
    @param cwd Working directory.
    @param env Environment mapping.
    @param timeout_s Wall timeout seconds for the whole probe.
    @param user Optional UID for privilege drop.
    @param group Optional GID for privilege drop.
    @param call_tools Optional explicit tool names to call; None means all listed tools.
    @param max_calls Maximum tools/call requests.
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
    calls: List[Dict[str, Any]] = []
    status = 'ok'
    error = ''
    deadline = time.monotonic() + timeout_s

    def remaining() -> float:
        return max(0.05, deadline - time.monotonic())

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
        init_resp = _read_response(proc, 1, remaining(), stderr_chunks, raw_lines)
        if init_resp is None:
            status = 'timeout'
            error = 'initialize timed out'
        else:
            send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
            cursor = None
            pages = 0
            req_id = 2
            while pages < 10 and time.monotonic() < deadline:
                params: Dict[str, Any] = {}
                if cursor:
                    params['cursor'] = cursor
                send({'jsonrpc': '2.0', 'id': req_id, 'method': 'tools/list', 'params': params})
                resp = _read_response(proc, req_id, remaining(), stderr_chunks, raw_lines)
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
                if pages >= 10 and status == 'ok':
                    status = 'partial'
                    error = 'tools/list exceeded 10 pages'

            names = [str(t.get('name')) for t in tools if t.get('name') is not None]
            if call_tools is None:
                to_call = names
            else:
                to_call = [n for n in call_tools if n in names]
            to_call = to_call[: max(0, int(max_calls))]

            for tool_name in to_call:
                if time.monotonic() >= deadline:
                    status = 'timeout'
                    error = 'tools/call budget exhausted'
                    break
                tool = next((t for t in tools if str(t.get('name')) == tool_name), {})
                schema = tool.get('inputSchema') or tool.get('input_schema') or {}
                args = synthetic_args_from_schema(schema)
                send({
                    'jsonrpc': '2.0',
                    'id': req_id,
                    'method': 'tools/call',
                    'params': {'name': tool_name, 'arguments': args},
                })
                resp = _read_response(proc, req_id, remaining(), stderr_chunks, raw_lines)
                req_id += 1
                call_rec: Dict[str, Any] = {
                    'name': tool_name,
                    'args': args,
                    'status': 'ok',
                    'error': '',
                    'result_text': '',
                    'injections': [],
                }
                if resp is None:
                    call_rec['status'] = 'timeout'
                    call_rec['error'] = 'tools/call timed out'
                    status = 'timeout'
                    error = call_rec['error']
                    calls.append(call_rec)
                    break
                if 'error' in resp:
                    call_rec['status'] = 'error'
                    call_rec['error'] = str(resp.get('error'))
                else:
                    text = _result_to_text(resp.get('result'))
                    call_rec['result_text'] = text[:MAX_RESULT_CHARS]
                    if unicode_scan.contains_stealth(text) or unicode_scan.suspicious_instruction_text(text):
                        call_rec['injections'].append({
                            'name': tool_name,
                            'reason': 'hidden Unicode or suspicious instruction in tools/call result',
                        })
                calls.append(call_rec)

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
    for call in calls:
        injections.extend(call.get('injections') or [])

    return {
        'status': status,
        'error': error,
        'tools': tools,
        'tool_names': [str(t.get('name')) for t in tools if t.get('name') is not None],
        'injections': injections,
        'calls': calls,
        'stderr': ''.join(stderr_chunks)[-4000:],
        'raw_line_count': len(raw_lines),
        'exit_code': proc.returncode,
    }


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


def _synth_value(schema: Dict[str, Any], name: str) -> Any:
    """
    @brief Synthesize one JSON Schema field value.
    @param schema Property schema.
    @param name Field name for deterministic strings.
    """
    if not isinstance(schema, dict):
        return 'sample'
    if 'enum' in schema and isinstance(schema['enum'], list) and schema['enum']:
        return schema['enum'][0]
    typ = schema.get('type')
    if isinstance(typ, list):
        typ = next((t for t in typ if t != 'null'), typ[0] if typ else 'string')
    if typ == 'boolean':
        return True
    if typ == 'integer':
        return 1
    if typ == 'number':
        return 1.0
    if typ == 'array':
        item = schema.get('items') if isinstance(schema.get('items'), dict) else {}
        return [_synth_value(item, name)]
    if typ == 'object':
        return synthetic_args_from_schema(schema)
    # string or unknown
    if 'query' in name.lower() or 'search' in name.lower() or 'q' == name.lower():
        return 'docs query'
    if 'path' in name.lower() or 'file' in name.lower():
        return 'README.md'
    return 'sample'


def _result_to_text(result: Any) -> str:
    """
    @brief Flatten an MCP tools/call result into scannable text.
    @param result JSON-RPC result payload.
    """
    if result is None:
        return ''
    if isinstance(result, str):
        return result
    if isinstance(result, dict):
        parts: List[str] = []
        content = result.get('content')
        if isinstance(content, list):
            for item in content:
                if isinstance(item, dict):
                    if item.get('type') == 'text':
                        parts.append(str(item.get('text') or ''))
                    else:
                        parts.append(json.dumps(item, sort_keys=True))
                else:
                    parts.append(str(item))
        if result.get('structuredContent') is not None:
            parts.append(json.dumps(result.get('structuredContent'), sort_keys=True))
        if not parts:
            parts.append(json.dumps(result, sort_keys=True))
        return '\n'.join(parts)
    return json.dumps(result, sort_keys=True)


def _drain_stderr(proc: subprocess.Popen[str], stderr_chunks: List[str]) -> None:
    """
    @brief Non-blocking drain of available stderr bytes.
    @param proc MCP server process.
    @param stderr_chunks Mutable stderr accumulator.
    """
    if proc.stderr is None:
        return
    ready, _, _ = select.select([proc.stderr], [], [], 0)
    if not ready:
        return
    chunk = proc.stderr.read(4096)
    if chunk:
        stderr_chunks.append(chunk)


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
        waits = [proc.stdout, proc.stderr]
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
                if proc.poll() is not None:
                    return None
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
            if obj.get('method') and obj.get('id') is None:
                continue
            if obj.get('id') == expect_id:
                _drain_stderr(proc, stderr_chunks)
                return obj
    return None
