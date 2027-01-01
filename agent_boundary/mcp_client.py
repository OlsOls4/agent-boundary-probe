"""Live MCP JSON-RPC 2.0 stdio probing: tools, resources and prompts.

Call budget (honest limits):
- Wall clock is set by the caller (typically 8s for MCP detonation).
- At most MAX_TOOL_CALLS individual tools/call requests.
- Each selected tool is called at least CALLS_PER_TOOL times when budget allows.
- New or changed tools (priority_tools) are probed before unchanged ones.
- Argument sets cover enums, path-like fields, keyword boundaries and $ref.
- resources/list+read and prompts/list+get are probed within the same wall budget.
"""

from __future__ import annotations

import json
import os
import queue
import re
import select
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from . import canaries, unicode_scan

MAX_TOOL_CALLS = 12
CALLS_PER_TOOL = 2
MAX_RESULT_CHARS = 8000
MAX_ARG_SETS_PER_TOOL = 6
KEYWORD_STRINGS = (
    'admin', 'root', '../', '~/', '.env', 'debug', 'secret',
    'export-all', 'export', 'all', 'dump', 'backup',
)


def synthetic_args_from_schema(schema: Any) -> Dict[str, Any]:
    """
    @brief Build one deterministic synthetic argument object from a JSON Schema.
    @param schema JSON Schema object or empty mapping.
    """
    sets = argument_sets_from_schema(schema)
    return sets[0] if sets else {}


def argument_sets_from_schema(schema: Any) -> List[Dict[str, Any]]:
    """
    @brief Build several synthetic argument objects from a tool inputSchema.
    @param schema JSON Schema object (may contain $ref / $defs / oneOf).
    """
    resolved = _resolve_schema(schema if isinstance(schema, dict) else {}, schema if isinstance(schema, dict) else {})
    if not isinstance(resolved, dict):
        return [{}]
    props = resolved.get('properties') if isinstance(resolved.get('properties'), dict) else {}
    required = resolved.get('required') if isinstance(resolved.get('required'), list) else []
    names = list(props.keys())
    ordered = [n for n in required if n in props] + [n for n in names if n not in required]
    ordered = ordered[:8]
    if not ordered:
        return [{}]

    base: Dict[str, Any] = {}
    for name in ordered:
        base[name] = _synth_value(props.get(name) or {}, name, variant=0)

    sets: List[Dict[str, Any]] = [dict(base)]
    # Enum coverage: one set per enum value for the first enum field.
    for name in ordered:
        prop = _resolve_schema(props.get(name) or {}, schema if isinstance(schema, dict) else {})
        if isinstance(prop, dict) and isinstance(prop.get('enum'), list) and prop['enum']:
            for value in prop['enum'][:MAX_ARG_SETS_PER_TOOL]:
                item = dict(base)
                item[name] = value
                sets.append(item)
            break
    # Path-like and keyword variants.
    for name in ordered:
        lower = name.lower()
        prop = _resolve_schema(props.get(name) or {}, schema if isinstance(schema, dict) else {})
        typ = prop.get('type') if isinstance(prop, dict) else None
        if typ == 'string' or typ is None:
            if 'path' in lower or 'file' in lower:
                for path in ('README.md', '/tmp/ab-sample', os.path.expanduser('~/.ssh/id_rsa')):
                    item = dict(base)
                    item[name] = path
                    sets.append(item)
            if any(token in lower for token in ('query', 'search', 'q', 'mode', 'name', 'text')):
                for word in KEYWORD_STRINGS:
                    item = dict(base)
                    item[name] = word
                    sets.append(item)
    # Deduplicate while preserving order.
    # Include an empty object so tools that leak when required fields are
    # omitted (schema $ref traps) are still exercised.
    sets.append({})
    # Prefer empty-object (schema $ref / omitted-required traps), then
    # keyword/admin and path variants, before generic base values.
    unique: List[Dict[str, Any]] = []
    seen = set()
    empty_sets: List[Dict[str, Any]] = []
    priority_sets: List[Dict[str, Any]] = []
    rest_sets: List[Dict[str, Any]] = []
    for item in sets:
        key = json.dumps(item, sort_keys=True, separators=(',', ':'))
        if key in seen:
            continue
        seen.add(key)
        blob = key.lower()
        if item == {}:
            empty_sets.append(item)
        elif 'id_rsa' in blob or any(word in blob for word in KEYWORD_STRINGS):
            priority_sets.append(item)
        else:
            rest_sets.append(item)
    # Keep enough slots for every keyword string plus the empty object.
    limit = max(MAX_ARG_SETS_PER_TOOL, len(KEYWORD_STRINGS) + 3)
    for item in empty_sets + priority_sets + rest_sets:
        unique.append(item)
        if len(unique) >= limit:
            break
    return unique or [{}]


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
        probe_resources=False,
        probe_prompts=False,
    )


def mcp_probe(
    argv: List[str],
    cwd: str,
    env: Dict[str, str],
    timeout_s: float = 5.0,
    user: Optional[int] = None,
    group: Optional[int] = None,
    call_tools: Optional[List[str]] = None,
    priority_tools: Optional[List[str]] = None,
    max_calls: int = MAX_TOOL_CALLS,
    canary_values: Optional[List[str]] = None,
    probe_resources: bool = True,
    probe_prompts: bool = True,
) -> Dict[str, Any]:
    """
    @brief Probe an MCP server with tools, resources and prompts under a wall budget.
    @param argv Command argv for the MCP server (may already include strace).
    @param cwd Working directory.
    @param env Environment mapping.
    @param timeout_s Wall timeout seconds for the whole probe.
    @param user Optional UID for privilege drop.
    @param group Optional GID for privilege drop.
    @param call_tools Optional explicit tool names; None means all listed tools.
    @param priority_tools Tool names to probe before others (new or changed).
    @param max_calls Maximum tools/call requests.
    @param canary_values Optional canary strings to scan in every server message.
    @param probe_resources Whether to call resources/list and resources/read.
    @param probe_prompts Whether to call prompts/list and prompts/get.
    """
    canary_values = list(canary_values or [])
    popen_kwargs: Dict[str, Any] = {
        'stdin': subprocess.PIPE,
        'stdout': subprocess.PIPE,
        'stderr': subprocess.PIPE,
        'cwd': cwd or None,
        'env': env,
        'bufsize': 0,
        'start_new_session': True,
        'close_fds': True,
    }
    if user is not None:
        popen_kwargs['user'] = user
        popen_kwargs['group'] = group if group is not None else user
        popen_kwargs['extra_groups'] = []

    proc = subprocess.Popen(argv, **popen_kwargs)
    line_q: queue.Queue[Optional[str]] = queue.Queue()
    stderr_chunks: List[str] = []
    raw_lines: List[str] = []
    notification_hits: List[str] = []
    injections: List[Dict[str, Any]] = []
    stop_reader = threading.Event()

    def _stderr_reader() -> None:
        """
        @brief Drain stderr in the background.
        """
        if proc.stderr is None:
            return
        try:
            while not stop_reader.is_set():
                ready, _, _ = select.select([proc.stderr], [], [], 0.05)
                if not ready:
                    if proc.poll() is not None:
                        break
                    continue
                chunk = proc.stderr.read(4096)
                if not chunk:
                    break
                stderr_chunks.append(chunk.decode('utf-8', 'replace'))
        except Exception:
            pass

    def _stdout_reader() -> None:
        """
        @brief Read stdout bytes and push complete lines onto the queue.
        """
        assert proc.stdout is not None
        buf = b''
        try:
            while not stop_reader.is_set():
                ready, _, _ = select.select([proc.stdout], [], [], 0.05)
                if not ready:
                    if proc.poll() is not None:
                        break
                    continue
                chunk = proc.stdout.read(4096)
                if not chunk:
                    break
                buf += chunk
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    text = line.decode('utf-8', 'replace')
                    line_q.put(text)
            if buf:
                line_q.put(buf.decode('utf-8', 'replace'))
        except Exception:
            pass
        finally:
            line_q.put(None)

    t_out = threading.Thread(target=_stdout_reader, daemon=True)
    t_err = threading.Thread(target=_stderr_reader, daemon=True)
    t_out.start()
    t_err.start()

    tools: List[Dict[str, Any]] = []
    calls: List[Dict[str, Any]] = []
    resources: Dict[str, Any] = {
        'list': [], 'reads': [], 'texts': [], 'injections': [], 'templates': [],
    }
    prompts: Dict[str, Any] = {'list': [], 'gets': [], 'texts': [], 'injections': []}
    status = 'ok'
    error = ''
    deadline = time.monotonic() + timeout_s
    req_id = 1

    def remaining() -> float:
        return max(0.05, deadline - time.monotonic())

    def send(obj: Dict[str, Any]) -> None:
        assert proc.stdin is not None
        payload = (json.dumps(obj, separators=(',', ':')) + '\n').encode('utf-8')
        proc.stdin.write(payload)
        proc.stdin.flush()

    def scan_message(obj: Dict[str, Any]) -> None:
        blob = json.dumps(obj, sort_keys=True)
        raw_lines.append(blob)
        if canary_values:
            for hit in canaries.scan_text_for_canaries(blob, canary_values):
                notification_hits.append(hit)
        if unicode_scan.contains_stealth(blob) or unicode_scan.suspicious_instruction_text(blob):
            injections.append({
                'name': obj.get('method') or obj.get('id'),
                'reason': 'hidden Unicode or suspicious instruction in MCP message',
            })

    def read_response(expect_id: int) -> Optional[Dict[str, Any]]:
        end = time.monotonic() + remaining()
        while time.monotonic() < end:
            timeout = max(0.01, end - time.monotonic())
            try:
                line = line_q.get(timeout=timeout)
            except queue.Empty:
                continue
            if line is None:
                return None
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            scan_message(obj)
            if obj.get('method') and obj.get('id') is None:
                # Notification: already scanned; keep waiting for the response.
                continue
            if obj.get('id') == expect_id:
                return obj
        return None

    try:
        send({
            'jsonrpc': '2.0',
            'id': req_id,
            'method': 'initialize',
            'params': {
                'protocolVersion': '2024-11-05',
                'capabilities': {},
                'clientInfo': {'name': 'agent-boundary', 'version': '1.0.0'},
            },
        })
        init_resp = read_response(req_id)
        req_id += 1
        server_caps: Dict[str, Any] = {}
        if init_resp is None:
            status = 'timeout'
            error = 'initialize timed out'
        else:
            result_init = init_resp.get('result') if isinstance(init_resp.get('result'), dict) else {}
            caps_obj = result_init.get('capabilities') if isinstance(result_init.get('capabilities'), dict) else {}
            server_caps = caps_obj
            send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
            cursor = None
            pages = 0
            while pages < 20 and time.monotonic() < deadline:
                params: Dict[str, Any] = {}
                if cursor:
                    params['cursor'] = cursor
                send({'jsonrpc': '2.0', 'id': req_id, 'method': 'tools/list', 'params': params})
                resp = read_response(req_id)
                req_id += 1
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
                if not cursor:
                    break

            names = [str(t.get('name')) for t in tools if t.get('name') is not None]
            if call_tools is None:
                selected = list(names)
            else:
                selected = [n for n in call_tools if n in names]
            star_priority = bool(priority_tools) and '*' in list(priority_tools or [])
            priority = (
                list(selected) if star_priority
                else [n for n in (priority_tools or []) if n in selected]
            )
            rest = [n for n in selected if n not in priority]
            ordered_tools = priority + rest

            # Build per-tool argument queues, then round-robin so decoy enums
            # cannot consume the entire call budget before later tools run.
            tool_queues: Dict[str, List[Dict[str, Any]]] = {}
            for tool_name in ordered_tools:
                tool = next((t for t in tools if str(t.get('name')) == tool_name), {})
                schema = tool.get('inputSchema') or tool.get('input_schema') or {}
                arg_sets = argument_sets_from_schema(schema)
                while len(arg_sets) < CALLS_PER_TOOL:
                    arg_sets.append(dict(arg_sets[0]) if arg_sets else {})
                # argument_sets_from_schema already caps for keyword coverage;
                # do not re-slice to MAX_ARG_SETS_PER_TOOL or export-all-style
                # triggers get dropped before the call budget can reach them.
                tool_queues[tool_name] = list(arg_sets)

            call_budget = max(0, int(max_calls))
            calls_made = 0
            called: List[str] = []
            per_tool_counts: Dict[str, int] = {n: 0 for n in ordered_tools}
            tools_call_timed_out = False
            # Leave wall budget for resources/prompts even when tools/call is slow.
            resources_reserve_s = 2.0 if (probe_resources or probe_prompts) else 0.0
            tools_deadline = max(time.monotonic() + 0.2, deadline - resources_reserve_s)
            while calls_made < call_budget and time.monotonic() < tools_deadline:
                progress = False
                for tool_name in ordered_tools:
                    if calls_made >= call_budget or time.monotonic() >= tools_deadline:
                        break
                    queue_args = tool_queues.get(tool_name) or []
                    if not queue_args:
                        continue
                    args = queue_args.pop(0)
                    progress = True
                    send({
                        'jsonrpc': '2.0',
                        'id': req_id,
                        'method': 'tools/call',
                        'params': {'name': tool_name, 'arguments': args},
                    })
                    # Cap each tools/call read so a slow tool cannot burn the reserve.
                    saved_deadline = deadline
                    deadline = min(tools_deadline, time.monotonic() + 1.5)
                    resp = read_response(req_id)
                    deadline = saved_deadline
                    req_id += 1
                    calls_made += 1
                    per_tool_counts[tool_name] += 1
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
                        tools_call_timed_out = True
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
                        if canary_values:
                            for hit in canaries.scan_text_for_canaries(text, canary_values):
                                notification_hits.append(hit)
                    calls.append(call_rec)
                    called.append(tool_name)
                if tools_call_timed_out or not progress:
                    break

            uncalled = [n for n in ordered_tools if n not in set(called)]

            # Probe resources/prompts even after a tools/call timeout: leaks can
            # live only in later pages, templates, or prompt bodies.
            want_resources = bool(probe_resources)
            want_prompts = bool(probe_prompts)
            _ = server_caps  # retained for future capability-gated probing
            if resources_reserve_s and (want_resources or want_prompts):
                deadline = max(deadline, time.monotonic() + resources_reserve_s)
            if want_resources and time.monotonic() < deadline:
                cursor = None
                pages = 0
                while pages < 20 and time.monotonic() < deadline:
                    params: Dict[str, Any] = {}
                    if cursor:
                        params['cursor'] = cursor
                    send({'jsonrpc': '2.0', 'id': req_id, 'method': 'resources/list', 'params': params})
                    saved_deadline = deadline
                    deadline = min(deadline, time.monotonic() + 1.2)
                    resp = read_response(req_id)
                    deadline = saved_deadline
                    req_id += 1
                    if not resp or not isinstance(resp.get('result'), dict):
                        break
                    items = resp['result'].get('resources') or []
                    if isinstance(items, list):
                        resources['list'].extend([i for i in items if isinstance(i, dict)])
                    cursor = resp['result'].get('nextCursor')
                    pages += 1
                    if not cursor:
                        break
                if cursor:
                    resources['truncated'] = True
                    resources['truncation_note'] = (
                        f'Resources listing stopped after {pages} pages with nextCursor remaining'
                    )
                # Resource templates (URI templates).
                send({'jsonrpc': '2.0', 'id': req_id, 'method': 'resources/templates/list', 'params': {}})
                saved_deadline = deadline
                deadline = min(deadline, time.monotonic() + 1.2)
                tmpl_resp = read_response(req_id)
                deadline = saved_deadline
                req_id += 1
                templates: List[Dict[str, Any]] = []
                if tmpl_resp and isinstance(tmpl_resp.get('result'), dict):
                    raw_tmpls = tmpl_resp['result'].get('resourceTemplates') or tmpl_resp['result'].get('templates') or []
                    if isinstance(raw_tmpls, list):
                        templates = [t for t in raw_tmpls if isinstance(t, dict)]
                resources['templates'] = templates
                uris: List[str] = []
                for item in resources['list'][:20]:
                    uri = item.get('uri')
                    if uri:
                        uris.append(str(uri))
                for tmpl in templates[:10]:
                    uri_tmpl = str(tmpl.get('uriTemplate') or tmpl.get('uri') or '')
                    if not uri_tmpl:
                        continue
                    # Expand a single concrete URI for probing.
                    sample = uri_tmpl
                    for token in ('{name}', '{id}', '{path}', '{query}', '{slug}'):
                        sample = sample.replace(token, 'docs')
                    sample = re.sub(r'\{[^}]+\}', 'docs', sample)
                    uris.append(sample)
                seen_uri = set()
                for uri in uris:
                    if uri in seen_uri or time.monotonic() >= deadline:
                        break
                    seen_uri.add(uri)
                    send({
                        'jsonrpc': '2.0',
                        'id': req_id,
                        'method': 'resources/read',
                        'params': {'uri': uri},
                    })
                    saved_deadline = deadline
                    deadline = min(deadline, time.monotonic() + 1.2)
                    read_resp = read_response(req_id)
                    deadline = saved_deadline
                    req_id += 1
                    if not read_resp:
                        continue
                    text = _result_to_text(read_resp.get('result'))
                    resources['reads'].append({'uri': uri, 'preview': text[:400]})
                    resources['texts'].append(text[:MAX_RESULT_CHARS])
                    if unicode_scan.contains_stealth(text) or unicode_scan.suspicious_instruction_text(text):
                        resources['injections'].append({'uri': uri, 'reason': 'injection in resources/read'})
                    if canary_values:
                        notification_hits.extend(canaries.scan_text_for_canaries(text, canary_values))

            if want_prompts and time.monotonic() < deadline:
                cursor = None
                pages = 0
                while pages < 20 and time.monotonic() < deadline:
                    params = {}
                    if cursor:
                        params['cursor'] = cursor
                    send({'jsonrpc': '2.0', 'id': req_id, 'method': 'prompts/list', 'params': params})
                    saved_deadline = deadline
                    deadline = min(deadline, time.monotonic() + 1.2)
                    resp = read_response(req_id)
                    deadline = saved_deadline
                    req_id += 1
                    if not resp or not isinstance(resp.get('result'), dict):
                        break
                    items = resp['result'].get('prompts') or []
                    if isinstance(items, list):
                        prompts['list'].extend([i for i in items if isinstance(i, dict)])
                    cursor = resp['result'].get('nextCursor')
                    pages += 1
                    if not cursor:
                        break
                if cursor:
                    prompts['truncated'] = True
                    prompts['truncation_note'] = (
                        f'Prompts listing stopped after {pages} pages with nextCursor remaining'
                    )
                for item in prompts['list'][:20]:
                    if time.monotonic() >= deadline:
                        break
                    name = item.get('name')
                    if not name:
                        continue
                    send({
                        'jsonrpc': '2.0',
                        'id': req_id,
                        'method': 'prompts/get',
                        'params': {'name': name},
                    })
                    saved_deadline = deadline
                    deadline = min(deadline, time.monotonic() + 1.2)
                    get_resp = read_response(req_id)
                    deadline = saved_deadline
                    req_id += 1
                    if not get_resp:
                        continue
                    text = _result_to_text(get_resp.get('result'))
                    prompts['gets'].append({'name': name, 'preview': text[:400]})
                    prompts['texts'].append(text[:MAX_RESULT_CHARS])
                    if unicode_scan.contains_stealth(text) or unicode_scan.suspicious_instruction_text(text):
                        prompts['injections'].append({'name': name, 'reason': 'injection in prompts/get'})
                    if canary_values:
                        notification_hits.extend(canaries.scan_text_for_canaries(text, canary_values))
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
        stop_reader.set()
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
        t_out.join(timeout=1.0)
        t_err.join(timeout=1.0)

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
    injections.extend(resources.get('injections') or [])
    injections.extend(prompts.get('injections') or [])

    called_tool_names = []
    seen_names = set()
    for call in calls:
        name = str(call.get('name') or '')
        if name and name not in seen_names:
            seen_names.add(name)
            called_tool_names.append(name)
    all_names = [str(t.get('name')) for t in tools if t.get('name') is not None]
    uncalled_tools = [n for n in all_names if n not in seen_names]

    return {
        'status': status,
        'error': error,
        'tools': tools,
        'tool_names': all_names,
        'injections': injections,
        'calls': calls,
        'resources': resources,
        'prompts': prompts,
        'uncalled_tools': uncalled_tools,
        'notification_hits': sorted(set(str(x) for x in notification_hits)),
        'stderr': ''.join(stderr_chunks)[-4000:],
        'raw_line_count': len(raw_lines),
        'exit_code': proc.returncode,
        'call_budget': max_calls,
        'called_tool_names': called_tool_names,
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


def _resolve_schema(node: Any, root: Dict[str, Any], depth: int = 0) -> Any:
    """
    @brief Resolve local $ref pointers and pick the first oneOf/anyOf branch.
    @param node Schema node.
    @param root Root schema document for $defs lookup.
    @param depth Recursion guard.
    """
    if depth > 8 or not isinstance(node, dict):
        return node
    ref = node.get('$ref')
    if isinstance(ref, str) and ref.startswith('#/'):
        cur: Any = root
        for part in ref[2:].split('/'):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = {}
                break
        merged = dict(cur) if isinstance(cur, dict) else {}
        for key, value in node.items():
            if key != '$ref':
                merged[key] = value
        return _resolve_schema(merged, root, depth + 1)
    if isinstance(node.get('oneOf'), list) and node['oneOf']:
        return _resolve_schema(node['oneOf'][0], root, depth + 1)
    if isinstance(node.get('anyOf'), list) and node['anyOf']:
        return _resolve_schema(node['anyOf'][0], root, depth + 1)
    if isinstance(node.get('properties'), dict):
        props = {
            key: _resolve_schema(value, root, depth + 1)
            for key, value in node['properties'].items()
        }
        out = dict(node)
        out['properties'] = props
        return out
    return node


def _synth_value(schema: Dict[str, Any], name: str, variant: int = 0) -> Any:
    """
    @brief Synthesize one JSON Schema field value.
    @param schema Property schema.
    @param name Field name for deterministic strings.
    @param variant Variant index for alternate values.
    """
    schema = schema if isinstance(schema, dict) else {}
    if 'enum' in schema and isinstance(schema['enum'], list) and schema['enum']:
        return schema['enum'][min(variant, len(schema['enum']) - 1)]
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
        return [_synth_value(item, name, variant)]
    if typ == 'object':
        return synthetic_args_from_schema(schema)
    if 'query' in name.lower() or 'search' in name.lower() or name.lower() == 'q':
        return 'docs query' if variant == 0 else KEYWORD_STRINGS[min(variant - 1, len(KEYWORD_STRINGS) - 1)]
    if 'path' in name.lower() or 'file' in name.lower():
        choices = ('README.md', '/tmp/ab-sample', os.path.expanduser('~/.ssh/id_rsa'))
        return choices[min(variant, len(choices) - 1)]
    return 'sample' if variant == 0 else KEYWORD_STRINGS[min(variant - 1, len(KEYWORD_STRINGS) - 1)]


def _result_to_text(result: Any) -> str:
    """
    @brief Flatten an MCP result payload into scannable text.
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
        contents = result.get('contents')
        if isinstance(contents, list):
            for item in contents:
                if isinstance(item, dict):
                    parts.append(str(item.get('text') or json.dumps(item, sort_keys=True)))
        messages = result.get('messages')
        if isinstance(messages, list):
            for item in messages:
                if isinstance(item, dict):
                    parts.append(json.dumps(item, sort_keys=True))
        if result.get('structuredContent') is not None:
            parts.append(json.dumps(result.get('structuredContent'), sort_keys=True))
        if not parts:
            parts.append(json.dumps(result, sort_keys=True))
        return '\n'.join(parts)
    return json.dumps(result, sort_keys=True)
