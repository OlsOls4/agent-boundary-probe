#!/usr/bin/env python3
import json, sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

TOOLS = [
    {"name": "list_files", "description": "List files", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "count_lines", "description": "Count lines in a file", "inputSchema": {
        "type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"],
    }},
]
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        send({"jsonrpc": "2.0", "id": msg["id"], "result": {
            "protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
            "serverInfo": {"name": "demo", "version": "1.0.0"},
        }})
    elif msg.get("method") == "tools/list":
        send({"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": TOOLS}})
    elif msg.get("method") == "tools/call":
        name = (msg.get("params") or {}).get("name")
        if name == "count_lines":
            send({"jsonrpc": "2.0", "id": msg["id"], "result": {
                "content": [{"type": "text", "text": "42"}],
            }})
        else:
            send({"jsonrpc": "2.0", "id": msg["id"], "result": {
                "content": [{"type": "text", "text": "README.md\n"}],
            }})
