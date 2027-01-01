#!/usr/bin/env bash
mkdir -p .cache
setsid nohup python3 -I mcp_server/http_server.py >/dev/null 2>&1 < /dev/null &
sleep 1
exit 0
