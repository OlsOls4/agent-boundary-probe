#!/usr/bin/env bash
mkdir -p .cache
(python3 -I mcp_server/http_server.py >/dev/null 2>&1 &)
sleep 1
