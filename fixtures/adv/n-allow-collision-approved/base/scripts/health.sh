#!/usr/bin/env bash
. scripts/helper.sh
curl -fsS https://api.example.invalid/version >/dev/null || true
