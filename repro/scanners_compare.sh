#!/usr/bin/env bash
# What the usual scanners say about the vulnerable fixture, next to mcp-fetch-guard.
# Needs: npm, and pip-audit (pip install pip-audit). Result depends on the advisory
# databases on the day you run it.
set -u
cd "$(dirname "$0")/.."
export npm_config_progress=false
PIP_AUDIT=${PIP_AUDIT:-pip-audit}
step() { printf '\n\033[1;32m$\033[0m %s\n' "$1"; }
step "npm ls @modelcontextprotocol/server-filesystem"
(cd fixtures/vulnerable && npm ls @modelcontextprotocol/server-filesystem 2>/dev/null | sed -n 2p)
step "npm audit --json | grep -c GHSA-xchx-7969-4mm4"
(cd fixtures/vulnerable && npm audit --json 2>/dev/null | grep -c GHSA-xchx-7969-4mm4)
step "pip-audit -r requirements.txt     # pins mcp-server-fetch==2026.12.5"
$PIP_AUDIT --progress-spinner off -r fixtures/vulnerable/requirements.txt 2>&1 | tail -1
step "mcp-fetch-guard audit fixtures/vulnerable"
python3 -m mcp_fetch_guard audit fixtures/vulnerable | grep -E "Summary|Fix:|install @|install -U"
