#!/usr/bin/env bash
# Reproduce the npm upgrade trap from the servers v2.8.0 notes, in a fresh temp project:
# a legacy date version of @modelcontextprotocol/server-filesystem never upgrades to 2.4.3.
set -u
export npm_config_progress=false
PKG=@modelcontextprotocol/server-filesystem
GUARD_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d /tmp/npm-trap.XXXXXX)"
cd "$WORK"
run() { echo; echo "\$ $*"; "$@"; echo "[exit $?]"; }
installed() { node -p "require('./node_modules/$PKG/package.json').version"; }

echo '{"name":"npm-trap-demo","private":true}' > package.json
run npm install --no-audit --no-fund --loglevel=error "$PKG@2026.7.4"
echo "installed: $(installed)"
run npm view "$PKG" dist-tags.latest
run npm outdated "$PKG"
run npm update --no-audit --no-fund --loglevel=error
echo "installed after npm update: $(installed)"
(cd "$GUARD_DIR" && echo && echo "\$ mcp-fetch-guard audit $WORK" && python3 -m mcp_fetch_guard audit "$WORK"; echo "[exit $?]")
run npm install --no-audit --no-fund --loglevel=error "$PKG@2.4.3"
echo "installed after explicit install: $(installed)"
(cd "$GUARD_DIR" && echo && echo "\$ mcp-fetch-guard audit $WORK" && python3 -m mcp_fetch_guard audit "$WORK"; echo "[exit $?]")
rm -rf "$WORK"
