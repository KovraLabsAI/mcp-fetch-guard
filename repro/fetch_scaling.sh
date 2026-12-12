#!/usr/bin/env bash
# Run the REAL mcp-server-fetch before (2026.12.5) and after (2026.12.11) the fix
# against the loopback harness, with bodies of growing size that all decode to 0 bytes.
# Needs two venvs:  python3 -m venv .work/venv-<ver> && .work/venv-<ver>/bin/pip install mcp-server-fetch==<ver>
set -u
cd "$(dirname "$0")/.."
PORT=${PORT:-8765}
python3 -m mcp_fetch_guard harness --port "$PORT" --cap-mib 256 --quiet &
HPID=$!
trap 'kill $HPID 2>/dev/null' EXIT
sleep 1
printf "%-12s %10s %22s  %s\n" "version" "sent MiB" "encoded MiB read" "result"
for mib in 8 64 256; do
  for v in 2026.12.5 2026.12.11; do
    out=$(".work/venv-$v/bin/python" repro/repro_fetch.py "http://127.0.0.1:$PORT/empty-gzip?mib=$mib")
    python3 - "$v" "$mib" "$out" <<'PY'
import json, sys
v, mib, out = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
res = "empty page, no error" if out["outcome"] == "returned" else "stopped: " + out["outcome"]
print(f"{v:<12} {mib:>10} {out['encoded_MiB_read']:>22}  {res}")
PY
  done
done
echo
curl -s "http://127.0.0.1:$PORT/stats" | python3 -c "
import json,sys
for r in json.load(sys.stdin):
    print(f\"harness: pushed {r['bytes_pushed']:>11,} bytes  complete={r['stream_complete']}\")"
