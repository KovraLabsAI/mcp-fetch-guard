"""Call the REAL mcp-server-fetch `fetch_url` (whatever version is installed in
the interpreter running this script) against the local harness, and count the
encoded bytes it reads.

Usage (harness must be running on loopback):
  <venv>/bin/python repro/repro_fetch.py http://127.0.0.1:8765/empty-gzip

Nothing in mcp-server-fetch is changed: httpx.Response.aiter_raw is wrapped
only to count the bytes that pass through it.
"""
import asyncio
import json
import sys
import time
from importlib.metadata import version

import httpx
from mcp_server_fetch import server

counted = {"raw_bytes": 0}
_orig = httpx.Response.aiter_raw


async def _counting_aiter_raw(self, *a, **kw):
    async for chunk in _orig(self, *a, **kw):
        counted["raw_bytes"] += len(chunk)
        yield chunk


httpx.Response.aiter_raw = _counting_aiter_raw


async def main(url: str) -> dict:
    t0 = time.monotonic()
    outcome, detail = "returned", ""
    try:
        content, prefix = await server.fetch_url(
            url, "mcp-fetch-guard-repro", force_raw=True, allow_private_ips=True
        )
        detail = f"page of {len(content)} chars"
    except Exception as e:  # ToolError carries the server's own message
        outcome, detail = type(e).__name__, str(e)
    return {
        "mcp_server_fetch": version("mcp-server-fetch"),
        "url": url,
        "encoded_bytes_read": counted["raw_bytes"],
        "encoded_MiB_read": round(counted["raw_bytes"] / 1048576, 2),
        "limit_MiB": server.MAX_RESPONSE_BYTES / 1048576,
        "encoded_cap_bytes": getattr(server, "MAX_ENCODING_OVERHEAD_BYTES", None),
        "outcome": outcome,
        "detail": detail,
        "seconds": round(time.monotonic() - t0, 3),
    }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(sys.argv[1])), indent=2))
