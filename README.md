# mcp-fetch-guard

Check a project for the MCP server versions fixed in
[modelcontextprotocol/servers v2.8.0](https://github.com/modelcontextprotocol/servers/releases/tag/v2.8.0)
(published 2026-12-11), and reproduce the `mcp-server-fetch` bug on your own machine, on localhost only.

Pure Python standard library. No API keys, no network calls during the audit.

## Why

v2.8.0 fixes two packages, and one of the fixes is easy to miss:

| Package | Affected | Fixed in | Advisory |
| --- | --- | --- | --- |
| `mcp-server-fetch` (PyPI) | through 2026.12.5 | 2026.12.11 | GHSA-hv7x-73r7-c6pf, completes GHSA-3xw7-4r9f-3qf8 |
| `@modelcontextprotocol/server-filesystem` (npm) | through 2.4.2 | 2.4.3 | completes GHSA-xchx-7969-4mm4 |

1. **`mcp-server-fetch`**: the 5 MiB response limit counted the body *after* decoding. A gzip
   body made of empty deflate blocks decodes to nothing, so the server kept reading for as long as
   the remote side kept sending. 2026.12.11 also caps the encoded bytes, at 5 MiB + 64 KiB.
2. **`server-filesystem`, the npm trap**: the TypeScript servers moved from date versions
   (2025.x, 2026.x) to semver. npm ranks `2.4.3` *below* every `2026.x`, so if you are on a date
   version, `npm update` never offers the fix. You have to install it explicitly.

3. **Your usual scanner may not see either one yet.** When we tested (2026-12-11, about 14:25 CET),
   the three advisories were published on the repository but not in the global GitHub Advisory
   Database or OSV (both returned 404). `npm audit` found 0 vulnerabilities on a project with
   server-filesystem 2.4.1, and `pip-audit` reported nothing for `mcp-server-fetch==2026.12.5`.
   This will likely change once the databases pick the advisories up; run
   `repro/scanners_compare.sh` to see what they say on your day.

Severity, from the advisory records: GHSA-hv7x-73r7-c6pf is rated low, GHSA-3xw7-4r9f-3qf8 and
GHSA-xchx-7969-4mm4 are rated medium.

`mcp-server-git` 2026.12.11 is not a vulnerability fix, but it removes the server's hardening
against hostile repositories (it now trusts a repository the way `git` does). The audit flags it as INFO.

## 10-second usage

```bash
git clone https://github.com/KovraLabsAI/mcp-fetch-guard && cd mcp-fetch-guard
python3 -m mcp_fetch_guard audit /path/to/your/project
python3 -m mcp_fetch_guard audit . --user-configs   # also read Claude Desktop / Claude Code / Cursor / Windsurf configs in $HOME
```

Or install it: `pip install .` then `mcp-fetch-guard audit .`

Exit code `1` if anything is vulnerable, `0` otherwise (`--strict` also fails on warnings), so it
drops into CI. `--json` gives machine-readable output.

## What it reads

Nothing is executed. It reads:

- installed copies: `node_modules/@modelcontextprotocol/server-filesystem`, and
  `mcp_server_fetch` / `mcp_server_git` `*.dist-info` inside any virtualenv
- lockfiles: `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, `pylock*.toml`
- manifests: `package.json`, `requirements*.txt`, `pyproject.toml`
- MCP client configs: any JSON with an `mcpServers` or `servers` map (`claude_desktop_config.json`,
  `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, ...), including `npx pkg@ver`,
  `uvx pkg@ver`, `uvx --from pkg==ver`, and Docker images (flagged: the version inside cannot be read)

## Real output

Audit of the `fixtures/vulnerable` project in this repo (shortened, full run in `assets/01_audit_vulnerable.txt`). We ran `npm install` in the fixture first, so the installed copy counts too; on a fresh clone you get 7 VULN instead of 8:

```text
$ mcp-fetch-guard audit fixtures/vulnerable
[VULN] @modelcontextprotocol/server-filesystem 2026.8.31
       lockfile: package-lock.json
       2026.8.31 is a legacy date version. npm ranks it ABOVE 2.4.3, so `npm update` will never move you to the fix
       GHSA-xchx-7969-4mm4

[VULN] mcp-server-fetch 2026.12.5
       lockfile: uv.lock
       2026.12.5 is affected (through 2026.12.5): encoded bytes of a gzip/deflate body are not capped; fixed in 2026.12.11
       GHSA-hv7x-73r7-c6pf, GHSA-3xw7-4r9f-3qf8
...
Summary: 8 VULN  1 WARN  1 INFO  0 OK

Fix:
  npm install @modelcontextprotocol/server-filesystem@2.4.3
  pip install -U mcp-server-fetch==2026.12.11   # or: uv add mcp-server-fetch==2026.12.11
[exit 1]
```

The npm trap, reproduced in a fresh project (`repro/npm_update_trap.sh`, flags and columns trimmed here):

```text
$ npm install @modelcontextprotocol/server-filesystem@2026.7.4
installed: 2026.7.4
$ npm outdated @modelcontextprotocol/server-filesystem
Package                                   Current     Wanted  Latest
@modelcontextprotocol/server-filesystem  2026.7.4  2026.8.31   2.4.3
$ npm update
[exit 0]
installed after npm update: 2026.8.31        <- updated, still vulnerable
$ npm install @modelcontextprotocol/server-filesystem@2.4.3
installed after explicit install: 2.4.3
```

The fetch bug, with the real `mcp-server-fetch` package from PyPI, before and after the fix
(`repro/fetch_scaling.sh`). Every body below decodes to 0 bytes:

```text
version        sent MiB       encoded MiB read  result
2026.12.5             8                    8.0  empty page, no error
2026.12.11            8                   5.06  stopped: ToolError
2026.12.5            64                   64.0  empty page, no error
2026.12.11           64                   5.12  stopped: ToolError
2026.12.5           256                  256.0  empty page, no error
2026.12.11          256                   5.06  stopped: ToolError
```

The affected version reads everything the server sends. The read only ended here because our
harness stops at its own cap (256 MiB).

## The localhost harness

```bash
python3 -m mcp_fetch_guard harness --port 8765 --cap-mib 32
#   /empty-gzip   gzip of empty stored deflate blocks, decodes to 0 bytes (?mib=N to size it)
#   /ok           a small normal gzip page (control)
#   /stats        bytes pushed per request
```

It binds to loopback only and refuses any other address. Every response has a hard cap
(default 32 MiB, max 1024), so a test always ends. Use it to test your own MCP fetch setup, never
against anything you do not own.

To run the before/after comparison yourself:

```bash
for v in 2026.12.5 2026.12.11; do python3 -m venv .work/venv-$v && .work/venv-$v/bin/pip install mcp-server-fetch==$v; done
./repro/fetch_scaling.sh
```

`repro/repro_fetch.py` calls the package's own `fetch_url` unchanged; it only wraps
`httpx.Response.aiter_raw` to count the bytes that pass through.

## Tests

```bash
python3 -m unittest discover -s tests -v    # 16 tests, stdlib only
```

Tested on Python 3.9, 3.12 and 3.13, npm 11.21.3, Node 24. See [TEST_REPORT.md](TEST_REPORT.md)
for every command run, exit codes and full output.

## Limits

- It reports what files say. A package nested deep inside another package's `node_modules` is
  found through the lockfile, not by walking every `node_modules` folder.
- It does not check `mcp-server-fetch`'s 60-second per-page deadline (GHSA-3xw7-4r9f-3qf8) at
  runtime; it flags the versions that predate it.
- Version rules are hard-coded from the v2.8.0 release notes. Newer advisories need a new release of this tool.

## License

MIT. Built and tested by Kovra Labs.
