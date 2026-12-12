# TEST_REPORT: mcp-fetch-guard 0.1.0

Run on 2026-12-11 between 14:10 and 14:27 CET on the Kovra Labs build server. Every output below
was produced by the commands shown; nothing is typed by hand. Raw files: `assets/*.txt` (plain),
`assets/*.ansi.log` (with colors), `assets/*.cast` (asciinema v2 recordings).

## Environment

| Item | Value |
| --- | --- |
| OS | Linux 7.0.0-1020-oracle aarch64, Ubuntu glibc 2.39 |
| Python | 3.12.3 (system); 3.9 and 3.13 via uv for the unit tests |
| Node / npm | v24.24.0 / 11.21.3 |
| uv / asciinema / pip-audit | 0.13.14 / 2.4.0 / latest from PyPI, all in `.work/` venvs |
| Packages under test | `mcp-server-fetch` 2026.12.5 and 2026.12.11 (PyPI); `@modelcontextprotocol/server-filesystem` 2026.7.4, 2026.8.31, 2.4.1, 2.4.3 (npm) |

## 0. Source check: briefing vs primary sources

Release notes read from the GitHub API (`/repos/modelcontextprotocol/servers/releases/tags/v2.8.0`,
published `2026-12-11T08:00:33Z`). Advisory records read from
`/repos/modelcontextprotocol/servers/security-advisories/<id>`.

| Claim in briefing | Primary source says | Match |
| --- | --- | --- |
| `mcp-server-fetch` affected through 2026.12.5, fixed 2026.12.11 | release table: "through 2026.12.5 / 2026.12.11"; GHSA-hv7x-73r7-c6pf record: `<= 2026.12.5`, patched `2026.12.11` | yes |
| `server-filesystem` affected through 2.4.2, fixed 2.4.3 | release table: "through 2.4.2 / 2.4.3" | yes |
| 5 MiB cap counted decoded bytes; encoded now capped at 64 KiB past the limit | release text, and `MAX_ENCODING_OVERHEAD_BYTES = 64 * 1024` in the 2026.12.11 code | yes |
| 60 s per-page deadline, was up to 120 s; 4 concurrent extractions (1-64) | release text | yes |
| 2.4.3 ranks below 2025.x/2026.x; needs explicit `npm install ...@2.4.3` | release text; reproduced in test 3 | yes |
| GHSA ids hv7x-73r7-c6pf, 3xw7-4r9f-3qf8, xchx-7969-4mm4 | all three exist and are `published` | yes |
| `mcp-server-git` 2026.12.11 "adopts a trusted-repo model enabling LFS, partial clones, hooks" | correct, but the release leads with "**this release removes the server's hardening against hostile repositories**". Posts should say that, not only the benefits | partly |
| Chief brief: harness payload "tiny compressed / large decoded" | the advisory is the opposite: a body that is LARGE encoded and decodes to nothing. The decoded cap already stopped large-decoded bodies (#5370). Harness built per the source | no, corrected |
| Briefing reel angle: "`npm outdated` silently ignoring 2.4.3" | not true: `npm outdated` shows `Latest 2.4.3`. It is `npm update` that moves to `Wanted 2026.8.31` (test 3) | no, corrected |
| Briefing: "slow >60s extraction response" in harness | not built: the deadline is in the HTML simplifier, not the transport. Not reproduced | not done |

Extra facts found while checking (not in the briefing):

- Severity in the advisory records: GHSA-hv7x-73r7-c6pf **low**; GHSA-3xw7-4r9f-3qf8 **medium**; GHSA-xchx-7969-4mm4 **medium**. Do not call these critical.
- The GHSA-3xw7 record lists `< 2026.12.5` patched in `2026.12.5`; the GHSA-xchx record lists `< 2.4.2` patched in `2.4.2`. v2.8.0 "completes" both, which is why the release says "through 2026.12.5" and "through 2.4.2". The tool labels those two edge versions as "fix completed in ...".
- The GHSA-xchx record title is about a `create_directory` NFC-twin symlink race; the 2.4.3 change completing it is about a read-only directory renamed into a validated path.
- At about 14:25 CET, all three ids returned **404** from the global GitHub Advisory Database (`api.github.com/advisories/<id>`) and from OSV (`api.osv.dev/v1/vulns/<id>`). See test 5 for what that means for `npm audit` and `pip-audit`.

## 1. Unit tests

```text
$ python3 -m unittest discover -s tests -v
test_bad_json_is_skipped (test_guard.AuditScan.test_bad_json_is_skipped) ... ok
test_lockfile_v3_and_installed (test_guard.AuditScan.test_lockfile_v3_and_installed) ... ok
test_mcp_config_variants (test_guard.AuditScan.test_mcp_config_variants) ... ok
test_venv_dist_info (test_guard.AuditScan.test_venv_dist_info) ... ok
test_vscode_servers_key_and_requirements (test_guard.AuditScan.test_vscode_servers_key_and_requirements) ... ok
test_yarn_and_pnpm (test_guard.AuditScan.test_yarn_and_pnpm) ... ok
test_fixed_exit_0 (test_guard.Fixtures.test_fixed_exit_0) ... ok
test_vulnerable_exit_1 (test_guard.Fixtures.test_vulnerable_exit_1) ... ok
test_refuses_non_loopback (test_guard.Harness.test_refuses_non_loopback) ... ok
test_serves_on_loopback (test_guard.Harness.test_serves_on_loopback) ... ok
test_stream_is_valid_gzip_decoding_to_nothing (test_guard.Harness.test_stream_is_valid_gzip_decoding_to_nothing) ... ok
test_advisories_per_version (test_guard.VersionRules.test_advisories_per_version) ... ok
test_fetch_boundaries (test_guard.VersionRules.test_fetch_boundaries) ... ok
test_filesystem_semver_and_calver (test_guard.VersionRules.test_filesystem_semver_and_calver) ... ok
test_git_info (test_guard.VersionRules.test_git_info) ... ok
test_specs (test_guard.VersionRules.test_specs) ... ok

----------------------------------------------------------------------
Ran 16 tests in 0.661s

OK
```
Exit code 0. Same suite on other interpreters (`uv run --no-project --python X python -m unittest discover -s tests`):

```text
python 3.9:  Ran 16 tests in 0.650s  OK
python 3.12: Ran 16 tests in 0.662s  OK
python 3.13: Ran 16 tests in 0.639s  OK
```

## 2. Audit on the fixture projects

`fixtures/vulnerable` and `fixtures/fixed` hold a real `npm install` (package-lock.json, node_modules),
a real `uv lock` (uv.lock), `requirements.txt`, `pyproject.toml` and three MCP client configs.

```text
$ mcp-fetch-guard audit fixtures/vulnerable
mcp-fetch-guard 0.1.0  scanning fixtures/vulnerable
rules: https://github.com/modelcontextprotocol/servers/releases/tag/v2.8.0

[VULN] @modelcontextprotocol/server-filesystem 2026.8.31
       mcp-config: claude_desktop_config.json [server 'filesystem']
       2026.8.31 is a legacy date version. npm ranks it ABOVE 2.4.3, so `npm update` will never move you to the fix
       GHSA-xchx-7969-4mm4

[VULN] @modelcontextprotocol/server-filesystem 2026.8.31
       installed: node_modules/@modelcontextprotocol/server-filesystem/package.json
       2026.8.31 is a legacy date version. npm ranks it ABOVE 2.4.3, so `npm update` will never move you to the fix
       GHSA-xchx-7969-4mm4

[VULN] @modelcontextprotocol/server-filesystem 2026.8.31
       lockfile: package-lock.json
       2026.8.31 is a legacy date version. npm ranks it ABOVE 2.4.3, so `npm update` will never move you to the fix
       GHSA-xchx-7969-4mm4

[VULN] @modelcontextprotocol/server-filesystem ^2026.7.4
       manifest (dependencies): package.json
       '^2026.7.4' stays on the legacy date line. Every 2025.x/2026.x version ranks above 2.4.3, so `npm update` can never reach the fix
       GHSA-xchx-7969-4mm4

[VULN] mcp-server-fetch 2026.12.5
       mcp-config: .mcp.json [server 'fetch']
       2026.12.5 is affected (through 2026.12.5): encoded bytes of a gzip/deflate body are not capped; fixed in 2026.12.11
       GHSA-hv7x-73r7-c6pf, GHSA-3xw7-4r9f-3qf8 (fix completed in 2026.12.11)

[VULN] mcp-server-fetch ==2026.12.5
       manifest: pyproject.toml
       2026.12.5 is affected (through 2026.12.5): encoded bytes of a gzip/deflate body are not capped; fixed in 2026.12.11
       GHSA-hv7x-73r7-c6pf, GHSA-3xw7-4r9f-3qf8 (fix completed in 2026.12.11)

[VULN] mcp-server-fetch ==2026.12.5
       manifest: requirements.txt
       2026.12.5 is affected (through 2026.12.5): encoded bytes of a gzip/deflate body are not capped; fixed in 2026.12.11
       GHSA-hv7x-73r7-c6pf, GHSA-3xw7-4r9f-3qf8 (fix completed in 2026.12.11)

[VULN] mcp-server-fetch 2026.12.5
       lockfile: uv.lock
       2026.12.5 is affected (through 2026.12.5): encoded bytes of a gzip/deflate body are not capped; fixed in 2026.12.11
       GHSA-hv7x-73r7-c6pf, GHSA-3xw7-4r9f-3qf8 (fix completed in 2026.12.11)

[WARN] mcp-server-fetch (unpinned)
       mcp-config: claude_desktop_config.json [server 'fetch']
       not pinned. uvx runs a copy installed earlier with `uv tool install` even when it is affected; pin it: uvx mcp-server-fetch@2026.12.11

[INFO] mcp-server-git 2026.12.11
       mcp-config: .cursor/mcp.json [server 'git']
       2026.12.11 trusts the repository the way git does (hostile-repo hardening removed). Point it only at repositories you trust

Summary: 8 VULN  1 WARN  1 INFO  0 OK

Fix:
  npm install @modelcontextprotocol/server-filesystem@2.4.3
  pip install -U mcp-server-fetch==2026.12.11   # or: uv add mcp-server-fetch==2026.12.11
[exit 1]
```

```text
$ mcp-fetch-guard audit fixtures/fixed
mcp-fetch-guard 0.1.0  scanning fixtures/fixed
rules: https://github.com/modelcontextprotocol/servers/releases/tag/v2.8.0

[INFO] mcp-server-git 2026.12.11
       mcp-config: .cursor/mcp.json [server 'git']
       2026.12.11 trusts the repository the way git does (hostile-repo hardening removed). Point it only at repositories you trust

Summary: 0 VULN  0 WARN  1 INFO  9 OK
[exit 0]
```

`--strict` on `fixtures/fixed`: exit 0. `--json` on `fixtures/vulnerable`: exit 1, counts `VULN 8, WARN 1, INFO 1`.

## 3. The npm update trap, fresh project

```text
$ repro/npm_update_trap.sh

$ npm install --no-audit --no-fund --loglevel=error @modelcontextprotocol/server-filesystem@2026.7.4

added 135 packages in 3s
[exit 0]
installed: 2026.7.4

$ npm view @modelcontextprotocol/server-filesystem dist-tags.latest
2.4.3
[exit 0]

$ npm outdated @modelcontextprotocol/server-filesystem
Package                                   Current     Wanted  Latest  Location                                              Depended by
@modelcontextprotocol/server-filesystem  2026.7.4  2026.8.31   2.4.3  node_modules/@modelcontextprotocol/server-filesystem  npm-trap.ATZhG2
[exit 1]

$ npm update --no-audit --no-fund --loglevel=error

removed 31 packages, and changed 4 packages in 1s
[exit 0]
installed after npm update: 2026.8.31

$ mcp-fetch-guard audit /tmp/npm-trap.ATZhG2
mcp-fetch-guard 0.1.0  scanning /tmp/npm-trap.ATZhG2
rules: https://github.com/modelcontextprotocol/servers/releases/tag/v2.8.0

[VULN] @modelcontextprotocol/server-filesystem 2026.8.31
       installed: node_modules/@modelcontextprotocol/server-filesystem/package.json
       2026.8.31 is a legacy date version. npm ranks it ABOVE 2.4.3, so `npm update` will never move you to the fix
       GHSA-xchx-7969-4mm4

[VULN] @modelcontextprotocol/server-filesystem 2026.8.31
       lockfile: package-lock.json
       2026.8.31 is a legacy date version. npm ranks it ABOVE 2.4.3, so `npm update` will never move you to the fix
       GHSA-xchx-7969-4mm4

[VULN] @modelcontextprotocol/server-filesystem ^2026.7.4
       manifest (dependencies): package.json
       '^2026.7.4' stays on the legacy date line. Every 2025.x/2026.x version ranks above 2.4.3, so `npm update` can never reach the fix
       GHSA-xchx-7969-4mm4

Summary: 3 VULN  0 WARN  0 INFO  0 OK

Fix:
  npm install @modelcontextprotocol/server-filesystem@2.4.3
[exit 1]

$ npm install --no-audit --no-fund --loglevel=error @modelcontextprotocol/server-filesystem@2.4.3

added 5 packages, removed 96 packages, and changed 2 packages in 1s
[exit 0]
installed after explicit install: 2.4.3

$ mcp-fetch-guard audit /tmp/npm-trap.ATZhG2
mcp-fetch-guard 0.1.0  scanning /tmp/npm-trap.ATZhG2
rules: https://github.com/modelcontextprotocol/servers/releases/tag/v2.8.0

Summary: 0 VULN  0 WARN  0 INFO  3 OK
[exit 0]
```

Result: `npm update` exits 0 and moves 2026.7.4 to 2026.8.31, still a vulnerable date version.
Only the explicit `npm install ...@2.4.3` reaches the fix. Also tested: `npm audit fix` on a copy of
`fixtures/vulnerable` left the package at `2026.8.31`.

## 4. The fetch bug, real package, localhost harness

First run (harness cap 32 MiB):

```text
$ .work/venv-2026.12.5/bin/python repro/repro_fetch.py http://127.0.0.1:8765/empty-gzip    (harness cap 32 MiB)
{
  "mcp_server_fetch": "2026.12.5",
  "encoded_bytes_read": 33554428,
  "encoded_MiB_read": 32.0,
  "limit_MiB": 5.0,
  "encoded_cap_bytes": null,
  "outcome": "returned",
  "detail": "page of 0 chars",
  "seconds": 0.159
}
$ .work/venv-2026.12.11/bin/python repro/repro_fetch.py http://127.0.0.1:8765/empty-gzip
{
  "mcp_server_fetch": "2026.12.11",
  "encoded_bytes_read": 5339020,
  "encoded_MiB_read": 5.09,
  "limit_MiB": 5.0,
  "encoded_cap_bytes": 65536,
  "outcome": "ToolError",
  "detail": "Failed to fetch http://127.0.0.1:8765/empty-gzip: the response body is larger than the 5242880 byte limit this server reads",
  "seconds": 0.059
}
harness: /empty-gzip sent in full after 33,554,428 encoded bytes (32.00 MiB) in 0.113s, decoded size 0
harness: /empty-gzip client hung up after 7,667,605 encoded bytes (7.31 MiB) in 0.021s, decoded size 0
```

Size series (`repro/fetch_scaling.sh`, harness cap 256 MiB, recorded in `assets/03_fetch_before_after.cast`):

```text
harness: listening on http://127.0.0.1:8765  (loopback only, cap 256 MiB per response)
harness: try  http://127.0.0.1:8765/empty-gzip   http://127.0.0.1:8765/ok   http://127.0.0.1:8765/stats
version        sent MiB       encoded MiB read  result
2026.12.5             8                    8.0  empty page, no error
2026.12.11            8                   5.06  stopped: ToolError
2026.12.5            64                   64.0  empty page, no error
2026.12.11           64                   5.12  stopped: ToolError
2026.12.5           256                  256.0  empty page, no error
2026.12.11          256                   5.06  stopped: ToolError

harness: pushed   8,388,608 bytes  complete=True
harness: pushed   8,388,608 bytes  complete=True
harness: pushed  67,108,863 bytes  complete=True
harness: pushed   7,602,070 bytes  complete=False
harness: pushed 268,435,453 bytes  complete=True
harness: pushed   7,667,605 bytes  complete=False
```

Reading the numbers:

- 2026.12.5 read every encoded byte the harness sent (8, 64, 256 MiB, and 32 MiB in the first run) and returned an empty page with no error. It only stopped because the harness itself stops at its cap.
- 2026.12.11 stopped at 5.06 to 5.12 MiB every time, with the server's own ToolError. The cap is 5 MiB + 64 KiB = 5,308,416 bytes; the check runs per network chunk, so the count can pass it by up to one chunk (first run: 5,339,020 bytes, 30,604 over).
- "harness: pushed" counts bytes the socket accepted, which includes kernel buffers on loopback. That is why the 8 MiB request shows `complete=True` for the fixed version too: all 8 MiB fit in buffers before the client hung up. The client-side count (`encoded MiB read`) is the number that matters.
- Not tested: a slow drip over a long time. httpx's timeout is per read, so an affected server would likely keep reading as long as bytes keep coming, but we did not run that.

## 5. What the usual scanners say (same day)

```text
$ repro/scanners_compare.sh

$ npm ls @modelcontextprotocol/server-filesystem
└── @modelcontextprotocol/server-filesystem@2026.8.31

$ npm audit --json | grep -c GHSA-xchx-7969-4mm4
0

$ pip-audit -r requirements.txt     # pins mcp-server-fetch==2026.12.5
No known vulnerabilities found

$ mcp-fetch-guard audit fixtures/vulnerable
Summary: 8 VULN  1 WARN  1 INFO  0 OK
Fix:
  npm install @modelcontextprotocol/server-filesystem@2.4.3
  pip install -U mcp-server-fetch==2026.12.11   # or: uv add mcp-server-fetch==2026.12.11
```

Also run:

```text
$ npm audit        # fresh project with @modelcontextprotocol/server-filesystem@2.4.1 (inside the advisory range < 2.4.2)
found 0 vulnerabilities
[exit 0]
$ pip-audit --path .work/venv-2026.12.5/lib/python3.12/site-packages
Found 12 known vulnerabilities in 1 package     # all 12 are for pip 24.0 itself, none for mcp-server-fetch
```

`npm audit` on `fixtures/vulnerable` (2026.8.31) reports 3 moderate issues, all in the transitive
`glob` and `minimatch`, none of them the filesystem advisory. This matches the 404s in section 0:
the advisories are not in the databases these tools read, at the time of the test. This will
likely change; the claim must be dated ("on Dec 11") in any post or video.

## 6. uvx and npx pinning (why unpinned configs get a WARN)

Isolated `UV_CACHE_DIR` and `UV_TOOL_DIR`, `uv tool run --from <spec> python -c "print(version('mcp-server-fetch'))"`:

```text
1) --from mcp-server-fetch==2026.12.5           -> 2026.12.5
2) --from mcp-server-fetch   (unpinned, after 1) -> 2026.12.11
3) --from mcp-server-fetch@2026.12.11            -> 2026.12.11
4) uv tool install mcp-server-fetch==2026.12.5, then unpinned -> 2026.12.5
5) --from mcp-server-fetch@latest                -> 2026.12.11
```

So an unpinned `uvx mcp-server-fetch` is fine on a clean machine but keeps running an affected copy
once one was installed with `uv tool install` (case 4). The npx warning (npx runs a copy already in
`node_modules`) is npm's documented behavior; we did not run a separate test for it.

## 7. Install and real-machine scan

```text
$ pip install .   (fresh venv)          -> ok
$ mcp-fetch-guard --version             -> mcp-fetch-guard 0.1.0
$ mcp-fetch-guard audit fixtures/fixed  -> Summary: 0 VULN  0 WARN  1 INFO  9 OK   [exit 0]
```

Whole stack folder of this server plus user MCP configs (`audit <stack folder> --user-configs --json`):
2.4 s, exit 1. Every finding was inside this build's own `fixtures/` and `.work/` test venvs; nothing
else on the server uses these packages, and `~/.claude.json` holds no `mcpServers`.

## Not done / limits

- No push. Local git repo only, waiting for Chief QA and the secret check.
- The 60 s simplifier deadline (GHSA-3xw7-4r9f-3qf8) and the filesystem rename race (GHSA-xchx-7969-4mm4) were not reproduced at runtime; the tool flags versions only.
- Nested `node_modules/x/node_modules/@modelcontextprotocol/server-filesystem` copies are found through lockfiles, not by walking.
- npx local-copy behavior: documented, not separately tested.
