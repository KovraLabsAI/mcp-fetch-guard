import gzip
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcp_fetch_guard import rules  # noqa: E402
from mcp_fetch_guard.audit import audit  # noqa: E402
from mcp_fetch_guard.harness import empty_gzip_stream, serve  # noqa: E402
from mcp_fetch_guard.rules import FETCH, FILESYSTEM, GIT, INFO, OK, VULN, WARN  # noqa: E402


class VersionRules(unittest.TestCase):
    def test_fetch_boundaries(self):
        self.assertEqual(rules.judge_exact(FETCH, "2026.12.5")[0], VULN)
        self.assertEqual(rules.judge_exact(FETCH, "2025.4.7")[0], VULN)
        self.assertEqual(rules.judge_exact(FETCH, "2026.12.11")[0], OK)

    def test_filesystem_semver_and_calver(self):
        self.assertEqual(rules.judge_exact(FILESYSTEM, "2.4.2")[0], VULN)
        self.assertEqual(rules.judge_exact(FILESYSTEM, "0.6.2")[0], VULN)
        self.assertEqual(rules.judge_exact(FILESYSTEM, "2.4.3")[0], OK)
        # the trap: date versions rank above 2.4.3 but are all affected
        self.assertEqual(rules.judge_exact(FILESYSTEM, "2026.8.31")[0], VULN)
        self.assertEqual(rules.judge_exact(FILESYSTEM, "2025.1.14")[0], VULN)

    def test_advisories_per_version(self):
        self.assertEqual(rules.advisories_for(FETCH, "2026.11.27"),
                         ["GHSA-hv7x-73r7-c6pf", "GHSA-3xw7-4r9f-3qf8"])
        self.assertEqual(rules.advisories_for(FETCH, "==2026.12.5")[1],
                         "GHSA-3xw7-4r9f-3qf8 (fix completed in 2026.12.11)")
        self.assertEqual(rules.advisories_for(FILESYSTEM, "2.4.2"),
                         ["GHSA-xchx-7969-4mm4 (fix completed in 2.4.3)"])
        self.assertEqual(rules.advisories_for(FILESYSTEM, "2026.8.31"), ["GHSA-xchx-7969-4mm4"])
        self.assertEqual(rules.advisories_for(FILESYSTEM, "2.4.1"), ["GHSA-xchx-7969-4mm4"])

    def test_git_info(self):
        self.assertEqual(rules.judge_exact(GIT, "2026.12.11")[0], INFO)
        self.assertEqual(rules.judge_exact(GIT, "2026.12.5")[0], OK)

    def test_specs(self):
        self.assertEqual(rules.judge_spec(FILESYSTEM, "^2026.7.4")[0], VULN)
        self.assertEqual(rules.judge_spec(FILESYSTEM, "~2025.8.18")[0], VULN)
        self.assertEqual(rules.judge_spec(FILESYSTEM, "^2.4.0")[0], WARN)
        self.assertEqual(rules.judge_spec(FILESYSTEM, "^2.4.3")[0], OK)
        self.assertEqual(rules.judge_spec(FILESYSTEM, "")[0], WARN)
        self.assertEqual(rules.judge_spec(FETCH, "==2026.12.5")[0], VULN)
        self.assertEqual(rules.judge_spec(FETCH, ">=2026.10.10")[0], WARN)
        self.assertEqual(rules.judge_spec(FETCH, ">=2026.12.11")[0], OK)
        self.assertEqual(rules.judge_spec(FETCH, "<2026.12.11")[0], VULN)


def write(p: Path, text: str):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


class AuditScan(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def sev(self, findings, pkg, kind_prefix):
        return [f.severity for f in findings if f.package == pkg and f.kind.startswith(kind_prefix)]

    def test_lockfile_v3_and_installed(self):
        write(self.tmp / "package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
            "": {}, "node_modules/@modelcontextprotocol/server-filesystem": {"version": "2026.1.14"}}}))
        write(self.tmp / "node_modules/@modelcontextprotocol/server-filesystem/package.json",
              json.dumps({"version": "2026.1.14"}))
        f = audit(self.tmp)
        self.assertEqual(self.sev(f, FILESYSTEM, "lockfile"), [VULN])
        self.assertEqual(self.sev(f, FILESYSTEM, "installed"), [VULN])

    def test_yarn_and_pnpm(self):
        write(self.tmp / "a/yarn.lock",
              '"@modelcontextprotocol/server-filesystem@^2.4.0":\n  version "2.4.2"\n')
        write(self.tmp / "b/pnpm-lock.yaml",
              "packages:\n  '@modelcontextprotocol/server-filesystem@2.4.3':\n    resolution: {}\n")
        f = audit(self.tmp)
        got = sorted((x.source, x.severity) for x in f if x.kind == "lockfile")
        self.assertEqual(got, [("a/yarn.lock", VULN), ("b/pnpm-lock.yaml", OK)])

    def test_venv_dist_info(self):
        sp = self.tmp / ".venv/lib/python3.12/site-packages"
        (sp / "mcp_server_fetch-2026.12.5.dist-info").mkdir(parents=True)
        write(self.tmp / ".venv/pyvenv.cfg", "home = /usr/bin\n")
        f = audit(self.tmp)
        self.assertEqual(self.sev(f, FETCH, "installed"), [VULN])

    def test_mcp_config_variants(self):
        write(self.tmp / ".mcp.json", json.dumps({"mcpServers": {
            "a": {"command": "uvx", "args": ["--from", "mcp-server-fetch==2026.12.5", "mcp-server-fetch"]},
            "b": {"command": "uvx", "args": ["mcp-server-fetch@2026.12.11"]},
            "c": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/x"]},
            "d": {"command": "docker", "args": ["run", "-i", "--rm", "mcp/fetch"]},
        }}))
        f = audit(self.tmp)
        by = {x.source.split("'")[1]: x.severity for x in f}
        self.assertEqual(by, {"a": VULN, "b": OK, "c": WARN, "d": WARN})
        # the pinned --from must not also produce an "unpinned" warning
        self.assertEqual(len([x for x in f if "'a'" in x.source]), 1)

    def test_vscode_servers_key_and_requirements(self):
        write(self.tmp / ".vscode/mcp.json", json.dumps({"servers": {
            "fs": {"command": "npx", "args": ["@modelcontextprotocol/server-filesystem@2.4.2"]}}}))
        write(self.tmp / "requirements-dev.txt", "mcp_server_fetch>=2026.12.11\nrequests\n")
        f = audit(self.tmp)
        self.assertEqual(self.sev(f, FILESYSTEM, "mcp-config"), [VULN])
        self.assertEqual(self.sev(f, FETCH, "manifest"), [OK])

    def test_bad_json_is_skipped(self):
        write(self.tmp / "package.json", "{not json")
        self.assertEqual(audit(self.tmp), [])


class Fixtures(unittest.TestCase):
    """The committed fixture projects, through the real CLI."""

    def run_cli(self, *args):
        env = dict(os.environ, NO_COLOR="1")
        return subprocess.run([sys.executable, "-m", "mcp_fetch_guard", *args],
                              cwd=ROOT, capture_output=True, text=True, env=env)

    def test_vulnerable_exit_1(self):
        r = self.run_cli("audit", "fixtures/vulnerable")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("npm install @modelcontextprotocol/server-filesystem@2.4.3", r.stdout)
        self.assertIn("pip install -U mcp-server-fetch==2026.12.11", r.stdout)

    def test_fixed_exit_0(self):
        r = self.run_cli("audit", "fixtures/fixed", "--json")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertFalse([x for x in data["findings"] if x["severity"] in (VULN, WARN)])


class Harness(unittest.TestCase):
    def test_stream_is_valid_gzip_decoding_to_nothing(self):
        body = b"".join(empty_gzip_stream(1024 * 1024))
        self.assertLessEqual(len(body), 1024 * 1024)
        self.assertGreater(len(body), 1000 * 1024)
        self.assertEqual(gzip.decompress(body), b"")
        d = zlib.decompressobj(zlib.MAX_WBITS | 16)
        self.assertEqual(d.decompress(body), b"")
        self.assertTrue(d.eof)

    def test_refuses_non_loopback(self):
        with self.assertRaises(SystemExit):
            serve(host="0.0.0.0", port=0)

    def test_serves_on_loopback(self):
        httpd, stats = serve(port=0, cap_mib=1, quiet=True)
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            port = httpd.server_address[1]
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/empty-gzip") as r:
                raw = r.read()
                self.assertEqual(r.headers["Content-Encoding"], "gzip")
            self.assertEqual(gzip.decompress(raw), b"")
            self.assertEqual(stats.snapshot()[-1]["bytes_pushed"], len(raw))
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
