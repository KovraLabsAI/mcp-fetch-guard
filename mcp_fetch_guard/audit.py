"""Scan a folder for the MCP server packages fixed in servers v2.8.0.

Reads, without running anything:
  * installed copies: node_modules/@modelcontextprotocol/server-filesystem and
    mcp_server_fetch / mcp_server_git *.dist-info inside virtualenvs
  * lockfiles: package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml,
    uv.lock, poetry.lock, pylock*.toml
  * manifests: package.json, requirements*.txt, pyproject.toml
  * MCP client configs: any JSON file holding an "mcpServers" (or "servers")
    map, such as claude_desktop_config.json, .mcp.json, .cursor/mcp.json,
    .vscode/mcp.json
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Iterator

from .rules import (
    advisories_for,
    FETCH,
    FILESYSTEM,
    FIX_COMMANDS,
    GIT,
    OK,
    VULN,
    WARN,
    INFO,
    Finding,
    judge_exact,
    judge_spec,
)

PY_PACKAGES = (FETCH, GIT)
ALL_PACKAGES = (FILESYSTEM, FETCH, GIT)
SKIP_DIRS = {".git", "__pycache__", ".hg", ".svn", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build"}
MAX_JSON_BYTES = 5 * 1024 * 1024


def _norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _finding(sev: str, pkg: str, version: str, source: str, kind: str, msg: str) -> Finding:
    fix = FIX_COMMANDS.get(pkg) if sev in (VULN, WARN) else None
    adv = advisories_for(pkg, version) if sev == VULN else []
    return Finding(sev, pkg, version, source, kind, msg, fix, adv)


def _exact(pkg, version, source, kind) -> Finding:
    sev, msg = judge_exact(pkg, version)
    return _finding(sev, pkg, version, source, kind, msg)


def _spec(pkg, spec, source, kind) -> Finding:
    sev, msg = judge_spec(pkg, spec)
    return _finding(sev, pkg, spec or "(unpinned)", source, kind, msg)


def _read_json(path: Path):
    try:
        if path.stat().st_size > MAX_JSON_BYTES:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None


# ---------------------------------------------------------------- npm side

def scan_package_json(path: Path, rel: str) -> Iterator[Finding]:
    data = _read_json(path)
    if not isinstance(data, dict):
        return
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(section) or {}
        if isinstance(deps, dict) and FILESYSTEM in deps:
            yield _spec(FILESYSTEM, str(deps[FILESYSTEM]), rel, f"manifest ({section})")
    yield from scan_mcp_config_data(data, rel)


def scan_package_lock(path: Path, rel: str) -> Iterator[Finding]:
    data = _read_json(path)
    if not isinstance(data, dict):
        return
    seen = set()
    for key, meta in (data.get("packages") or {}).items():
        if key.endswith("node_modules/" + FILESYSTEM) and isinstance(meta, dict) and meta.get("version"):
            seen.add(meta["version"])
    # lockfileVersion 1
    def walk_v1(deps):
        for name, meta in (deps or {}).items():
            if not isinstance(meta, dict):
                continue
            if name == FILESYSTEM and meta.get("version"):
                seen.add(meta["version"])
            walk_v1(meta.get("dependencies"))
    walk_v1(data.get("dependencies"))
    for v in sorted(seen):
        yield _exact(FILESYSTEM, v, rel, "lockfile")


_YARN_RE = re.compile(r'^"?@modelcontextprotocol/server-filesystem@[^\n]*\n\s+version:?\s+"?([^"\s]+)"?', re.M)
_PNPM_RE = re.compile(r"""['"/]?@modelcontextprotocol/server-filesystem[@/]v?(\d[\w.\-]*)""")


def scan_text_lock(path: Path, rel: str, regex: re.Pattern) -> Iterator[Finding]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    for v in sorted(set(regex.findall(text))):
        yield _exact(FILESYSTEM, v, rel, "lockfile")


def scan_node_modules(root_dir: Path, root: Path) -> Iterator[Finding]:
    pj = root_dir / "node_modules" / "@modelcontextprotocol" / "server-filesystem" / "package.json"
    data = _read_json(pj) if pj.is_file() else None
    if isinstance(data, dict) and data.get("version"):
        yield _exact(FILESYSTEM, data["version"], str(pj.relative_to(root)), "installed")


# ------------------------------------------------------------- python side

_TOML_PKG_RE = re.compile(r'\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"')


def scan_toml_lock(path: Path, rel: str) -> Iterator[Finding]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    for name, version in _TOML_PKG_RE.findall(text):
        n = _norm_py(name)
        if n in PY_PACKAGES:
            yield _exact(n, version, rel, "lockfile")


_REQ_RE = re.compile(r"^\s*(mcp[-_.]server[-_.](?:fetch|git))\s*(\[[^\]]*\])?\s*([^;#\s][^;#]*)?", re.I)


def _py_requirement(line: str, rel: str, kind: str) -> Iterator[Finding]:
    m = _REQ_RE.match(line)
    if not m:
        return
    name = _norm_py(m.group(1))
    spec = (m.group(3) or "").strip()
    if not spec:
        if name == FETCH:
            yield _spec(name, "", rel, kind)
        return
    if name == GIT:
        sev, msg = judge_spec(name, spec)
        if sev == INFO:
            yield _finding(sev, name, spec, rel, kind, msg)
        return
    yield _spec(name, spec, rel, kind)


def scan_requirements(path: Path, rel: str) -> Iterator[Finding]:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    for line in lines:
        yield from _py_requirement(line, rel, "manifest")


def scan_pyproject(path: Path, rel: str) -> Iterator[Finding]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    for m in re.finditer(r"""["'](mcp[-_.]server[-_.](?:fetch|git)[^"']*)["']""", text, re.I):
        yield from _py_requirement(m.group(1), rel, "manifest")


def scan_venv(venv: Path, root: Path) -> Iterator[Finding]:
    for sp in list(venv.glob("lib/python*/site-packages")) + list(venv.glob("Lib/site-packages")):
        for dist in sp.glob("mcp_server_*.dist-info"):
            m = re.match(r"(mcp_server_[a-z]+)-(.+)\.dist-info$", dist.name)
            if m and _norm_py(m.group(1)) in PY_PACKAGES:
                yield _exact(_norm_py(m.group(1)), m.group(2), str(dist.relative_to(root)), "installed")


# ------------------------------------------------------------- MCP configs

_NPX_FS_RE = re.compile(r"^@modelcontextprotocol/server-filesystem(?:@(.+))?$")
_PY_ARG_RE = re.compile(r"^(mcp-server-(?:fetch|git))(?:(==|@)(.+))?$")


def _servers_maps(obj, depth=0) -> Iterator[dict]:
    if depth > 6:
        return
    if isinstance(obj, dict):
        for key, val in obj.items():
            if key in ("mcpServers", "servers", "mcp_servers") and isinstance(val, dict):
                yield val
            else:
                yield from _servers_maps(val, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            yield from _servers_maps(item, depth + 1)


def scan_mcp_config_data(data, rel: str) -> Iterator[Finding]:
    for servers in _servers_maps(data):
        for name, cfg in servers.items():
            if not isinstance(cfg, dict) or "command" not in cfg:
                continue
            argv = [str(cfg.get("command", ""))] + [str(a) for a in (cfg.get("args") or [])]
            where = f"{rel} [server '{name}']"
            yield from _scan_argv(argv, where)


def _scan_argv(argv: list[str], where: str) -> Iterator[Finding]:
    found = list(_scan_argv_raw(argv, where))
    # `uvx --from mcp-server-fetch==X mcp-server-fetch`: the pinned --from wins
    pinned = {f.package for f in found if f.version != "(unpinned)"}
    for f in found:
        if not (f.version == "(unpinned)" and f.package in pinned):
            yield f


def _scan_argv_raw(argv: list[str], where: str) -> Iterator[Finding]:
    for i, arg in enumerate(argv):
        m = _NPX_FS_RE.match(arg)
        if m:
            yield _spec(FILESYSTEM, m.group(1) or "", where, "mcp-config")
            continue
        m = _PY_ARG_RE.match(arg)
        if m:
            name, spec = m.group(1), m.group(3) or ""
            if name == FETCH:
                yield _spec(FETCH, spec, where, "mcp-config")
            elif spec:
                sev, msg = judge_spec(GIT, spec)
                if sev == INFO:
                    yield _finding(sev, GIT, spec, where, "mcp-config", msg)
        if arg in ("mcp/fetch", "mcp/filesystem") or arg.startswith(("mcp/fetch:", "mcp/filesystem:")):
            yield Finding(WARN, FETCH if "fetch" in arg else FILESYSTEM, arg, where, "mcp-config",
                          "Docker image: the package version inside cannot be read from the config; "
                          "pull a fresh image and check it", None, [])


def scan_mcp_config(path: Path, rel: str) -> Iterator[Finding]:
    data = _read_json(path)
    if data is not None:
        yield from scan_mcp_config_data(data, rel)


# ------------------------------------------------------------------ walker

def audit(root: str | os.PathLike, extra_files: list[str] | None = None) -> list[Finding]:
    root = Path(root).resolve()
    findings: list[Finding] = []

    def rel(p: Path) -> str:
        try:
            return str(p.relative_to(root)) or p.name
        except ValueError:
            return str(p)

    paths: list[Path] = []
    if root.is_file():
        paths.append(root)
        root = root.parent
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            d = Path(dirpath)
            if (d / "pyvenv.cfg").is_file():
                findings.extend(scan_venv(d, root))
                dirnames[:] = []
                continue
            if "node_modules" in dirnames:
                findings.extend(scan_node_modules(d, root))
            dirnames[:] = [x for x in dirnames if x not in SKIP_DIRS and x != "node_modules"]
            paths.extend(d / f for f in filenames)
    paths.extend(Path(p).expanduser() for p in (extra_files or []) if Path(p).expanduser().is_file())

    for p in paths:
        name = p.name
        r = rel(p)
        if name == "package.json":
            findings.extend(scan_package_json(p, r))
        elif name in ("package-lock.json", "npm-shrinkwrap.json"):
            findings.extend(scan_package_lock(p, r))
        elif name == "yarn.lock":
            findings.extend(scan_text_lock(p, r, _YARN_RE))
        elif name == "pnpm-lock.yaml":
            findings.extend(scan_text_lock(p, r, _PNPM_RE))
        elif name in ("uv.lock", "poetry.lock") or (name.startswith("pylock") and name.endswith(".toml")):
            findings.extend(scan_toml_lock(p, r))
        elif name == "pyproject.toml":
            findings.extend(scan_pyproject(p, r))
        elif name.startswith("requirements") and name.endswith((".txt", ".in")):
            findings.extend(scan_requirements(p, r))
        elif name.endswith(".json"):
            findings.extend(scan_mcp_config(p, r))

    # stable order: severity, then source
    from .rules import SEVERITY_ORDER
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.package, f.source))
    return findings


def default_user_configs() -> list[str]:
    """Usual places MCP clients keep their server list on this machine."""
    home = Path.home()
    return [str(p) for p in (
        home / ".config/Claude/claude_desktop_config.json",
        home / "Library/Application Support/Claude/claude_desktop_config.json",
        Path(os.environ.get("APPDATA", home / "AppData/Roaming")) / "Claude/claude_desktop_config.json",
        home / ".claude.json",
        home / ".cursor/mcp.json",
        home / ".codeium/windsurf/mcp_config.json",
    )]
