"""Version rules, taken from the v2.8.0 release notes:
https://github.com/modelcontextprotocol/servers/releases/tag/v2.8.0

  mcp-server-fetch (PyPI)                     affected through 2026.12.5, fixed in 2026.12.11
  @modelcontextprotocol/server-filesystem     affected through 2.4.2,     fixed in 2.4.3
  (npm; the old 2025.x / 2026.x date versions rank ABOVE 2.4.3, so
   package managers never offer 2.4.3 as an upgrade from them)
  mcp-server-git 2026.12.11 (PyPI)            removes hardening against hostile repositories
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

RELEASE_URL = "https://github.com/modelcontextprotocol/servers/releases/tag/v2.8.0"

FETCH = "mcp-server-fetch"
FILESYSTEM = "@modelcontextprotocol/server-filesystem"
GIT = "mcp-server-git"

FETCH_LAST_AFFECTED = (2026, 12, 5)
FETCH_FIXED = "2026.12.11"
FS_LAST_AFFECTED = (2, 4, 2)
FS_FIXED = "2.4.3"
GIT_TRUST_CHANGE = (2026, 12, 11)

ADVISORIES = {
    FETCH: ["GHSA-hv7x-73r7-c6pf", "GHSA-3xw7-4r9f-3qf8"],
    FILESYSTEM: ["GHSA-xchx-7969-4mm4"],
}


def advisories_for(package: str, version: str) -> list[str]:
    """Advisory ids for an affected version. The advisory records list
    GHSA-3xw7-4r9f-3qf8 as patched in 2026.12.5 and GHSA-xchx-7969-4mm4 as
    patched in 2.4.2; v2.8.0 completes both, so those versions get the id
    marked as an incomplete fix."""
    v = parse_version(_OPS.sub("", version or "", count=1)) if version else None
    if package == FETCH:
        out = ["GHSA-hv7x-73r7-c6pf"]
        if v is not None and v < (2026, 12, 5):
            out.append("GHSA-3xw7-4r9f-3qf8")
        else:
            out.append("GHSA-3xw7-4r9f-3qf8 (fix completed in 2026.12.11)")
        return out
    if package == FILESYSTEM:
        if v is not None and not is_calver(v) and v >= (2, 4, 2):
            return ["GHSA-xchx-7969-4mm4 (fix completed in 2.4.3)"]
        return ["GHSA-xchx-7969-4mm4"]
    return []

FIX_COMMANDS = {
    FETCH: f"pip install -U {FETCH}=={FETCH_FIXED}   # or: uv add {FETCH}=={FETCH_FIXED}",
    FILESYSTEM: f"npm install {FILESYSTEM}@{FS_FIXED}",
}

VULN, WARN, INFO, OK = "VULN", "WARN", "INFO", "OK"
SEVERITY_ORDER = {VULN: 0, WARN: 1, INFO: 2, OK: 3}


@dataclass
class Finding:
    severity: str
    package: str
    version: str  # resolved version, or the declared spec
    source: str  # file path (relative to the scanned root)
    kind: str  # "installed", "lockfile", "manifest", "mcp-config"
    message: str
    fix: str | None = None
    advisories: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def parse_version(text: str) -> tuple[int, ...] | None:
    """'2026.12.5' -> (2026, 12, 5); 'v2.4.3' -> (2, 4, 3). Pre-release tags are dropped."""
    m = re.match(r"\s*v?(\d+(?:\.\d+)*)", text or "")
    if not m:
        return None
    parts = tuple(int(p) for p in m.group(1).split("."))
    return parts + (0,) * (3 - len(parts)) if len(parts) < 3 else parts


def is_calver(v: tuple[int, ...]) -> bool:
    return v[0] >= 2024


def judge_exact(package: str, version: str) -> tuple[str, str]:
    """Severity and message for one concrete version of one package."""
    v = parse_version(version)
    if v is None:
        return WARN, f"could not parse version '{version}'"
    if package == FETCH:
        if v <= FETCH_LAST_AFFECTED:
            return VULN, (
                f"{version} is affected (through 2026.12.5): encoded bytes of a "
                f"gzip/deflate body are not capped; fixed in {FETCH_FIXED}"
            )
        return OK, f"{version} includes the v2.8.0 fix"
    if package == FILESYSTEM:
        if is_calver(v):
            return VULN, (
                f"{version} is a legacy date version. npm ranks it ABOVE "
                f"{FS_FIXED}, so `npm update` will never move you to the fix"
            )
        if v <= FS_LAST_AFFECTED:
            return VULN, f"{version} is affected (through 2.4.2); fixed in {FS_FIXED}"
        return OK, f"{version} includes the v2.8.0 fix"
    if package == GIT:
        if v >= GIT_TRUST_CHANGE:
            return INFO, (
                f"{version} trusts the repository the way git does (hostile-repo "
                "hardening removed). Point it only at repositories you trust"
            )
        return OK, f"{version}: no v2.8.0 action needed"
    return OK, ""


_OPS = re.compile(r"^\s*(\^|~=|~|>=|<=|==|=|>|<)?\s*")


def judge_spec(package: str, spec: str) -> tuple[str, str]:
    """Severity for a declared requirement (package.json range, pip spec, npx/uvx arg)."""
    spec = (spec or "").strip()
    if spec in ("", "*", "latest", "x"):
        if package == FETCH:
            return WARN, (
                "not pinned. uvx runs a copy installed earlier with `uv tool install` "
                f"even when it is affected; pin it: uvx {FETCH}@{FETCH_FIXED}"
            )
        return WARN, (
            "not pinned. npx runs the copy already in node_modules if there is one; "
            f"pin it: npx -y {package}@{FS_FIXED}"
        )
    if "||" in spec or "," in spec or " " in spec.strip():
        return WARN, f"complex range '{spec}': check the resolved version in your lockfile"
    m = _OPS.match(spec)
    op = (m.group(1) or "") if m else ""
    rest = spec[m.end():] if m else spec
    v = parse_version(rest)
    if v is None:
        return WARN, f"could not parse spec '{spec}'"
    if op in ("", "=", "=="):
        return judge_exact(package, rest)
    if op in ("<", "<="):
        return VULN, f"'{spec}' caps the version below the fix"
    if package == FILESYSTEM and is_calver(v):
        return VULN, (
            f"'{spec}' stays on the legacy date line. Every 2025.x/2026.x version "
            f"ranks above {FS_FIXED}, so `npm update` can never reach the fix"
        )
    sev, _ = judge_exact(package, rest)
    if sev == VULN:
        return WARN, (
            f"'{spec}' still allows an affected version; check the lockfile, "
            "or raise the floor to the fixed version"
        )
    if sev == INFO:
        return INFO, judge_exact(package, rest)[1]
    return OK, f"'{spec}' floor already includes the fix"
