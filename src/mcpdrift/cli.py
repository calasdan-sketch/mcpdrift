"""mcpdrift command line: snapshot an MCP server's surface, check it for drift."""
from __future__ import annotations

import argparse
import datetime
import json
import sys
from typing import Any, Dict, List

from . import __version__
from .canon import SEVERITIES, Finding, diff_surfaces, find_hidden, severity
from .client import MCPError, fetch_surface

USAGE_EXIT = 2
DEFAULT_CONFIG = ".mcp.json"
DEFAULT_LOCK = "mcp.lock.json"


class UsageError(Exception):
    """Bad config or arguments: exit 2, never 1 (1 means drift)."""


def load_servers(config_path: str) -> Dict[str, Dict[str, Any]]:
    """Read a Claude-Desktop-style or plain {name: server} config."""
    try:
        with open(config_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        hint = "" if config_path != DEFAULT_CONFIG else " (run mcpdrift in the folder that has your .mcp.json, or pass --config <file>)"
        raise UsageError(f"config not found: {config_path}{hint}")
    except json.JSONDecodeError as e:
        raise UsageError(f"config is not valid JSON: {e}")
    if not isinstance(data, dict):
        raise UsageError("config must be a JSON object")
    servers = data.get("mcpServers") or data.get("servers") or data
    if not isinstance(servers, dict) or not servers:
        raise UsageError("no servers found in config")
    return {k: v for k, v in servers.items() if isinstance(v, dict)}


def pick_server(servers: Dict[str, Dict[str, Any]], name: str | None) -> Dict[str, Any]:
    if name is None:
        if len(servers) == 1:
            return next(iter(servers.values()))
        raise UsageError(
            "config has several servers, name one with --server: "
            + ", ".join(sorted(servers))
        )
    if name not in servers:
        raise UsageError(f"server {name!r} not in config (have: {', '.join(sorted(servers))})")
    return servers[name]


def fetch_all(servers: Dict[str, Dict[str, Any]], timeout: float) -> Dict[str, Any]:
    """Snapshot every server in turn; a failure names the server."""
    out = {}
    for name in sorted(servers):
        try:
            out[name] = fetch_surface(servers[name], timeout=timeout)
        except MCPError as e:
            raise MCPError(f"server {name!r}: {e}", e.code) from e
    return out


def cmd_snapshot(args: argparse.Namespace) -> int:
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    if args.all:
        servers = fetch_all(load_servers(args.config), args.timeout)
        lock = {"mcpdrift": __version__, "lock_version": 2, "snapshot_at": now, "servers": servers}
    else:
        server = pick_server(load_servers(args.config), args.server)
        lock = {
            "mcpdrift": __version__,
            "server": args.server or next(iter(load_servers(args.config))),
            "snapshot_at": now,
            "surface": fetch_surface(server, timeout=args.timeout),
        }
    # Warn, but still write the lock: the operator may pin it knowingly.
    for _, path, detail in find_hidden(lock.get("servers") or lock.get("surface")):
        print(f"mcpdrift: warning: invisible characters at {path}: {detail}", file=sys.stderr)
    text = json.dumps(lock, indent=2, sort_keys=True) + "\n"
    if args.out and args.out != "-":
        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:  # same bytes on every OS
            fh.write(text)
        n = len(lock["servers"]) if "servers" in lock else 1
        print(f"mcpdrift: wrote {args.out} ({n} server{'s' if n != 1 else ''}). "
              f"Commit it, then run `mcpdrift check` in CI.", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


def _check_lock_shape(lock: Any, path: str) -> None:
    """Fail with a plain message (exit 2) on a lock this version cannot read."""
    if not isinstance(lock, dict):
        raise UsageError(f"lock {path} is not a mcpdrift lockfile (expected a JSON object)")
    version = lock.get("lock_version")
    if version == 2:
        servers = lock.get("servers")
        if not isinstance(servers, dict) or not all(isinstance(v, dict) for v in servers.values()):
            raise UsageError(f"lock {path} is damaged: \"servers\" must map names to surfaces")
    elif version is None:
        if not isinstance(lock.get("surface"), dict):
            raise UsageError(f"lock {path} is damaged or not a mcpdrift lockfile: no \"surface\"")
    else:
        raise UsageError(f"lock {path} has lock_version {version!r}; this mcpdrift reads 1 and 2 only (upgrade mcpdrift?)")


def cmd_check(args: argparse.Namespace) -> int:
    try:
        with open(args.lock, "r", encoding="utf-8") as fh:
            lock = json.load(fh)
    except FileNotFoundError:
        print(f"mcpdrift: lock not found: {args.lock} (run `mcpdrift snapshot` first)", file=sys.stderr)
        return USAGE_EXIT
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise UsageError(f"lock {args.lock} is not valid JSON: {e}")
    _check_lock_shape(lock, args.lock)
    if lock.get("lock_version") == 2:
        # Diffing {server: surface} maps prefixes every path with "<server>."
        # and turns a server missing from the config into a "removed" finding.
        live_all = fetch_all(load_servers(args.config), args.timeout)
        found = diff_surfaces(lock.get("servers", {}), live_all, ignore=args.ignore or [])
        found += find_hidden(live_all, ignore=args.ignore or [])
        return report(found, args, prefixed=True)
    server = pick_server(load_servers(args.config), args.server or lock.get("server"))
    live = fetch_surface(server, timeout=args.timeout)
    found = diff_surfaces(lock.get("surface", {}), live, ignore=args.ignore or [])
    found += find_hidden(live, ignore=args.ignore or [])
    return report(found, args)


FAIL_ON = {"any": SEVERITIES, "breaking": ("security", "breaking"), "security": ("security",)}


def report(found: List[Finding], args: argparse.Namespace, prefixed: bool = False) -> int:
    """Print findings with severities; exit 1 when one reaches --fail-on."""
    findings = [
        {"kind": k, "path": p, "detail": d,
         # a bare "<server>" path (server added/removed) falls through to breaking
         "severity": severity(k, p.partition(".")[2] if prefixed else p)}
        for k, p, d in found
    ]
    if args.json:
        print(json.dumps({"drift": bool(findings), "findings": findings}, indent=2))
    elif not findings:
        print("no drift")
    else:
        for f in findings:
            print(f"{f['severity'].upper():8} {f['kind']:8} {f['path']}: {f['detail']}")
        counts = ", ".join(f"{sum(f['severity'] == s for f in findings)} {s}" for s in SEVERITIES)
        print(f"\n{len(findings)} drift finding(s): {counts}", file=sys.stderr)
    return 1 if any(f["severity"] in FAIL_ON[args.fail_on] for f in findings) else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="mcpdrift",
        description="Pin an MCP server's tool surface in a lockfile; fail CI when it drifts.",
        epilog="Examples:\n"
        "  mcpdrift snapshot --all   record every server in .mcp.json to mcp.lock.json\n"
        "  mcpdrift check            exit 0 no drift, 1 drift, 2 error (for CI)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--version", action="version", version=f"mcpdrift {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("snapshot", help="record the server's current surface to a lockfile")
    s.add_argument("--config", default=DEFAULT_CONFIG, help="JSON config with mcpServers (default: .mcp.json)")
    s.add_argument("--server", help="server name inside the config (required if several)")
    s.add_argument("--all", action="store_true", help="snapshot every server in the config into one lock")
    s.add_argument("--out", default=DEFAULT_LOCK, help="lockfile path (default: mcp.lock.json; '-' prints to stdout)")
    s.add_argument("--timeout", type=float, default=20.0)
    s.set_defaults(func=cmd_snapshot)

    c = sub.add_parser("check", help="diff the live surface against a lockfile; exit 1 on drift")
    c.add_argument("--config", default=DEFAULT_CONFIG, help="JSON config with mcpServers (default: .mcp.json)")
    c.add_argument("--server", help="defaults to the server recorded in the lockfile")
    c.add_argument("--lock", default=DEFAULT_LOCK, help="lockfile produced by `snapshot` (default: mcp.lock.json)")
    c.add_argument("--ignore", action="append", help="glob pattern of paths to ignore (repeatable)")
    c.add_argument("--json", action="store_true", help="machine-readable findings")
    c.add_argument(
        "--fail-on", choices=tuple(FAIL_ON), default="any",
        help="exit 1 on any finding (default), on breaking or security findings, or on security only",
    )
    c.add_argument("--timeout", type=float, default=20.0)
    c.set_defaults(func=cmd_check)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except (MCPError, UsageError) as e:
        print(f"mcpdrift: {e}", file=sys.stderr)
        return USAGE_EXIT


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
