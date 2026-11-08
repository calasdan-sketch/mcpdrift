"""Canonical snapshots and drift diffing for MCP server tool surfaces."""
from __future__ import annotations

import fnmatch
import unicodedata
from typing import Any, Dict, Iterable, List, Tuple

Finding = Tuple[str, str, str]  # (kind, path, detail)


def canonical(obj: Any) -> Any:
    """Recursively sort dict keys so comparisons ignore insertion order."""
    if isinstance(obj, dict):
        return {k: canonical(obj[k]) for k in sorted(obj)}
    if isinstance(obj, list):
        return [canonical(x) for x in obj]
    return obj


def _index_by(items: Iterable[Dict[str, Any]], key: str, prefix: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            out[f"{prefix}{i}"] = canonical(item)
            continue
        name = item.get(key) or item.get("uri") or f"{prefix}{i}"
        out[str(name)] = canonical({k: v for k, v in item.items() if k != key})
    return out


def build_surface(
    init_result: Dict[str, Any] | None,
    tools: List[Dict[str, Any]],
    resources: List[Dict[str, Any]] | None = None,
    prompts: List[Dict[str, Any]] | None = None,
) -> Dict[str, Any]:
    """Fold MCP initialize/tools/resources/prompt listings into one comparable surface."""
    init = init_result or {}
    return canonical(
        {
            "server": {
                "name": init.get("serverInfo", {}).get("name"),
                "version": init.get("serverInfo", {}).get("version"),
                "capabilities": init.get("capabilities", {}),
            },
            "tools": _index_by(tools, "name", "tool#"),
            "resources": _index_by(resources or [], "uri", "resource#"),
            "prompts": _index_by(prompts or [], "name", "prompt#"),
        }
    )


def brief(value: Any, limit: int = 80) -> str:
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def is_ignored(path: str, patterns: Iterable[str]) -> bool:
    """A glob matches the path itself or one of its ancestors."""
    return any(fnmatch.fnmatchcase(path, pat) or path.startswith(pat + ".") for pat in patterns)


def _is_emoji(ch: str) -> bool:
    cp = ord(ch)
    return cp >= 0x1F000 or 0x2600 <= cp <= 0x27BF or cp == 0xFE0F


def find_hidden(surface: Any, ignore: Iterable[str] = ()) -> List[Finding]:
    """Flag invisible format characters (Unicode category Cf, which includes
    the U+E0000 tag block) in every string of a surface.

    A zero-width joiner between two emoji is allowed: that is how emoji
    sequences such as families and flags are built.
    """
    patterns = list(ignore)
    findings: List[Finding] = []

    def scan(text: str, path: str) -> None:
        counts: Dict[str, int] = {}
        for i, ch in enumerate(text):
            if unicodedata.category(ch) != "Cf":
                continue
            if ch == "\u200d" and 0 < i < len(text) - 1 and _is_emoji(text[i - 1]) and _is_emoji(text[i + 1]):
                continue
            key = f"U+{ord(ch):04X}"
            counts[key] = counts.get(key, 0) + 1
        if counts and not is_ignored(path, patterns):
            findings.append(("hidden", path, ", ".join(f"{k} x{n}" for k, n in sorted(counts.items()))))

    def walk(node: Any, path: List[str]) -> None:
        if isinstance(node, str):
            scan(node, ".".join(path))
        elif isinstance(node, dict):
            for k in sorted(node):
                walk(node[k], path + [str(k)])
        elif isinstance(node, list):
            for i, x in enumerate(node):
                walk(x, path + [str(i)])

    walk(surface, [])
    return findings


def diff_surfaces(
    old: Dict[str, Any], new: Dict[str, Any], ignore: Iterable[str] = ()
) -> List[Finding]:
    """Structural diff of two canonical surfaces.

    ``ignore`` entries are glob patterns matched against the dotted path of a
    finding, e.g. ``server.version``, ``tools.search.*`` or ``prompts.*``.
    Ignoring a node hides every finding beneath it.
    """
    patterns = list(ignore)
    findings: List[Finding] = []

    def suppressed(path: str) -> bool:
        return is_ignored(path, patterns)

    def walk(o: Any, n: Any, path: List[str]) -> None:
        here = ".".join(path)
        if suppressed(here):
            return
        if isinstance(o, dict) and isinstance(n, dict):
            for k in sorted(set(o) | set(n)):
                p = path + [k]
                if k not in n:
                    if not suppressed(".".join(p)):
                        findings.append(("removed", ".".join(p), brief(o[k])))
                elif k not in o:
                    if not suppressed(".".join(p)):
                        findings.append(("added", ".".join(p), brief(n[k])))
                else:
                    walk(o[k], n[k], p)
        elif o != n:
            findings.append(("changed", here, f"{brief(o)} -> {brief(n)}"))

    walk(old, new, [])
    return findings


SEVERITIES = ("security", "breaking", "info")


def severity(kind: str, path: str) -> str:
    """Label a finding: security (rug-pull vectors), breaking, or info.

    Unknown paths are "breaking" so a new kind of change fails closed.
    """
    parts = path.split(".")
    if kind == "hidden":
        return "security"
    if parts[0] == "server":
        return "info"
    if parts[0] in ("tools", "resources", "prompts"):
        if len(parts) == 2:
            return "security" if kind == "added" else "breaking"
        if parts[-1] in ("description", "title") or "annotations" in parts:
            return "security"
    return "breaking"
