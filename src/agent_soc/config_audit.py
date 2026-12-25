"""Offline review of explicitly supplied MCP JSON or SKILL.md."""

import base64
import json
import re
import sys
from importlib import resources
from pathlib import Path

LIMIT = 256 * 1024
INVALID = '{"error":"invalid input"}'
SECRET = re.compile(r"token|secret|password|api[-_]?key|authorization|credential|private[-_]?key", re.I)
REMOTE = re.compile(r"https?://", re.I)
# Treat underscore as a token boundary so common tool names like run_shell_command,
# execute_command, and python_exec are detected; keep "exec" from matching inside
# "execution" by only allowing the explicit "execute" form.
BROAD = re.compile(
    r"(?<![A-Za-z0-9-])(?:bash|powershell|pwsh|shell|exec(?:ute)?)(?![A-Za-z0-9-])|\*",
    re.I,
)
OBFUSCATED_REMOTE = re.compile(
    r"hxxps?://|https?%3a%2f%2f|https?%5b%3a%5d%2f%2f|https?\[:\]//",
    re.I,
)
BASE64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def invalid_number(_):
    raise ValueError


def _has_encoded_remote(text: str) -> bool:
    # Bounded scan for base64/base64url tokens that decode to an http(s) URL.
    seen = 0
    for match in BASE64_TOKEN.finditer(text):
        token = match.group()
        if len(token) < 16:
            continue
        seen += 1
        if seen > 64:
            return False
        padded = token + ("=" * (-len(token) % 4))
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded, validate=False)
            except Exception:
                continue
            if not raw:
                continue
            decoded = raw.decode("utf-8", errors="ignore")
            if REMOTE.search(decoded) or OBFUSCATED_REMOTE.search(decoded):
                return True
    return False


def has_remote_reference(text: str) -> bool:
    return bool(REMOTE.search(text) or OBFUSCATED_REMOTE.search(text) or _has_encoded_remote(text))


def audit(kind: str, data: bytes) -> dict:
    if len(data) > LIMIT:
        raise ValueError
    text = data.decode("utf-8-sig")
    flags = set()
    if kind == "skill":
        lines = text.splitlines()
        if not lines or lines[0] != "---" or "---" not in lines[1:] or "\0" in text:
            raise ValueError
        header = "\n".join(lines[1:lines.index("---", 1)])
        tools = re.search(r"(?im)^allowed-tools[ \t]*:(.*(?:\n[ \t]+.*)*)", header)
        if tools and BROAD.search(tools.group(1)):
            flags.add("broad-tools")
        if SECRET.search(text):
            flags.add("credential-mention")
        if has_remote_reference(text):
            flags.add("http-reference")
        return {"flags": sorted(flags)}

    root = json.loads(text, object_pairs_hook=unique, parse_constant=invalid_number)
    servers = root.get("mcpServers") if isinstance(root, dict) else None
    if not isinstance(servers, dict):
        raise ValueError
    findings = []
    for index, server in enumerate(servers.values(), 1):
        flags = set()
        if not isinstance(server, dict) or not any(
            isinstance(server.get(k), str) and server[k].strip()
            for k in ("command", "url", "serverUrl")
        ):
            raise ValueError
        command = server.get("command")
        if isinstance(command, str):
            if has_remote_reference(command):
                flags.add("http-reference")
        for key in ("url", "serverUrl"):
            if key in server:
                if not isinstance(server[key], str) or not server[key].strip():
                    raise ValueError
                flags.add("endpoint")
        for key in ("env", "headers"):
            mapping = server.get(key, {})
            if not isinstance(mapping, dict):
                raise ValueError
            for name, value in mapping.items():
                if not isinstance(value, str):
                    raise ValueError
                if value and SECRET.search(name):
                    flags.add("credential-binding")
        for key in ("args", "allowedTools", "autoApprove"):
            values = server.get(key, [])
            if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                raise ValueError
            if key == "args":
                if any(has_remote_reference(v) for v in values):
                    flags.add("http-reference")
                if any(SECRET.search(v) for v in values):
                    flags.add("credential-argument")
            elif len(values) >= 10 or any("*" in v or BROAD.search(v) for v in values):
                flags.add("broad-tools")
        if flags:
            findings.append({"server": index, "flags": sorted(flags)})
    return {"servers": len(servers), "findings": findings}


def review(kind: str, data: bytes) -> tuple[int, str]:
    if kind not in ("skill", "mcp"):
        return 2, INVALID
    try:
        report = audit(kind, data)
    except (ValueError, RecursionError):
        return 2, INVALID
    return 0, json.dumps(report)


def _read_capped(path: Path, limit: int = LIMIT + 1) -> bytes:
    with path.open("rb") as fh:
        return fh.read(limit)


def bundled_example(kind: str) -> bytes:
    name = "mcp.json" if kind == "mcp" else "SKILL.md"
    try:
        data = (resources.files("agent_soc") / "examples/config-audit" / name).read_bytes()
    except (FileNotFoundError, ModuleNotFoundError, OSError):
        root = Path(__file__).resolve().parents[2] / "examples/config-audit"
        path = root / name
        # Refuse symlinks in the bundled example tree (root components or file).
        for candidate in (root.parent, root, path):
            if candidate.is_symlink():
                raise OSError("bundled example must not be a symlink")
        root_resolved = root.resolve()
        resolved = path.resolve()
        resolved.relative_to(root_resolved)
        if not resolved.is_file():
            raise OSError("bundled example is not a regular file")
        data = _read_capped(resolved)
    if len(data) > LIMIT + 1:
        data = data[: LIMIT + 1]
    return data


def review_example(kind: str) -> tuple[int, str]:
    if kind not in ("skill", "mcp"):
        return 2, INVALID
    try:
        data = bundled_example(kind)
    except (OSError, ValueError):
        return 2, INVALID
    return review(kind, data)


def review_stdin(kind: str) -> tuple[int, str]:
    try:
        data = sys.stdin.buffer.read(LIMIT + 1)
    except OSError:
        return 2, INVALID
    return review(kind, data)


def main() -> int:
    args = sys.argv[1:]
    if args in (["skill"], ["mcp"]):
        code, out = review_stdin(args[0])
    elif len(args) == 2 and "--example" in args:
        kind = args[0] if args[1] == "--example" else args[1]
        code, out = review_example(kind)
    else:
        print(INVALID)
        return 2
    print(out)
    return code


if __name__ == "__main__":
    sys.exit(main())
