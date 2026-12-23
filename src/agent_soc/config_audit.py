"""Offline review of explicitly supplied MCP JSON or SKILL.md."""

import json
import re
import sys

LIMIT = 256 * 1024
SECRET = re.compile(r"token|secret|password|api[-_]?key|authorization|credential|private[-_]?key", re.I)
REMOTE = re.compile(r"https?://", re.I)
BROAD = re.compile(r"(?<![\w-])(?:bash|shell|exec|mcp__\S*?\*|\*)(?![\w-])", re.I)


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def invalid_number(_):
    raise ValueError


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
        tools = re.search(r"(?m)^allowed-tools[ \t]*:(.*(?:\n[ \t]+.*)*)", header)
        if tools and BROAD.search(tools.group(1)):
            flags.add("broad-tools")
        if SECRET.search(text):
            flags.add("credential-mention")
        if REMOTE.search(text):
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
                if any(REMOTE.search(v) for v in values):
                    flags.add("http-reference")
                if any(SECRET.search(v) for v in values):
                    flags.add("credential-argument")
            elif len(values) >= 10 or any("*" in v or BROAD.search(v) for v in values):
                flags.add("broad-tools")
        if flags:
            findings.append({"server": index, "flags": sorted(flags)})
    return {"servers": len(servers), "findings": findings}


def main() -> int:
    try:
        if sys.argv[1:] not in (["skill"], ["mcp"]):
            raise ValueError
        report = audit(sys.argv[1], sys.stdin.buffer.read(LIMIT + 1))
    except (ValueError, RecursionError, OSError):
        print('{"error":"invalid input"}')
        return 2
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
