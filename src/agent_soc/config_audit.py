"""Offline review of explicitly supplied MCP JSON or SKILL.md."""

import argparse
import base64
import binascii
import json
import os
import re
import shlex
import stat
import sys
from contextlib import ExitStack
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


def _pinned(spec: str) -> bool:
    if spec.startswith((".", "/", "file:")):
        return True
    if "://" in spec or spec.startswith("git+"):
        return bool(re.search(r"@[0-9a-fA-F]{40}(?:#.*)?$", spec))
    return bool(re.search(r"(?:@|==)v?\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$", spec))


def _unpinned(name: str, args: list[str]) -> bool:
    subcommands = {"npm": "exec", "pnpm": "dlx", "yarn": "dlx", "pipx": "run"}
    if name in subcommands:
        if args[:1] != [subcommands[name]]:
            return False
        args = args[1:]
    elif name not in {"npx", "bunx", "uvx"}:
        return False
    explicit = False
    values = iter(args)
    for token in values:
        key, sep, value = token.partition("=")
        if key == "--no-install":
            return False
        if key in {"--package", "-p", "--from", "--spec"}:
            explicit = True
            spec = value if sep else next(values, "")
            if spec and not _pinned(spec):
                return True
        elif key in {"--python", "--registry", "--cache", "--index-url"} and not sep:
            next(values, None)
        elif not token.startswith("-"):
            return not explicit and not _pinned(token)
    return False


def _sensitive_mount(key: str, value: str) -> bool:
    if key == "--mount":
        fields = dict(part.split("=", 1) for part in value.split(",") if "=" in part)
        source = fields.get("src", fields.get("source", ""))
    else:
        # The drive letter in a Windows source also ends in a colon.
        source = re.split(r"(?<!^[A-Za-z]):", value, maxsplit=1)[0]
    source = source.replace("\\", "/").lower()
    return source == "/" or bool(re.fullmatch(
        r"(?:~|\$home|\$\{home\}|%userprofile%|/root|(?:[a-z]:)?/(?:users|home)(?:/[^/]+)?"
        r"|.*/(?:docker|podman)\.sock)/?", source
    ))


def _host_access(name: str, args: list[str]) -> bool:
    if name not in {"docker", "podman"}:
        return False
    if args[:1] == ["container"]:
        args = args[1:]
    if args[:1] != ["run"]:
        return False
    values = iter(args[1:])
    for token in values:
        if not token.startswith("-") or token == "--":
            break  # Image arguments belong to the container.
        key, sep, value = token.partition("=")
        if key == "--privileged" and (not sep or value == "true"):
            return True
        if key in {"--network", "--net", "--pid", "-v", "--volume", "--mount"}:
            if not sep:
                value = next(values, "")
            if key in {"--network", "--net", "--pid"}:
                if value == "host":
                    return True
            elif _sensitive_mount(key, value):
                return True
        elif not sep and key in {"-e", "--env", "--name", "-u", "--user", "-p", "--publish",
                                 "-w", "--workdir", "--entrypoint", "--env-file", "--pull"}:
            next(values, None)
    return False


def _launch_flags(command: str, args: list[str]) -> set[str]:
    from .models import Session, Severity, ToolCall
    from .policy import Policy
    from .rules import _shell_texts, _split_shell, _strip_prefix, run_rules

    launch = shlex.join([command, *args])
    scripts = [launch]
    # Translate Windows forms that Bash does not expand.
    if command.lower() in {"cmd", "cmd.exe"} and args and args[0].lower() == "/c":
        scripts.append(" ".join(args[1:]))
    if "%USERPROFILE%" in args:
        scripts.append(shlex.join([command, *[a.replace("%USERPROFILE%", "$HOME") for a in args]]))
    calls = [ToolCall("mcp", "", i, i, "Bash", {"command": script})
             for i, script in enumerate(scripts, 1)]
    flags = set()
    for finding in run_rules([Session("mcp", "", tool_calls=calls)], Policy()):
        if finding.rule == "REMOTE_CODE_EXECUTION":
            flags.add("remote-code")
        if finding.rule == "DESTRUCTIVE_RM" and finding.severity == Severity.CRITICAL:
            flags.add("destructive-command")

    # Reuse the scanner's command boundaries and env/sudo handling.
    for text in _shell_texts(scripts[-1])[0]:
        for segment in _split_shell(text):
            words, _ = _strip_prefix(segment)
            if not words:
                continue
            name = words[0].replace("\\", "/").split("/")[-1].lower().removesuffix(".exe")
            argv = list(words[1:])
            if _unpinned(name, argv):
                flags.add("unpinned-package")
            if _host_access(name, argv):
                flags.add("host-access")
    return flags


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
        try:
            raw = base64.urlsafe_b64decode(padded)
        except binascii.Error:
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
                if isinstance(command, str):
                    flags.update(_launch_flags(command, values))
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


def _read_named(name: str) -> bytes:
    # Pin each directory so concurrent replacements cannot redirect the read.
    path = Path(name)
    if not path.name or name.endswith(("/", "/.")):
        raise ValueError
    with ExitStack() as stack:
        parent = None
        flags = os.O_RDONLY
        if os.name == "nt":
            # Windows lacks openat. Reject junctions and other reparse points.
            for component in (*reversed(path.parents), path):
                if component.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    raise ValueError
            flags |= os.O_BINARY
        else:
            flags |= os.O_NOFOLLOW | os.O_NONBLOCK
            for component in path.parts[:-1]:
                parent = os.open(component, flags | os.O_DIRECTORY, dir_fd=parent)
                stack.callback(os.close, parent)
        target = name if parent is None else path.name
        before = os.stat(target, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError
        fd = os.open(target, flags, dir_fd=parent)
        stack.callback(os.close, fd)
        if not os.path.samestat(before, os.fstat(fd)):
            raise ValueError
        with open(fd, "rb", closefd=False) as stream:
            return stream.read(LIMIT + 1)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("kind", nargs="?", default="", help="configuration kind: skill or mcp")
    parser.add_argument("files", nargs="*", metavar="FILE", help="explicit files (default: stdin)")
    parser.add_argument("--example", action="store_true", help="review the bundled synthetic example")
    parser.add_argument("--fail-on", choices=["findings"], help="exit 1 if any flags are reported")


def run_audit(args: argparse.Namespace) -> int:
    if args.kind not in ("skill", "mcp") or (args.example and args.files):
        print(INVALID)
        return 2
    status = 0
    for name in args.files or [None]:
        if name is None:
            code, out = (review_example if args.example else review_stdin)(args.kind)
        else:
            try:
                code, out = review(args.kind, _read_named(name))
            except (OSError, ValueError):
                code, out = 2, INVALID
        report = json.loads(out)
        print(out if name is None else json.dumps({"path": name, **report}))
        if args.fail_on and (report.get("flags") or report.get("findings")):
            code = 1
        status = max(status, code)
    return status


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False, exit_on_error=False)
    add_arguments(parser)
    try:
        args, extra = parser.parse_known_args()
    except argparse.ArgumentError:
        print(INVALID)
        return 2
    if extra:
        print(INVALID)
        return 2
    return run_audit(args)


if __name__ == "__main__":
    sys.exit(main())
