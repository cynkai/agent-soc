"""Offline review of explicitly supplied MCP JSON or SKILL.md."""

import base64
import binascii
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

_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "ash"}
_POWERSHELL = {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}
_CMD = {"cmd", "cmd.exe"}
_DOWNLOAD = {"curl", "curl.exe", "wget", "wget.exe", "iwr", "irm",
             "invoke-webrequest", "invoke-restmethod"}
_EXEC_SINK = _SHELLS | _POWERSHELL | {
    "python", "python3", "python.exe", "node", "node.exe",
    "ruby", "ruby.exe", "perl", "perl.exe", "source", "eval", ".",
}
_IEX = {"iex", "invoke-expression"}
_PKG_RUNNERS = {"npx", "npx.cmd", "npx.exe", "bunx", "bunx.cmd", "bunx.exe", "uvx", "uvx.exe"}
_DOCKERLIKE = {"docker", "docker.exe", "podman", "podman.exe"}
_ROOT_HOME = {"/", "/*", "~", "~/", "~/*", "$home", "${home}", "$home/", "${home}/",
              "%userprofile%", "%userprofile%\\", "%userprofile%\\*", "%userprofile%/",
              "%userprofile%/*", "%home%", "%home%\\", "%home%/"}


def _base(name: str) -> str:
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    return name.lower()


def _split_flag(token: str) -> tuple[str, str | None]:
    if token.startswith("--") and "=" in token:
        name, value = token.split("=", 1)
        return name.lower(), value
    if token.startswith(("-", "/")) and "=" in token and len(token) > 2:
        name, value = token.split("=", 1)
        return name.lower(), value
    return token.lower(), None


def _split_payload(text: str) -> list[str]:
    # Best-effort tokenization for scanning shell snippets; bounded, no execution.
    if len(text) > 4096:
        text = text[:4096]
    return [t for t in text.split() if t]


def _unwrap(tokens: list[str], depth: int = 0):
    # Yield token lists to inspect, including env/cmd/shell-c wrapped payloads.
    if not tokens or depth > 3:
        return
    yield tokens
    base = _base(tokens[0])
    if base in {"env", "env.exe"}:
        i = 1
        while i < len(tokens):
            t = tokens[i]
            if t == "--":
                i += 1
                break
            if t.startswith("-"):
                name, val = _split_flag(t)
                if name in {"-u", "--unset", "-s", "--split-string", "-c", "--chdir",
                            "-p", "--path"} and val is None and i + 1 < len(tokens):
                    i += 2
                else:
                    i += 1
                continue
            if "=" in t and not t.startswith("="):
                i += 1
                continue
            break
        if i < len(tokens):
            yield from _unwrap(tokens[i:], depth + 1)
        return
    if base in _SHELLS or base in _POWERSHELL:
        for i, t in enumerate(tokens[1:], 1):
            name, val = _split_flag(t)
            is_cmd = False
            if base in _POWERSHELL:
                if name in {"-c", "--command", "-command", "/c", "/command"}:
                    is_cmd = True
            else:
                if name in {"-c", "--command"}:
                    is_cmd = True
                elif name.startswith("-") and not name.startswith("--") and "c" in name[1:]:
                    is_cmd = True
            if is_cmd:
                if val is not None:
                    payload = val
                    if payload:
                        yield from _unwrap(_split_payload(payload), depth + 1)
                else:
                    rest = tokens[i + 1:]
                    if rest:
                        if len(rest) == 1 or any(c in rest[0] for c in " |&;<>()$`\"'"):
                            yield from _unwrap(_split_payload(rest[0]), depth + 1)
                        else:
                            yield from _unwrap(rest, depth + 1)
                return
        return
    if base in _CMD:
        for i, t in enumerate(tokens[1:], 1):
            if t.lower() in {"/c", "/k", "-c", "-k"}:
                rest = tokens[i + 1:]
                if rest:
                    if len(rest) == 1 or any(c in rest[0] for c in " |&;<>()$`\"'"):
                        yield from _unwrap(_split_payload(rest[0]), depth + 1)
                    else:
                        yield from _unwrap(rest, depth + 1)
                return


def _surfaces(command: str, args: list[str]) -> list[str]:
    # Raw strings to scan for remote-code patterns. Only scan the command and
    # shell/cmd payloads (executed text), not arbitrary args to non-shell commands.
    out = [command]
    tokens = [command, *args]
    stack = [tokens]
    seen = 0
    while stack:
        cur = stack.pop()
        if not cur or seen > 32:
            continue
        seen += 1
        base = _base(cur[0])
        if base in {"env", "env.exe"}:
            i = 1
            while i < len(cur):
                t = cur[i]
                if t == "--":
                    i += 1
                    break
                if t.startswith("-"):
                    name, val = _split_flag(t)
                    if name in {"-u", "--unset", "-s", "--split-string", "-c", "--chdir",
                                "-p", "--path"} and val is None and i + 1 < len(cur):
                        i += 2
                    else:
                        i += 1
                    continue
                if "=" in t and not t.startswith("="):
                    i += 1
                    continue
                break
            if i < len(cur):
                stack.append(cur[i:])
            continue
        if base in _SHELLS or base in _POWERSHELL or base in _CMD:
            for i, t in enumerate(cur[1:], 1):
                name, val = _split_flag(t)
                is_cmd = False
                if base in _CMD:
                    is_cmd = t.lower() in {"/c", "/k", "-c", "-k"}
                elif base in _POWERSHELL:
                    is_cmd = name in {"-c", "--command", "-command", "/c", "/command"}
                else:
                    is_cmd = name in {"-c", "--command"} or (
                        name.startswith("-") and not name.startswith("--") and "c" in name[1:])
                if is_cmd:
                    if val is not None:
                        payload = val
                        if payload:
                            out.append(payload)
                            stack.append(_split_payload(payload))
                    else:
                        rest = cur[i + 1:]
                        if rest:
                            if len(rest) == 1 or any(c in rest[0] for c in " |&;<>()$`\"'"):
                                out.append(rest[0])
                                stack.append(_split_payload(rest[0]))
                            else:
                                # command args form: scan joined as executed command line
                                out.append(" ".join(rest))
                                stack.append(rest)
                    break
    # If the whole command was given as a single shell string, scan it too.
    if not args and any(c.isspace() for c in command):
        out.append(command)
    return out


def _has_download(text: str) -> bool:
    # token-ish scan; avoid matching inside longer words
    low = text.lower()
    for name in ("curl", "wget", "invoke-webrequest", "invoke-restmethod", "iwr", "irm"):
        # simple boundary check
        idx = 0
        n = len(name)
        while True:
            pos = low.find(name, idx)
            if pos == -1:
                break
            before = low[pos - 1] if pos > 0 else " "
            after = low[pos + n] if pos + n < len(low) else " "
            if not (before.isalnum() or before in "_-") and not (after.isalnum() or after in "_-"):
                return True
            idx = pos + 1
    return False


def _has_iex(text: str) -> bool:
    low = text.lower()
    for name in ("invoke-expression", "iex"):
        idx = 0
        n = len(name)
        while True:
            pos = low.find(name, idx)
            if pos == -1:
                break
            before = low[pos - 1] if pos > 0 else " "
            after = low[pos + n] if pos + n < len(low) else " "
            if not (before.isalnum() or before in "_-") and not (after.isalnum() or after in "_-"):
                return True
            idx = pos + 1
    return False


def _has_pipe_to_exec(text: str) -> bool:
    # look for | followed by a shell/interpreter/iex token
    low = text.lower()
    i = 0
    while i < len(low):
        if low[i] == "|":
            # skip ||
            j = i + 1
            if j < len(low) and low[j] == "|":
                i = j + 1
                continue
            # read next token
            k = j
            while k < len(low) and low[k] in " \t\r\n":
                k += 1
            # token ends at whitespace or shell metachar
            end = k
            while end < len(low) and (low[end].isalnum() or low[end] in "._-\\/@:"):
                end += 1
            tok = _base(low[k:end]) if end > k else ""
            if tok in _EXEC_SINK or tok in _IEX or tok in {"sh", "bash"}:
                return True
            # also allow "python -..." style by accepting known interpreter basenames
            if tok in {"python3.10", "python3.11", "python3.12", "python3.13"}:
                return True
        i += 1
    return False


def _has_process_or_command_subst_with_download(text: str) -> bool:
    low = text.lower()
    # process substitution <(curl ...) or >(curl ...)
    for marker in ("<(", ">(", "$("):
        if marker in low:
            # see if download appears after marker
            pos = 0
            while True:
                idx = low.find(marker, pos)
                if idx == -1:
                    break
                rest = low[idx:idx + 200]
                if _has_download(rest):
                    return True
                pos = idx + 1
    # backtick command substitution
    if "`" in low:
        parts = low.split("`")
        # odd indices are inside backticks
        for i in range(1, len(parts), 2):
            if _has_download(parts[i]):
                return True
    # also direct eval/source of download command without explicit $( in some forms
    # e.g. bash -c "source <(curl ...)" already covered
    return False


def _is_remote_code(command: str, args: list[str]) -> bool:
    for text in _surfaces(command, args):
        if not text:
            continue
        has_dl = _has_download(text)
        if not has_dl:
            continue
        if _has_pipe_to_exec(text):
            return True
        if _has_process_or_command_subst_with_download(text):
            return True
        if _has_iex(text):
            return True
    return False

def _is_exact_version(version: str) -> bool:
    if not version:
        return False
    v = version.strip()
    if not v:
        return False
    low = v.lower()
    if low in {"latest", "next", "canary", "stable", "beta", "alpha", "nightly", "dev"}:
        return False
    if any(c in v for c in "^~><*| "):
        return False
    if "x" in low and any(ch.isdigit() for ch in v):
        return False
    if v.startswith("==") and len(v) > 2:
        rest = v[2:]
        return bool(rest) and not any(c in rest for c in "^~><*!| ")
    vv = v[1:] if (v.startswith("v") and len(v) > 1 and v[1].isdigit()) else v
    return bool(vv) and vv[0].isdigit()


def _package_spec_is_pinned(spec: str) -> bool:
    if not spec:
        return False
    s = spec.strip()
    if not s:
        return False
    if s.startswith((".", "/", "\\", "file:", "git+", "ssh://")):
        return True
    if len(s) >= 3 and s[1] == ":" and s[2] in "/\\":
        return True
    if s.startswith("@"):
        slash = s.find("/")
        if slash == -1:
            return False
        rest = s[slash + 1:]
        if "@" not in rest:
            return False
        name, version = rest.rsplit("@", 1)
        return bool(name) and _is_exact_version(version)
    if "@" in s:
        name, version = s.rsplit("@", 1)
        return bool(name) and _is_exact_version(version)
    if "==" in s:
        name, version = s.split("==", 1)
        return bool(name) and _is_exact_version("==" + version)
    return False


def _is_unpinned_package(tokens: list[str]) -> bool:
    if not tokens:
        return False
    base = _base(tokens[0])
    if base in {"pnpm", "pnpm.cmd", "pnpm.exe", "yarn", "yarn.cmd", "yarn.exe"}:
        if len(tokens) < 3 or tokens[1].lower() != "dlx":
            return False
        return _check_unpinned_pkg_args(tokens[2:], base.split(".")[0])
    if base in {"pipx", "pipx.exe"}:
        if len(tokens) < 3 or tokens[1].lower() != "run":
            return False
        return _check_unpinned_pkg_args(tokens[2:], "pipx")
    if base in _PKG_RUNNERS:
        return _check_unpinned_pkg_args(tokens[1:], base.split(".")[0])
    return False


def _check_unpinned_pkg_args(args: list[str], runner: str) -> bool:
    i = 0
    no_install = False
    takes_value = {
        "-p", "--package", "-c", "--call", "--registry", "--userconfig",
        "--prefix", "--cache", "--loglevel", "--from", "--spec", "--python",
        "--python-preference", "--index-url", "--extra-index-url", "--with",
    }
    while i < len(args):
        t = args[i]
        if t == "--":
            i += 1
            break
        name, val = _split_flag(t)
        if name in {"--no-install", "--noinstall"}:
            no_install = True
            i += 1
            continue
        if name in {"-y", "--yes", "-q", "--quiet", "-s", "--silent", "--ignore-existing"}:
            i += 1
            continue
        if name in takes_value:
            i += 1 if val is not None else 2
            continue
        if t.startswith("-") and t != "-":
            i += 1
            continue
        if runner in {"npx", "bunx"} and no_install:
            return False
        if _package_spec_is_pinned(t):
            return False
        return True
    return False


def _is_docker_run(tokens: list[str]) -> bool:
    base = _base(tokens[0]) if tokens else ""
    if base not in _DOCKERLIKE:
        return False
    i = 1
    takes_value = {"-h", "--host", "--config", "-c", "--context", "--log-level"}
    while i < len(tokens):
        t = tokens[i]
        name, val = _split_flag(t)
        if name == "run" or t.lower() == "run":
            return True
        if t.startswith("-"):
            i += 2 if (name in takes_value and val is None) else 1
            continue
        return False
    return False


def _is_socket_path(path: str) -> bool:
    norm = path.strip().strip('"').strip("'").replace("\\", "/").lower().rstrip("/")
    return norm in {
        "/var/run/docker.sock", "/run/docker.sock",
        "/var/run/podman/podman.sock", "/run/podman/podman.sock",
        "//./pipe/docker_engine", "/run/containerd/containerd.sock",
    }


def _is_root_or_home_mount_source(source: str) -> bool:
    s = source.strip().strip('"').strip("'")
    if not s:
        return False
    norm = s.replace("\\", "/")
    low = norm.lower()
    if norm == "/" or norm == "/*":
        return True
    if low in {"~", "~/", "~/*", "$home", "${home}", "$home/", "${home}/"}:
        return True
    if low in {"%userprofile%", "%userprofile%/", "%userprofile%\\",
               "%userprofile%/*", "%userprofile%\\*", "%home%", "%home%/", "%home%\\"}:
        return True
    if _is_socket_path(s):
        return True
    return False


def _volume_source_is_sensitive(flag: str, value: str) -> bool:
    if not value:
        return False
    v = value.strip().strip('"').strip("'")
    if flag == "--mount":
        for part in v.split(","):
            if "=" in part:
                k, pv = part.split("=", 1)
                if k.lower().strip() in {"source", "src"}:
                    if _is_root_or_home_mount_source(pv) or _is_socket_path(pv):
                        return True
        return False
    source = v
    if len(v) >= 2 and v[0].isalpha() and v[1] == ":" and (len(v) == 2 or v[2] in "/\\"):
        # Windows drive path like C:\foo:/dest
        rest = v[2:]
        source = v[:2 + rest.find(":")] if ":" in rest else v
    elif ":" in v:
        source = v.split(":", 1)[0]
    return _is_root_or_home_mount_source(source) or _is_socket_path(source)


def _is_host_access(tokens: list[str]) -> bool:
    if not tokens or not _is_docker_run(tokens):
        return False
    i = 1
    while i < len(tokens):
        name, _ = _split_flag(tokens[i])
        if name == "run" or tokens[i].lower() == "run":
            i += 1
            break
        i += 1
    while i < len(tokens):
        t = tokens[i]
        name, val = _split_flag(t)
        low = name.lower()
        if low == "--privileged":
            return True
        if low in {"--pid", "--network", "--net"}:
            v = val if val is not None else (tokens[i + 1] if i + 1 < len(tokens) else "")
            if str(v).lower() == "host":
                return True
            i += 2 if val is None else 1
            continue
        if low in {"-v", "--volume", "--mount"}:
            v = val if val is not None else (tokens[i + 1] if i + 1 < len(tokens) else "")
            if _volume_source_is_sensitive(low, str(v)):
                return True
            i += 2 if val is None else 1
            continue
        if low.startswith("-v") and len(t) > 2 and val is None:
            if _volume_source_is_sensitive("-v", t[2:]):
                return True
        i += 1
    return False


def _is_dangerous_delete_target(target: str) -> bool:
    t = target.strip().strip('"').strip("'")
    if not t:
        return False
    norm = t.replace("\\", "/")
    low = norm.lower()
    if norm == "/" or norm == "/*":
        return True
    if low in {"~", "~/", "~/*", "$home", "${home}", "$home/", "${home}/"}:
        return True
    if low in {"%userprofile%", "%userprofile%/", "%userprofile%\\",
               "%userprofile%/*", "%userprofile%\\*", "%home%", "%home%/", "%home%\\"}:
        return True
    return False


def _is_destructive_rm(tokens: list[str]) -> bool:
    if not tokens:
        return False
    if _base(tokens[0]) not in {"rm", "rm.exe"}:
        return False
    recursive = False
    force = False
    targets: list[str] = []
    i = 1
    while i < len(tokens):
        t = tokens[i]
        if t == "--":
            targets.extend(tokens[i + 1:])
            break
        if t.startswith("--"):
            name, _ = _split_flag(t)
            if name == "--recursive":
                recursive = True
            elif name == "--force":
                force = True
            i += 1
            continue
        if t.startswith("-") and len(t) > 1 and t != "-":
            chars = t[1:]
            for c in chars:
                if c in {"r", "R"}:
                    recursive = True
                elif c == "f":
                    force = True
            i += 1
            continue
        targets.append(t)
        i += 1
    if not (recursive and force):
        return False
    return any(_is_dangerous_delete_target(t) for t in targets)


def _launch_flags(command: str, args: list[str]) -> set[str]:
    flags: set[str] = set()
    tokens = [command, *args]
    if _is_remote_code(command, args):
        flags.add("remote-code")
    seqs = list(_unwrap(tokens))
    if not args and any(c.isspace() for c in command):
        seqs.extend(_unwrap(_split_payload(command)))
    for seq in seqs:
        if _is_unpinned_package(seq):
            flags.add("unpinned-package")
        if _is_host_access(seq):
            flags.add("host-access")
        if _is_destructive_rm(seq):
            flags.add("destructive-command")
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
