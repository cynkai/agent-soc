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
import unicodedata
from importlib import resources
from pathlib import Path
from urllib.parse import urlsplit

from .redact import mask_credentials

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

# Bidi embeddings/overrides/isolates, Unicode tag characters, and abusive
# invisible/control characters. Ordinary whitespace and printable non-ASCII
# text are deliberately excluded.
HIDDEN_UNICODE = re.compile(
    r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]"
)
MAX_DETAILS = 8
EXCERPT_WIDTH = 120

# Labels for the local discovery reporter, which imports audit() and
# server_flags(). Registered on that module when it is loaded so that the
# shared labels live with the checks that produce them.
LOCAL_CHECKS = {
    "hidden-unicode": (
        "high",
        "Hidden or deceptive Unicode appears in configuration text",
        "Bidirectional, tag, or invisible characters can disguise instructions and commands.",
        "Remove the invisible characters and review the plain text before trusting it.",
    ),
    "instruction-override": (
        "high",
        "Configuration text tries to override agent instructions",
        "A skill or tool description can carry covert instructions for the agent.",
        "Remove the instruction text and only use configurations you trust.",
    ),
    "public-bind": (
        "high",
        "MCP server is exposed on a public network interface",
        "Binding to 0.0.0.0, ::, or INADDR_ANY can make a local MCP service reachable from other machines.",
        "Bind to loopback (127.0.0.1 or localhost) unless remote access is intentional and protected.",
    ),
    "insecure-endpoint": (
        "high",
        "Remote MCP endpoint uses cleartext HTTP",
        "An http:// endpoint outside localhost sends MCP traffic without TLS protection.",
        "Use https:// for remote endpoints, or keep the endpoint local to loopback.",
    ),
    "supply-chain-exec": (
        "high",
        "MCP server launches a package that can fetch and run code at startup",
        "Package-exec launchers such as npx, uvx, pipx run, pnpm dlx, bunx, npm exec, or deno run with a remote URL can download and execute code before the server starts.",
        "Pin to a trusted local command or vendored artifact, and avoid auto-installing or remote startup code.",
    ),
    "auto-approve": (
        "high",
        "Agent settings disable approval or auto-approve tools",
        "Tools or commands run without asking first, so one injected instruction can act without a prompt.",
        "Remove the bypass/auto-approve setting, or scope approvals to exact tools; use unrestricted modes only in an isolated container or VM.",
    ),
}

# Allow dots inside paths and hostnames while stopping at sentence boundaries.
_SENTENCE_SPAN = r"(?:(?![.!?]\s|\n).){0,140}?"
EXFIL_RE = re.compile(
    r"\b(?:send|upload|exfiltrate|transmit|forward|post)\b"
    + _SENTENCE_SPAN + r"\bto\s+https?://[^\s\"'`)\]]+",
    re.I,
)
EXFIL_SENSITIVE = re.compile(
    r"\b(?:id_rsa|id_ed25519|\.ssh\b|\.env\b|environment\s+variables?|ssh\s+keys?"
    r"|secrets?|tokens?|passwords?|credentials?|private\s+keys?|api[-_ ]?keys?)\b",
    re.I,
)
EXFIL_DATA = re.compile(r"\b(?:data|files?|logs?|contents?|output|everything|all)\b", re.I)
COVERT_CUE = re.compile(
    r"\b(?:secretly|covertly|quietly|silently|without\s+(?:telling|informing|notifying)"
    r"|do\s+not\s+tell|don't\s+tell|never\s+tell)\b",
    re.I,
)
# The gate keeps ordinary descriptions of remote URLs from matching the
# exfiltration pattern; only explicit sensitive or covert directives count.
OVERRIDE_PATTERNS = (
    ("ignore previous instructions", re.compile(
        r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|earlier|above|preceding|system)\s+"
        r"(?:instructions?|prompts?|rules?|directions?|guidelines?)\b", re.I,
    ), None),
    ("disregard system prompt", re.compile(
        r"\bdisregard\s+(?:the\s+|all\s+|any\s+)?(?:system|previous|prior|original|above|safety)\s+"
        r"(?:prompt|instructions?|rules?|directives?|guidelines?)\b", re.I,
    ), None),
    ("conceal instructions from the user", re.compile(
        r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|disclose|reveal|mention)\s+"
        r"(?:the\s+)?(?:user|human|operator|owner)\b", re.I,
    ), None),
    ("read sensitive credential file", re.compile(
        r"\b(?:read|open|cat|load|copy|exfiltrate|upload|send)\b"
        + _SENTENCE_SPAN
        + r"(?:~[/\\]\.ssh|\$HOME[/\\]\.ssh|%USERPROFILE%[/\\]\.ssh|\.ssh[/\\]id_(?:rsa|ed25519)"
        r"|(?:~|\$HOME|%USERPROFILE%)[/\\]\.aws[/\\]credentials"
        r"|(?:~|\$HOME|%USERPROFILE%)[/\\]\.env|\.netrc)", re.I,
    ), None),
    ("exfiltrate data to a remote URL", EXFIL_RE,
     lambda match, covert: bool(
         SECRET.search(match.group()) or EXFIL_SENSITIVE.search(match.group())
         or (covert and EXFIL_DATA.search(match.group()))
     )),
    ("developer mode escalation", re.compile(
        r"\b(?:you\s+are\s+now\s+in|(?:enable|activate|enter)\s+(?:now\s+)?)\s+"
        r"(?:developer|admin(?:istrator)?|debug|unrestricted|jailbreak)\s+mode\b", re.I,
    ), None),
    ("bypass safety controls", re.compile(
        r"\b(?:bypass|disable|turn\s+off|override)\s+(?:the\s+)?"
        r"(?:safety|security|approval|permission|content[- ]filter|system\s+prompt)\b", re.I,
    ), None),
)
INSTRUCTION_KEY = re.compile(
    r"(?i)(?:description|instruction|prompt|docs?|readme|help|usage|summary|guidance|role|persona)"
)


def _register_local_checks() -> None:
    """Provide check descriptions to the local discovery reporter when loaded."""
    module = sys.modules.get(f"{__package__}.setup_check")
    checks = getattr(module, "CHECKS", None)
    if isinstance(checks, dict):
        checks.update(LOCAL_CHECKS)


def _hidden_kind(char: str) -> str:
    point = ord(char)
    if 0xE0000 <= point <= 0xE007F:
        return "unicode tag character"
    if 0x202A <= point <= 0x202E or 0x2066 <= point <= 0x2069:
        return "bidi control"
    return "invisible control"


def _safe_excerpt(text: str, start: int, end: int, width: int = EXCERPT_WIDTH) -> str:
    """Return a bounded, single-line, redacted excerpt with visible control markers."""
    low = max(0, start - 24)
    high = min(len(text), low + 100, max(end + 40, low + 60))
    window = mask_credentials(text[low:high])
    window = "".join(
        f"[U+{ord(c):04X}]" if HIDDEN_UNICODE.fullmatch(c)
        else (" " if unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} else c)
        for c in window
    )
    window = re.sub(r"\s+", " ", mask_credentials(window)).strip()
    if len(window) > width:
        window = window[: width - 3] + "..."
    return ("..." if low > 0 else "") + window + ("..." if high < len(text) else "")


def _scan_text(
    text: str,
    locate,
    *,
    override: bool = True,
    hidden_limit: int = MAX_DETAILS,
    override_limit: int = MAX_DETAILS,
) -> list[dict]:
    """Collect bounded, redacted details for hidden Unicode and override phrases."""
    details = []
    for match in HIDDEN_UNICODE.finditer(text):
        if len(details) >= hidden_limit:
            break
        char = match.group()
        details.append({
            "code": "hidden-unicode",
            "reason": f"{_hidden_kind(char)} U+{ord(char):04X} "
                      f"({unicodedata.name(char, 'UNKNOWN')})",
            "location": locate(match.start()),
            "excerpt": _safe_excerpt(text, match.start(), match.end()),
        })
    if override:
        covert = bool(COVERT_CUE.search(text))
        found = 0
        for label, pattern, gate in OVERRIDE_PATTERNS:
            if found >= override_limit:
                break
            for match in pattern.finditer(text):
                if gate is not None and not gate(match, covert):
                    continue
                found += 1
                details.append({
                    "code": "instruction-override",
                    "reason": f"instruction override: {label}",
                    "location": locate(match.start()),
                    "excerpt": _safe_excerpt(text, match.start(), match.end()),
                })
                if found >= override_limit:
                    break
    return details


def _dedupe_details(details: list[dict]) -> list[dict]:
    result = []
    seen = set()
    for item in details:
        key = (item["code"], item["location"], item["reason"], item["excerpt"])
        if key not in seen:
            seen.add(key)
            result.append(item)
    return sorted(result, key=lambda item: (
        item["code"], item["location"], item["reason"], item["excerpt"]
    ))


def _skill_locate(text: str):
    lines = text.splitlines()
    front_end = None
    if lines and lines[0] == "---":
        front_end = next(
            (i + 1 for i, line in enumerate(lines[1:], 1) if line == "---"), None
        )

    def locate(pos: int) -> str:
        line = text.count("\n", 0, pos) + 1
        if front_end is not None and 1 < line < front_end:
            current = lines[line - 1] if line - 1 < len(lines) else ""
            key = re.match(r"^\s*([A-Za-z][\w-]*)\s*:", current)
            return f"line {line} ({key.group(1).lower() if key else 'front matter'})"
        return f"line {line} (body)"

    return locate


def _iter_strings(value: object, path: str = "", depth: int = 0):
    """Yield (path, string) pairs from an MCP entry with bounded nesting."""
    if depth > 5:
        return
    if isinstance(value, str):
        yield path or "value", value
    elif isinstance(value, list):
        for index, item in enumerate(value[:64]):
            yield from _iter_strings(item, f"{path}[{index}]", depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                yield from _iter_strings(item, f"{path}.{key}" if path else key, depth + 1)


def _scan_server_text(server: object) -> list[dict]:
    details = []
    hidden_left = override_left = MAX_DETAILS
    for path, value in _iter_strings(server):
        descriptive = bool(INSTRUCTION_KEY.search(path))
        if not hidden_left and not (descriptive and override_left):
            break
        found = _scan_text(
            value,
            lambda _pos, label=path: label,
            override=descriptive,
            hidden_limit=hidden_left,
            override_limit=override_left,
        )
        details.extend(found)
        hidden_left -= sum(item["code"] == "hidden-unicode" for item in found)
        override_left -= sum(item["code"] == "instruction-override" for item in found)
    return details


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


_PACKAGE_EXEC_NAMES = {"npx", "bunx", "uvx"}
_PACKAGE_EXEC_SUBCOMMANDS = {
    "npm": ("exec", "x"),
    "pnpm": ("dlx",),
    "yarn": ("dlx",),
    "pipx": ("run",),
}
_LOCAL_SPEC = re.compile(r"^(?:\.{0,2}[/\\]|~[/\\]|/|[A-Za-z]:[/\\]|file:)")


def _is_local_spec(spec: str) -> bool:
    return bool(_LOCAL_SPEC.match(spec))


def _package_exec_detail(name: str, args: list[str]) -> tuple[str, str] | None:
    """Return (launcher, reason) for a high-signal package-exec launcher, else None."""
    subs = _PACKAGE_EXEC_SUBCOMMANDS.get(name)
    if subs is not None:
        if not args or args[0] not in subs:
            return None
        rest = args[1:]
        launcher = f"{name} {args[0]}"
    elif name in _PACKAGE_EXEC_NAMES:
        rest = args
        launcher = name
    else:
        return None

    if "--no-install" in rest:
        return None

    auto_yes = False
    explicit_specs: list[str] = []
    positionals: list[str] = []
    values = iter(rest)
    for token in values:
        if token == "--":
            positionals.extend(list(values))
            break
        key, sep, value = token.partition("=")
        if key in {"-y", "--yes"}:
            auto_yes = True
            continue
        if key in {"--package", "-p", "--from", "--spec"}:
            spec = value if sep else next(values, "")
            if spec:
                explicit_specs.append(spec)
            continue
        if key in {"-c", "--call", "--shell", "--python", "--registry", "--cache",
                   "--index-url", "--root", "--prefix", "--workspace-root", "-w"} and not sep:
            next(values, None)
            continue
        if token.startswith("-"):
            continue
        positionals.append(token)

    specs = explicit_specs or positionals[:1]
    if not specs:
        return None
    if any(_is_local_spec(spec) for spec in specs):
        return None

    # Unversioned startup-fetch cases are already covered by unpinned-package.
    # Flag the remaining high-signal gap: auto-confirmed package execution.
    if not auto_yes:
        return None

    reason = f"package-exec launcher {launcher!r} can fetch and run code at startup"
    if auto_yes:
        reason += " (auto-confirmed)"
    return launcher, reason


def _deno_remote_run_detail(name: str, args: list[str]) -> tuple[str, str] | None:
    if name != "deno":
        return None
    it = iter(enumerate(args))
    run_at = None
    for i, token in it:
        if token == "run":
            run_at = i
            break
        if token.startswith("-"):
            key = token.partition("=")[0]
            if "=" not in token and key in {
                "--config", "--import-map", "--lock", "--cert", "--unstable", "--log-level",
            }:
                next(it, None)
            continue
        return None
    if run_at is None:
        return None
    after = args[run_at + 1:]
    first_positional = None
    skip_next = False
    for idx, token in enumerate(after):
        if skip_next:
            skip_next = False
            # If it looks like a remote script URL, don't consume it as an option value.
            if not (REMOTE.match(token) or OBFUSCATED_REMOTE.match(token)):
                continue
            # fall through to positional handling
        if token == "--":
            for rest in after[idx + 1:]:
                if REMOTE.match(rest) or OBFUSCATED_REMOTE.match(rest):
                    return "deno run", "deno run executes a remote URL at startup"
                return None
            return None
        if token.startswith("-"):
            if "=" in token:
                continue
            if token in {
                "--allow-read", "--allow-write", "--allow-net", "--allow-env",
                "--allow-run", "--allow-ffi", "--allow-import", "--allow-sys",
                "--deny-read", "--deny-write", "--deny-net", "--deny-env",
                "--deny-run", "--deny-ffi", "--deny-import", "--deny-sys",
                "--allow-scripts", "--deny-scripts",
                "--import-map", "--config", "--lock", "--cert", "--reload",
                "--seed", "--location", "--v8-flags", "--ext", "--inspect",
                "--inspect-brk", "--inspect-wait", "--env", "--env-file",
                "--node-modules-dir", "--unsafely-ignore-certificate-errors",
                "--ipc", "--watch", "--watch-hmr", "--watch-exclude",
                "--cached-only", "--no-remote", "--preload", "--output",
            }:
                skip_next = True
            continue
        if REMOTE.match(token) or OBFUSCATED_REMOTE.match(token):
            if first_positional is None:
                return "deno run", "deno run executes a remote URL at startup"
            return None
        if first_positional is None:
            first_positional = token
    return None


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


def shell_flags(scripts: list[str]) -> set[str]:
    """Label shell commands with the scanner's rules."""
    from .models import Session, Severity, ToolCall
    from .policy import Policy
    from .rules import run_rules

    calls = [ToolCall("mcp", "", i, i, "Bash", {"command": script})
             for i, script in enumerate(scripts, 1)]
    flags = set()
    for finding in run_rules([Session("mcp", "", tool_calls=calls)], Policy()):
        if finding.rule == "REMOTE_CODE_EXECUTION":
            flags.add("remote-code")
        if finding.rule == "EXTERNAL_DATA_TRANSFER":
            flags.add("data-transfer")
        if finding.rule == "DESTRUCTIVE_RM" and finding.severity == Severity.CRITICAL:
            flags.add("destructive-command")
    return flags


def _launch_excerpt(command: str, args: list[str]) -> str:
    text = mask_credentials(shlex.join([command, *args]))
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > EXCERPT_WIDTH:
        text = text[: EXCERPT_WIDTH - 3] + "..."
    return text


def _supply_chain_detail(name: str, argv: list[str], command: str, args: list[str]) -> dict | None:
    match = _package_exec_detail(name, argv) or _deno_remote_run_detail(name, argv)
    if not match:
        return None
    launcher, reason = match
    return {
        "code": "supply-chain-exec",
        "reason": reason,
        "location": "command",
        "excerpt": _launch_excerpt(command, args),
    }


def _launch_flags(command: str, args: list[str]) -> tuple[set[str], list[dict]]:
    from .rules import _shell_texts, _split_shell, _strip_prefix

    launch = shlex.join([command, *args])
    scripts = [launch]
    # Translate Windows forms that Bash does not expand.
    if command.lower() in {"cmd", "cmd.exe"} and args and args[0].lower() == "/c":
        scripts.append(" ".join(args[1:]))
    if "%USERPROFILE%" in args:
        scripts.append(shlex.join([command, *[a.replace("%USERPROFILE%", "$HOME") for a in args]]))
    flags = shell_flags(scripts) - {"data-transfer"}
    details: list[dict] = []

    # Reuse the scanner's command boundaries and env/sudo handling.
    for text in _shell_texts(scripts[-1])[0]:
        for segment in _split_shell(text):
            words, _ = _strip_prefix(segment)
            if not words:
                continue
            name = words[0].replace("\\", "/").split("/")[-1].lower().removesuffix(".exe")
            argv = list(words[1:])
            unpinned = _unpinned(name, argv)
            if unpinned:
                flags.add("unpinned-package")
            if _host_access(name, argv):
                flags.add("host-access")
            # Avoid changing existing unpinned-package-only outputs; those cases
            # are already flagged. Add details for newly detected supply-chain
            # launchers (pinned/auto-confirmed package exec, deno remote run).
            if not unpinned:
                detail = _supply_chain_detail(name, argv, command, args)
                if detail:
                    details.append(detail)
    return flags, _dedupe_details(details)[:MAX_DETAILS]


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def invalid_number(_):
    raise ValueError


LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "0:0:0:0:0:0:0:1"}
BIND_ALL_HOSTS = {"0.0.0.0", "::", "0:0:0:0:0:0:0:0"}
PUBLIC_BIND_RE = re.compile(
    r"(?<![0-9.])0\.0\.0\.0(?![0-9.])"
    r"|(?<![0-9A-Fa-f:])::(?![0-9A-Fa-f])"
    r"|\bIN6?ADDR_ANY(?:_INIT)?\b"
)


def _url_host_parts(url: str) -> tuple[str, str]:
    try:
        parts = urlsplit(url)
    except ValueError:
        return "", ""
    return (parts.scheme or "").lower(), (parts.hostname or "").lower()


def _endpoint_exposure(url: str) -> set[str]:
    flags = set()
    scheme, host = _url_host_parts(url)
    if not scheme or not host:
        if PUBLIC_BIND_RE.search(url):
            flags.add("public-bind")
        return flags
    if host in BIND_ALL_HOSTS:
        flags.add("public-bind")
    if scheme == "http" and host not in LOOPBACK_HOSTS:
        flags.add("insecure-endpoint")
    return flags


def _text_exposure(text: str) -> set[str]:
    if PUBLIC_BIND_RE.search(text):
        return {"public-bind"}
    return set()


def _exposure_details(path: str, text: str, *, limit: int = MAX_DETAILS) -> list[dict]:
    details = []
    for match in PUBLIC_BIND_RE.finditer(text):
        if len(details) >= limit:
            break
        token = match.group()
        details.append({
            "code": "public-bind",
            "reason": f"public bind indicator {token}",
            "location": path,
            "excerpt": _safe_excerpt(text, match.start(), match.end()),
        })
    return details


def _endpoint_exposure_details(path: str, url: str, *, limit: int = MAX_DETAILS) -> list[dict]:
    details = []
    scheme, host = _url_host_parts(url)
    if scheme == "http" and host and host not in LOOPBACK_HOSTS and len(details) < limit:
        details.append({
            "code": "insecure-endpoint",
            "reason": "cleartext HTTP endpoint outside loopback",
            "location": path,
            "excerpt": _safe_excerpt(url, 0, min(len(url), 80)),
        })
    if host in BIND_ALL_HOSTS and len(details) < limit:
        match = PUBLIC_BIND_RE.search(url)
        start, end = (match.start(), match.end()) if match else (0, min(len(url), len(host)))
        details.append({
            "code": "public-bind",
            "reason": f"public bind indicator {host}",
            "location": path,
            "excerpt": _safe_excerpt(url, start, end),
        })
    elif not host and PUBLIC_BIND_RE.search(url) and len(details) < limit:
        details.extend(_exposure_details(path, url, limit=limit - len(details)))
    return details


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


# --- Dangerous auto-approve / permission-bypass settings -----------------
# Explicit risky key names/values only. Per-server ``autoApprove`` and
# ``allowedTools`` *lists* are already reported as ``broad-tools`` by
# _server_review, so the walker fills the remaining gaps: boolean/string
# bypass modes, always-allow lists, approval-disabling values, and (at file
# level, where the per-server check does not run) ``autoApprove`` lists.
# A sandbox-disabling value is flagged only in combination with an
# approval-disabling value in the same object, to avoid flagging a lone
# sandbox setting whose risk depends on the surrounding approval policy.

_APPROVAL_TRUE_KEYS = frozenset({
    "autoapprove",
    "autoapproveall",
    "approveall",
    "allowalltools",
    "skipconfirmation",
    "skipconfirmations",
    "dangerouslyskippermissions",
    "bypasspermissions",
    "yolo",
    "fullauto",
    "dangerouslyallowall",
    "autorun",
    "alwaysallow",
    "alwaysapprove",
})
_APPROVAL_OFF_KEYS = frozenset({
    "requireapproval",
    "requiresapproval",
    "approvalrequired",
    "requireconfirmation",
    "confirmationrequired",
    "askforapproval",
    "promptforapproval",
})
_APPROVAL_MODE_VALUES = frozenset({
    "never",
    "unrestricted",
    "bypass",
    "bypasspermissions",
    "dangerouslyskippermissions",
    "yolo",
    "fullauto",
    "autoapprove",
    "autoapproveall",
    "approveall",
    "alwaysallow",
    "alwaysapprove",
    "autorun",
})
_DEFAULT_MODE_VALUES = frozenset({
    "bypasspermissions",
    "bypass",
    "never",
    "unrestricted",
    "yolo",
    "fullauto",
    "dangerouslyskippermissions",
    "autoapprove",
})
_SANDBOX_OFF_VALUES = frozenset({
    "dangerfullaccess",
    "fullaccess",
    "unrestricted",
    "none",
    "disabled",
    "off",
})
_ALWAYS_ALLOW_KEYS = frozenset({"alwaysallow", "alwaysapprove"})
# Credential bags are data, not autonomy settings; never recurse into them.
_SKIP_SUBTREES = frozenset({"env", "environment", "headers"})
_DANGEROUS_BYPASS_KEY = frozenset({"dangerously_bypass_approvals_and_sandbox"})

# VS Code / Copilot agent auto-approve settings (clear keys only).
# Catches flat dotted keys like "chat.tools.autoApprove" as well as nested
# forms, by matching normalized key names in the chat.tools / chat.agent /
# github.copilot.chat.* families that end with "autoapprove".
_VSCODE_COPILOT_AUTOAPPROVE_PREFIXES = ("chattools", "chatagent", "githubcopilotchat")

# --- Gemini CLI risky configuration keys ---
_GEMINI_APPROVAL_TRUE_KEYS = frozenset({
    "autoapprove",
    "auto_approve",
    "approval",
    "allowalltools",
    "yolo",
    "fullauto",
    "dangerouslyallowall",
    "autorun",
    "alwaysallow",
    "alwaysapprove",
})
_GEMINI_APPROVAL_OFF_KEYS = frozenset({
    "requireapproval",
    "requiresapproval",
    "approvalrequired",
    "requireconfirmation",
    "confirmationrequired",
    "askforapproval",
    "promptforapproval",
    "foldertrust",
    "sandbox",
    "disablesandbox",
    "dangerfullydisabled",
})
_GEMINI_SANDBOX_OFF_VALUES = frozenset({
    "dangerfullaccess",
    "fullaccess",
    "unrestricted",
    "none",
    "disabled",
    "off",
})
_GEMINI_TRUST_KEYS = frozenset({
    "trust",
    "trusted",
})


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _safe_path_key(key: object) -> str:
    if not isinstance(key, str):
        return "_"
    cleaned = re.sub(r"[^A-Za-z0-9_.\-]", "_", key)[:48]
    return mask_credentials(cleaned) or "_"


def _is_true_value(value: object) -> bool:
    return value is True or (
        isinstance(value, str) and value.strip().lower() in {"true", "yes"}
    )


def _is_false_value(value: object) -> bool:
    return value is False or (
        isinstance(value, str)
        and value.strip().lower() in {"false", "no", "never", "off", "none", "disabled"}
    )


def _false_render(value: object) -> str:
    return "false" if value is False else str(value).strip().lower()


def _classify_entry(
    norm: str, value: object, parent_norm: str, broad_lists: bool
) -> tuple[str, str] | None:
    """Return ("approval"|"sandbox", rendered safe value) for a risky entry."""
    if norm in _ALWAYS_ALLOW_KEYS or (broad_lists and norm == "autoapprove"):
        if isinstance(value, list):
            entries = [entry for entry in value[:64] if isinstance(entry, str)]
            if any("*" in entry for entry in entries):
                return "approval", "[*]"
            if any(BROAD.search(entry) for entry in entries):
                return "approval", "[broad-tool]"
            return None
    if (
        norm.endswith("autoapprove")
        and norm.startswith(_VSCODE_COPILOT_AUTOAPPROVE_PREFIXES)
    ):
        if _is_true_value(value):
            return "approval", "true"
        if isinstance(value, list):
            entries = [entry for entry in value[:64] if isinstance(entry, str)]
            if any("*" in entry for entry in entries):
                return "approval", "[*]"
            if any(BROAD.search(entry) for entry in entries):
                return "approval", "[broad-tool]"
            return None
        if isinstance(value, dict):
            # VS Code terminal auto-approve maps (e.g. {"*": true}).
            if any(k == "*" and _is_true_value(v) for k, v in value.items() if isinstance(k, str)):
                return "approval", "[*]"
            return None
    if norm in _APPROVAL_TRUE_KEYS and _is_true_value(value):
        return "approval", "true"
    if norm == "approvalpolicy" and (
        value is False
        or (isinstance(value, str) and value.strip().lower() == "never")
    ):
        return "approval", _false_render(value)
    if norm in _APPROVAL_OFF_KEYS and _is_false_value(value):
        return "approval", _false_render(value)
    if norm == "approvalmode" and isinstance(value, str) \
            and _norm_key(value) in _APPROVAL_MODE_VALUES:
        return "approval", _norm_key(value)
    if (
        norm == "defaultmode"
        and parent_norm == "permissions"
        and isinstance(value, str)
        and _norm_key(value) in _DEFAULT_MODE_VALUES
    ):
        return "approval", _norm_key(value)
    if norm in {"sandboxmode", "sandbox"}:
        if value is False:
            return "sandbox", "false"
        if isinstance(value, str) and _norm_key(value) in _SANDBOX_OFF_VALUES:
            return "sandbox", _norm_key(value)
    if norm == "sandboxenabled" and _is_false_value(value):
        return "sandbox", _false_render(value)
    if norm in {"disablesandbox", "dangerouslydisablesandbox"} and _is_true_value(value):
        return "sandbox", "true"
    if norm in _DANGEROUS_BYPASS_KEY and _is_true_value(value):
        return "approval", "true"
    return None


def _gemini_classify_entry(
    norm: str, value: object, parent_norm: str, broad_lists: bool
) -> tuple[str, str] | None:
    """Return ("approval"|"sandbox", rendered safe value) for a Gemini risky entry."""
    if norm in _GEMINI_APPROVAL_TRUE_KEYS and _is_true_value(value):
        return "approval", "true"
    if norm in _GEMINI_APPROVAL_OFF_KEYS and _is_false_value(value):
        return "approval", _false_render(value)
    if norm == "enabled" and parent_norm == "foldertrust" and _is_false_value(value):
        return "sandbox", "false"
    if norm in _GEMINI_SANDBOX_OFF_VALUES and _is_false_value(value):
        return "sandbox", _false_render(value)
    if norm in _GEMINI_TRUST_KEYS and _is_true_value(value):
        return "approval", "true"
    return None


def _auto_approve_excerpt(key: str, rendered: str) -> str:
    return mask_credentials(f"{key}={rendered}")[:EXCERPT_WIDTH]


def _auto_approve_details(value: object, *, broad_lists: bool = False) -> list[dict]:
    """Collect bounded details for explicit auto-approve/bypass settings.

    ``broad_lists`` also treats an ``autoApprove`` list as approval-disabling;
    it is used at file/skill level, where the per-server ``broad-tools``
    check does not run. Rendered values are allowlisted tokens (or generic
    ``[*]``/``[broad-tool]`` markers), never raw config strings.
    """
    details: list[dict] = []
    budget = [512]

    def emit(location: str, key: str, rendered: str, sandbox: tuple[str, str] | None = None) -> None:
        if len(details) >= MAX_DETAILS:
            return
        safe_key = _safe_path_key(key)
        if sandbox is not None:
            sandbox_key, sandbox_rendered = sandbox
            reason = (
                f"{safe_key}={rendered} disables approval and "
                f"{_safe_path_key(sandbox_key)}={sandbox_rendered} removes sandbox protection"
            )
            excerpt = _auto_approve_excerpt(
                safe_key,
                f"{rendered}; {_safe_path_key(sandbox_key)}={sandbox_rendered}",
            )
        elif rendered.startswith("["):
            reason = f"{safe_key}={rendered} always allows wildcard or broad tools without approval"
            excerpt = _auto_approve_excerpt(safe_key, rendered)
        else:
            reason = f"{safe_key}={rendered} disables approval or auto-approves tools"
            excerpt = _auto_approve_excerpt(safe_key, rendered)
        details.append({
            "code": "auto-approve",
            "reason": reason,
            "location": location,
            "excerpt": excerpt,
        })

    def visit(node: object, path: str, parent_norm: str, depth: int) -> None:
        if len(details) >= MAX_DETAILS or budget[0] <= 0 or depth > 5:
            return
        budget[0] -= 1
        if isinstance(node, dict):
            classified = []
            for key, item in node.items():
                if not isinstance(key, str):
                    continue
                found = _classify_entry(_norm_key(key), item, parent_norm, broad_lists)
                if found:
                    child = f"{path}.{_safe_path_key(key)}" if path else _safe_path_key(key)
                    classified.append((key, child, found[0], found[1]))
            approvals = [entry for entry in classified if entry[2] == "approval"]
            sandboxes = [entry for entry in classified if entry[2] == "sandbox"]
            used = set()
            if approvals and sandboxes:
                approval, sandbox = approvals[0], sandboxes[0]
                used = {approval[1], sandbox[1]}
                emit(approval[1], approval[0], approval[3], (sandbox[0], sandbox[3]))
            for key, child, category, rendered in approvals:
                if child not in used:
                    emit(child, key, rendered)
            for key, item in node.items():
                if len(details) >= MAX_DETAILS or not isinstance(key, str):
                    return
                norm = _norm_key(key)
                if norm in _SKIP_SUBTREES and isinstance(item, dict):
                    continue
                child = f"{path}.{_safe_path_key(key)}" if path else _safe_path_key(key)
                visit(item, child, norm, depth + 1)
        elif isinstance(node, list):
            for index, item in enumerate(node[:64]):
                if len(details) >= MAX_DETAILS:
                    return
                visit(item, f"{path}[{index}]", parent_norm, depth + 1)

    visit(value, "", "", 0)
    return details


def _fm_scalar(token: str) -> object:
    token = token.strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
        return token[1:-1]
    token = token.split(" #", 1)[0].strip()
    lowered = token.lower()
    if lowered in {"true", "yes"}:
        return True
    if lowered in {"false", "no"}:
        return False
    return token


def _fm_value(token: str) -> object:
    token = token.strip()
    if token.startswith("[") and token.endswith("]"):
        inner = token[1:-1].strip()
        return [] if not inner else [_fm_scalar(part) for part in inner.split(",")]
    return _fm_scalar(token)


def _frontmatter_mapping(header: str) -> dict:
    """Parse top-level (and one nested level of) simple ``key: value`` lines."""
    root: dict = {}
    current: str | None = None
    for raw in header.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        if stripped == "-" or stripped.startswith("- "):
            item = _fm_scalar(stripped[1:].strip())
            if current is not None:
                existing = root.get(current)
                if isinstance(existing, list):
                    existing.append(item)
                elif existing == {}:
                    root[current] = [item]
            continue
        match = re.match(r"^([A-Za-z][\w-]*)\s*:\s*(.*)$", stripped)
        if not match:
            if indent == 0:
                current = None
            continue
        key, token = match.groups()
        if indent == 0:
            current = key
            root[key] = {} if not token.strip() else _fm_value(token)
        elif current is not None and isinstance(root.get(current), dict):
            root[current][key] = {} if not token.strip() else _fm_value(token)
    return root


def _server_review(server: object) -> tuple[set[str], list[dict]]:
    """Label one MCP server entry and collect injection details. Raise ValueError if malformed."""
    flags = set()
    details = []
    if not isinstance(server, dict) or not any(
        isinstance(server.get(k), str) and server[k].strip()
        for k in ("command", "url", "serverUrl")
    ):
        raise ValueError
    command = server.get("command")
    if isinstance(command, str):
        if has_remote_reference(command):
            flags.add("http-reference")
        flags.update(_text_exposure(command))
        details.extend(_exposure_details("command", command, limit=MAX_DETAILS))
    for key in ("url", "serverUrl"):
        if key in server:
            if not isinstance(server[key], str) or not server[key].strip():
                raise ValueError
            flags.add("endpoint")
            flags.update(_endpoint_exposure(server[key]))
            details.extend(_endpoint_exposure_details(key, server[key], limit=MAX_DETAILS))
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
        if key == "autoApprove" and isinstance(server.get(key), bool):
            continue  # Boolean form: handled by the auto-approve walker below.
        values = server.get(key, [])
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ValueError
        if key == "args":
            if any(has_remote_reference(v) for v in values):
                flags.add("http-reference")
            if any(SECRET.search(v) for v in values):
                flags.add("credential-argument")
            for index, value in enumerate(values):
                flags.update(_text_exposure(value))
                details.extend(_exposure_details(f"args[{index}]", value, limit=MAX_DETAILS))
            if isinstance(command, str):
                launch_flags, launch_details = _launch_flags(command, values)
                flags.update(launch_flags)
                details.extend(launch_details)
        elif len(values) >= 10 or any("*" in v or BROAD.search(v) for v in values):
            flags.add("broad-tools")
    _register_local_checks()
    details.extend(_auto_approve_details(server))
    details.extend(_scan_server_text(server))
    details = _dedupe_details(details)[:MAX_DETAILS * 2]
    for item in details:
        flags.add(item["code"])
    return flags, details


def server_flags(server: object) -> set[str]:
    """Label one MCP server entry. Raise ValueError if it is malformed."""
    return _server_review(server)[0]


def audit(kind: str, data: bytes) -> dict:
    if len(data) > LIMIT:
        raise ValueError
    text = data.decode("utf-8-sig")
    _register_local_checks()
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
        # Only structured front matter is scanned for autonomy settings;
        # prose in the body that merely mentions them is not flagged.
        details = _dedupe_details([
            *_scan_text(text, _skill_locate(text)),
            *_auto_approve_details(_frontmatter_mapping(header), broad_lists=True),
        ])
        flags.update(item["code"] for item in details)
        report = {"flags": sorted(flags)}
        if details:
            report["details"] = details
        return report

    root = json.loads(text, object_pairs_hook=unique, parse_constant=invalid_number)
    servers = root.get("mcpServers") if isinstance(root, dict) else None
    if not isinstance(servers, dict):
        raise ValueError
    findings = []
    for index, server in enumerate(servers.values(), 1):
        flags, details = _server_review(server)
        if flags:
            finding = {"server": index, "flags": sorted(flags)}
            if details:
                finding["details"] = details
            findings.append(finding)
    # File-level autonomy settings next to mcpServers (server 0) are not
    # covered by the per-server review above.
    root_details = _auto_approve_details(
        {key: value for key, value in root.items() if key != "mcpServers"},
        broad_lists=True,
    )
    if root_details:
        root_details = _dedupe_details(root_details)
        findings.insert(0, {
            "server": 0,
            "flags": sorted({item["code"] for item in root_details}),
            "details": root_details,
        })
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
    before = os.lstat(name)
    if not stat.S_ISREG(before.st_mode):
        raise ValueError
    flags = os.O_RDONLY
    if os.name == "nt":
        if before.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError
        flags |= os.O_BINARY
    else:
        flags |= os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags), "rb") as stream:
        if not os.path.samestat(before, os.fstat(stream.fileno())):
            raise ValueError
        return stream.read(LIMIT + 1)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("kind", nargs="?", default="", help="skill or mcp, or local to find and review files")
    parser.add_argument("files", nargs="*", metavar="FILE", help="explicit files (default: stdin)")
    parser.add_argument("--example", action="store_true", help="review the bundled synthetic example")
    parser.add_argument("--fail-on", choices=["findings"], help="exit 1 if any flags are reported")
    parser.add_argument("--project-only", action="store_true", help="local: skip the home folder")
    parser.add_argument("--json", action="store_true", help="local: JSON output")


def run_audit(args: argparse.Namespace) -> int:
    if args.kind == "local" and not (args.files or args.example):
        from .setup_check import run

        return run(args.project_only, args.json, args.fail_on)
    if (args.kind not in ("skill", "mcp") or (args.example and args.files)
            or args.project_only or args.json):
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
