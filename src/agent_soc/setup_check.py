"""Find and review the local configuration of coding agents. Files are only read."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from .config_audit import LIMIT, _read_named, audit, invalid_number, server_flags, shell_flags, unique
from .redact import mask_credentials

# severity, title, why it matters, what to do
CHECKS = {
    "no-approval": (
        "high", "The agent works without asking for permission",
        "One injected instruction is enough to run any command.",
        "Remove this setting, or use it only in a container or virtual machine.",
    ),
    "any-command-allowed": (
        "high", "Every shell command is allowed without a prompt",
        "An allow rule without a command approves all commands.",
        "Allow only the commands you need, such as Bash(git status).",
    ),
    "remote-code": (
        "high", "A configured command downloads code and runs it",
        "Whoever controls the download can run code on this machine.",
        "Download, review and pin the code first.",
    ),
    "data-transfer": (
        "high", "A configured command sends data to another machine",
        "Hooks receive prompts, commands and file contents of the session.",
        "Confirm the destination and what it receives, or remove the command.",
    ),
    "destructive-command": (
        "high", "A configured command deletes important files",
        "It removes a home, root or system folder.",
        "Remove the command.",
    ),
    "host-access": (
        "high", "An MCP server container can reach the whole machine",
        "Privileged mode, host access or a full home mount removes the isolation.",
        "Mount only the folder it needs and drop the host options.",
    ),
    "project-commands": (
        "medium", "This project brings commands that run on this machine",
        "A cloned project can start them once you trust the folder.",
        "Read them before you trust the folder.",
    ),
    "no-sandbox": (
        "medium", "Commands run without a sandbox",
        "Commands can change any file and use the network.",
        "Use sandbox_mode = \"workspace-write\".",
    ),
    "project-servers-approved": (
        "medium", "MCP servers of every project start without approval",
        "A cloned project can start its own servers.",
        "Remove enableAllProjectMcpServers and approve servers by name.",
    ),
    "folder-trust-off": (
        "medium", "New folders are trusted without asking",
        "Settings, hooks and MCP servers of a cloned project start at once.",
        "Remove the setting that turns folder trust off.",
    ),
    "server-trusted": (
        "medium", "All tools of an MCP server run without a prompt",
        "The server can act without your approval.",
        "Remove the setting and approve single tools instead.",
    ),
    "broad-tools": (
        "medium", "Shell or wildcard tools are approved in advance",
        "The approval covers more than one known action.",
        "List the exact tools or commands.",
    ),
    "unpinned-package": (
        "medium", "An MCP server starts a package without a fixed version",
        "A new release of the package runs without review.",
        "Pin an exact version.",
    ),
    "credential-argument": (
        "low", "Command arguments look like they carry a credential",
        "Other processes can read command arguments.",
        "Pass it in an environment variable.",
    ),
    "credential-binding": (
        "low", "An MCP server receives a credential",
        "The server can use it for anything the credential allows.",
        "Use a credential with few rights and keep it out of the file.",
    ),
    "endpoint": (
        "low", "An MCP server is reached over a URL",
        "Tool calls and their data go to that address.",
        "Confirm that you know the service.",
    ),
    "http-reference": (
        "low", "A skill or server argument contains a web address",
        "Content from that address can reach the agent.",
        "Confirm the address.",
    ),
    "credential-mention": (
        "low", "A skill mentions credentials",
        "It may ask the agent to read or use them.",
        "Read the skill.",
    ),
}
RANK = {"high": 0, "medium": 1, "low": 2}
COMMENT = re.compile(r'"(?:\\.|[^"\\])*(?:"|\Z)|//[^\r\n]*|/\*.*?(?:\*/|\Z)', re.S)
CLAUDE_COMMANDS = (
    "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh",
    "otelHeadersHelper", "customHeadersHelper",
)
LOCAL_URL = re.compile(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?#]|$)", re.I)


def _json(text: str) -> object:
    return json.loads(text, object_pairs_hook=unique, parse_constant=invalid_number)


def _jsonc(text: str) -> object:
    return _json(COMMENT.sub(lambda m: m[0] if m[0].startswith('"') else " ", text))


def _toml(text: str) -> object:
    try:
        import tomllib  # Python 3.11+
    except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
        import tomli as tomllib  # type: ignore[no-redef]
    return tomllib.loads(text)


def _table(value: object) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError
    return value


def _list(value: object) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError
    return value


class _File:
    """Collect the labels for one file. Only fixed text and positions are kept."""

    def __init__(self, user: bool):
        self.user = user
        self.found: list[tuple[str, str]] = []
        self.errors: list[str] = []
        self.runs = False

    def add(self, check: str, item: str) -> None:
        self.found.append((check, item))

    def part(self, item: str, review, value: object) -> None:
        """Keep one malformed part from hiding the rest of the file."""
        try:
            review(value)
        except (ValueError, TypeError, RecursionError):
            self.errors.append(f"{item}: unexpected structure")

    def command(self, value: object, item: str) -> None:
        if value is None:
            return
        if not isinstance(value, str):
            raise ValueError
        if value.strip():
            self.runs = True
            for flag in shell_flags([value]):
                self.add(flag, item)

    def servers(self, value: object, item: str = "MCP server") -> None:
        for index, server in enumerate(_table(value).values(), 1):
            self.part(f"{item} {index}", lambda s, i=index: self._server(s, f"{item} {i}"), server)

    def _server(self, server: object, item: str) -> None:
        server = dict(_table(server))
        if server.get("enabled") is False:
            return
        server.setdefault("url", server.pop("httpUrl", None))
        server.setdefault("headers", server.pop("http_headers", {}))
        if server["url"] is None:
            del server["url"]
        for flag in server_flags(server):
            self.add(flag, item)
        self.runs = self.runs or isinstance(server.get("command"), str)
        if server.get("trust") is True or server.get("default_tools_approval_mode") == "approve":
            self.add("server-trusted", item)
        for key in ("headersHelper", "http_headers_helper"):
            self.command(server.get(key), item)

    def hooks(self, value: object) -> None:
        index = 0
        for name, groups in _table(value).items():
            if name == "state":  # Codex keeps its trust records here.
                continue
            for group in _list(groups):
                for hook in _list(_table(group).get("hooks")):
                    index += 1
                    self.part(f"hook {index}", lambda h, i=index: self._hook(h, f"hook {i}"), hook)

    def _hook(self, hook: object, item: str) -> None:
        hook = _table(hook)
        command, args = hook.get("command"), _list(hook.get("args"))
        if isinstance(command, str) and args:
            import shlex

            command = shlex.join([command, *args])
        self.command(command, item)
        for key in ("commandWindows", "command_windows"):
            self.command(hook.get(key), item)
        url = hook.get("url")
        if hook.get("type") == "http" and isinstance(url, str) and not LOCAL_URL.match(url):
            self.runs = True
            self.add("data-transfer", item)


def _claude_settings(file: _File, root: dict) -> None:
    def permissions(value):
        value = _table(value)
        # Claude Code ignores this mode in project files.
        if file.user and value.get("defaultMode") == "bypassPermissions":
            file.add("no-approval", "permissions.defaultMode")
        for index, rule in enumerate(_list(value.get("allow")), 1):
            if isinstance(rule, str) and re.fullmatch(r"\s*(?:Bash|PowerShell)\s*(?:\(\s*\*\s*\))?\s*", rule):
                file.add("any-command-allowed", f"permissions.allow rule {index}")

    file.part("permissions", permissions, root.get("permissions"))
    file.part("hooks", file.hooks, root.get("hooks"))
    if root.get("enableAllProjectMcpServers") is True:
        file.add("project-servers-approved", "enableAllProjectMcpServers")
    for key in CLAUDE_COMMANDS:
        file.part(key, lambda v, k=key: file.command(v, k), root.get(key))
    for key in ("statusLine", "fileSuggestion"):
        file.part(key, lambda v, k=key: file.command(_table(v).get("command"), k), root.get(key))


def _mcp_json(file: _File, root: dict) -> None:
    file.part("mcpServers", file.servers, root.get("mcpServers"))


def _codex_config(file: _File, root: dict) -> None:
    full = root.get("sandbox_mode", root.get("default_permissions")) in (
        "danger-full-access", ":danger-full-access")
    if full:
        never = root.get("approval_policy") == "never"
        file.add("no-approval" if never else "no-sandbox", "sandbox_mode")
    file.part("mcp_servers", file.servers, root.get("mcp_servers"))
    file.part("hooks", file.hooks, root.get("hooks"))
    if file.user:  # Codex ignores notify in project files.
        def notify(value):
            import shlex

            file.command(shlex.join(_list(value)), "notify")

        file.part("notify", notify, root.get("notify"))


def _hooks_json(file: _File, root: dict) -> None:
    file.part("hooks", file.hooks, root.get("hooks"))


def _gemini_settings(file: _File, root: dict) -> None:
    def tools(value):
        value = _table(value)
        for key in ("allowed", "core"):
            for index, rule in enumerate(_list(value.get(key)), 1):
                if rule in ("run_shell_command", "ShellTool") or (key == "allowed" and rule == "*"):
                    file.add("any-command-allowed", f"tools.{key} rule {index}")
        for key in ("discoveryCommand", "callCommand"):
            file.command(value.get(key), f"tools.{key}")

    file.part("tools", tools, root.get("tools"))
    file.part("mcpServers", file.servers, root.get("mcpServers"))
    file.part("mcp", lambda v: file.command(_table(v).get("serverCommand"), "mcp.serverCommand"),
              root.get("mcp"))
    file.part("hooks", file.hooks, root.get("hooks"))

    def security(value):
        # Gemini CLI reads this only from user and system settings.
        if file.user and _table(_table(value).get("folderTrust")).get("enabled") is False:
            file.add("folder-trust-off", "security.folderTrust.enabled")

    file.part("security", security, root.get("security"))


# TODO: OpenCode and Cursor are missing. Add them once their public docs are confirmed.
PROJECT_FILES = (
    ("Claude Code", ".claude/settings.json", _json, _claude_settings),
    ("Claude Code", ".claude/settings.local.json", _json, _claude_settings),
    ("Claude Code", ".mcp.json", _json, _mcp_json),
    ("Codex", ".codex/config.toml", _toml, _codex_config),
    ("Codex", ".codex/hooks.json", _json, _hooks_json),
    ("Gemini CLI", ".gemini/settings.json", _jsonc, _gemini_settings),
)
PROJECT_SKILLS = (
    ("Claude Code", ".claude/skills"),
    ("Codex, Gemini CLI", ".agents/skills"),
    ("Gemini CLI", ".gemini/skills"),
)


def _user_files(home: Path) -> tuple[list[tuple], list[tuple]]:
    moved = os.environ.get("CLAUDE_CONFIG_DIR")
    claude = Path(moved) if moved else home / ".claude"
    codex = Path(os.environ.get("CODEX_HOME") or home / ".codex")
    gemini_home = Path(os.environ.get("GEMINI_CLI_HOME") or home)
    files = [
        ("Claude Code", claude / "settings.json", _json, _claude_settings),
        ("Claude Code", (claude if moved else home) / ".claude.json", _json, _mcp_json),
        ("Codex", codex / "config.toml", _toml, _codex_config),
        ("Codex", codex / "hooks.json", _json, _hooks_json),
        ("Gemini CLI", gemini_home / ".gemini/settings.json", _jsonc, _gemini_settings),
    ]
    skills = [
        ("Claude Code", claude / "skills"),
        ("Codex, Gemini CLI", home / ".agents/skills"),
        ("Gemini CLI", gemini_home / ".gemini/skills"),
    ]
    return files, skills


def _project_folders(cwd: Path, home: Path | None) -> list[Path]:
    """List the current folder and its parents up to the repository root."""
    folders = []
    for folder in (cwd, *cwd.parents):
        if folder == home:
            break
        folders.append(folder)
        if (folder / ".git").exists():
            return folders
    return folders[:1]


def _shown(path: Path, home: Path | None) -> str:
    for base in filter(None, (home, home and home.resolve())):
        if path == base or base in path.parents:
            text = "/".join(["~", *path.relative_to(base).parts])
            break
    else:
        text = str(path)
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in mask_credentials(text))


def _read(path: Path) -> tuple[bytes | None, str]:
    """Return the content, or None with a reason. Both are empty for a missing file."""
    try:
        mode = os.lstat(path).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return None, ""
    except OSError:
        return None, "cannot be read"
    if stat.S_ISLNK(mode):
        return None, "is a symbolic link, which is not followed"
    try:
        data = _read_named(str(path))
    except (OSError, ValueError):
        return None, "cannot be read"
    if len(data) > LIMIT:
        return None, "is larger than 256 KiB"
    return data, ""


def _review(path: Path, parse, checks, user: bool) -> tuple[_File, bool]:
    file = _File(user)
    data, reason = _read(path)
    if data is None:
        if reason:
            file.errors.append(reason)
        return file, bool(reason)
    try:
        if parse is None:
            for flag in audit("skill", data)["flags"]:
                file.add(flag, "skill")
        else:
            checks(file, _table(parse(data.decode("utf-8-sig"))))
    except (ValueError, RecursionError):
        file.errors.append("cannot be parsed")
    return file, True


def _skill_files(folder: Path) -> tuple[list[Path], bool]:
    try:
        return [folder / name / "SKILL.md" for name in sorted(os.listdir(folder))], False
    except (FileNotFoundError, NotADirectoryError):
        return [], False
    except OSError:
        return [], True


def check(project_only: bool = False) -> dict:
    """Review the known files of the current project and, by default, the home folder."""
    raw = os.path.expanduser("~")
    home = Path(raw) if raw != "~" else None
    cwd = Path.cwd()
    folders = _project_folders(cwd, home and home.resolve())
    targets = [
        ("project", agent, folder / name, parse, checks)
        for folder in folders for agent, name, parse, checks in PROJECT_FILES
    ]
    skills = [("project", agent, folder / name) for folder in folders for agent, name in PROJECT_SKILLS]
    if home and not project_only:
        user_files, user_skills = _user_files(home)
        targets += [("user", *entry) for entry in user_files]
        skills += [("user", *entry) for entry in user_skills]

    files, findings, errors = [], [], []
    for scope, agent, folder in skills:
        paths, unreadable = _skill_files(folder)
        targets += [(scope, agent, path, None, None) for path in paths]
        if unreadable:
            errors.append({"path": _shown(folder, home), "error": "cannot be read"})
    for scope, agent, path, parse, checks in targets:
        file, present = _review(path, parse, checks, scope == "user")
        if not present:
            continue
        shown = _shown(path, home)
        files.append({"path": shown, "agent": agent, "scope": scope})
        errors += [{"path": shown, "error": text} for text in file.errors]
        if file.runs and scope == "project":
            file.add("project-commands", "file")
        findings += [
            {"check": name, "severity": CHECKS[name][0], "agent": agent, "scope": scope,
             "path": shown, "item": item}
            for name, item in dict.fromkeys(file.found)
        ]
    findings.sort(key=lambda f: RANK[f["severity"]])  # Stable: keeps file order.
    status = ("findings" if findings else "incomplete" if errors
              else "no-findings" if files else "nothing-present")
    return {
        "schema_version": 1, "status": status, "project": _shown(cwd, home),
        "home_checked": bool(home) and not project_only,
        "files": files, "findings": findings, "errors": errors,
    }


def _lines(report: dict):
    yield f"Project: {report['project']}"
    yield "Home folder: " + ("checked" if report["home_checked"] else "not checked")
    if not report["files"] and not report["errors"]:
        yield "No configuration of a supported agent is present, so nothing was checked."
        return
    agents = dict.fromkeys(file["agent"] for file in report["files"])
    yield f"Checked: {len(report['files'])} files ({', '.join(agents)})"
    if report["status"] == "no-findings":
        yield "Nothing risky found."
    groups: dict[str, list[dict]] = {}
    for finding in report["findings"]:
        groups.setdefault(finding["check"], []).append(finding)
    for name, found in groups.items():
        severity, title, why, action = CHECKS[name]
        yield ""
        yield f"[{severity}] {title}"
        places = [f["path"] if f["item"] in ("file", "skill") else f"{f['path']} ({f['item']})" for f in found]
        for place in places[:5]:
            yield f"  {place}"
        if len(places) > 5:
            yield f"  and {len(places) - 5} more, listed with --json"
        yield f"  Why: {why}"
        yield f"  Do: {action}"
    if report["errors"]:
        yield ""
        yield "Not checked completely:"
        for error in report["errors"]:
            yield f"  {error['path']}: {error['error']}"


def run(project_only: bool, as_json: bool, fail_on: str | None) -> int:
    from .cli import _display

    report = check(project_only)
    if as_json:
        for finding in report["findings"]:
            finding.update(zip(("title", "why", "action"), CHECKS[finding["check"]][1:]))
        print(json.dumps(report))
    else:
        print(_display("\n".join(_lines(report))))
    if report["errors"]:
        return 2
    return int(bool(fail_on and report["findings"]))
