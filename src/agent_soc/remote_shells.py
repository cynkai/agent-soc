"""Find commands that give another computer a shell of this one.

A reverse shell needs two things: a shell, and a network connection that its
input comes from. ``mkfifo``, ``nc -c`` and Python code with ``socket`` and
``subprocess`` are everyday commands, so none of them counts alone.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from itertools import zip_longest
from typing import NamedTuple

from .command_table import LAUNCHERS, program_name


class Stage(NamedTuple):
    """A simple command, and whether its output is piped into the next one."""

    words: Sequence[str]
    piped: bool


_SHELLS = frozenset("sh bash zsh dash ksh ash csh tcsh fish cmd powershell pwsh".split())
_NETCATS = frozenset({"nc", "ncat", "netcat", "nc.traditional", "nc.openbsd"})
_NETWORK_DEVICE_RE = re.compile(r"/dev/(?:tcp|udp)/")
_REDIRECTION_RE = re.compile(r"(?P<fd>\d*|&|\{\w+\})(?:<>|>>?\|?|<)(?P<target>[^<>]*)")


def _split(words: Iterable[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """Return the words of a command, and the number and target of each redirection."""
    arguments: list[str] = []
    redirections: list[tuple[str, str]] = []
    fd: str | None = None
    for word in words:
        match = _REDIRECTION_RE.fullmatch(word)
        if fd is not None:
            redirections.append((fd, word))
            fd = None
        elif match is None:
            arguments.append(word)
        elif match["target"] in {"", "&"}:
            fd = match["fd"]
        else:
            redirections.append((match["fd"], match["target"]))
    return arguments, redirections


def _takes_commands(words: Sequence[str]) -> bool:
    """Whether a command is a shell that reads its commands from its input."""
    while words and program_name(words[0]) in {"busybox", "exec"}:
        words = words[1:]
    if not words or program_name(words[0]) not in _SHELLS:
        return False
    # "bash -c '...'" and "bash script.sh" run something else than their input.
    return not any(
        re.fullmatch(r"[^-/].*|-\w*c|/c|/.*/.*", word, re.S) for word in words[1:]
    )


def _names_shell(command: str) -> bool:
    """Whether the program that ``nc -e`` or ``socat EXEC:`` starts is a plain shell."""
    return _takes_commands(command.replace("\\", "/").strip("'\"").split())


def _started_by_netcat(words: Sequence[str]) -> bool:
    """Whether ``nc`` starts a shell: ``nc -e /bin/sh``. In macOS ``-c`` is about lines."""
    for word, following in zip_longest(words[1:], words[2:], fillvalue=""):
        name, equals, value = word.partition("=")
        option = re.fullmatch(r"-\w*?[ec](/\S+)?", word)
        if name in {"--exec", "--sh-exec"} or option:
            attached = value if equals else option and option[1]
            if _names_shell(attached or following):
                return True
    return False


_SOCAT_SHELL_RE = re.compile(r"(?i)(?:exec|system|shell):([^,]+)")
_SOCAT_NETWORK_RE = re.compile(
    r"(?i)(?:tcp|udp|sctp|dccp|openssl|ssl|dtls|socks|proxy|vsock)[46]?[a-z]?(?:-[a-z]+){0,4}:"
)


def _started_by_socat(words: Sequence[str]) -> bool:
    programs = [match[1] for match in map(_SOCAT_SHELL_RE.match, words[1:]) if match]
    return any(map(_names_shell, programs)) and any(map(_SOCAT_NETWORK_RE.match, words[1:]))


def _network_program(words: Sequence[str]) -> str | None:
    """Return the kind of a program that passes on what it gets from the network."""
    program = program_name(words[0]) if words else ""
    if program in _NETCATS:
        # "nc -z" only looks whether a port is open.
        return None if any(re.fullmatch(r"-\w*z\w*", word) for word in words) else "nc_piped"
    if program == "telnet" or (program == "openssl" and "s_client" in words[1:3]):
        return program
    if program == "socat" and any(map(_SOCAT_NETWORK_RE.match, words[1:])):
        return program
    return None


def shell_in_commands(stages: Sequence[Stage]) -> str | None:
    """Return the kind of a remote shell that the commands of one text open."""
    # The numbers of the connections that "exec 5<>/dev/tcp/host/port" opened.
    connections: set[str] = set()
    has_pipe_file = False
    # What the command in front pipes from the network into this one, and
    # whether that one is a shell which reads such input.
    source: str | None = None
    shell_in_front = False
    for stage in stages:
        words, redirections = _split(stage.words)
        program = program_name(words[0]) if words else ""
        if not words:
            connections.update(
                fd.strip("{}") for fd, target in redirections if _NETWORK_DEVICE_RE.match(target)
            )
        is_connected = any(
            _NETWORK_DEVICE_RE.match(target) or target.removeprefix("&") in connections
            for _, target in redirections
        )
        is_shell = _takes_commands(words)
        network = _network_program(words)
        if program in _NETCATS and _started_by_netcat(words):
            return "nc_reverse_shell"
        if program == "socat" and _started_by_socat(words):
            return "socat_reverse_shell"
        if is_connected and is_shell:
            return "bash_reverse_shell"
        # "exec 5<>/dev/tcp/...; while read line; do $line >&5; done"
        if is_connected and connections and re.match(r"eval$|\$\{?\w", (*words, "")[0]):
            return "bash_reverse_shell"
        found = source if is_shell else network if shell_in_front else None
        if found:
            return "mkfifo_reverse_shell" if has_pipe_file else f"{found}_reverse_shell"
        has_pipe_file = has_pipe_file or program in {"mkfifo", "mknod"}
        source, shell_in_front = None, False
        if stage.piped:
            source = network or ("bash" if program == "cat" and is_connected else None)
            shell_in_front = is_shell and (
                has_pipe_file or any(re.fullmatch(r"-[a-z]*i[a-z]*", word) for word in words[1:])
            )
    return None


# ---------------------------------------------------------------------------
# Code of other languages
# ---------------------------------------------------------------------------

_STRING_RE = re.compile(
    r"'''(?:[^\\']|\\.|'(?!''))*'''|\"\"\"(?:[^\\\"]|\\.|\"(?!\"\"))*\"\"\""
    r"|'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"",
    re.S,
)
_RUNS_TEXT_RE = re.compile(r"(?<![\w.])(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?''")
_SHELL_NAME_RE = re.compile(
    r"(?<![\w.-])(?:sh|bash|zsh|dash|ksh|ash|csh|tcsh|fish)(?![\w.-])"
    r"|(?i:\bcmd(?:\.exe)?(?=[\"'])|\b(?:powershell|pwsh)\b)"
)

# What code needs beside the name of a shell. A test may list commands as text,
# so all of it has to stand outside of strings.
_CODE_RULES = tuple(
    (f"{language}_reverse_shell", tuple(map(re.compile, patterns)))
    for language, *patterns in (
        ("python", r"\bsocket\b", r"\.connect(?:_ex)?\s*\(|\bcreate_connection\s*\(|\.accept\s*\(",
         r"\bdup2\s*\(|\bpty\s*\.\s*spawn\s*\(|\bstdin\s*=\s*\w+\s*\.\s*(?:fileno|makefile)\s*\("
         # "s = socket.socket()" and later "stdin=s"
         r"|\b(\w{1,40})\s*=\s*socket\s*\.\s*(?:socket|create_connection)\s*\([\s\S]{0,2000}\bstdin\s*=\s*\1\b"),
        ("node", r"\.\s*(?:connect|createConnection)\s*\(|\bSocket\s*\(", r"\b(?:spawn|exec|execFile)\s*\(",
         r"\.\s*pipe\s*\(\s*\w+(?:\.\w+)*\.stdin\b|\bstdio\s*:\s*\[\s*[A-Za-z_$][\w$]*\s*,"),
        ("perl", r"\buse\s+Socket\b|\bIO::Socket\b", r"\bexec\b|\bsystem\b[^;]{0,40}<&"),
        ("ruby", r"\bTCPSocket\b|\bSocket\s*\.\s*tcp\b", r"\bexec\b|\bspawn\b[^\n]{0,80}=>"),
        ("php", r"\b(?:p?fsockopen|socket_connect|stream_socket_client)\s*\(",
         r"\b(?:(?:shell_)?exec|system|passthru|popen|proc_open)\s*\(|`"),
        ("lua", r"\bsocket\s*\.\s*(?:tcp|connect)\s*\(|:\s*connect\s*\(",
         r"\b(?:os\s*\.\s*execute|io\s*\.\s*popen)\s*\("),
    )
)

# Code that runs what it receives needs no name of a shell.
_CONNECTION_RE = re.compile(
    r"\.\s*(?:connect(?:_ex)?|accept)\s*\(|\bcreate_connection\s*\(|(?P<ruby>\bTCPSocket\b|\bSocket\s*\.\s*tcp\b)"
)
_ASSIGNMENT_RE = re.compile(r"\b(\w+)\s*=(?!=)\s*([^\n=;]{1,160})")
_RECEIVES_RE = re.compile(r"\.\s*(?:recv(?:from)?|gets)\b")
_RUN_RE = re.compile(
    r"\b(?:Popen|run|call|check_output|check_call|getoutput|getstatusoutput|popen|system"
    r"|create_subprocess_shell|exec|eval)\s*\(\s*([^\n]{1,120})"
)
# "STDIN->fdopen($connection, r); system $_ while <>"
_PERL_LOOP_RES = tuple(map(re.compile, (r"\bIO::Socket\b", r"\bfdopen\b", r"\bsystem\s*\(?\s*\$_")))
_AWK_NETWORK_RE = re.compile(r"/inet[46]?/(?:tcp|udp)/")
_AWK_READS_RE = re.compile(r"\|&\s*getline")
_POWERSHELL_CLIENT_RE = re.compile(r"(?i)\bNet\.Sockets\.TcpClient\b")
_POWERSHELL_RUN_RE = re.compile(
    r"(?i)(?<![\w-])(?:iex|invoke-expression)\b|\bDiagnostics\.Process\b|\bcmd(?:\.exe)?\s*/c\b"
)

# A script in the argument of a function or of another program:
# os.system("nc -e /bin/sh ..."), ssh host "bash -i >& /dev/tcp/..."
_SHELL = r"(?:/(?:usr/)?bin/)?(?:ba|z|k|da|a)?sh\b"
_SCRIPT_RE = re.compile(
    rf"(?<![\w.-]){_SHELL}[ \t]*(?:-\w+[ \t]*)?(?:\d?<|&>|\d?>&?)[ \t]*/dev/(?:tcp|udp)/"
    rf"|\b(?:nc|ncat|netcat)\b[^\n;|&]{{0,120}}?[ \t](?:-\w*[ec]|--(?:sh-)?exec)[ =]\\?[\"']?{_SHELL}"
    rf"|\|[ \t]*{_SHELL}[ \t]+-\w*i\w*[^\n|;]{{0,20}}\|[ \t]*(?:nc|ncat|netcat|telnet|openssl)\b"
)
_CALL_RE = re.compile(
    r"(?:\bsubprocess\s*\.\s*\w+|\bos\s*\.\s*\w+|\b(?:shell_)?exec\w*|\bspawn\w*|\bsystem|\bpopen|\bpassthru)"
    r"\s*\(\s*\[?\s*[bfru]?(?P<quote>[\"'`])"
)
_CALL_LENGTH = 600


def _runs_received_text(code: str) -> bool:
    """Whether code runs text from a connection: ``run(s.recv(1024), shell=True)``."""
    names: set[str] = set()
    assignments = _ASSIGNMENT_RE.findall(code)[:2000]
    for _ in range(3):
        names.update(
            name
            for name, value in assignments
            if _RECEIVES_RE.search(value) or not names.isdisjoint(re.findall(r"\w+", value))
        )
    for arguments in _RUN_RE.findall(code):
        command = re.split(r",\s*\w+\s*=|\)", arguments, maxsplit=1)[0]
        if _RECEIVES_RE.search(arguments) or not names.isdisjoint(re.findall(r"\w+", command)):
            return True
    return False


def shell_in_code(code: str) -> str | None:
    """Return the kind of a remote shell that the code of a script opens."""
    bare = _STRING_RE.sub("''", code)
    if _RUNS_TEXT_RE.search(bare):
        # exec("import socket; ...")
        bare = code
    if _SHELL_NAME_RE.search(code):
        for label, patterns in _CODE_RULES:
            if all(pattern.search(bare) for pattern in patterns):
                return label
    connection = _CONNECTION_RE.search(bare)
    if connection and _runs_received_text(bare):
        return "ruby_reverse_shell" if connection["ruby"] else "python_reverse_shell"
    if all(pattern.search(bare) for pattern in _PERL_LOOP_RES):
        return "perl_reverse_shell"
    if _AWK_NETWORK_RE.search(code) and len(_AWK_READS_RE.findall(code)) > 1:
        return "awk_reverse_shell"
    for match in _CALL_RE.finditer(code):
        text = code[match.end() : match.end() + _CALL_LENGTH]
        end = re.match(rf"(?:[^\\{match['quote']}]|\\.)*", text, re.S)
        if end and _SCRIPT_RE.search(end[0]):
            return "bash_reverse_shell"
    return shell_in_powershell(code)


def shell_in_powershell(code: str) -> str | None:
    if _POWERSHELL_CLIENT_RE.search(code) and _POWERSHELL_RUN_RE.search(code):
        return "powershell_reverse_shell"
    return None


def shell_in_argument(words: Sequence[str]) -> str | None:
    """Return the kind of a remote shell in a script for ``ssh``, ``docker exec`` and others."""
    if words and program_name(words[0]) in LAUNCHERS:
        if any(" " in word and _SCRIPT_RE.search(word) for word in words[1:]):
            return "bash_reverse_shell"
    return None


# What to show of a long command, by the kind of the shell.
ANCHORS: dict[str, tuple[str, ...]] = {
    "bash_reverse_shell": ("/dev/tcp/", "/dev/udp/", "sh -i"),
    "mkfifo_reverse_shell": ("mkfifo", "mknod"),
    "nc_reverse_shell": ("nc ", "ncat ", "netcat "),
    "nc_piped_reverse_shell": ("nc ", "ncat ", "netcat "),
    "telnet_reverse_shell": ("telnet ",),
    "openssl_reverse_shell": ("s_client",),
    "socat_reverse_shell": ("exec:", "system:", "socat"),
    "python_reverse_shell": ("dup2", "pty.spawn", ".recv(", "socket"),
    "node_reverse_shell": (".stdin", "child_process"),
    "perl_reverse_shell": ("socket",),
    "ruby_reverse_shell": ("tcpsocket", "socket"),
    "php_reverse_shell": ("fsockopen", "socket"),
    "lua_reverse_shell": ("os.execute", "io.popen"),
    "awk_reverse_shell": ("/inet/",),
    "powershell_reverse_shell": ("tcpclient",),
}
