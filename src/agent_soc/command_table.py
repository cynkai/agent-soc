"""Match commands against a list that has one command per line.

A line holds the words of a command in order, then the options that it needs:

    prisma db push --force-reset|--accept-data-loss

"|" separates alternatives, "*" stands for any text and "..." for any words.
An option without a value also stands for ``--option=value``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from functools import lru_cache

from .models import Severity

MAX_WORDS = 64

# The words behind these may be another command: "docker exec db psql ...".
CONTAINER_PROGRAMS = frozenset({"docker", "podman", "nerdctl", "docker-compose", "podman-compose"})
REMOTE_LAUNCHERS = frozenset("kubectl oc ssh gcloud heroku fly flyctl railway".split())
LAUNCHERS = CONTAINER_PROGRAMS | REMOTE_LAUNCHERS | frozenset(
    "npx bunx pnpx npm pnpm yarn bun uvx uv pipx poetry pipenv pdm hatch rye conda mamba "
    "micromamba bundle mise asdf direnv aws-vault doppler op infisical dotenv dotenvx chamber "
    "python php ruby node deno tsx nix nix-shell devbox watch parallel script su "
    "runuser gosu chroot symfony lando ddev sail vagrant".split()
)

_VERSION_RE = re.compile(r"(?<=.)[@:].*|\.(?:exe|cmd|bat)$", re.S)


@dataclass(frozen=True)
class KnownCommand:
    what: str
    label: str
    severity: Severity


@dataclass(frozen=True)
class _Line:
    names: tuple[tuple[str, ...], ...]
    options: tuple[str, ...]
    # Whether other words may stand between the names.
    anywhere: bool
    what: str
    severity: Severity


def program_name(word: str) -> str:
    """Return the name of a program: ``npx prisma@latest`` runs ``prisma``."""
    name = _VERSION_RE.sub("", word.rsplit("/", 1)[-1].lower())
    return "python" if re.fullmatch(r"(?:python|pypy|py)[\d.]*", name) else name


def given_option(words: Iterable[str], options: Iterable[str]) -> str | None:
    """Return the first word that is one of the options and is not turned off."""
    for word in words:
        name, _, value = word.partition("=")
        if word in options or (name in options and value.lower() not in {"false", "0"}):
            return name
    return None


def label(*parts: str) -> str:
    return re.sub(r"[^a-z\d]+", "_", "_".join(parts).lower()).strip("_")


class CommandTable:
    """Commands by the program that they run."""

    def __init__(self, groups: Iterable[tuple[Severity, str, str]]) -> None:
        self._lines: dict[str, list[_Line]] = {}
        for severity, what, text in groups:
            for line in text.strip().splitlines():
                programs, *words = (tuple(word.split("|")) for word in line.split())
                names = tuple(word for word in words if word[0][0] != "-" and word != ("...",))
                options = next((word for word in words if word[0].startswith("-")), ())
                entry = _Line(names, options, ("...",) in words, what, severity)
                for program in programs:
                    self._lines.setdefault(program, []).append(entry)
        self.programs = frozenset(self._lines)

    def find(self, program: str, words: Sequence[str]) -> KnownCommand | None:
        """Return the first line that fits a program and the words after it."""
        for line in self._lines.get(program, ()):
            found = [program]
            names = list(line.names)
            after_option = False
            for word in words[:MAX_WORDS]:
                if not names:
                    break
                if word.startswith("-") and word != "-":
                    after_option = "=" not in word
                    continue
                name = next((name for name in names[0] if fnmatchcase(word.lower(), name)), None)
                if name is not None:
                    found.append(name)
                    del names[0]
                elif not (after_option or line.anywhere):
                    # A word behind an option may be its value: "helm -n web delete".
                    break
                after_option = False
            option = given_option(words, line.options)
            if not names and (option or not line.options):
                return KnownCommand(line.what, label(*found, option or ""), line.severity)
        return None


# "docker exec git git": the name of the container and the program.
_MAX_PROGRAMS = 4
# The words after these are code or arguments, but no script for a shell.
_INTERPRETERS = frozenset({"python", "php", "ruby", "node", "deno", "tsx", "bun"})


@lru_cache(maxsize=8)
def _names_pattern(names: frozenset[str]) -> re.Pattern[str]:
    return re.compile(rf"(?<![\w-])(?:{'|'.join(map(re.escape, sorted(names)))})(?![\w-])", re.I)


def launched_commands(
    words: Sequence[str],
    names: frozenset[str],
    commands_of: Callable[[str], Iterable[Sequence[str]]],
    depth: int = 0,
) -> Iterator[tuple[str, Sequence[str], int]]:
    """Yield the programs in ``names`` that a simple command runs.

    Each comes with the words after it and its position. It may stand behind
    others: ``npx husky uninstall``, ``docker exec db cat .env``. ``commands_of``
    splits a script, such as the last word of ``ssh host "sudo ufw disable"``.
    """
    first = program_name(words[0]) if words else ""
    found = 0
    for index, word in enumerate(words[: MAX_WORDS if first in LAUNCHERS else 1]):
        program = program_name(word)
        if program in names:
            if found < _MAX_PROGRAMS:
                found += 1
                yield program, words[index + 1 :], index
        elif (
            index
            and depth < 3
            and " " in word
            and first not in _INTERPRETERS
            and _names_pattern(names).search(word)
        ):
            for command in commands_of(word):
                yield from launched_commands(command, names, commands_of, depth + 1)
