"""Rules that a team defines in its policy file.

A policy file may come from a repository that nobody has reviewed, so its patterns never reach
``re``: one short pattern can keep that engine busy for years. Python's own parser reads the
pattern, and an automaton that looks at each character once runs it.
"""

from __future__ import annotations

import re
import warnings
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from . import rules as _builtin
from .models import Finding, Session, Severity, ToolCall
from .policy import Policy
from .redact import mask_credentials, redact_text, redact_url

try:
    from re import _parser as _syntax  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Python 3.10 fallback
    import sre_parse as _syntax  # type: ignore[no-redef]

CATEGORY = "custom"
TARGETS = ("command", "path", "url")
MAX_RULES = 50
MAX_FINDINGS_PER_CALL = 10
MAX_PATTERN_CHARS = 500
MAX_TITLE_CHARS = 120
MAX_REMEDIATION_CHARS = 500
# States of one pattern, and of all patterns together. The time for one character grows with them.
MAX_STATES = 500
MAX_TOTAL_STATES = 4000
_MAX_TRANSITIONS = 5000

_ID_RE = re.compile(r"[A-Z][A-Z0-9_]{2,63}")
_FLAGS = re.IGNORECASE | re.MULTILINE | re.DOTALL | re.VERBOSE | re.UNICODE
# What stands before or after a place in the text.
_EDGE, _NEWLINE, _WORD, _OTHER, _FINAL_NEWLINE = range(5)


def _kind(char: str) -> int:
    if char == "\n":
        return _NEWLINE
    return _WORD if char.isalnum() or char == "_" else _OTHER


_ASSERTIONS = {
    (_syntax.AT_BEGINNING, False): lambda before, after: before == _EDGE,
    (_syntax.AT_BEGINNING, True): lambda before, after: before in (_EDGE, _NEWLINE),
    (_syntax.AT_BEGINNING_STRING, False): lambda before, after: before == _EDGE,
    (_syntax.AT_END, False): lambda before, after: after in (_EDGE, _FINAL_NEWLINE),
    (_syntax.AT_END, True): lambda before, after: after in (_EDGE, _NEWLINE, _FINAL_NEWLINE),
    (_syntax.AT_END_STRING, False): lambda before, after: after == _EDGE,
    (_syntax.AT_BOUNDARY, False): lambda before, after: (before == _WORD) != (after == _WORD),
    (_syntax.AT_NON_BOUNDARY, False): lambda before, after: (before == _WORD) == (after == _WORD),
}
_CATEGORIES = {
    _syntax.CATEGORY_DIGIT: str.isdecimal,
    _syntax.CATEGORY_NOT_DIGIT: lambda char: not char.isdecimal(),
    _syntax.CATEGORY_SPACE: str.isspace,
    _syntax.CATEGORY_NOT_SPACE: lambda char: not char.isspace(),
    _syntax.CATEGORY_WORD: lambda char: char.isalnum() or char == "_",
    _syntax.CATEGORY_NOT_WORD: lambda char: not (char.isalnum() or char == "_"),
}


class _State(dict):
    """The positions reached so far. Maps the next character to the next state."""

    __slots__ = ("active", "before")

    def __init__(self, active: int, before: int) -> None:
        super().__init__()
        self.active = active
        self.before = before


_FOUND = _State(0, _EDGE)


class Pattern:
    """A regular expression that is matched in time proportional to the text."""

    def __init__(self, source: str) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            # Python 3.10 only warns about "a(?i)", later versions refuse it.
            warnings.simplefilter("error", DeprecationWarning)
            try:
                tree = _syntax.parse(source)
            except re.error as exc:
                where = "" if exc.pos is None else f" (position {exc.pos})"
                raise ValueError(f"is not a valid regular expression{where}") from None
            except (RecursionError, OverflowError, DeprecationWarning, ValueError):
                raise ValueError("is not a valid regular expression") from None
        flags = tree.state.flags
        self.size = self._size(tree, flags)
        if self.size > MAX_STATES:
            raise ValueError(f"is too complex (limit: {MAX_STATES} states)")
        # A node is ("char", position), ("split", targets), ("assert", test, target) or ("found",).
        self._nodes: list[tuple[Any, ...]] = [("found",)]
        self._after: list[int] = []
        self._sets: dict[tuple[Any, ...], int] = {}
        self._entry = self._sequence(tree, 0, flags)
        # One more bit stands for the start of a match, which may be anywhere.
        self._count = len(self._after)
        self._after.append(self._entry)
        self._tables: dict[tuple[int, int], list[list[int]]] = {}
        self._states: dict[tuple[int, int], _State] = {}
        self._transitions = 0
        if self.search("") is not None:
            raise ValueError("matches empty text, so it would flag every call")

    def _size(self, items: Any, flags: int) -> int:
        """Count the states before building them. ``(a{999}){999}`` is short but not small."""
        if flags & ~_FLAGS:
            raise ValueError("uses a flag that is not supported")
        total = 0
        for op, value in items:
            total += 1
            if op is _syntax.BRANCH:
                total += sum(1 + self._size(item, flags) for item in value[1])
            elif op is _syntax.SUBPATTERN:
                total += self._size(value[3], (flags | value[1]) & ~value[2])
            elif op in (_syntax.MAX_REPEAT, _syntax.MIN_REPEAT):
                low, high, body = value
                copies = low + 1 if high == _syntax.MAXREPEAT else high
                total += copies * (1 + self._size(body, flags))
            elif op not in (_syntax.LITERAL, _syntax.NOT_LITERAL, _syntax.ANY, _syntax.IN, _syntax.AT):
                raise ValueError("uses look-around, a backreference or another unsupported feature")
        return total

    def _node(self, *node: Any) -> int:
        self._nodes.append(node)
        return len(self._nodes) - 1

    def _sequence(self, items: Any, after: int, flags: int) -> int:
        for op, value in reversed(list(items)):
            after = self._item(op, value, after, flags)
        return after

    def _item(self, op: Any, value: Any, after: int, flags: int) -> int:
        if op is _syntax.SUBPATTERN:
            return self._sequence(value[3], after, (flags | value[1]) & ~value[2])
        if op is _syntax.BRANCH:
            return self._node("split", [self._sequence(item, after, flags) for item in value[1]])
        if op is _syntax.AT:
            lines = bool(flags & re.MULTILINE) and value in (_syntax.AT_BEGINNING, _syntax.AT_END)
            return self._node("assert", _ASSERTIONS[value, lines], after)
        if op in (_syntax.MAX_REPEAT, _syntax.MIN_REPEAT):
            low, high, body = value
            start = after
            if high == _syntax.MAXREPEAT:
                targets = [after]
                start = self._node("split", targets)
                targets.append(self._sequence(body, start, flags))
            else:
                for _ in range(high - low):
                    start = self._node("split", [self._sequence(body, start, flags), after])
            for _ in range(low):
                start = self._sequence(body, start, flags)
            return start
        # Everything else consumes one character.
        negated = op is _syntax.NOT_LITERAL
        if op is _syntax.ANY:
            negated, members = True, () if flags & re.DOTALL else ((_syntax.LITERAL, 10),)
        elif op is _syntax.IN:
            negated = value[0][0] is _syntax.NEGATE
            members = tuple(value[negated:])
        else:
            members = ((_syntax.LITERAL, value),)
        key = (negated, bool(flags & re.IGNORECASE), members)
        position = len(self._after)
        self._after.append(after)
        self._sets[key] = self._sets.get(key, 0) | 1 << position
        return self._node("char", position)

    def _mask(self, char: str) -> int:
        """Return the positions that accept a character."""
        mask = 0
        for (negated, ignore_case, members), positions in self._sets.items():
            forms = _cases(char) if ignore_case else {char}
            if any(_is_member(form, members, ignore_case) for form in forms) != negated:
                mask |= positions
        return mask

    def _closure(self, start: int, before: int, after: int) -> int:
        """Return the positions that can read the next character. The last bit is a match."""
        reached, seen, pending = 0, {start}, [start]
        while pending:
            node = self._nodes[pending.pop()]
            if node[0] == "char":
                reached |= 1 << node[1]
                continue
            if node[0] == "found":
                reached |= 1 << self._count
                continue
            if node[0] == "assert":
                targets = [node[2]] if node[1](before, after) else []
            else:
                targets = node[1]
            for target in targets:
                if target not in seen:
                    seen.add(target)
                    pending.append(target)
        return reached

    def _reach(self, state: _State, after: int) -> int:
        """Join the closures of all active positions, eight of them per lookup."""
        tables = self._tables.get((state.before, after))
        if tables is None:
            rows = [self._closure(node, state.before, after) for node in self._after]
            tables = []
            for start in range(0, len(rows), 8):
                table = [0]
                for row in rows[start : start + 8]:
                    table += [row | entry for entry in table]
                tables.append(table)
            self._tables[state.before, after] = tables
        reached = 0
        for table, active in zip(tables, state.active.to_bytes(len(tables), "little")):
            reached |= table[active]
        return reached

    def _step(self, state: _State, char: str, final_newline: bool = False) -> _State:
        kind = _kind(char)
        reached = self._reach(state, _FINAL_NEWLINE if final_newline else kind)
        if reached >> self._count & 1:
            following = _FOUND
        else:
            if self._transitions >= _MAX_TRANSITIONS:
                self._states.clear()
                self._transitions = 0
            key = (reached & self._mask(char) | 1 << self._count, kind)
            following = self._states.get(key)
            if following is None:
                following = self._states[key] = _State(*key)
        self._transitions += 1
        if not final_newline:
            state[char] = following
        return following

    def search(self, text: str) -> int | None:
        """Return where the first match ends."""
        state = _State(1 << self._count, _EDGE)
        for position, char in enumerate(text):
            # $ also matches immediately before a single terminal newline.
            final = char == "\n" and position == len(text) - 1
            following = None if final else state.get(char)
            if following is None:
                following = self._step(state, char, final)
            if following is _FOUND:
                return position
            state = following
        return len(text) if self._reach(state, _EDGE) >> self._count & 1 else None


def _cases(char: str) -> set[str]:
    if char in "iIİı":
        return set("iIİı")
    forms = {char, char.lower(), char.upper(), char.upper().lower(), char.lower().upper()}
    return {form for form in forms if len(form) == 1}


def _is_member(char: str, members: tuple[Any, ...], ignore_case: bool) -> bool:
    for op, value in members:
        if op is _syntax.LITERAL:
            if char == chr(value) or (ignore_case and char in _cases(chr(value))):
                return True
        elif op is _syntax.RANGE:
            if value[0] <= ord(char) <= value[1]:
                return True
        elif _CATEGORIES[value](char):
            return True
    return False


@dataclass(frozen=True)
class CustomRule:
    id: str
    title: str
    severity: Severity
    target: str
    pattern: Pattern
    remediation: str = ""


def _text(where: str, table: dict[str, Any], key: str, limit: int, *, optional: bool = False) -> str:
    if key not in table:
        if optional:
            return ""
        raise ValueError(f"{where}: {key} is missing")
    value = table[key]
    if not isinstance(value, str):
        raise ValueError(f"{where}: {key} must be a string")
    if not value.strip():
        raise ValueError(f"{where}: {key} must not be empty")
    if len(value) > limit:
        raise ValueError(f"{where}: {key} is too long (limit: {limit} characters)")
    return value


def parse_custom_rules(value: Any, builtin_ids: set[str]) -> tuple[CustomRule, ...]:
    """Validate ``[[custom_rules]]``. Errors name the rule and the key, never a pattern or text."""
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError("custom_rules must be an array of tables")
    if len(value) > MAX_RULES:
        raise ValueError(f"custom_rules has too many rules (limit: {MAX_RULES})")
    found: dict[str, CustomRule] = {}
    states = 0
    for number, table in enumerate(value, start=1):
        where = f"custom_rules[{number}]"
        rule_id = _text(where, table, "id", 64)
        if not _ID_RE.fullmatch(rule_id) or mask_credentials(rule_id) != rule_id:
            raise ValueError(
                f"{where}: id must have 3 to 64 capital letters, digits and underscores, "
                "and start with a letter"
            )
        where = f"custom_rules {rule_id}"
        if rule_id in builtin_ids:
            raise ValueError(f"{where}: id belongs to a built-in rule")
        if rule_id in found:
            raise ValueError(f"{where}: id is defined more than once")
        unknown = set(table) - {"id", "title", "severity", "target", "pattern", "remediation"}
        if unknown:
            keys = [key if re.fullmatch(r"[a-z_]{1,32}", key) else "<invalid key>" for key in sorted(unknown)]
            raise ValueError(f"{where}: unknown keys: {', '.join(keys)}")
        title = _text(where, table, "title", MAX_TITLE_CHARS)
        remediation = _text(where, table, "remediation", MAX_REMEDIATION_CHARS, optional=True)
        for key, text in (("title", title), ("remediation", remediation)):
            # Also refuses line breaks, terminal controls and characters that reorder text.
            if not text.isprintable():
                raise ValueError(f"{where}: {key} must be one line of printable text")
        try:
            severity = Severity.parse(_text(where, table, "severity", 20))
        except ValueError:
            choices = ", ".join(level.value for level in Severity)
            raise ValueError(f"{where}: severity must be one of: {choices}") from None
        target = _text(where, table, "target", 20)
        if target not in TARGETS:
            raise ValueError(f"{where}: target must be one of: {', '.join(TARGETS)}")
        source = _text(where, table, "pattern", MAX_PATTERN_CHARS)
        try:
            pattern = Pattern(source)
        except ValueError as exc:
            raise ValueError(f"{where}: pattern {exc}") from None
        states += pattern.size
        if states > MAX_TOTAL_STATES:
            raise ValueError(f"custom_rules are too complex together (limit: {MAX_TOTAL_STATES} states)")
        found[rule_id] = CustomRule(rule_id, title, severity, target, pattern, remediation)
    return tuple(found.values())


def _command(call: ToolCall) -> str:
    if call.tool_name.strip().lower() not in {"bash", "shell", "terminal"}:
        return ""
    for key in ("command", "_raw"):
        if isinstance(call.tool_input.get(key), str):
            return call.tool_input[key]
    return ""


def _paths(call: ToolCall, command: str, directory: str | None, workspace: str | None) -> Iterator[tuple[str, str]]:
    """Yield the written files as (text to match, path as recorded)."""
    recorded = _builtin._structured_write_paths(call)
    if command:
        recorded += _builtin._bash_write_targets(command, directory)
    for raw in recorded:
        if directory is None and not _builtin._ROOTED_PATH_RE.match(raw):
            # Never resolve a recorded path against the folder that the audit runs in.
            yield raw.replace("\\", "/"), raw
            continue
        lexical = _builtin._lexical_path(raw, directory)
        for path in dict.fromkeys((lexical, _builtin._realpath(lexical))):
            text = path.replace("\\", "/")
            root = (workspace or "").replace("\\", "/").rstrip("/")
            if root and _builtin._is_within(path, workspace or ""):
                text = text[len(root) + 1 :]
            yield text, raw


def _evaluate(call: ToolCall, session: Session, active: list[CustomRule], workspace: str | None) -> list[Finding]:
    command = _command(call)
    texts: dict[str, list[tuple[str, str]]] = {"command": [(command, command)] if command else []}
    wanted = {rule.target for rule in active}
    if "path" in wanted:
        texts["path"] = list(_paths(call, command, call.cwd or session.cwd, workspace))
    if "url" in wanted:
        urls = [match[0] for match in _builtin._COMMAND_URL_RE.finditer(command)]
        if isinstance(call.tool_input.get("url"), str):
            urls.append(call.tool_input["url"].strip())
        texts["url"] = [(url, url) for url in urls]
    findings = []
    for rule in active:
        if len(findings) >= MAX_FINDINGS_PER_CALL:
            break
        for text, shown in texts[rule.target]:
            place = rule.pattern.search(text) if text else None
            if place is None:
                continue
            if rule.target == "command":
                excerpt = _builtin._CommandRedactor(shown)(shown, place)
            else:
                excerpt = redact_url(shown) if rule.target == "url" else redact_text(shown, 140)
            location = "command" if command else "file_write" if rule.target == "path" else "tool_input"
            findings.append(_finding(rule, call, location, excerpt))
            # One finding for each rule and call: a baseline could not tell more of them apart.
            break
    return findings


def _finding(rule: CustomRule, call: ToolCall, location: str, excerpt: str) -> Finding:
    evidence = _builtin._call_evidence(call, location, excerpt, f"custom_{rule.target}")
    return Finding(
        rule=rule.id,
        severity=rule.severity,
        category=CATEGORY,
        title=f"{rule.title} [tool: {call.outcome}]",
        description=(
            f"A custom rule from the policy file matched a {rule.target}. "
            f"Tool status: {call.outcome}. Side effects are unverified."
        ),
        evidence=_builtin._CallEvidence(
            **{name: getattr(evidence, name) for name in evidence.__slots__}, tool_status=call.outcome
        ),
        remediation=rule.remediation,
    )


def run_policy_rules(
    sessions: Iterable[Session], policy: Policy, *, builtin_policy: Policy | None = None
) -> list[Finding]:
    """Run the built-in rules and the custom rules of the policy, reading each session once."""
    builtin_policy = builtin_policy or policy
    if not policy.custom_rules:
        return _builtin.run_rules(sessions, builtin_policy)
    active = [rule for rule in policy.custom_rules if rule.id not in policy.disable_rules]
    if not active:
        return _builtin.run_rules(sessions, builtin_policy)
    own: list[Finding] = []
    copies: list[tuple[str | None, list[Finding]]] = []
    originals: set[str | None] = set()

    def checked() -> Iterator[Session]:
        for session in sessions:
            if session.session_id and not session.parse_warnings:
                originals.add(session.session_id)
            workspace = _builtin._workspace_for(session, policy)
            for call in session.tool_calls:
                found = _evaluate(call, session, active, workspace)
                if call.inherited and found:
                    copies.append((call.session_id, found))
                else:
                    own.extend(found)
            yield session

    findings = _builtin.run_rules(checked(), builtin_policy)
    for session_id, found in copies:
        if session_id not in originals:
            own.extend(found)
    for finding in _builtin._dedupe(own):
        finding.severity = policy.severity_overrides.get(finding.rule, finding.severity)
        if finding.severity.rank >= policy.min_severity.rank:
            findings.append(finding)
    from .report import _finding_sort_key

    return sorted(findings, key=_finding_sort_key)
