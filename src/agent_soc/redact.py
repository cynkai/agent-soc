"""Secret patterns, masking, and privacy helpers.

Nothing in this module performs network I/O. All masking is deterministic and
local so that report excerpts never contain raw credential material.
"""

from __future__ import annotations

import bisect
import os
import re
import string
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from .key_formats import find_keys, is_example
from .models import Severity
from .stand_ins import is_sample, is_stand_in, looks_random

MAX_EXCERPT = 180


_PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----")
# A line of a private key, but not a path or a hash.
_KEY_LINE_RE = re.compile(
    r"(?=[^\s\d]*\d)(?=[^\sa-z]*[a-z])(?=[^\sA-Z]*[A-Z])(?!(?:[\w+]*/){4})[A-Za-z0-9+/]{40}"
)
# The address of a file for which GitHub made a token that is of no other use.
_FILE_ADDRESS_RE = re.compile(r"\.githubusercontent\.com/\S*[?&]jwt=$")
# The token of https://jwt.io, without its header.
_SAMPLE_JWT = ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lI"
_SAMPLE_RE = re.compile(r"(?i)example|placeholder|changeme|your[_-]|dummy|sample|redacted|x{6}")

# People try the rules with a key such as "ghp_abcdefgh...", so only words make a sample of these.
_OFTEN_TRIED = frozenset(
    ("anthropic_api_key", "github_token", "openai_api_key", "slack_token", "stripe_live_key")
)


def _is_sample_match(name: str, m: re.Match[str]) -> bool:
    """Tell whether a known format holds a sample or a public value instead of a credential."""
    text, value = m.string, m[0]
    start, end = m.span()
    if name == "jwt":
        return _SAMPLE_JWT in value or bool(_FILE_ADDRESS_RE.search(text, max(0, start - 1500), start))
    if name == "aws_access_key" and (
        # A signed address or header shows the ID of the key that signed it.
        re.match(r"(?:/|%2F)\d{8}(?:/|%2F)", text[end : end + 14])
        or re.search(r"[?&]AWSAccessKeyId=$", text[max(0, start - 20) : start])
    ):
        return True
    if _SAMPLE_RE.search(value):
        return True
    if name == "aws_access_key":
        return False
    return is_sample(value) if name in _OFTEN_TRIED else is_example(m[1])


GENERIC_CREDENTIAL_NAME = "generic_credential_assignment"
# Where a word begins in a name such as `db_password`, `DB-PASSWORD` or `dbPassword`.
_EDGE = r"(?:(?<![a-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z])))"
# The end of the name of a field. "pass" and "pwd" also end other words, such as "bypass".
_NAME_END = (
    r"(?=[acempst])(?:passw(?:or)?d|passphrase|secret|token|credentials?"
    r"|(?:api|access|account|secret|private|encryption|signing|master)[ _-]?key(?:[_-]?base)?"
    rf"|{_EDGE}(?:pass|pwd))(?:[_-]?\d{{1,2}})?"
)
# A quote, or none. It has backslashes in a string inside another one: `"{\"token\": ...}"`.
_QUOTE = r"""(?:\\{0,7}["'])?"""
_FIELD_RE = re.compile(rf"""(?i){_NAME_END}(?:\\{{0,7}}["']\]?)?\s*(?P<separator>[:=])\s*""")
# The name and the value are two fields, as in `name: DB_PASSWORD, value: ...` and
# `variable "db_password" { default = ... }`. A few other fields can stand between them.
_PAIR_RE = re.compile(
    rf"""(?:name|Name|NAME|key|Key|KEY|variable)(?:(?<=variable)|{_QUOTE}\s{{0,3}}[:=])(?i:\s{{0,3}}{_QUOTE}"""
    rf"""(?P<name>[\w./-]{{0,100}}?{_NAME_END}){_QUOTE}[\s,{{]{{1,40}}"""
    rf"""(?:{_QUOTE}\w{{1,30}}{_QUOTE}\s{{0,30}}[:=]\s{{0,3}}"""
    rf"""(?:\\{{0,7}}["'][^"'\\\r\n]{{0,120}}\\{{0,7}}["']|\w{{1,30}})[\s,]{{1,40}}){{0,3}}"""
    rf"""{_QUOTE}(?P<value>(?:parameter)?(?:value|default)){_QUOTE}\s*(?P<separator>[:=])\s*)"""
)
_NAME_CHARACTERS = string.ascii_letters + string.digits + "_-"
# A namespace, and tokens that stand for a page or a request. These values are not even masked,
# so this must not depend on the text in front of the name: excerpts join lines.
_OTHER_FIELD_RE = re.compile(
    rf"(?i).*pass::|(?:.*{_EDGE}(?:next|prev|previous|first|last|start|starting|end"
    r"|page|pagination|continuation|sync|skip|resume|sequence|forward|backward|idempotency|client[_-]?request)"
    r"|-{0,2}(?:change|lock|creation|(?-i:[Cc]lient(?=T|-))))[_-]?token(?![\w-])"
)

# A YAML block scalar header, such as `password: |`, `db_password: >-` or `token: |2`.
_BLOCK_SCALAR_RE = re.compile(r"[ \t]*[|>][+-]?[1-9]?[ \t]*(?:#[^\r\n]*)?\r?\n")
# The last form is a string inside another one, where "\n" is the end of a line.
_STRING = (
    r"""[a-zA-Z@$]{0,2}(?:"(?P<double>(?:[^"\\\r\n]|\\.)*)"|'(?P<single>(?:[^'\\\r\n]|\\.)*)'"""
    r"""|(?P<slash>\\{1,7})"(?P<escaped>(?:[^"\\\r\n]|(?!(?<!\\)(?P=slash)"|\\+[rn])\\|(?<=\\)")*)(?P=slash)")"""
)
_TYPE = r"(?:&'[a-z]{1,10}[ \t]+)?[A-Za-z_.&<>\[\]?]{1,60}(?:[ \t]*\|[ \t]*[A-Za-z_]{1,60}){0,3}"
# A value is a string or a bare word. A string can have a type in front of it, as in
# `name: str = "..."`, or another operator than ":" and "=".
_VALUE_RE = re.compile(
    rf"(?::=|=>?|:(?:[ \t]*{_TYPE}[ \t]*=)?)\s*{_STRING}"
    rf"""|(?::=|[:=])\s*{_QUOTE}(?P<bare>[^\s"';,]{{8,}})"""
)
# The strings of an expression, with their name if they are the value of a key or an
# argument, and the characters that may end the expression.
_EXPRESSION_RE = re.compile(
    rf"""(?<![\w\\])(?:(?P<quote>{_QUOTE})(?P<name>[\w.-]{{1,60}})(?P=quote)(?::|\s*=>?)\s*)?"""
    + _STRING
    + r"""|[ \t]+|["'()\[\]{},;\r\n]|\\+[rn]"""
)

# The argument of a command.
_ARGUMENT = (
    r"""(?:"(?P<double>[^\s"-][^"\r\n]*)"(?!:)|'(?P<single>[^\s'-][^'\r\n]*)'(?!:)"""
    r"""|(?P<bare>[^\s"'`;|&<>()\\-][^\s"'`;|&<>()]*))"""
)
# An option of a command and its value, also in a list: `--db-password VALUE`, `-Token "VALUE"`,
# `"--api-key", "VALUE"` and `-u USER:VALUE`. A match ends before the name, so that a value with
# an unclosed quote does not hide the next option.
_OPTION_RE = re.compile(
    rf"""(?i)-(?<![\w-]-)(?=-?(?!-|(?:no|ask|show|reset|with|use)-)(?:(?P<name>[\w-]{{0,60}}?{_NAME_END})"""
    r"""|(?P<user>[a-z]{0,5}u|(?:proxy-)?user))(?:[ \t]+|=(?<=user=)|["'],\s*(?=["']))"""
    rf"""{_ARGUMENT})"""
)
# The password behind a short option of some commands, as in `sshpass -p VALUE`, and a value
# that a command stores under a name, as in `aws configure set aws_secret_access_key VALUE`.
_WORDS = r"[ \t](?:[^\r\n;|&]{0,200}?[ \t])??"
_COMMAND_RE = re.compile(
    rf"""(?:sshpass[ \t]+-p[ \t]*|m(?:ysql|ariadb)[\w-]*{_WORDS}-p(?=[^\s-])"""
    rf"""|mongo\w*{_WORDS}-p[ \t]+|docker[ \t]+login{_WORDS}-p[ \t]+|redis-cli{_WORDS}-a[ \t]+"""
    rf"""|curl{_WORDS}-[a-zA-Z]{{0,5}}u[\w.@%+-]{{1,64}}:"""
    rf"""|config(?:ure)?[ \t]+set[ \t]+[^\s"'=]{{0,100}}?(?i:{_NAME_END})[ \t]+"""
    rf"""|(?:zip|unzip)(?:cloak)?{_WORDS}-P[ \t]+"""
    rf"""|7z[0-9A-Za-z]{{0,2}}{_WORDS}-p(?=[^\s-])"""
    rf"""|ldap(?:search|modify|add|delete|whoami|passwd|compare){_WORDS}-w[ \t]+"""
    rf"""|smbclient{_WORDS}-[a-zA-Z]{{0,5}}U[ \t]*[^\s"'`;|&<>()%]{{1,200}}%){_ARGUMENT}"""
)
# `<password>VALUE</password>`, `<string name="api_key">VALUE</string>` in an Android app, and
# `<key>API_KEY</key> <string>VALUE</string>` in a property list.
_ELEMENT_RE = re.compile(
    rf"""(?i)<(?:key>|\w{{1,20}}\s+name=["'])?(?P<name>[\w.:-]{{0,60}}?{_NAME_END})"""
    r"""(?:["']|\s[^<>]{0,200}|</key>\s*<string)?>([^<>\s]{8,300})</"""
)
# `login NAME password VALUE` in a .netrc file, and `PASSWORD 'VALUE'` in SQL.
_LITERAL = r"\s+'([^'\r\n]{8,})'"
_BY = r"(?i:\s+(?:with\s+\S{1,40}\s+)?by)"
_STATEMENT_RE = re.compile(
    rf"""login\s+\S{{1,100}}\s+password\s+([^\s"']\S{{7,}})|password{_LITERAL}|PASSWORD{_LITERAL}"""
    rf"""|identified{_BY}{_LITERAL}|IDENTIFIED{_BY}{_LITERAL}"""
)
# A name and a value as arguments, as in `getenv("API_KEY", "VALUE")`.
_ARGUMENTS_RE = re.compile(
    rf"""(?i)\((?<=\w\()\s{{0,20}}["'](?P<name>[\w./-]{{0,60}}?{_NAME_END})["'],\s{{0,20}}["']([^\s"']{{12,}})["']"""
)

_AUTHORIZATION_RE = re.compile(
    rf"""(?i)\b(?:proxy-)?authorization{_QUOTE}[ \t]*:[ \t]*{_QUOTE}"""
    r"(?:basic|bearer|token|api-?key)[ \t]+([a-z0-9._~+/-]{8,}=*)"
)
# Also in a header with another name.
_BEARER_RE = re.compile(r"Bearer[ \t]+([A-Za-z0-9._~+/-]{16,}=*)")


def _block_scalar_body(text: str, value_start: int, field: int) -> tuple[int, int] | None:
    """Return the span of the indented body of a YAML block scalar at `value_start`."""
    header = _BLOCK_SCALAR_RE.match(text, value_start)
    if header is None:
        return None
    line_start = text.rfind("\n", 0, field) + 1
    base_indent = field - line_start
    cursor = header.end()
    limit = min(len(text), cursor + 4096)
    start = end = -1
    for _ in range(32):
        if cursor >= limit:
            break
        line_end = text.find("\n", cursor, limit)
        if line_end < 0:
            line_end = limit
        line = text[cursor:line_end]
        if not line.strip():
            cursor = line_end + 1
            continue
        indent = len(line) - len(line.lstrip(" \t"))
        if indent <= base_indent:
            break
        if start < 0:
            start = cursor + indent
        end = line_end - 1 if line_end > cursor and text[line_end - 1] == "\r" else line_end
        cursor = line_end + 1
    return (start, end) if start >= 0 else None


def _credential_fields(text: str) -> Iterator[tuple[int, int, int, str]]:
    """Yield the separator, the start and the value of each credential field, and a name outside it."""
    for field in _FIELD_RE.finditer(text):
        before = text[max(0, field.start() - 200) : field.start()]
        name = field.start() - len(before) + len(before.rstrip(_NAME_CHARACTERS))
        if not _OTHER_FIELD_RE.match(text, name, field.end() + 1):
            yield field.start("separator"), name, field.end(), ""


def _credential_pairs(text: str) -> Iterator[tuple[int, int, int, str]]:
    """Yield the same for each value that has its name in another field."""
    for pair in _PAIR_RE.finditer(text):
        if not _OTHER_FIELD_RE.match(text, pair.start("name"), pair.end("name") + 1):
            yield pair.start("separator"), pair.start("value"), pair.end(), pair["name"]


def _strings_in_code(text: str, start: int, spaced: bool) -> Iterator[tuple[int, int, bool]]:
    """Yield the strings of an expression, such as arguments and default values.

    Also tell whether a string can be the value of the field in front of the expression.
    One with a name of its own, as in `id: "..."`, is something else.
    """
    depth = 0
    for token in _EXPRESSION_RE.finditer(text, start):
        character = token[0] if token[0][0] != "\\" or token.lastindex else "\n"
        if token.start() > start + 150:
            return
        if token.lastindex:
            is_key = depth and text[token.end() : token.end() + 1] == ":" or re.search(
                r"[\w)\]]\[$", text[max(0, token.start() - 2) : token.start()]
            )
            if not is_key:
                name = token["name"]
                yield *token.span(token.lastindex), not name or bool(re.search("(?i)value|default", name))
        elif character in "([{":
            depth += 1
        elif character in ")]}" and depth:
            depth -= 1
        elif character in ")]}\"'" or not depth and (character in ",;\r\n" or not spaced):
            return


def _option_values(text: str) -> Iterator[tuple[int, int, int]]:
    """Yield the name and the value of each option that takes a credential."""
    for option in _OPTION_RE.finditer(text):
        name = option.start()
        start, end = option.span(option.lastindex)
        if option["user"]:
            _, colon, password = text[start:end].partition(":")
            if not colon or password.startswith("/"):  # `-u https://...`
                continue
            if password:
                start = end - len(password)
            else:  # `-u VALUE:`
                end -= 1
        elif _OTHER_FIELD_RE.match(text, name, option.end("name")):
            continue
        yield name, start, end


# `htpasswd -b[opts] ... <password>` puts the password as the last argument.
_HTPASSWD_RE = re.compile(
    r"""htpasswd\b[^\r\n;|&]*-[A-Za-z]*b[A-Za-z]*[^\r\n;|&]*[ \t]""" + _ARGUMENT + r"""(?=[ \t]*(?:$|[\r\n;|&]))"""
)

# The forms of credentials without an operator, and words of which a text has one with each form.
_FORMS = (
    (_COMMAND_RE, (
        "sshpass", "mysql", "mariadb", "mongo", "docker", "redis-cli", "curl", "config",
        "zip", "unzip", "7z", "ldapsearch", "ldapmodify", "ldapadd", "ldapdelete",
        "ldapwhoami", "ldappasswd", "ldapcompare", "smbclient",
    )),
    (_HTPASSWD_RE, ("htpasswd",)),
    (_STATEMENT_RE, ("password", "identified")),
    (_ELEMENT_RE, ("</",)),
)


def _named_values(text: str, lowered: str) -> Iterator[tuple[int, int, int]]:
    """Yield the name and the value of each credential without an operator in front of it."""
    yield from _option_values(text)
    for pattern, words in _FORMS:
        if not any(word in lowered for word in words):
            continue
        for match in pattern.finditer(text):
            start, end = match.span(match.lastindex)
            if "name" in pattern.groupindex:
                name = match.start("name")
            else:
                before = text[match.start() : start].rstrip(" \t\r\n=:\"'")
                name = match.start() + len(before.rstrip(_NAME_CHARACTERS))
            if not _OTHER_FIELD_RE.match(text, name, start):
                yield name, start, end


def _credential_spans(text: str) -> Iterator[tuple[int, int, str, Severity, bool]]:
    """Yield the span, name and severity of each value, and whether to report it.

    Code or a placeholder in the place of a value is masked, but not reported.
    The credential can still be a string in this code, as in SecretStr("...").
    """
    lowered = text.lower()
    for header in _AUTHORIZATION_RE.finditer(text) if "authorization" in lowered else ():
        start, end = header.span(1)
        # A character behind it can show that it is shortened, or the start of a template.
        sample = _is_placeholder(header[1]) or is_sample(header[1]) or re.match(r"[\u2026*<${]", text[end : end + 1])
        yield start, end, "authorization", Severity.HIGH, not sample
    for header in _BEARER_RE.finditer(text):
        if looks_random(header[1]):
            yield *header.span(1), "authorization", Severity.HIGH, not _is_placeholder(header[1])
    bare_end = 0
    fields = _credential_fields(text)
    if "value" in lowered or "default" in lowered:
        fields = iter(sorted([*fields, *_credential_pairs(text)]))
    for separator, field, start, name in fields:
        if separator < bare_end - 300:
            # In the middle of a long value, which is masked as a whole. Reading the
            # rest of it again for each field would take quadratic time.
            continue
        if block := _block_scalar_body(text, start, field):
            start, end = block
            code = _is_placeholder(text[start:end]) or is_stand_in(text, field, start, end, name)
            yield start, end, GENERIC_CREDENTIAL_NAME, Severity.MEDIUM, not code
            continue
        expression = end = start
        if value := _VALUE_RE.match(text, separator):
            start, end = value.span(value.lastindex)
            if value["bare"]:
                bare_end = end
        if end - start >= 8:
            code = _is_placeholder(text[start:end]) or is_stand_in(text, field, start, end, name)
            yield start, end, GENERIC_CREDENTIAL_NAME, Severity.MEDIUM, not code
        # A space ends the value in `TOKEN=value command`, but not in code.
        spaced = not re.match(r"=[^\s=>]", text[separator : separator + 2])
        for start, end, is_value in _strings_in_code(text, expression, spaced):
            string = text[start:end]
            if len(string) >= 8:
                reported = is_value and looks_random(string) and not _is_placeholder(string)
                yield start, end, GENERIC_CREDENTIAL_NAME, Severity.MEDIUM, reported
    for field, start, end in _named_values(text, lowered):
        if end - start >= 8:
            code = _is_placeholder(text[start:end]) or is_stand_in(text, field, start, end)
            yield start, end, GENERIC_CREDENTIAL_NAME, Severity.MEDIUM, not code
    for call in _ARGUMENTS_RE.finditer(text):
        if looks_random(call[2]) and not _OTHER_FIELD_RE.match(text, call.start("name"), call.end("name")):
            yield *call.span(2), GENERIC_CREDENTIAL_NAME, Severity.MEDIUM, not _is_placeholder(call[2])


_PEM_MARKER_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----"
    r"|-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----"
)
_PEM_REDACTED = "[REDACTED:private_key_block]"


def _pem_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    start: int | None = None
    for match in _PEM_MARKER_RE.finditer(text):
        if match.group(0).startswith("-----BEGIN"):
            if start is None:
                start = match.start()
        elif start is not None:
            spans.append((start, match.end()))
            start = None
    if start is not None:
        # Mirror the regex ``$``: it matches before a final newline, so an
        # unclosed block keeps that newline.
        end = len(text) - 1 if text.endswith("\n") else len(text)
        spans.append((start, end))
    return spans


_PLACEHOLDER_HINTS = (
    "example",
    "placeholder",
    "changeme",
    "your_",
    "your-",
    "dummy",
    "sample",
    "xxxx",
    "****",
    "<",
    ">",
    "${",
    "{{",
    "os.environ",
    "process.env",
    "getenv",
    "redacted",
    "todo",
)


def _is_placeholder(value: str) -> bool:
    lowered = value.lower().strip("\"'")
    if not lowered or len(set(lowered)) <= 1:
        return True
    if any(hint in lowered for hint in _PLACEHOLDER_HINTS):
        return True
    if lowered.startswith("$") or lowered.startswith("%"):
        return True
    return False


@dataclass(frozen=True)
class SecretMatch:
    name: str
    severity: Severity
    start: int
    end: int
    masked: str


def _known_keys(text: str) -> Iterator[tuple[str, Severity, re.Match[str], bool]]:
    """Yield everything in the form of a known key, and whether it is only a sample."""
    if "PRIVATE KEY" in text:
        for m in _PRIVATE_KEY_RE.finditer(text):
            # Only its first line, or a body such as "...".
            sample = not _KEY_LINE_RE.search(text, m.end(), m.end() + 300)
            yield "private_key_block", Severity.CRITICAL, m, sample
    for name, m in find_keys(text):
        yield name, Severity.HIGH, m, _is_sample_match(name, m)


def find_secrets(text: str) -> list[SecretMatch]:
    """Return non-overlapping secret matches in `text`, with masked values only."""
    if not text:
        return []
    matches: list[SecretMatch] = []
    # Kept spans stay sorted and disjoint, so an overlap check is two bisects.
    # A list of raw spans with a linear scan per candidate is quadratic when a
    # hostile transcript repeats thousands of token-shaped values.
    spans: list[tuple[int, int]] = []

    def overlaps(start: int, end: int) -> bool:
        index = bisect.bisect_left(spans, (start, end))
        if index > 0 and spans[index - 1][1] > start:
            return True
        return index < len(spans) and spans[index][0] < end

    def keep(start: int, end: int) -> None:
        # Matches normally arrive in order, so appending stays O(1); out-of-order
        # spans are rare and fall back to an insertion.
        if spans and start < spans[-1][0]:
            bisect.insort(spans, (start, end))
        else:
            spans.append((start, end))

    for name, severity, m, sample in _known_keys(text):
        if sample or overlaps(m.start(), m.end()):
            continue
        keep(m.start(), m.end())
        matches.append(
            SecretMatch(
                name=name,
                severity=severity,
                start=m.start(),
                end=m.end(),
                masked=_mask_value(m.group(0)),
            )
        )
    for vs, ve, name, severity, reported in _credential_spans(text):
        if not reported or overlaps(vs, ve):
            continue
        keep(vs, ve)
        matches.append(
            SecretMatch(
                name=name,
                severity=severity,
                start=vs,
                end=ve,
                masked="[REDACTED]",
            )
        )
    matches.sort(key=lambda item: item.start)
    return matches


def mask_for_excerpts(text: str, matches: list[SecretMatch]) -> tuple[str, list[int]]:
    """Mask before slicing and map each finding to its marker in the safe text."""
    # Spans are (start, end, replacement). Match spans use named markers so
    # offsets point at a stable redaction label; other spans mask secrets that
    # may not be represented as SecretMatch objects (userinfo URLs, PEM blocks,
    # credential assignments/placeholders).
    spans: list[tuple[int, int, str]] = [
        (m.start, m.end, f"[REDACTED:{m.name}]") for m in matches
    ]
    spans.extend((start, end, _PEM_REDACTED) for start, end in _pem_spans(text))
    # A credential may contain a more specific token, or be a placeholder
    # suppressed by detection. Its entire value still needs masking.
    spans.extend((start, end, f"[REDACTED:{name}]") for start, end, name, *_ in _credential_spans(text))
    # Never copy a URL path back over an overlapping credential span.
    spans.extend((m.start(), m.end(), "[REDACTED:url]") for m in _URL_RE.finditer(text))

    pieces = []
    offsets = []
    cursor = length = index = 0
    for start, end, marker in sorted(spans):
        if start >= cursor:
            pieces.append(text[cursor:start])
            pieces.append(marker)
            position = length + start - cursor
            length = position + len(marker)
        if end <= cursor:
            continue
        # Overlapping spans share the first marker.
        cursor = end
        while index < len(matches) and matches[index].start < end:
            offsets.append(position)
            index += 1
    pieces.append(text[cursor:])
    return "".join(pieces), offsets


def _mask_value(value: str, keep: int = 4) -> str:
    if len(value) <= keep:
        return "*" * len(value)
    return f"{value[:keep]}***[{len(value)} chars]"


# Anchor scheme starts to avoid retrying every suffix of long identifiers.
_URL_RE = re.compile(
    r"""(?i)(?:(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*://|(?<!:)//)"""
    # Require @ in the authority before consuming the rest. This also finds
    # credentialed URLs embedded in an ordinary URL's query string.
    r"""[^\s'"<>/?#@]*@[^\s'"<>]*"""
)


def mask_credentials(snippet: str) -> str:
    """Mask credential shapes without truncating or normalizing metadata."""
    # Find all of them before replacing any, because a marker can take the place of the
    # words that show what follows.
    spans = [(start, end, _PEM_REDACTED) for start, end in _pem_spans(snippet)]
    spans.extend((*m.span(1), "[REDACTED:authorization]") for m in _AUTHORIZATION_RE.finditer(snippet))
    spans.extend((*m.span(), f"[REDACTED:{name}]") for name, _, m, _ in _known_keys(snippet))
    spans.extend((start, end, "[REDACTED:credential]") for start, end, *_ in _credential_spans(snippet))
    spans.extend((*m.span(), redact_url(m[0])) for m in _URL_RE.finditer(snippet))
    return _replace(snippet, spans)


def _replace(text: str, spans: Iterable[tuple[int, int, str]]) -> str:
    """Put a marker in place of each span, and only the first one where spans overlap."""
    pieces = []
    cursor = 0
    for start, end, marker in sorted(spans, key=lambda span: span[0]):
        if start >= cursor:
            pieces += text[cursor:start], marker
        cursor = max(cursor, end)
    return "".join(pieces) + text[cursor:]


def redact_text(text: str, max_len: int = MAX_EXCERPT, around: int | None = None) -> str:
    """Redact known secret shapes and return a single-line, length-capped excerpt.

    If `around` is given, the excerpt is centered on that character offset.
    """
    if not text:
        return ""
    # Only a bounded window is ever visible, so never run the masking regexes
    # over a whole multi-megabyte payload: that is linear per call but called
    # once per match. Extra context lets patterns that span the cut still match.
    if around is None:
        start = 0
        end = min(len(text), max_len + 4096)
    else:
        start = max(0, around - max_len // 3)
        end = min(len(text), start + max_len)
        if end == len(text):
            start = max(0, end - max_len)

    # The end of a line can also be the end of a credential, so join the lines afterwards.
    snippet = mask_credentials(text[start:end])
    snippet = re.sub(r"\s+", " ", snippet).strip()
    truncated = len(snippet) > max_len
    if truncated:
        snippet = snippet[: max_len - 1] + "…"
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(text) and not truncated else ""
    return f"{prefix}{snippet}{suffix}"


def redact_url(url: str) -> str:
    """Keep scheme/host/path only; drop userinfo, query, and fragment."""
    raw = url.strip()
    try:
        parts = urlsplit(raw)
    except ValueError:
        return "[unparseable-url]"
    # Scheme-relative URLs (//host/...) parse with an empty scheme but a valid
    # hostname; preserve them without reintroducing userinfo. A token in front of
    # the scheme is part of it, and no longer a known one in lower case.
    scheme = raw[: len(parts.scheme)]
    if not parts.hostname:
        return "[unparseable-url]"
    if not scheme and not raw.startswith("//"):
        return "[unparseable-url]"
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = parts.hostname
    if ":" in netloc:
        netloc = f"[{netloc}]"
    if port is not None:
        netloc = f"{netloc}:{port}"
    # Mask first, because a shortened token may no longer match its pattern. The address of
    # a webhook is a secret from the host on.
    host = urlunsplit((scheme, netloc, "", "", ""))
    query_marker = "?[redacted]" if parts.query else ""
    return redact_text(host + parts.path, max_len=len(host) + 60) + query_marker


def compact_path(path: str | None) -> str:
    """Display paths relative to $HOME when possible."""
    if not path:
        return ""
    try:
        home = os.path.expanduser("~")
        expanded = os.path.expanduser(path)
        if expanded == home:
            return "~"
        if expanded.startswith(home + os.sep):
            return "~" + expanded[len(home) :]
    except Exception:  # pragma: no cover - defensive
        return path
    return path
