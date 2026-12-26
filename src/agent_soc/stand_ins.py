"""Tell code and text from the value of a credential field.

A name such as ``token`` or ``password`` is followed by a credential far less
often than by a call, a variable, a type, a path or a message. This decides what
is reported; masking covers all of these values either way.
"""

from __future__ import annotations

import re

# A longer value is always taken for a credential.
_MAX_LENGTH = 300

# Name, separator, and what opens the value: a quote, a type and a quote, or nothing.
_FIELD_RE = re.compile(r"""["']?([\w-]+)["']?(\s*)([:=])(\s*)(.*)""", re.S)
_CALL_RE = re.compile(r"([$*&@]?[A-Za-z_][\w$.:!?<>-]*)([(\[{])([^#%^~]*)")
# A call that takes a string, up to the quote.
_STRING_CALL_RE = re.compile(r"[\w$.:!?<>-]+\((?:[\w$.:()=]*[(=])?[a-zA-Z]{0,2}")
# f"..." with a variable in it, or r"..." with a regular expression.
_TEMPLATE_RE = re.compile(r"""(?i)[fr$][b@]?["'][^"']*[{\\]""")
_PATH_RE = re.compile(r"(?:~|\.{1,2}|/[A-Z]?[a-z_.-]{2,})/|/[a-z]+:")
# A shortened value, or a regular expression that describes one.
_NOT_LITERAL_RE = re.compile(
    r"^(?:\.{3}|\u2026)|(?:\.{3}|\u2026)\W*$|\[[^\[\]]*(?:A-Z|a-z|0-9)"
)
_MIXED_RE = re.compile(r"[A-Za-z][0-9]|[0-9][A-Za-z]")
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
# A word with a number behind it, or in it as in "k8s".
_NUMBERED_RE = re.compile(r"(?:[A-Z]?[a-z]*|[A-Z]*)\d{1,4}|[A-Za-z]\d{1,2}[A-Za-z]")
_STAND_IN_WORDS = frozenset(
    "password passwd pwd secret token key credential credentials undefined "
    "test fake mock fixture dummy example".split()
)


def _words(value: str) -> list[str]:
    """Split a name or a phrase into words, or return nothing for a random value."""
    parts = [part for part in re.split(r"[\W_]+", value) if part]
    words: list[str] = []
    numbered = 0
    random = False
    for part in parts:
        if _NUMBERED_RE.fullmatch(part):
            numbered += 1
            part = re.sub(r"\d", "", part)
        found = _WORD_RE.findall(part)
        if len("".join(found)) != len(part):
            return []
        # Random letters change between upper and lower case more often than names.
        random |= not 4 * len(found) - 3 <= len(part) <= 20 * len(found)
        words += [word.lower() for word in found]
    random |= sum(map(len, words)) < 3 * len(words)
    # One number is fine, as in "key-v2", but not on its own, as in "abc123".
    if numbered > 1 or numbered == len(parts) or random and _STAND_IN_WORDS.isdisjoint(words):
        return []
    return words


def is_stand_in(text: str, field: int, start: int, end: int) -> bool:
    """Tell whether a credential field holds code or text instead of a credential.

    The field begins at `field`, and its value lies between `start` and `end`.
    """
    parts = _FIELD_RE.match(text, field, start)
    if not parts or end - start > _MAX_LENGTH:
        return False
    name, before, separator, after, opening = parts.groups()
    value = text[start:end]
    behind = text[end : end + 80]
    # Issued keys and tokens are random, but people do choose words as a password.
    chosen = re.search(r"(?i)pass|pwd|secret", name)
    if _NOT_LITERAL_RE.search(value) or _PATH_RE.match(value):
        return True
    mixed = _MIXED_RE.search(value)
    if re.search(r"[^\x00-\u024f]", value):
        return not mixed
    if opening:
        if re.match(r"\s|[,;)]\s", value):  # the quote closes an earlier string
            return True
        if _TEMPLATE_RE.search(opening + value):
            return True
        if re.search(r"\s", value):
            passphrase = chosen and re.fullmatch(r"[a-z]+(?: [a-z]+){3,}", value)
            return not mixed and not (passphrase and _STAND_IN_WORDS.isdisjoint(value.split()))
    else:
        if text.startswith("${", max(0, field - 2)) and value[0] not in "-=":
            return True
        # The field is empty, and the next one follows.
        if ("\n" in after or separator == "=" and after and not before) and re.match(
            r"[A-Za-z_]\w*(?:=[^=]|[:=]$)", value
        ):
            return True
        if behind[:1] in ("'", '"') and _STRING_CALL_RE.fullmatch(value):
            return True
        call = _CALL_RE.fullmatch(value)
        if (
            call
            and _words(re.sub(r"\d", "_", call[1]))
            # It is complete, or a space, a quote or a comma cuts it short.
            and (
                {"(": ")", "[": "]", "{": "}"}[call[2]] in call[3]
                or value[-1] in "([{"
                or behind[:1] not in ("", "\n", "\r")
            )
            and all(_words(part) for part in re.split(r"[\W_]+", call[3]) if len(part) > 7)
        ):
            return True
    words = _words(value)
    if not words:
        return False
    if not chosen:
        return True
    if not _STAND_IN_WORDS.isdisjoint(words) or "".join(words) in re.sub(r"[\W_]", "", name).lower():
        return True
    in_code = value[-1] in ")]}:" or behind[:1] == ","
    if opening or separator == "=" and not before and not after and not in_code:
        return False
    return in_code or behind.lstrip(" \t")[:1] in tuple(";)]}") or bool(
        re.search(r"\w[_.$]\w|[a-z][A-Z]", value)
    )


def looks_random(value: str) -> bool:
    """Tell whether a string in code, such as an argument, can be a credential."""
    return bool(
        re.fullmatch(r"(?!\d{4}-\d\d-\d\dT)[^\s\\{]{12,}", value)
        and _MIXED_RE.search(value)
        and "://" not in value
        and not _NOT_LITERAL_RE.search(value)
        and not _PATH_RE.match(value)
        and not _words(value)
    )
