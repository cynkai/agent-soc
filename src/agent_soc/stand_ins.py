"""Tell code and text from the value of a credential field.

A name such as ``token`` or ``password`` is followed by a credential far less
often than by a call, a variable, a type, a path or a message. This decides what
is reported; masking covers all of these values either way.
"""

from __future__ import annotations

import re

# A longer value is always taken for a credential.
_MAX_LENGTH = 300

# Name, the quote behind it, separator, and what opens the value: a quote, a type and a
# quote, or nothing.
_FIELD_RE = re.compile(r"""([\w-]+)(\\{0,7}["']\]?)?(\s*)([:=]?)(\s*)(.*)""", re.S)
_CALL_RE = re.compile(r"([$*&@]?[A-Za-z_][\w$.:!?<>-]*)([(\[{])([^#%^~]*)")
# A call that takes a string, up to the quote.
_STRING_CALL_RE = re.compile(r"[\w$.:!?<>-]+\((?:[\w$.:()=]*[(=])?[a-zA-Z]{0,2}")
# The name of a type or a class.
_TYPE_RE = re.compile(r"[\w.:]*(?:Password|Secret|Token|Key|Credentials?)\)?")
# f"..." with a variable in it, or r"..." with a regular expression.
_TEMPLATE_RE = re.compile(r"""(?i)[fr$][b@]?["'][^"']*[{\\]""")
# A path, or an address. The address of a webhook can hold a credential.
_PATH_RE = re.compile(
    r"(?:~|\.{1,2}|/[A-Z]?[a-z_.-]{2,})/|/[a-z]+:|arn:|[a-z]+://(?!.*(?:@|[^\W_]{16}))"
)
# A shortened value, a regular expression that describes one, a template, a line of a file,
# a constant such as "SET_IN_ENV", a version, a flag, or the public part of a signature.
_NOT_LITERAL_RE = re.compile(
    r"\.{3}|\u2026|\[[^\[\]]*(?:A-Z|a-z|0-9)|^\{\w+\}|:\d+:$"
    r"|^[A-Z]+(?:_[A-Z]+)+$|^\W*\d+(?:\.\d+)+\W*$|^(?:[Tt]rue|[Ff]alse)\b|^A[KS]IA\w{16}/\d{8}/"
)
_MIXED_RE = re.compile(r"[A-Za-z][0-9]|[0-9][A-Za-z]")
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
# A word with a number behind it, or in it as in "k8s".
_NUMBERED_RE = re.compile(r"(?:[A-Z]?[a-z]*|[A-Z]*)\d{1,4}|[A-Za-z]\d{1,2}[A-Za-z]")
_STAND_IN_WORDS = frozenset(
    "password passwd passphrase pwd secret token key credential credentials undefined "
    "test fake mock fixture dummy example required optional".split()
)
# "Password" in other languages, as in `"password": "Passwort"`.
_TRANSLATION_RE = re.compile(
    r"(?i)passwort|kennwort|passord|wachtwoord|contrasenya|adgangskode|salasana|lozink|palavra"
)
# The name of a label or a setting, as in `update_password: "on_create"`.
_LABEL_RE = re.compile(r"(?i)(?:forgot|reset|confirm|repeat|show|hide|request|update).*pass")
# A test result as in "PASS: test_2", or a pass over something as in "2nd pass: ...", but not
# `openssl ... -passin pass:...`.
_PASS_RE = re.compile(r"PASS:\s*[\"']?$|(?<![\w-])\w+ (?i:pass) ?:\s*[\"']?$|pass :$")


def _words(value: str) -> list[str]:
    """Split a name or a phrase into words, or return nothing for a random value."""
    # "OAuth2Client" is a name, but "Admin2026Key" can be a password.
    value = re.sub(r"(?<=[A-Za-z]\d)(?=[A-Z][a-z])|(?<=[A-Za-z]\d\d)(?=[A-Z][a-z])", "-", value)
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


def is_stand_in(text: str, field: int, start: int, end: int, name: str = "") -> bool:
    """Tell whether a credential field holds code or text instead of a credential.

    The field begins at `field`, and its value lies between `start` and `end`. The name
    is only needed when it is not in the field, as in `name: DB_PASSWORD, value: ...`.
    """
    parts = _FIELD_RE.match(text, field, start)
    if not parts:
        return False
    name = name or parts[1]
    if re.match(r"(?i)x-amz-", name):  # of no use without the key that made the signature
        return True
    quote, before, separator, after, opening = parts.groups()[1:]
    value = text[start:end]
    if opening and value[0] == ")":  # the quote closes an earlier string
        return True
    if end - start > _MAX_LENGTH:
        return False
    behind = text[end : end + 80]
    # Issued keys and tokens are random, but people do choose words as a password.
    # "-p" and "-a" are options, as in `sshpass -p ...`, and "BY" is `IDENTIFIED BY '...'`.
    chosen = re.search(r"(?i:passw|phrase|pwd|secret)|^(?:-[ap]|BY)$", name) and not _LABEL_RE.search(name)
    if "-" in value and value.islower() and not re.search(r"(?i)pass|pwd", name):
        chosen = None  # the name of a secret, as in Kubernetes
    if quote and text[field - 1 : field] == " ":
        chosen = None  # a text and its translation, as in `"Old password": "..."`
    if _NOT_LITERAL_RE.search(value) or _PATH_RE.match(value):
        return True
    if _PASS_RE.search(text[max(0, field - 60) : start]):
        return True
    # A sentence can mention "SHA256".
    mixed = _MIXED_RE.search(value) and len(value.split()) < 5
    if not value.isascii():  # another language
        return not mixed
    if opening:
        if re.match(r"\s|[,;]\s", value):  # so does this one
            return True
        if _TEMPLATE_RE.search(opening + value):
            return True
        if re.search(r"\s", value):
            passphrase = chosen and re.fullmatch(r"[a-z]+(?: [a-z]+){3,}", value)
            return not mixed and not (passphrase and _STAND_IN_WORDS.isdisjoint(value.split()))
    else:
        if text.startswith("${", max(0, field - 2)) and value[0] not in "-=":
            return True
        if value[0] in ":([":  # `Token::Kind`, `password: (optional)`
            return True
        # The line ends early, in a string with the text of a file.
        if len(re.split(r"\\+[nrt]", value, maxsplit=1)[0]) < 8:
            return True
        # The field is empty, and the next one follows.
        if ("\n" in after or separator == "=" and after and not before) and re.match(
            r"[A-Za-z_]\w*(?:=[^=]|[:=]$)", value
        ):
            return True
        # A type or a class, as in `private_key: ed25519.Ed25519PrivateKey`.
        if (not chosen or re.search(r"[.:]", value)) and _TYPE_RE.fullmatch(value):
            return True
        if behind[:1] in ("'", '"') and _STRING_CALL_RE.fullmatch(value):
            return True
        call = _CALL_RE.fullmatch(value)
        if (
            call
            # Either name is enough, as in `x9.read()` and `binascii.a2b_hex(...)`.
            and any(_words(re.sub(r"\d", "_", called)) for called in (call[1], call[1].split(".")[-1]))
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
    if not chosen or _TRANSLATION_RE.search(value):
        return True
    if not _STAND_IN_WORDS.isdisjoint(words) or "".join(words) in re.sub(r"[\W_]", "", name).lower():
        return True
    in_code = value[-1] in ")]}:.," or behind[:1] == "," or "\n" in after
    if opening or separator == "=" and not before and not after and not in_code:
        return False
    return in_code or behind.lstrip(" \t")[:1] in tuple(";)]}") or bool(
        re.search(r"\w[_.$]\w|[a-z][A-Z]", value)
        or re.match(r"[ \t]+[A-Za-z]+(?:[ .,]|$)", behind)  # a sentence
    )


def is_sample(value: str) -> bool:
    """Tell whether a key or token that a service issues is shortened or made of words."""
    return bool(_NOT_LITERAL_RE.search(value) or _words(value))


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
