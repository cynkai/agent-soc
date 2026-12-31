"""Byte limits shared by transcript detection and parsing."""

import re

from .base import ParseError

MAX_LINE_BYTES = 8 * 1024 * 1024
MAX_FILE_BYTES = 256 * 1024 * 1024
NEWLINE = re.compile(rb"\r\n?|\n")
CHUNK = 64 * 1024
LIMIT_WARNING = "Incomplete audit: read limit"


_MAX_ENCODING_WARNINGS = 50


def _decode_line(raw: bytearray | bytes, number: int, first: bool, warnings: list[str]) -> str | None:
    """Decode one transcript record; skip malformed UTF-8 with a warning.

    A UTF-8 BOM is accepted only on the first record. Invalid byte sequences
    are not replaced into yielded content because that would silently mutate
    the record and could leak or obscure malformed bytes; the record is skipped
    with an accurate warning instead.
    """
    text: str
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        encoding_warnings = sum(1 for w in warnings if "invalid UTF-8" in w)
        if encoding_warnings < _MAX_ENCODING_WARNINGS:
            warnings.append(f"line {number}: invalid UTF-8 bytes; record skipped")
        elif encoding_warnings == _MAX_ENCODING_WARNINGS:
            warnings.append("additional invalid UTF-8 records omitted (recovery bounded)")
        return None
    if first and text.startswith("\ufeff"):
        text = text[1:]
    return text


def lines(stream, warnings):
    """Yield complete UTF-8 records without their line numbers."""
    for _, text in numbered_lines(stream, warnings):
        yield text


def numbered_lines(stream, warnings):
    """Yield (line number, text) records, preserving universal newline semantics.

    An undecodable record is skipped but still counted, so callers must take
    the number from here: counting the yielded records would point every later
    finding at the wrong transcript line.
    """
    remaining = MAX_FILE_BYTES
    pending = bytearray()
    after_cr = False
    number = 1
    first = True
    while True:
        # Probe one extra byte to distinguish exact EOF from a partial audit.
        failure = None
        try:
            chunk = stream.read(min(CHUNK, remaining + 1))
        except ParseError as exc:
            # A truncated frame can still contain a complete final JSON value.
            # Let the parser validate it, then propagate the coverage failure.
            failure = exc
            chunk = b""
        if not chunk:
            if pending:
                decoded = _decode_line(pending, number, first, warnings)
                if decoded is not None:
                    yield number, decoded
            if failure is not None:
                raise failure
            return
        overflow = len(chunk) > remaining
        if overflow:
            chunk = chunk[:remaining]
        remaining -= len(chunk)
        start = int(after_cr and chunk.startswith(b"\n"))
        after_cr = chunk.endswith(b"\r")
        for match in NEWLINE.finditer(chunk, start):
            if len(pending) + match.start() - start > MAX_LINE_BYTES:
                warnings.insert(0, f"{LIMIT_WARNING} exceeded at line {number} (line bytes)")
                return
            pending.extend(chunk[start:match.start()])
            decoded = _decode_line(pending, number, first, warnings)
            pending.clear()
            if first:
                first = False
            if decoded is not None:
                yield number, decoded
            number += 1
            start = match.end()
        pending.extend(chunk[start:])
        if len(pending) > MAX_LINE_BYTES:
            warnings.insert(0, f"{LIMIT_WARNING} exceeded at line {number} (line bytes)")
            return
        if overflow:
            warnings.insert(0, f"{LIMIT_WARNING} exceeded after {MAX_FILE_BYTES} file bytes")
            return
