"""Byte limits shared by transcript detection and parsing."""

import re

MAX_LINE_BYTES = 8 * 1024 * 1024
MAX_FILE_BYTES = 256 * 1024 * 1024
NEWLINE = re.compile(rb"\r\n?|\n")
CHUNK = 64 * 1024
LIMIT_WARNING = "Incomplete audit: JSONL read limit"


def lines(stream, warnings):
    """Yield complete UTF-8 records, preserving universal newline semantics."""
    remaining = MAX_FILE_BYTES
    pending = bytearray()
    after_cr = False
    number = 1
    while True:
        # Probe one extra byte to distinguish exact EOF from a partial audit.
        chunk = stream.read(min(CHUNK, remaining + 1))
        if not chunk:
            if pending:
                yield pending.decode("utf-8", "replace")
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
            yield pending.decode("utf-8", "replace")
            pending.clear()
            number += 1
            start = match.end()
        pending.extend(chunk[start:])
        if len(pending) > MAX_LINE_BYTES:
            warnings.insert(0, f"{LIMIT_WARNING} exceeded at line {number} (line bytes)")
            return
        if overflow:
            warnings.insert(0, f"{LIMIT_WARNING} exceeded after {MAX_FILE_BYTES} file bytes")
            return
