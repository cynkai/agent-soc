"""Parser base types."""

from __future__ import annotations


class ParseError(Exception):
    """Raised when a transcript file cannot be parsed at all."""
