"""Characterization tests for the pure helper functions in
agent_soc.parsers.agents — no source modifications, no session fixtures."""

import pytest

from agent_soc.parsers.agents import (
    _text,
    _tool_name,
    _id,
    _payload_len,
    _output_text,
    _directory,
    _added_text,
    _opencode_time_key,
)


# ────────────────────────────────────────────────────────────────── _text
def test_text_string_returns_itself():
    assert _text("hello") == "hello"


def test_text_none_returns_none():
    assert _text(None) is None


def test_text_int_returns_none():
    assert _text(42) is None


def test_text_list_returns_none():
    assert _text([1, 2, 3]) is None


def test_text_dict_returns_none():
    assert _text({}) is None


# ────────────────────────────────────────────────────────────────── _tool_name
def test_tool_name_normal_string_returns_itself():
    assert _tool_name("exec_command") == "exec_command"


def test_tool_name_empty_string_returns_none():
    assert _tool_name("") is None


def test_tool_name_whitespace_only_returns_none():
    assert _tool_name("   ") is None


def test_tool_name_int_returns_none():
    assert _tool_name(42) is None


def test_tool_name_none_returns_none():
    assert _tool_name(None) is None


# ────────────────────────────────────────────────────────────────── _id
def test_id_nonempty_string_returns_itself():
    assert _id("hello") == "hello"


def test_id_empty_string_returns_none():
    assert _id("") is None


def test_id_integer_returns_string():
    assert _id(42) == "42"


def test_id_bool_returns_none():
    # bool is a subclass of int, so must be explicitly excluded
    assert _id(True) is None
    assert _id(False) is None


def test_id_none_returns_none():
    assert _id(None) is None


def test_id_float_returns_none():
    assert _id(3.14) is None


# ────────────────────────────────────────────────────────────────── _payload_len
@pytest.mark.parametrize(
    "data, expected",
    [
        ("hello", 5),          # ASCII: char count
        ("café", 5),           # non-ASCII: UTF-8 byte count (café = 4 chars, 5 bytes)
        (b"hello", 5),         # bytes
        (bytearray(b"hello"), 5),  # bytearray
        (memoryview(b"hello"), 5),  # memoryview
        (None, 0),             # None
        ([1, 2, 3], 0),        # list
        ({}, 0),               # dict
    ],
)
def test_payload_len(data, expected):
    assert _payload_len(data) == expected


# ────────────────────────────────────────────────────────────────── _output_text
def test_output_text_string_nonempty_returns_string():
    assert _output_text("hello") == "hello"


def test_output_text_string_empty_returns_empty_string():
    assert _output_text("") == ""


def test_output_text_string_none_returns_empty_string():
    assert _output_text(None) == ""


def test_output_text_list_with_blocks_joins_text():
    blocks = [{"text": "a"}, {"text": "b"}]
    assert _output_text(blocks) == "a\nb"


def test_output_text_list_with_empty_text_blocks_filtered():
    blocks = [{"text": ""}, {"text": "b"}]
    assert _output_text(blocks) == "b"


def test_output_text_list_with_none_text_blocks_filtered():
    blocks = [{"text": None}, {"text": "b"}]
    assert _output_text(blocks) == "b"


def test_output_text_list_mixed_empty_and_text():
    # Mix of text blocks with content, empty text, and no text key
    blocks = [
        {"text": "hello"},
        {},
        {"text": ""},
        {"text": "world"},
    ]
    assert _output_text(blocks) == "hello\nworld"


# ────────────────────────────────────────────────────────────────── _directory
def test_directory_normal_path_returns_same():
    assert _directory("/usr/bin") == "/usr/bin"


def test_directory_none_returns_none():
    assert _directory(None) is None


def test_directory_file_url_decodes_path():
    assert _directory("file:///tmp/foo") == "/tmp/foo"


def test_directory_file_url_windows_drive_removes_leading_slash():
    # file:///C:/repo -> C:/repo (the leading / after file:/ is removed for drive letters)
    assert _directory("file:///C:/repo") == "C:/repo"


def test_directory_file_url_with_spaces_and_percent_encoding():
    # file:///repo%20with%20space -> /repo with space (URL-decoded)
    assert _directory("file:///repo%20with%20space") == "/repo with space"


def test_directory_file_url_with_literal_space():
    # file:///repo with space -> /repo with space (URL-decoded)
    assert _directory("file:///repo with space") == "/repo with space"


# ────────────────────────────────────────────────────────────────── _added_text
def test_added_text_basic_diff_only_keeps_plus_lines():
    diff = "--- a/file\n+++ b/file\n@@ -1,3 +1,3 @@\n-old\n+new\n context\n-del2\n"
    assert _added_text(diff) == "++ b/file\nnew"


def test_added_text_only_add_lines_no_header():
    diff = "--- a/file\n    +++ b/file\n@@ -0,0 +1,2 @@\n+a\n+b\n"
    # The +++ header line starts with +, so line[1:] gives "++ b/file"
    assert _added_text(diff) == "a\nb"


def test_added_text_mixed_context_and_delete_only_keeps_adds():
    diff = "--- a/file\n+++ b/file\n@@ -1 +1 @@\n-context\n+add1\n context\n+add2\n-del\n"
    # The +++ header line is kept as "++ b/file", then +add1 and +add2 are included
    assert _added_text(diff) == "++ b/file\nadd1\nadd2"


# ────────────────────────────────────────────────────────────────── _opencode_time_key
def test_opencode_time_key_iso_string():
    # ISO-ish string -> isoformat with microseconds
    result = _opencode_time_key("2024-01-15T10:30:00")
    assert result == "2024-01-15T10:30:00.000000+00:00"


def test_opencode_time_key_numeric_timestamp():
    # Unix timestamp -> isoformat
    result = _opencode_time_key(1705312200)
    assert result == "2024-01-15T09:50:00.000000+00:00"


def test_opencode_time_key_none_returns_none():
    assert _opencode_time_key(None) is None


def test_opencode_time_key_already_iso_preserves_format():
    # If parse_timestamp returns a datetime already at microsecond precision,
    # the isoformat should preserve it.
    result = _opencode_time_key("2024-06-15T08:15:30.123456")
    assert result == "2024-06-15T08:15:30.123456+00:00"
