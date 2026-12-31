"""Tests for parser base types: StringPool, CallIndex, and ParsedCall status machine."""

from __future__ import annotations

from agent_soc.parsers.base import StringPool, CallIndex, ParsedCall


# ── StringPool ──────────────────────────────────────────────────────────────

def test_string_pool_same_string_returns_same_object() -> None:
    """Two calls with the same string return the identical object (is) and same value."""
    pool = StringPool()
    s1 = pool("hello")
    s2 = pool("hello")
    assert s1 is s2
    assert s1 == "hello"


def test_string_pool_different_strings_are_separate() -> None:
    """Different strings are stored and returned as separate objects."""
    pool = StringPool()
    a = pool("alpha")
    b = pool("beta")
    assert a is not b
    assert a == "alpha"
    assert b == "beta"


def test_string_pool_none_returns_none_not_pulled() -> None:
    """None input returns None and is not stored in the pool."""
    pool = StringPool()
    assert pool(None) is None
    assert pool._values == {}


# ── CallIndex ───────────────────────────────────────────────────────────────

def test_call_index_add_and_get() -> None:
    """After add(sid, key, call), get(sid, key) returns the same call."""
    idx = CallIndex()
    call = ParsedCall("claude-code", "p.jsonl", 1, 1, "Bash", {})
    idx.add("s1", "k1", call)
    assert idx.get("s1", "k1") is call


def test_call_index_blank_or_none_key_ignored() -> None:
    """Empty string, whitespace-only key, or None key: add is ignored, get returns None."""
    idx = CallIndex()
    call = ParsedCall("claude-code", "p.jsonl", 1, 1, "Bash", {})

    # blank key
    idx.add("s1", "", call)
    assert idx.get("s1", "") is None

    # whitespace key
    idx.add("s1", "  ", call)
    assert idx.get("s1", "  ") is None

    # None key
    idx.add("s1", None, call)
    assert idx.get("s1", None) is None


def test_call_index_duplicate_sid_key_invalidates_both() -> None:
    """Same (sid, key) with a second add: both calls become ambiguous/unknown, index stores None."""
    idx = CallIndex()
    call1 = ParsedCall("claude-code", "p.jsonl", 1, 1, "Bash", {})
    call2 = ParsedCall("codex", "q.jsonl", 2, 1, "Bash", {})

    idx.add("s1", "k1", call1)
    idx.add("s1", "k1", call2)

    # Both calls should be invalidated
    assert call1.ambiguous is True
    assert call1.outcome == "unknown"
    assert call1.result_is_error is False
    assert call2.ambiguous is True
    assert call2.outcome == "unknown"
    assert call2.result_is_error is False

    # Index should store None for this pair
    stored = idx.calls["s1", "k1"]
    assert stored is None

    # get should return None
    assert idx.get("s1", "k1") is None

    # blocked should be True
    assert idx.blocked("s1", "k1") is True


def test_call_index_blocked_unregistered_and_none_key() -> None:
    """blocked returns False for unregistered key or None key."""
    idx = CallIndex()

    # Unregistered key
    assert idx.blocked("s1", "unknown") is False

    # None key
    assert idx.blocked("s1", None) is False

    # Key with no sid mapping
    assert idx.blocked(None, "k1") is False


def test_call_index_different_sid_same_key_separate() -> None:
    """Different sid with same key are treated as separate entries."""
    idx = CallIndex()
    call1 = ParsedCall("claude-code", "p.jsonl", 1, 1, "Bash", {})
    call2 = ParsedCall("codex", "q.jsonl", 2, 1, "Bash", {})

    idx.add("s1", "k1", call1)
    idx.add("s2", "k1", call2)

    assert idx.get("s1", "k1") is call1
    assert idx.get("s2", "k1") is call2
    assert idx.blocked("s1", "k1") is False
    assert idx.blocked("s2", "k1") is False


# ── ParsedCall.record_status ────────────────────────────────────────────────

def _make_call() -> ParsedCall:
    """Minimal ParsedCall helper (mirrors task spec)."""
    return ParsedCall("claude-code", "p.jsonl", 1, 1, "Bash", {})


def test_record_status_completed_no_error() -> None:
    """status "completed" → outcome "completed", result_is_error False."""
    c = _make_call()
    c.record_status("completed")
    assert c.outcome == "completed"
    assert c.result_is_error is False


def test_record_status_error_and_failed() -> None:
    """status "error" and "failed" → outcome "failed", result_is_error True."""
    for status in ("error", "failed"):
        c = _make_call()
        c.record_status(status)
        assert c.outcome == "failed"
        assert c.result_is_error is True


def test_record_status_denied_declined_rejected() -> None:
    """status "denied", "declined", "rejected" → outcome "denied", result_is_error True."""
    for status in ("denied", "declined", "rejected"):
        c = _make_call()
        c.record_status(status)
        assert c.outcome == "denied"
        assert c.result_is_error is True


def test_record_status_pending_running_in_progress() -> None:
    """status "pending", "running", "in_progress" → outcome "pending"."""
    for status in ("pending", "running", "in_progress"):
        c = _make_call()
        c.record_status(status)
        assert c.outcome == "pending"
        assert c.result_is_error is False


def test_record_status_unknown_status_no_change() -> None:
    """Unknown status string → outcome stays "unknown", early return."""
    c = _make_call()
    c.record_status("some_random_status")
    assert c.outcome == "unknown"
    assert c.result_is_error is False


def test_record_status_ambiguous_pre_invalidate_no_change() -> None:
    """Pre-invalidate with ambiguous=True: record_status is a no-op."""
    c = _make_call()
    c.invalidate()  # sets ambiguous=True, outcome="unknown"
    c.record_status("completed")
    assert c.ambiguous is True
    assert c.outcome == "unknown"


def test_record_status_completed_exit_code_0_keeps_completed() -> None:
    """status "completed" + exit_code 0 → completed maintained."""
    c = _make_call()
    c.record_status("completed", exit_code=0)
    assert c.outcome == "completed"
    assert c.result_is_error is False


def test_record_status_completed_exit_code_1_invalidates() -> None:
    """status "completed" + exit_code 1 → mismatch, invalidate, outcome "unknown", ambiguous True."""
    c = _make_call()
    c.record_status("completed", exit_code=1)
    assert c.ambiguous is True
    assert c.outcome == "unknown"
    assert c.result_is_error is False


def test_record_status_denied_exit_code_minus1_special_case() -> None:
    """status "denied" + exit_code -1 (Codex refusal) → special exception, stays denied, not invalidated."""
    c = _make_call()
    c.record_status("denied", exit_code=-1)
    assert c.outcome == "denied"
    assert c.result_is_error is True
    # Should NOT be invalidated


def test_record_status_denied_other_exit_code_invalidates() -> None:
    """status "denied" + exit code 0 (or other) → invalidates (mismatch)."""
    c = _make_call()
    c.record_status("denied", exit_code=0)
    assert c.ambiguous is True
    assert c.outcome == "unknown"


def test_record_status_outcome_conflict_precompleted_then_failed() -> None:
    """Pre-set outcome to "completed", then give "failed" status (no exit code) → invalidated."""
    c = _make_call()
    c.outcome = "completed"  # pre-set
    c.result_is_error = False
    c.record_status("failed")
    # Since outcome was "completed" and new status is "failed" without exit_code,
    # the function should detect mismatch and invalidate
    assert c.ambiguous is True
    assert c.outcome == "unknown"


def test_record_status_pending_to_completed_compatible_transition() -> None:
    """"pending" → "completed" compatible transition is reflected."""
    c = _make_call()
    c.record_status("pending")
    assert c.outcome == "pending"
    c.record_status("completed", exit_code=0)
    assert c.outcome == "completed"
    assert c.result_is_error is False


def test_record_status_result_is_error_based_on_outcome() -> None:
    """record_status sets result_is_error based on final outcome."""
    # failed outcome
    c = _make_call()
    c.record_status("failed")
    assert c.result_is_error is True

    # denied outcome
    c = _make_call()
    c.record_status("denied")
    assert c.result_is_error is True

    # completed outcome
    c = _make_call()
    c.record_status("completed", exit_code=0)
    assert c.result_is_error is False

    # pending outcome
    c = _make_call()
    c.record_status("pending")
    assert c.result_is_error is False