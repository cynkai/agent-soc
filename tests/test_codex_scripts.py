"""Tools that Codex runs from `exec` scripts, read from the items it records.

Every record is synthetic; no commands are executed.
"""

import json
import re

import pytest

from agent_soc.cli import main
from agent_soc.engine import analyze
from agent_soc.parsers.agents import codex

MARKER = "password=SyntheticMarker12345"
META = {"type": "session_meta", "payload": {"id": "s", "cwd": "/repo"}}


def blocks(*texts):
    return [{"type": "input_text", "text": text} for text in texts]


def script(key="call_1", name="exec"):
    return {"type": "response_item", "payload": {
        "type": "custom_tool_call", "call_id": key, "name": name,
        "input": 'text(await tools.exec_command({cmd: "ls"}))'}}


def printed(key="call_1", *texts):
    return {"type": "response_item", "payload": {
        "type": "custom_tool_call_output", "call_id": key,
        "output": blocks("Script completed\nOutput:\n", *texts)}}


def item(**fields):
    return {"type": "event_msg", "payload": {"type": "item_completed", "item": fields}}


def command(text, key="exec-1", output="", exit_code=0, **fields):
    return item(**{
        "type": "CommandExecution", "id": key, "command": ["/bin/zsh", "-lc", text],
        "cwd": "file:///repo", "exit_code": exit_code, "aggregated_output": output,
        "status": "failed" if exit_code else "completed", **fields})


def patch(changes, key="exec-2", status="completed"):
    return item(type="FileChange", id=key, changes=changes, status=status)


def write(tmp_path, *rows):
    path = tmp_path / "rollout.jsonl"
    path.write_text("".join(json.dumps(row) + "\n" for row in (META, *rows)))
    return path


def listed(path):
    return [(c.line, c.tool_name, c.tool_input.get("command") or c.tool_input.get("file_path"),
             c.outcome) for c in codex(path).tool_calls]


def test_script_is_listed_as_the_command_it_ran(tmp_path):
    path = write(tmp_path, script(), command("cat notes", output=MARKER, exit_code=3,
                                             cwd="file:///repo/a%20b"), printed("call_1", MARKER))
    call, = codex(path).tool_calls
    assert (call.tool_name, call.tool_input["command"], call.cwd) == ("Bash", "cat notes", "/repo/a b")
    assert (call.line, call.result_line, call.result_text) == (3, 3, MARKER)
    assert (call.outcome, call.tool_use_id, call.order) == ("failed", "exec-1", 1)
    # What the script printed repeats the recorded output, so it counts once.
    _, findings, _ = analyze([path])
    assert [(f.rule, f.evidence.line) for f in findings] == [("SECRET_IN_TOOL_OUTPUT", 3)]


def test_everything_a_script_ran_is_listed_in_order(tmp_path):
    changes = {
        "/repo/new.py": {"type": "add", "content": "x"},
        "/repo/old.py": {"type": "update", "unified_diff": "", "move_path": "/repo/moved.py"},
        "/repo/gone.py": {"type": "delete", "content": "y"},
    }
    tool = item(type="McpToolCall", id="exec-3", server="docs", tool="search", status="completed",
                arguments={"q": "x"}, result={"content": [{"type": "text", "text": MARKER}]})
    path = write(tmp_path, script(), command("ls"), patch(changes), tool, printed(),
                 script("call_2"), command("pwd", "exec-4"), printed("call_2"))
    assert listed(path) == [
        (3, "Bash", "ls", "completed"),
        (4, "Write", "/repo/new.py", "completed"),
        (4, "Write", "/repo/old.py", "completed"),
        (4, "Write", "/repo/moved.py", "completed"),
        (5, "mcp__docs__search", None, "completed"),
        (8, "Bash", "pwd", "completed"),
    ]
    session = codex(path)
    assert [c.order for c in session.tool_calls] == [1, 2, 3, 4, 5, 6]
    assert (session.tool_calls[4].tool_input, session.tool_calls[4].result_text) == ({"q": "x"}, MARKER)


def test_command_that_outlives_its_script(tmp_path):
    path = write(tmp_path, script(), printed("call_1", "started"), script("call_2"),
                 command("ls", "exec-2"), printed("call_2"), command("npm test"))
    assert listed(path) == [
        (2, "exec", None, "unknown"), (5, "Bash", "ls", "completed"), (7, "Bash", "npm test", "completed"),
    ]


def test_commands_that_finish_during_a_wait(tmp_path):
    wait = {"type": "response_item", "payload": {
        "type": "function_call", "call_id": "call_2", "name": "wait", "arguments": '{"cell_id": "1"}'}}
    done = {"type": "response_item", "payload": {
        "type": "function_call_output", "call_id": "call_2", "output": blocks(MARKER)}}
    path = write(tmp_path, script(), printed("call_1", "running"), wait,
                 command("npm test", output=MARKER), done)
    assert listed(path) == [(2, "exec", None, "unknown"), (5, "Bash", "npm test", "completed")]
    assert len(analyze([path])[1]) == 1


def test_printed_output_is_scanned_when_nothing_was_recorded(tmp_path):
    _, findings, _ = analyze([write(tmp_path, script(), printed("call_1", "ok", MARKER))])
    assert [(f.rule, f.evidence.line, f.evidence.tool) for f in findings] == [
        ("SECRET_IN_TOOL_OUTPUT", 3, "exec")]


def test_direct_calls_are_not_listed_twice(tmp_path):
    def response(kind, key, **fields):
        return {"type": "response_item", "payload": {"type": kind, "call_id": key, **fields}}

    text = "*** Begin Patch\n*** Add File: a.py\n+x\n*** End Patch"
    path = write(
        tmp_path,
        response("function_call", "c1", name="exec_command", arguments='{"cmd": "false"}'),
        command("false", "c1", exit_code=1, output="recorded"),
        response("function_call_output", "c1", output="shown"),
        response("custom_tool_call", "c2", name="apply_patch", input=text),
        patch({"/repo/a.py": {"type": "add", "content": "x\n"}}, "c2", "declined"),
        response("custom_tool_call_output", "c2", output=""),
    )
    assert listed(path) == [(2, "Bash", "false", "failed"), (5, "Write", "a.py", "denied")]
    assert codex(path).tool_calls[0].result_text == "shown"


def test_command_typed_by_the_user_is_not_an_agent_action(tmp_path):
    path = write(tmp_path, command("chmod 777 x", source="user_shell"), command("ls", "exec-2"))
    assert listed(path) == [(3, "Bash", "ls", "completed")]


def test_items_without_an_id_are_not_joined(tmp_path):
    direct = {"type": "response_item", "payload": {
        "type": "custom_tool_call", "name": "apply_patch", "input": "*** Add File: a.py"}}
    path = write(tmp_path, direct, patch({"/repo/b.py": {"type": "add"}}, None, "failed"))
    assert listed(path) == [(2, "Write", "a.py", "unknown"), (3, "Write", "/repo/b.py", "failed")]


@pytest.mark.parametrize("legacy", [False, True])
def test_declined_command(tmp_path, legacy):
    # Codex records exit code -1 for a command that was refused and never ran.
    if legacy:
        call = {"type": "response_item", "payload": {
            "type": "function_call", "call_id": "c", "name": "exec_command",
            "arguments": '{"cmd": "chmod 777 x"}'}}
        rows = [call, {"type": "event_msg", "payload": {
            "type": "exec_command_end", "call_id": "c", "status": "declined", "exit_code": -1}}]
    else:
        rows = [script(), command("chmod 777 x", exit_code=-1, status="declined"), printed()]
    _, findings, _ = analyze([write(tmp_path, *rows)])
    assert [f.to_dict()["evidence"]["tool_status"] for f in findings] == ["denied"]


@pytest.mark.parametrize("recorded,plain", [
    ("file:///C:/My%20Repo", "C:/My Repo"), ("file:///repo/%EA%B0%80", "/repo/가"),
    ("/repo/plain", "/repo/plain"), (None, "/repo"), (7, "/repo"),
])
def test_recorded_directories(tmp_path, recorded, plain):
    call, = codex(write(tmp_path, command("ls", cwd=recorded))).tool_calls
    assert call.cwd == plain


@pytest.mark.parametrize("fields", [
    {}, {"type": "CommandExecution"}, {"type": "CommandExecution", "command": "ls", "aggregated_output": 5},
    {"type": "FileChange", "changes": ["x"]}, {"type": "FileChange", "changes": {"/repo/a": None}},
    {"type": "McpToolCall", "arguments": None, "result": None, "error": {"message": "no"}},
    {"type": "Reasoning", "id": "r"}, {"type": ["CommandExecution"], "id": ["x"]},
])
def test_unexpected_item_shapes_do_not_stop_the_scan(tmp_path, fields):
    path = write(tmp_path, script(), item(**fields), printed(), command("chmod 777 x", "exec-9"))
    _, findings, warnings = analyze([path])
    assert not warnings
    assert [f.rule for f in findings] == ["PERMISSION_WIDENING"]


def test_replay_marks_the_command_that_matched(tmp_path):
    path = write(tmp_path, script(), command("ls"), command("chmod 777 x", "exec-2", exit_code=1), printed())
    output = tmp_path / "replay.html"
    assert main(["replay", str(path), "-o", str(output)]) == 0
    page = output.read_text()
    assert re.findall(r'data-event="(\d+)"', page) == ["1"]
    assert re.findall(r'data-status="(\w+)"', page) == ["completed", "failed"]
