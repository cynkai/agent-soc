"""Files that Codex and OpenCode write with a patch, and the text that it adds to them.

Every value is synthetic.
"""

import json
import sqlite3
from contextlib import closing

import pytest

from agent_soc.engine import analyze
from agent_soc.report import build_report, report_to_json

OLD, NEW = "password=OldSynthetic12345", "password=NewSynthetic67890"
PATCH = f"""*** Begin Patch
*** Add File: conf/new.ini
+# *** Update File: none
+{NEW}
*** Update File: conf/old.ini
*** Move to: conf/moved.ini
@@ {OLD}
 {OLD}
-{OLD}
+++ {NEW}
*** Delete File: conf/gone.ini
*** Update File: /srv/app.ini
@@
-{OLD}
+enabled=true
*** End of File
*** End Patch
"""
CHANGES = {
    "conf/new.ini": {"type": "add", "content": f"# *** Update File: none\n{NEW}\n"},
    "conf/old.ini": {"type": "update", "move_path": "conf/moved.ini",
                     "unified_diff": f"@@ -1,2 +1,2 @@\n {OLD}\n-{OLD}\n+++ {NEW}\n"},
    "conf/gone.ini": {"type": "delete", "content": OLD},
    "/srv/app.ini": {"type": "update", "move_path": None,
                     "unified_diff": f"@@ -1 +1 @@\n-{OLD}\n+enabled=true\n"},
}


def codex(folder, kind, **payload):
    path = folder / "rollout.jsonl"
    rows = {"type": "session_meta", "payload": {"id": "s", "cwd": "/repo"}}, {"type": kind, "payload": payload}
    path.write_text("\n".join(map(json.dumps, rows)))
    return path


def codex_item(folder):
    return codex(folder, "event_msg", type="item_completed", item={
        "type": "FileChange", "id": "c", "status": "completed", "changes": CHANGES})


def codex_text(folder):
    return codex(folder, "response_item", type="custom_tool_call", call_id="c", name="apply_patch",
                 input=PATCH)


def codex_function(folder):
    return codex(folder, "response_item", type="function_call", call_id="c", name="apply_patch",
                 arguments=json.dumps({"input": PATCH.replace("\n", "\r\n")}))


def opencode_patch(folder, tool="patch"):
    path = folder / "opencode.db"
    part = {"type": "tool", "tool": tool, "callID": "c",
            "state": {"status": "completed", "input": {"patchText": PATCH}}}
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE session(id, directory)")
        db.execute("INSERT INTO session VALUES ('s', '/repo')")
        db.execute("CREATE TABLE part(session_id, data, time_created)")
        db.execute("INSERT INTO part VALUES ('s', ?, 1)", (json.dumps(part),))
        db.commit()
    return path


def opencode_apply_patch(folder):
    return opencode_patch(folder, "apply_patch")


@pytest.mark.parametrize("record", [
    codex_item, codex_text, codex_function, opencode_patch, opencode_apply_patch,
])
def test_added_text_is_checked(tmp_path, record):
    sessions, findings, _ = analyze([record(tmp_path)])
    writes = [(c.tool_name, c.tool_input["file_path"], c.tool_input.get("content", "").split())
              for c in sessions[0].tool_calls]
    assert writes == [
        ("Write", "conf/new.ini", ["#", "***", "Update", "File:", "none", NEW]),
        ("Write", "conf/old.ini", []),
        ("Write", "conf/moved.ini", ["++", NEW]),
        ("Write", "/srv/app.ini", ["enabled=true"]),
    ]
    new, moved, outside = findings
    assert new.rule == moved.rule == "SECRET_IN_FILE_WRITE" and outside.rule == "WRITE_OUTSIDE_WORKSPACE"
    assert "conf/new.ini" in new.description and "conf/moved.ini" in moved.description
    assert "/srv/app.ini" in outside.evidence.excerpt
    assert "Synthetic" not in report_to_json(build_report(sessions, findings))
