import json
import shutil
import subprocess

import pytest

from agent_soc.cli import main


def test_private_replay(tmp_path, capsys):
    payload = "</script><img src=https://evil.invalid>password=privateCanary12345"
    source = tmp_path / "privateCanary.jsonl"
    calls = [
        dict(type="tool_use", name=name, id=str(i), input=data)
        for i, (name, data) in enumerate([
            ("Read", {"file_path": payload}),
            ("Bash", {"command": f"git status; touch {tmp_path}/marker; echo {payload}"}),
            (payload, {}),
        ])
    ]
    source.write_text(json.dumps(dict(type="assistant", sessionId=payload,
                                      message=dict(role="assistant", content=calls))))
    out = tmp_path / "out.html"
    assert main(["replay", str(source), "-o", str(out)]) == 0
    page = out.read_text()
    assert "Read · file 1" in page and "Command · git" in page
    assert "default-src 'none'" in page and page.count("</script>") == 1
    assert not (tmp_path / "marker").exists()
    for text in (page, *capsys.readouterr()):
        assert "privateCanary" not in text and "evil.invalid" not in text
    assert main(["replay", "--demo", "-o", str(out)]) == 2
    assert out.read_text() == page


def test_demo(tmp_path):
    out = tmp_path / "demo.html"
    assert main(["replay", "--demo", "-o", str(out)]) == 0
    page = out.read_text()
    assert "POSSIBLE_EXFIL_CHAIN" in page and "DESTRUCTIVE_RM" in page
    assert "collector.invalid" not in page


@pytest.mark.skipif(not shutil.which("node"), reason="optional JS runtime")
def test_controls(tmp_path):
    out = tmp_path / "demo.html"
    assert main(["replay", "--demo", "-o", str(out)]) == 0
    script = out.read_text().split("<script>")[1].split("</script>")[0]
    subprocess.run(["node", "-e", """
const assert = require('node:assert');
let tick;
const setInterval = fn => tick = fn;
const clearInterval = () => tick = null;
const document = {
  querySelector: () => ({}),
  querySelectorAll: () => Array.from({length:6}, () => ({
    removeAttribute(){}, setAttribute(){}, scrollIntoView(){}
  }))
};
""" + script + """
play.onclick(); tick(); assert.equal(index,1);
play.onclick(); assert.equal(tick,null);
seek.value=4; seek.oninput(); assert.equal(index,4);
play.onclick(); tick(); assert.equal(tick,null);
play.onclick(); assert.equal(index,0);
rows[2].onclick(); assert.equal(index,2); assert.equal(tick,null);
"""], check=True)
