"""Compare complete scan artifacts across fresh interpreters."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def test_scan_determinism(tmp_path):
    fixtures = Path(__file__).parent / "fixtures"
    roots = [tmp_path / name for name in ("a", "z")]
    for root, kind in zip(roots, ("clean", "suspicious")):
        root.mkdir()
        shutil.copyfile(fixtures / f"claude_code_{kind}.jsonl", root / "é.jsonl")
        (root / "broken.jsonl").write_bytes(b"bad\n")
    with (roots[1] / "é.jsonl").open("ab") as stream:
        stream.write(b"\nbad\n")

    def scan(seed, tz, locale, paths):
        outputs = [tmp_path / name for name in ("report.json", "report.md", "report.sarif", "baseline.json")]
        result = subprocess.run(
            [sys.executable, "-m", "agent_soc", "scan", "--no-config", "--quiet",
             "--fail-on", "high", "--json", outputs[0], "--md", outputs[1],
             "--sarif", outputs[2], "--write-baseline", outputs[3], *paths],
            env=dict(os.environ, PYTHONHASHSEED=seed, TZ=tz, LC_ALL=locale, PYTHONUTF8="1"),
            capture_output=True,
        )
        assert result.returncode == 2, result.stderr
        data, markdown, sarif, baseline = [path.read_bytes() for path in outputs]
        report = json.loads(data)
        assert len(report["warnings"]) >= 2
        assert json.loads(baseline)["fingerprints"]
        stamp = report["generated_at"].encode()
        assert json.loads(sarif)["runs"][0]["invocations"][0]["endTimeUtc"] == stamp.decode()
        assert b"Generated " + stamp in markdown
        return (result.returncode, result.stderr, baseline,
                *(artifact.replace(stamp, b"<time>") for artifact in (data, markdown, sarif)))

    expected = scan("1", "UTC", "C", roots)
    assert scan("1", "UTC", "C", roots) == expected
    assert scan("42", "Asia/Seoul", "C.UTF-8", roots) == expected
    assert scan("99", "America/New_York", "C", roots[::-1]) == expected
