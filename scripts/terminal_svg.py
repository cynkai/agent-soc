"""Draw what `agent-soc demo` prints in a terminal, for the top of the README.

Run `python scripts/terminal_svg.py` after a change of the demo or of the report.
A test compares the picture with the current output.
"""

from __future__ import annotations

import re
import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PICTURE = ROOT / "docs" / "terminal.svg"
sys.path.insert(0, str(ROOT / "src"))

FONT, LINE, LETTER, LEFT, TOP = 14, 21, 8.4, 22, 62
COLORS = {"31": "#ff7b72", "33": "#e3b341", "36": "#56d4dd", "2": "#8b949e"}


def demo_output() -> str:
    from agent_soc.policy import Policy
    from agent_soc.replay import demo
    from agent_soc.report import build_report
    from agent_soc.rules import run_rules
    from agent_soc.text_report import report_to_text

    sessions = [demo()]
    report = build_report(sessions, run_rules(sessions, Policy()), warnings=[])
    return report_to_text(report, width=92, color=True)


def draw(command: str, output: str) -> str:
    lines = [f"\x1b[2m$\x1b[0m \x1b[1m{command}\x1b[0m", "", *output.rstrip("\n").split("\n")]
    plain = [re.sub(r"\x1b\[[\d;]*m", "", line) for line in lines]
    width = round(max(map(len, plain)) * LETTER + 2 * LEFT)
    height = TOP + len(lines) * LINE + 4
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-labelledby="t">',
        f'<title id="t">{escape(f"The output of {command} in a terminal")}</title>',
        f'<rect width="{width}" height="{height}" rx="10" fill="#0d1117"/>',
        *(f'<circle cx="{x}" cy="22" r="6" fill="{fill}"/>'
          for x, fill in ((24, "#ff5f57"), (44, "#febc2e"), (64, "#28c840"))),
        f'<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,\'DejaVu Sans Mono\',monospace" '
        f'font-size="{FONT}" fill="#e6edf3">',
    ]
    for row, line in enumerate(lines):
        spans, column, style = [], 0, ""
        for piece in re.split(r"(\x1b\[[\d;]*m)", line):
            if piece.startswith("\x1b"):
                codes = piece[2:-1].split(";")
                fill = next((COLORS[code] for code in codes if code in COLORS), "")
                style = (f' fill="{fill}"' if fill else "") + (' font-weight="bold"' if "1" in codes else "")
            else:
                text = piece.strip(" ")
                if text:
                    # A fixed place and length, because every computer has another font.
                    x = LEFT + (column + piece.index(text)) * LETTER
                    spans.append(
                        f'<tspan x="{x:.1f}" textLength="{len(text) * LETTER:.1f}" '
                        f'lengthAdjust="spacingAndGlyphs"{style}>{escape(text)}</tspan>'
                    )
                column += len(piece)
        if spans:
            parts.append(f'<text y="{TOP + row * LINE}">{"".join(spans)}</text>')
    return "\n".join([*parts, "</g>", "</svg>"]) + "\n"


if __name__ == "__main__":
    PICTURE.write_text(draw("uvx agent-soc demo", demo_output()), encoding="utf-8")
    print(PICTURE.relative_to(ROOT))
