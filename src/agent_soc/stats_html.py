"""Offline stats page: only the values of the aggregate JSON and fixed labels cross into HTML."""

from __future__ import annotations

from datetime import date, timedelta
from html import escape

from .models import Severity
from .rules import RULES

AGENTS = {
    "claude-code": "Claude Code",
    "codex": "Codex",
    "gemini": "Gemini CLI",
    "copilot": "Copilot CLI",
    "opencode": "OpenCode",
    "cline": "Cline or Roo Code",
}
TITLES = {rule.id: rule.title for rule in RULES}
UNITS = {"h": "hour", "d": "day", "w": "week"}
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()

TOP_RULES = 5
# Columns stay readable on a phone up to about three months. Longer periods use a calendar.
COLUMN_DAYS = 92
LABELLED_COLUMNS = 10
CALENDAR_WEEKS = 54


def _count(number, noun):
    return f"{number:,} {noun}{'' if number == 1 else 's'}"


def _bar(count, peak):
    fill = f'<i style="width:{100 * count / peak:.2f}%"></i>' if count else ""
    return f'<span class="bar">{fill}</span>'


def _severities(counts, peak):
    rows = "".join(
        f'<li class="{level.value}"><span>{level.value.title()}</span> '
        f"<b>{counts[level.value]:,}</b>{_bar(counts[level.value], peak)}</li>"
        for level in Severity
    )
    return f'<ul class="levels" role="list">{rows}</ul>'


def _ranked(counts):
    return sorted(counts, key=lambda rule: (-counts[rule], rule))


def _title(rule):
    return escape(TITLES.get(rule, rule))


def _rules(counts):
    ranked = _ranked(counts)

    def rows(rules, start):
        items = "".join(
            f"<li><span>{_title(rule)}</span> <b>{counts[rule]:,}</b>"
            f"<small>{escape(rule)}</small>{_bar(counts[rule], counts[ranked[0]])}</li>"
            for rule in rules
        )
        return f'<ol class="rules" role="list" start="{start}">{items}</ol>'

    page = rows(ranked[:TOP_RULES], 1)
    rest = ranked[TOP_RULES:]
    if rest:
        page += (
            f"<details><summary>{_count(len(rest), 'more rule')}</summary>"
            f"{rows(rest, TOP_RULES + 1)}</details>"
        )
    return page


def _columns(days, counts, peak):
    labelled = len(days) <= LABELLED_COLUMNS
    step = 1 if labelled else -(-len(days) // 7)
    busiest = max(days, key=lambda day: counts.get(day, 0))
    columns, ticks, month = [], [], None
    for index, day in enumerate(days):
        count = counts.get(day, 0)
        value = f"<b>{count:,}</b>" if count and (labelled or day == busiest) else ""
        fill = f'<i style="height:{100 * count / peak:.2f}%"></i>' if count else ""
        columns.append(
            f'<span title="{day}: {_count(count, "finding")}">{value}{fill}</span>'
        )
        if index % step == 0:
            name = f"{MONTHS[day.month - 1]} " if day.month != month else ""
            month = day.month
            left = 100 * (index + 0.5) / len(days)
            ticks.append(f'<small style="left:{left:.2f}%">{name}{day.day}</small>')
    return (
        f'<div class="columns">{"".join(columns)}</div>'
        f'<div class="ticks">{"".join(ticks)}</div>'
    )


def _calendar(first, last, counts, peak):
    steps = min(4, peak)
    offset = 4 - steps
    legend = ['<span><i class="s0"></i>0</span>']
    for step in range(steps):
        low, high = peak * step // steps + 1, peak * (step + 1) // steps
        label = f"{low:,}" if low == high else f"{low:,}–{high:,}"
        legend.append(f'<span><i class="s{offset + step + 1}"></i>{label}</span>')

    blocks = []
    monday = first - timedelta(first.weekday())
    end = last - timedelta(last.weekday())
    # Skip empty blocks without walking through years of blank days.
    last_week = (end - monday).days // 7
    active = {(last_week - (day - monday).days // 7) // CALENDAR_WEEKS for day in counts}
    for block in sorted(active, reverse=True):
        stop = last_week + 1 - block * CALENDAR_WEEKS
        weeks = min(stop, CALENDAR_WEEKS)
        start = monday + timedelta(weeks=stop - weeks)
        days = [start + timedelta(index) for index in range(7 * weeks)]
        cells, months = [], []
        for index, day in enumerate(days):
            if day.day == 1:
                left = 100 * (index // 7) / weeks
                months.append(
                    f'<small style="left:{left:.2f}%">{MONTHS[day.month - 1]}</small>'
                )
            if not first <= day <= last:
                cells.append("<i></i>")
                continue
            count = counts.get(day, 0)
            size = offset - (-steps * count // peak) if count else 0
            cells.append(
                f'<i class="s{size}" title="{day}: {_count(count, "finding")}"></i>'
            )
        blocks.append(
            f"<p>{max(first, days[0])} to {min(last, days[-1])}</p>"
            f'<div class="calendar" style="max-width:{weeks * 1.4:.1f}rem">'
            f'<div class="ticks">{"".join(months)}</div>'
            f'<div class="cells" style="aspect-ratio:{weeks}/7;'
            f'grid-template-columns:repeat({weeks},1fr)">{"".join(cells)}</div></div>'
        )
    return (
        "".join(blocks)
        + f'<div class="legend">Findings per day: {"".join(legend)}</div>'
    )


def _days(data):
    first = date.fromisoformat(data["start_date"])
    last = max(first, date.fromisoformat(data["end_date"]))
    dated = {
        date.fromisoformat(day): count
        for day, count in data["by_day"].items()
        if day != "unknown"
    }
    # A broken clock must not stretch the chart, so it covers exactly the stated period.
    shown = {day: count for day, count in dated.items() if first <= day <= last}
    if shown:
        peak = max(shown.values())
        busiest = min(day for day, count in shown.items() if count == peak)
        length = (last - first).days + 1
        chart = (
            _columns([first + timedelta(index) for index in range(length)], shown, peak)
            if length <= COLUMN_DAYS
            else _calendar(first, last, shown, peak)
        )
        page = (
            f"<p>{_count(sum(shown.values()), 'finding')} on {_count(len(shown), 'day')}. "
            f"Busiest day: {busiest} with {peak:,}.</p>"
            f'<div role="img" aria-label="Chart of findings per day from {first} to {last}. '
            f'The daily counts below list the same numbers.">{chart}</div>'
        )
    else:
        page = "<p>No findings are dated in this period.</p>"

    notes = []
    early = sum(count for day, count in dated.items() if day < first)
    late = sum(count for day, count in dated.items() if day > last)
    unknown = data["by_day"].get("unknown", 0)
    if early:
        notes.append(
            f"{_count(early, 'finding')} dated before this period."
        )
    if late:
        notes.append(f"{_count(late, 'finding')} dated after this period.")
    if unknown:
        notes.append(f"{_count(unknown, 'finding')} without a usable date.")
    if notes:
        page += f"<p>Not in the chart: {' '.join(notes)}</p>"

    rows = "".join(
        f"<li>{'No usable date' if day == 'unknown' else day} "
        f"<b>{data['by_day'][day]:,}</b></li>"
        for day in sorted(data["by_day"])
    )
    return (
        page + "<details><summary>Daily counts</summary>"
        f'<ul class="dates" role="list">{rows}</ul></details>'
    )


def _agents(agents):
    peak = max(max(row["by_severity"].values()) for row in agents.values())
    cards = []
    for name in sorted(agents):
        row = agents[name]
        high, sessions = row["high_or_critical_sessions"], row["sessions_scanned"]
        top = _ranked(row["by_rule"])[:1]
        frequent = (
            f"Most frequent: {_title(top[0])} ({row['by_rule'][top[0]]:,})"
            if top
            else "No findings"
        )
        partial = (
            f"<p>{_count(row['partial_sessions'], 'session')} read only in part</p>"
            if row["partial_sessions"]
            else ""
        )
        cards.append(
            f"<article><h3>{escape(AGENTS.get(name, name))}</h3>"
            f"<p><strong>{high:,} of {sessions:,}</strong> "
            f"{'session' if sessions == 1 else 'sessions'} with high or critical findings</p>"
            f'<div class="share">{_bar(high, sessions)}</div>'
            f"{_severities(row['by_severity'], peak)}"
            f"<p>{frequent}</p>"
            f"<p>{_count(row['tool_calls_analyzed'], 'tool call')} checked</p>{partial}</article>"
        )
    return "".join(cards)


def _period(data):
    since = data["since"]
    unit = UNITS.get(since[-1])
    if unit:
        number = int(since[:-1])
        name = f"Last {unit}" if number == 1 else f"Last {_count(number, unit)}"
    else:
        name = f"Since {since}"
    return f"{name} · {data['start_date']} to {data['end_date']}, local time"


def _empty_guidance(data):
    """User-friendly guidance for the empty state, matching the text output logic."""
    source = data.get("source") or "unknown"
    # The guidance mirrors _lines() in stats.py: suggest --source all only when not already using it.
    if source == "all":
        return "<p>Try a synthetic audit: <code>agent-soc demo</code>.</p>"
    else:
        return '<p>Try <code>--source all</code>, a longer period with <code>--since 30d</code>, or <code>agent-soc demo</code>.</p>'


def _coverage(data):
    skipped, partial = data["skipped_files"], data["partial_sessions"]
    if not skipped and not partial:
        return "<p>Complete audit: no file was skipped and every session was read in full.</p>"
    parts = []
    if skipped:
        parts.append(f"{_count(skipped, 'file')} could not be read and {'was' if skipped == 1 else 'were'} skipped.")
    if partial:
        parts.append(
            f"{partial:,} of {_count(data['sessions_scanned'], 'session')} "
            f"{'was' if partial == 1 else 'were'} read only in part."
        )
    return (
        f'<p class="warning"><strong>Partial audit.</strong> {" ".join(parts)} '
        "The real numbers can be higher.</p>"
    )


def _section(name, title, body):
    return f'<section aria-labelledby="{name}"><h2 id="{name}">{title}</h2>{body}</section>'


def render(data):
    """Render the page from the version 1 JSON object. The same object gives the same page."""
    sessions, findings = data["sessions_scanned"], data["findings"]
    high = data["high_or_critical_sessions"]
    parts = [HEAD, f"<p>{_period(data)}</p>"]
    if not sessions:
        if data["skipped_files"]:
            parts.append(_coverage(data))
        parts.append(
            _section(
                "empty",
                "No readable sessions in this period",
                _empty_guidance(data),
            )
        )
        return "".join([*parts, FOOT])

    hidden = data["baseline_suppressed"]
    baseline = f"<p>{hidden:,} more hidden by the baseline</p>" if hidden else ""
    parts.append(_coverage(data))
    parts.append(
        '<div class="tiles">'
        f"<div><h2>Sessions scanned</h2><strong>{sessions:,}</strong>"
        f"<p>{_count(data['tool_calls_analyzed'], 'tool call')} checked</p></div>"
        f'<div class="{"alert" if high else "calm"}">'
        f"<h2>Sessions with high or critical findings</h2><strong>{high:,}</strong>"
        f"<p>of {sessions:,} scanned</p>{_bar(high, sessions)}</div>"
        f"<div><h2>Findings</h2><strong>{findings:,}</strong>"
        f"<p>Leads to check, not proof</p>{baseline}</div>"
        "</div>"
    )
    if findings:
        peak = max(data["by_severity"].values())
        parts.append(
            '<div class="pair">'
            + _section(
                "severity",
                "Findings by severity",
                _severities(data["by_severity"], peak),
            )
            + _section("rules", "Most frequent rules", _rules(data["by_rule"]))
            + "</div>"
            + _section("days", "Findings per local day", _days(data))
        )
    else:
        parts.append(
            _section(
                "clear",
                "No findings",
                "<p>The baseline suppressed all matches. This does not prove that the sessions were safe.</p>"
                if hidden else "<p>No rule matched. This does not prove that the sessions were safe.</p>",
            )
        )
    if len(data["by_agent"]) > 1:
        parts.append(
            _section(
                "agents",
                "Compare agents",
                "<p>Severity bars use one scale for all agents.</p>"
                f'<div class="cards">{_agents(data["by_agent"])}</div>',
            )
        )
    return "".join([*parts, FOOT])


HEAD = """<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>agent-soc | Session stats</title>
<style>
:root{color-scheme:light;--page:#eef4f7;--card:#fff;--ink:#10212e;--muted:#4a5f6f;--accent:#0b6b5c;--fill:#12836f;
--line:#c9d7df;--track:#e4ecf1;--critical:#b4232f;--high:#e0701a;--other:#6f8595;--warn:#fff1e4;
--s1:#8fcfc1;--s2:#4fae9b;--s3:#1f8a76;--s4:#075648}
@media screen and (prefers-color-scheme:dark){:root{color-scheme:dark;--page:#09141e;--card:#142534;--ink:#daeaf7;--muted:#a3b9c9;
--accent:#75e6ce;--fill:#45bda5;--line:#34495a;--track:#20374a;--critical:#e5525c;--high:#f79a5c;--other:#7f97a9;--warn:#392c28;
--s1:#2a6b66;--s2:#3a978a;--s3:#54c2ae;--s4:#a3f5e2}}
*{box-sizing:border-box}
body{background:var(--page);color:var(--ink);max-width:60rem;margin:auto;padding:1.25rem 1rem;font:16px/1.45 system-ui,sans-serif;overflow-wrap:anywhere}
header{color:var(--accent);font:14px monospace}
h1,h2,h3,p,ul,ol{margin:0;padding:0}
h1{font-size:2rem;line-height:1.2;margin:.4rem 0}
h2{font-size:1.05rem;margin-bottom:.75rem}
h3{font-size:1rem}
p,small,.legend{color:var(--muted)}
p strong,.warning{color:var(--ink)}
code,small{font:13px monospace}
section,.tiles>div{background:var(--card);border-radius:8px;padding:1rem}
section,.tiles,.pair{margin-top:.75rem}
section p+*{margin-top:.75rem}
.warning{background:var(--warn);border-left:4px solid var(--high);border-radius:8px;padding:.75rem 1rem;margin-top:.75rem}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,14rem),1fr));gap:.75rem}
.tiles h2{font-size:.95rem;font-weight:400;margin:0}
.tiles strong{display:block;font-size:3rem;line-height:1.15}
.tiles .bar{margin-top:.5rem}
.alert{box-shadow:inset 0 4px var(--critical)}
.alert,.share{--fill:var(--critical)}
.pair{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,20rem),1fr));gap:.75rem}
.pair section{margin:0;display:flex;flex-direction:column}
.pair .levels{flex:1;display:grid;align-content:space-between;max-height:22rem}
ul,ol{list-style:none}
b{font-variant-numeric:tabular-nums}
.bar{display:block;height:.6rem;background:var(--track);border-radius:0 4px 4px 0;overflow:hidden}
.bar i{display:block;height:100%;min-width:3px;background:var(--fill);border-radius:0 4px 4px 0}
.levels li{display:grid;grid-template-columns:4rem 4rem 1fr;gap:.75rem;align-items:center;padding:.3rem 0}
.levels b{text-align:right}
.levels li{--fill:var(--other)}
.levels .critical{--fill:var(--critical)}
.levels .high{--fill:var(--high)}
.rules li{display:grid;grid-template-columns:1fr auto;gap:0 .75rem;padding:.3rem 0}
.rules small,.rules .bar{grid-column:1/-1}
.rules .bar{margin-top:.25rem}
details{margin-top:.75rem}
summary{cursor:pointer;color:var(--accent);padding:.4rem 0;width:fit-content}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.columns{display:flex;height:12rem;padding-top:1.5rem;border-bottom:1px solid var(--muted)}
.columns span{flex:1 1 0;min-width:0;display:flex;flex-direction:column;justify-content:flex-end;align-items:center}
.columns b{font-size:13px}
.columns i{flex:none;width:min(24px,75%);min-height:3px;background:var(--fill);border-radius:4px 4px 0 0}
.columns span:hover i{background:var(--accent)}
.ticks{position:relative;height:1.4rem}
.ticks small{position:absolute;white-space:nowrap}
.columns+.ticks small{transform:translateX(-50%);margin-top:.25rem}
@media(max-width:36rem){.calendar small:nth-child(even){display:none}}
.cells{display:grid;grid-auto-flow:column;grid-template-rows:repeat(7,1fr)}
.cells i,.legend i{display:grid;place-items:center}
.cells i:hover{outline:1px solid var(--ink)}
.cells i::before,.legend i::before{content:"";border-radius:15%}
.cells .s0::before,.legend .s0::before{width:16%;height:16%;background:var(--muted)}
.s1::before{width:40%;height:40%;background:var(--s1)}
.s2::before{width:56%;height:56%;background:var(--s2)}
.s3::before{width:72%;height:72%;background:var(--s3)}
.s4::before{width:88%;height:88%;background:var(--s4)}
.legend{display:flex;flex-wrap:wrap;gap:.25rem 1rem;margin-top:.75rem;font-size:14px}
.legend span{display:flex;align-items:center;gap:.25rem}
.legend i{width:1.1rem;height:1.1rem}
.dates{columns:11rem;column-gap:1.5rem}
.dates li{display:flex;justify-content:space-between;gap:.5rem;padding:.15rem 0;border-bottom:1px solid var(--line);break-inside:avoid}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,17rem),1fr));gap:.75rem 1.5rem}
article{border-top:1px solid var(--line);padding-top:.75rem}
article>*+*{margin-top:.5rem}
footer{margin-top:1.25rem}
footer p+p{margin-top:.4rem}
i{print-color-adjust:exact;-webkit-print-color-adjust:exact}
@media print{:root{--page:#fff}body{max-width:none;padding:0}h2,section p{break-after:avoid}section,.tiles>div{border:1px solid var(--line)}
.tiles,.pair,.levels,.rules li,article,.columns,.calendar{break-inside:avoid}}
@media(forced-colors:active){.bar i,.columns i,.cells i::before,.legend i::before{background:CanvasText}
.bar,section,.tiles>div{border:1px solid CanvasText}}
</style>
<header>AGENT-SOC / OFFLINE</header>
<main>
<h1>Session stats</h1>
"""
FOOT = """
</main>
<footer>
<p>Findings are leads to check, not proof. A rule matched text in a session log, and the match can be harmless.
Run <code>agent-soc scan</code> on the sessions to see masked evidence.</p>
<p>Sessions are selected by the date their file last changed. Findings are placed on their local day.</p>
<p>This page holds counts, dates, rule names and agent names only. It has no paths, commands, session IDs or
credentials, runs no scripts and loads nothing from the network. Dates and counts still show when agents were used.</p>
</footer>
"""
