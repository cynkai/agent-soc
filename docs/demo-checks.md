# Replay checks

## Long replay

In Orca Chromium over loopback at 684 CSS px wide, compare #5 and this
revision using `render([demo()]*1666 + [tail])`, where `tail` is another
demo trimmed to its first four calls (10,000 events, 4,998 findings).
Navigation `loadEventEnd` fell from 239 to 41 ms. Setting the range to
317 × i for i=1…30, invoking `oninput()` and reading `body.offsetHeight`
each time took 108 vs 36 ms total (`performance.now`). Document element
count fell from 35,012 to 196 after seeking. Inactive nodes remain in
templates or JS memory; file size and memory still scale with input.
Single local runs measure synchronous layout, excluding subsequent paint.

At 390×844 emulation, Low (0) showed reset guidance, reset then Next
reached finding 4756/4998, body width stayed 390 and Resource Timing
reported zero subresources. The screenshot below refers to the earlier UI.

The previous first run required a checkout and Python tooling before anyone
could inspect a finding. Downloading one standalone file removes that setup.
The useful distinction from a command list is the link between separate
events: review the sensitive read before evaluating the outbound attempt.
Correlation cannot establish which bytes moved or whether the command ran.

Local checks on macOS:

- Fresh Python 3.14 virtual environment, `uv pip install '.[dev]'`, installed
  `agent-soc replay --demo -o docs/demo.html`: six calls, three findings.
- Orca browser over loopback at 960×900: selecting the chain opened event
  5 (README screenshot). At 390×844 mobile emulation the deletion shortcut
  selected 6/6, body width was 390 px and Resource Timing listed zero
  subresources. This is neither a physical phone test nor packet capture.
- `python -m pytest -q`: 96 passed, including malicious input canaries,
  command non-execution, timer delays and byte equality with the download.

GitHub serves the HTML as a file; save it before opening if shown as text.
Browser download policies can prevent local scripts. No user study or
time-to-first-finding measurement was performed. Large sessions still
require scrolling the findings strip; filtering by severity would help.

## Finding search

Open a local replay of `render([demo()] * 1667)` in offline Chromium at
390 × 844. From event 1, search for `s1667 curl possible_exfil` and press
Enter. Focus should land on event 10,001. Escape returns to its chain
finding. Choose Denied to see an empty strip, disabled navigation and
Tool status → All (1). Pressing Escape in the search field, or activating
Reset filter, should restore 5,001 findings, sync counts and focus Severity.

In one local headless run, sequential Next navigation from event 1 took
5,000 scripted clicks to reach that finding on 8ae7ccb. The query above
returned one match. Cycling through `curl`, `s1667 possible` and an empty
query ten times took 0.7 ms median and 1.5 ms maximum per input handler
including a body height read, excluding paint. Load time rose from 37 to
41 ms. The search index uses memory proportional to masked finding text.
No subresources were requested. These timings describe one machine and
fixture, not human navigation time or a performance guarantee.

## Severity filter counts

In the regenerated offline demo, severity options show live counts based on the
current masked search and tool-status filter. The counts stay independent of the
selected severity: choosing a severity narrows the visible findings but does not
change the per-severity totals for the active search/status scope.

Synthetic browser-fixture checks cover count updates, reset, empty results,
keyboard navigation (Next/Previous, Enter to jump, Escape to reset) and confirm
the page remains a local offline artifact with no external requests.

## Rule ID filter

The offline replay controls include a Rule filter populated from finding rule
IDs in the rendered report. It composes with masked search, severity, and tool
status: changing any filter updates visible findings, severity counts, and rule
counts for the active search/severity/status scope while keeping rule-count
labels independent of the selected rule.

Synthetic browser-fixture checks cover rule filtering with masked search,
severity/status integration, empty results, reset, and keyboard navigation
(Next/Previous, Enter to jump to the first match, Escape to reset). The page
remains a local offline artifact with no external requests.
