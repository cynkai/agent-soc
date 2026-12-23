# Replay checks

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
