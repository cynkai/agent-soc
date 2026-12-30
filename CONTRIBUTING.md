# Contributing to agent-soc

Thanks for helping. This guide covers local setup, the test commands CI runs,
and what a pull request should contain. By participating you agree to the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Bugs and feature requests

Use the issue templates at
<https://github.com/cynkai/agent-soc/issues/new/choose>. For a security
problem, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Development setup

Requires Python 3.10+ (CI tests 3.10 through 3.13) and Git.

```sh
git clone https://github.com/cynkai/agent-soc.git
cd agent-soc
python -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
```

On Windows the interpreter is `.venv\Scripts\python.exe`. The `dev` extra
installs pytest, pyyaml and ruff; runtime dependencies come from `pyproject.toml`.

## Run the tests

```sh
.venv/bin/python -m pytest
```

Useful variations:

```sh
.venv/bin/python -m pytest tests/test_rules.py   # one file
.venv/bin/python -m pytest -v                    # verbose
```

The suite uses only synthetic fixtures in `tests/fixtures/`. Some tests depend
on what is installed: a replay test is skipped when `node` is missing, and the
strict xfails in `tests/test_shell_history.py` record known parser limits, so
an unexpected pass or error there is a signal, not noise.

Check for undefined names and unused code, as the CI lint job does:

```sh
.venv/bin/ruff check .
```

CI (`.github/workflows/ci.yml`) runs `ruff check .` (lint), the pytest suite on
Ubuntu with Python 3.10-3.13, an installed-wheel smoke test on Ubuntu and
Windows plus an sdist install smoke test on Ubuntu, and a composite GitHub
Action smoke test. The test job also runs these CLI smoke checks, which you can
copy locally after installing:

```sh
agent-soc --version
agent-soc rules --json > /dev/null
agent-soc scan tests/fixtures/claude_code_clean.jsonl --quiet --fail-on low
agent-soc scan tests/fixtures/claude_code_suspicious.jsonl --quiet --fail-on high   # expect exit code 2
```

## What to change where

- `src/agent_soc/` - the CLI, parsers, rules, masking, report and replay code
- `tests/` - pytest suite and synthetic fixtures
- `README.md` - what the project is and how to try it. It stays below 150 lines, and a
  test checks that. Everything else goes to `docs/`
- `docs/` - guides. `docs/rules.md` has one row for each rule, `docs/roadmap.md` the
  open work
- `action.yml` and `scripts/github_action.py` - the composite GitHub Action
- `skills/agent-soc/` - the agent skill instructions

Keep changes focused. A bug fix should come with a regression test; a new rule
or parser should come with tests and a short note about expected false
positives and negatives. Update the docs when user-visible behavior changes.

## Data and privacy

Never commit real transcripts, credentials or personal data. Reduce a real
problem to a synthetic example with fake paths and tokens, and put reusable
fixtures in `tests/fixtures/` (the only `*.jsonl` files not ignored by git).
Masking is best-effort, so review any pasted output before sharing it.

## Style

There is no formatter configuration, and ruff only checks correctness (undefined
names, unused code), not style. Match the surrounding code: 4-space indentation, `from __future__ import annotations`
where a module already uses it, and type hints in the same style as the file
you edit. Keep runtime dependencies minimal; test-only tools belong in the
`dev` extra.

## Pull requests

1. Fork the repository or create a branch on it.
2. Make the change, add tests, and run `python -m pytest`.
3. Open a pull request against `main` and fill in the template.
4. Keep the branch up to date and address review comments; the maintainer
   merges with a squash merge once CI is green.

Releases are cut by the maintainer; see [`docs/releasing.md`](docs/releasing.md).
Contributions are accepted under the MIT license, the same as the project.
