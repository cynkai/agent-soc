# Use it in CI

Use this when agent-generated code is proposed in a PR and you also have the
agent session transcript (JSONL/JSONL.zst/SQLite) captured by your workflow.
`agent-soc` audits the recorded session after the fact; it does not block tool
calls at runtime.

**Exit codes (CI gate):** `0` = no findings at/above threshold (and no scan
error), `2` = findings met `--fail-on` threshold, `1` = error (invalid input,
config/baseline error, unreadable/skipped input, or strict-coverage failure).

## Choosing a `--fail-on` threshold

`scan --fail-on <severity>` (default `none`) exits `2` when any finding is at or above the chosen severity (`critical` > `high` > `medium` > `low` > `info`).

- `high` — practical CI gate: block high/critical findings while still reporting lower-severity ones.
- `medium` — stricter gate or scheduled audit when you want earlier signal.
- `low` / `info` — audit mode; review manually because lower-severity rules can be noisy.
- `none` — no finding-based gate; exit code still reports scan errors (`1`).

Pick the lowest severity you are willing to block on, then reduce noise with policy controls (`--min-severity`, rule overrides/disable, baselines) instead of raising the threshold blindly.

## GitHub Actions (copy-paste)

Copy this workflow into `.github/workflows/agent-soc.yml` (also available as
[`examples/session-audit.yml`](../examples/session-audit.yml)).
It uses the composite action in [`action.yml`](../action.yml), which installs
`agent-soc` from the action checkout and publishes aggregate counts only.

```yaml
name: Agent session audit
on: pull_request

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          # Changed-session discovery diffs against the event base.
          fetch-depth: 0
          persist-credentials: false
      - uses: cynkai/agent-soc@v0.5.1
        id: audit
        with:
          fail-on: high
          csv: findings.csv
      - name: Show aggregate counts
        if: always()
        env:
          COUNTS: ${{ steps.audit.outputs.by-severity }}
        run: echo "$COUNTS"
```

Action inputs/outputs (grounded in `action.yml`): `path` (explicit file/dir/db,
one per line; empty = changed session files), `changed`, `base`, `fail-on`
(`none|info|low|medium|high|critical`, default `high`), `min-severity`,
`workspace`, `config`, `policy-preset` (`default|relaxed|strict`), `baseline`,
`strict-coverage`, `csv`, `python-version`. Outputs: `findings`, `by-severity`,
`sessions`, `tool-calls`, `coverage`, `exit-code`, `csv-path`. See
[GitHub Action usage](action.md) for privacy notes and limitations.

## CLI gate (any CI)

```bash
# Install (pinned example)
python -m pip install "agent-soc==0.5.1"

# Fail the job on high/critical findings (exit 2). Exit 1 means scan/config error.
agent-soc scan path/to/session.jsonl --fail-on high --format json --json report.json --md report.md
```

Useful CI options (supported by `scan`): `--fail-on <severity>`, `--quiet`,
`--summary`, `--strict-coverage`, `--baseline FILE`, `--config FILE`,
`--no-config`, `--policy-preset default|relaxed|strict`, `--min-severity`,
`--format json|md|sarif|junit`, and `--json/--md/--sarif/--junit FILE` report
outputs. The repository's own CI runs clean/suspicious fixtures expecting exit
`0` and `2`.

## Upload findings to GitHub Code Scanning (SARIF)

The composite action above publishes aggregate counts only. To show findings in
GitHub Code Scanning, run the CLI to produce a SARIF file and upload it with
[`github/codeql-action/upload-sarif`](https://github.com/github/codeql-action/tree/main/upload-sarif).
`agent-soc scan` exits `0` when clean, `2` when findings meet `--fail-on`, and
`1` on scan/config/input errors; write the SARIF file and upload it before
failing the job so Code Scanning still receives the results.

Copy this workflow into `.github/workflows/agent-soc-sarif.yml` (also available
as [`examples/session-audit-sarif.yml`](../examples/session-audit-sarif.yml)):

```yaml
name: Agent session audit (SARIF)
on: pull_request

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false

      - uses: actions/setup-python@v7
        with:
          python-version: "3.12"

      - name: Install agent-soc
        run: python -m pip install --disable-pip-version-check --no-input "agent-soc==0.5.1"

      - name: Scan session transcript
        id: scan
        shell: bash
        run: |
          set +e
          agent-soc scan --no-config path/to/session.jsonl --fail-on high --sarif results.sarif --quiet
          status=$?
          echo "exit_code=$status" >> "$GITHUB_OUTPUT"
          exit 0

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('results.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif

      - name: Report scan result
        if: steps.scan.outputs.exit_code != '0'
        run: exit "${{ steps.scan.outputs.exit_code }}"
```

Replace `path/to/session.jsonl` with your transcript file, directory, or
OpenCode database path (or pass several paths). The example uses `--no-config`,
`--fail-on high`, and `--sarif` (SARIF 2.1.0); add other supported `scan`
options such as `--config`, `--policy-preset`, `--baseline`, or
`--strict-coverage` as needed.

## Pre-commit hooks

[`.pre-commit-hooks.yaml`](../.pre-commit-hooks.yaml)
defines three local hooks: `agent-soc` scans staged transcripts with
`agent-soc scan --fail-on high --` (exit `2` on high/critical findings),
`agent-soc-mcp` audits `.mcp.json`, and `agent-soc-skill` audits `SKILL.md`
(both with `--fail-on findings`, exit `1` on flags).

```yaml
# .pre-commit-config.yaml in your repository
repos:
  - repo: https://github.com/cynkai/agent-soc
    rev: REPLACE_WITH_TAG_OR_FULL_SHA  # release tag or full commit SHA containing the hooks
    hooks:
      - id: agent-soc
      - id: agent-soc-mcp
      - id: agent-soc-skill
```

```sh
pip install pre-commit
pre-commit install
pre-commit run --all-files   # check existing files once
```

`language: python` installs `agent-soc` from the pinned `rev` into a local
hook environment (installing it may need network access). Only matching staged
files are passed to the CLI (`pass_filenames: true`): `agent-soc` matches
`.jsonl`, `.jsonl.zst`, `.db`/`.sqlite`/`.sqlite3`, `session-*.json`, and
`api_conversation_history.json`; the config-audit hooks match `.mcp.json` and
`SKILL.md` at any depth. To use an already-installed `agent-soc` with a
`repo: local` hook instead, set `language: system` and
`entry: agent-soc scan --fail-on high --`.
