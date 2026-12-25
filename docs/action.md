# Audit agent sessions in GitHub Actions

The composite action in [`action.yml`](../action.yml) installs `agent-soc` from
the action checkout, audits session transcripts on the runner, and publishes
aggregate finding counts to the job summary and step outputs. It uploads no
transcripts and sends no telemetry; Python setup and package installation may
require network access.

Copy [session-audit.yml](../examples/session-audit.yml) into `.github/workflows/`
in the repository that contains your transcripts. The example uses `v0.2.0`.
To pin that action revision by SHA, use
`cynkai/agent-soc@fb3220f24024500e0ca0d69a388fa6f912407671`.
The older `v0.1.0` tag predates the action.

## Usage

Audit session files changed in a pull request and fail on high findings:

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
      - uses: cynkai/agent-soc@v0.2.0
        id: audit
        with:
          fail-on: high
      - name: Show aggregate counts
        if: always()
        env:
          COUNTS: ${{ steps.audit.outputs.by-severity }}
        run: echo "$COUNTS"
```

Audit one known file or directory instead of changed files:

```yaml
      - uses: cynkai/agent-soc@v0.2.0
        with:
          path: transcripts/session.jsonl
          fail-on: critical
```

Several paths go on separate lines:

```yaml
        with:
          path: |
            transcripts/2026-01.jsonl
            transcripts/opencode.db
            transcripts/archive/
```

Use the outputs in a later step:

```yaml
      - name: Record summary
        if: always()
        env:
          FINDINGS: ${{ steps.audit.outputs.findings }}
          COVERAGE: ${{ steps.audit.outputs.coverage }}
        run: echo "findings=$FINDINGS coverage=$COVERAGE"
```

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | empty | File, directory or database to audit; one path per line. Empty selects changed session files. |
| `changed` | `true` | When `path` is empty, audit session files changed in the push or pull request. |
| `base` | empty | Git revision to diff against. Defaults to the pull request base SHA or the previous push commit, then `HEAD^`. |
| `fail-on` | `high` | Minimum finding severity that fails the job: `none`, `info`, `low`, `medium`, `high`, `critical`. |
| `min-severity` | empty | Only report findings at or above this severity. |
| `workspace` | empty | Allowed workspace root for scope checks. Empty uses each transcript's recorded working directory. |
| `config` | empty | Policy TOML to apply. Empty passes `--no-config`, so discovered global/project policy files are ignored. |
| `strict-coverage` | `false` | Fail when records are partial or a session has no recognized tool calls. |
| `python-version` | `3.12` | Python used to install and run agent-soc. |

## Outputs

| Output | Example | Meaning |
| --- | --- | --- |
| `findings` | `3` | Total findings across audited sessions. |
| `by-severity` | `{"critical":1,"high":1,"low":1}` | Finding counts per severity. |
| `sessions` | `2` | Sessions parsed. |
| `tool-calls` | `14` | Recognized tool calls. |
| `coverage` | `incomplete` | `complete` or `incomplete`. |
| `exit-code` | `2` | agent-soc exit code: `0` clean, `2` threshold met, `1` error. |

The action step fails when `agent-soc` exits `1` or `2`, after writing the
summary and outputs.

## Changed sessions

With no `path`, the action diffs the base revision against `GITHUB_SHA` and
keeps added or modified files ending in `.jsonl`, `.jsonl.zst`, `.db`,
`.sqlite` or `.sqlite3` (the formats `agent-soc scan` reads). Deleted files are
ignored. If no session file changed, the action succeeds with zero counts and a
"nothing to audit" summary.

Shallow checkouts may not contain the base commit. Fetch enough history
(`fetch-depth: 0`), or pass `path` explicitly. The base comes from
`pull_request.base.sha` for pull request events, from `before` for pushes, and
from the `base` input when set.

## Privacy and safety

- The action publishes counts only: sessions, tool calls, findings by severity
  and coverage flags. It never writes transcript text, masked evidence
  excerpts, file paths or credentials to the job summary or outputs.
- `agent-soc` masks sensitive excerpts in its own reports, but this action does
  not publish a report at all.
- The scan's stderr is not echoed because parser diagnostics can contain
  private paths or database error text.
- The action needs no token and no secrets. Use `permissions: contents: read`
  and `persist-credentials: false` on checkout.
- The only third-party action used here is `actions/setup-python`; the package
  install fetches agent-soc's declared dependencies (`zstandard`, and
  `tomli` on Python 3.10 plus build tooling) from the configured package index.
- Counts can still reveal the shape of a session. Treat job logs as you would
  any CI metadata.

## Limitations

- This is a post-hoc audit of recorded transcripts. It cannot block agent
  actions, and no findings does not prove a session was safe.
- Detection is pattern-based and shell analysis is heuristic; see the
  [main README](../README.md#limitations).
- Changed-session selection only sees committed files in the diff. Uncommitted
  or untracked transcripts are not audited unless passed through `path`.
- One OpenCode database may contain many sessions, so a changed database can
  produce findings from older sessions too.
- The action depends on the runner's Git history and Python; it runs where
  `bash`, `git` and Python 3.10+ are available, such as the GitHub-hosted
  Linux, macOS and Windows images.
