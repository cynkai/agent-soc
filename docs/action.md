# Audit agent sessions in GitHub Actions

The composite action in [`action.yml`](../action.yml) installs `agent-soc` from
the action checkout, audits session transcripts on the runner, and publishes
aggregate finding counts to the job summary and step outputs. It uploads no
transcripts and sends no telemetry; Python setup and package installation may
require network access.

Copy [session-audit.yml](../examples/session-audit.yml) into `.github/workflows/`
in the repository that contains your transcripts. The example uses `v0.4.1`.
Pin the action by the release tag or commit SHA you have reviewed.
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
      - uses: cynkai/agent-soc@v0.4.1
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
      - uses: cynkai/agent-soc@v0.4.1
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

Use a stricter preset (or `relaxed` to report less):

```yaml
      - uses: cynkai/agent-soc@v0.4.1
        with:
          path: transcripts/
          policy-preset: strict
          fail-on: high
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
| `policy-preset` | empty | Policy preset: `default` (normal rules), `relaxed` (reports less: only medium+ findings and disables the outbound-network rule), or `strict` (reports more: raises severity for sudo, permission widening, git history rewrites, instruction or trusted-automation edits, writes outside the workspace, and outbound network). Empty keeps the default behaviour. When `config` is set, the config overrides the preset (same as the CLI). |
| `baseline` | empty | Baseline JSON file of known findings to suppress. Empty disables baseline suppression. |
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

## Baselines

The `baseline` input needs an agent-soc release after `v0.4.1` (the `v0.4.1`
action does not have this input; GitHub would warn and ignore it).

Use a baseline to suppress findings that were already reviewed. Create it from a
trusted scan:

```bash
agent-soc scan --write-baseline baseline.json transcripts/
```

Commit the file and pass its path:

```yaml
      - uses: cynkai/agent-soc@<release after v0.4.1>
        with:
          path: transcripts/
          baseline: baseline.json
```

When a baseline is applied, only findings not in the baseline count toward
`fail-on`, the step outputs, and the job summary. The summary shows that a
baseline was applied and includes the suppressed count when the scan summary
provides it. A missing, invalid, or unsupported baseline fails the step with a
fixed error message and the scan is not run without it.

The baseline file is read from the checked-out revision. On a pull request,
that means a workflow that checks out the PR branch can be influenced by a PR
that edits the baseline to hide its own findings. To audit against a trusted
baseline, use a copy from the base branch (or another reviewed ref) instead of
the PR copy:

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
      - name: Load trusted baseline
        env:
          BASELINE_PATH: baseline.json
          BASE_REF: ${{ github.event.pull_request.base.sha }}
        run: |
          git show "$BASE_REF:$BASELINE_PATH" > "$RUNNER_TEMP/trusted-baseline.json"
      - uses: cynkai/agent-soc@<release after v0.4.1>
        with:
          baseline: ${{ runner.temp }}/trusted-baseline.json
          fail-on: high
```

If the baseline file is not present on the base branch, `git show` fails and so
does the step. Decide explicitly whether the first audited PR should introduce
the baseline.

A baseline written by agent-soc 0.4.1 or later includes stable tool-call
identities, so it can still match when the transcript path differs on the
runner. A baseline written by 0.4.0 needs the same transcript path to suppress
those findings.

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

## Code Scanning (SARIF)

This action publishes aggregate counts only and does not write or upload SARIF.
To send findings to GitHub Code Scanning, run `agent-soc scan --sarif results.sarif`
and upload the result with `github/codeql-action/upload-sarif`; see the
[SARIF upload example](../README.md#upload-findings-to-github-code-scanning-sarif)
in the README for a copy-paste workflow.
