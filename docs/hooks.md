# Hooks

`agent-soc hook` runs where an agent asks before it acts:

- **Claude Code**, at two points of a session:
  - **Before a call** (`PreToolUse`): it judges the call and can stop it.
  - **When the session ends** (`SessionEnd`): it checks the whole session and tells you
    if something serious happened.
- **Gemini CLI**, before a call (`BeforeTool`): the same judge, the same rules.

It uses the same rules and policy files as `agent-soc scan`. Install `agent-soc` first,
with `pip install agent-soc` or `uv tool install agent-soc`.

## Stop a call before it runs

Add this to `~/.claude/settings.json`, or to `.claude/settings.json` in one project:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit",
        "hooks": [
          {
            "type": "command",
            "command": "agent-soc hook --min-severity critical",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

A call with a finding of this severity or higher does not run. Claude reads why and can
choose another way:

```text
agent-soc hook: blocked tool call (1 finding(s): REMOTE_CODE_EXECUTION [critical]). Follow the agent-soc policy before running this tool call.
```

- **Start with `critical`.** That stops `curl ... | sh`, an upload of `.env`, `rm -rf ~`,
  a remote shell and a new key in `~/.ssh/authorized_keys`. `high`, the default, also
  stops things that may be right, such as `rm -rf` in another folder.
- **Each call is judged alone.** A rule that needs an earlier call or a result, such as
  `POSSIBLE_EXFIL_CHAIN` or `PROMPT_INJECTION_IN_TOOL_OUTPUT`, works only at the end of
  the session.
- **It is no sandbox.** A script that hides what it does gets through.
- If agent-soc fails or takes longer than the timeout, Claude Code goes on as if there were
  no hook. Add `"onFailure": "block"` next to `"timeout"` to stop the call instead.
- One check takes about 0.1 seconds.
- To allow something for good, turn the rule off or lower its level in a
  [policy file](policy.md).

## Gemini CLI: stop a call before it runs

Gemini CLI asks before it runs a tool. Its hooks reference says a `BeforeTool` hook runs
a command and can deny the call. Add this to `~/.gemini/settings.json`, or to
`.gemini/settings.json` in one project:

```json
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command|write_file|replace",
        "hooks": [
          {
            "type": "command",
            "command": "agent-soc hook --min-severity critical",
            "timeout": 10000
          }
        ]
      }
    ]
  }
}
```

`timeout` is in milliseconds in Gemini CLI, not seconds as in Claude Code. The `matcher`
is a regular expression over the tool names of Gemini CLI.

A call with a finding of this severity or higher does not run. Gemini sees the same
short reason on stderr, from exit code 2:

```text
agent-soc hook: blocked tool call (1 finding(s): REMOTE_CODE_EXECUTION [critical]). Follow the agent-soc policy before running this tool call.
```

- **The same rules and options.** `--min-severity`, `--baseline`, `--policy-preset`,
  `--config` and `--no-config` work as they do below for Claude Code.
- **The names are translated.** `run_shell_command` is judged as `Bash`, `write_file` as
  `Write` and `replace` as `Edit`, the same as in a Gemini recording.
- **An allowed call prints `{}`** on stdout, the JSON Gemini CLI reads as "go on".
- **Errors never stop a call.** Bad hook input, a bad policy file or an unreadable
  baseline exits 1, which Gemini CLI shows as a warning and then runs the call.
- **Only `BeforeTool` here.** The end-of-session audit below describes Claude Code's
  `SessionEnd`.

## Check each session at its end

### One project

Create `.claude/settings.json` in your project:

```json
{
  "hooks": {
    "SessionEnd": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "agent-soc hook",
            "timeout": 60
          }
        ]
      }
    ]
  }
}
```

### All projects

Add the same block to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "SessionEnd": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "agent-soc hook",
            "timeout": 60
          }
        ]
      }
    ]
  }
}
```

`"timeout": 60` raises the per-hook SessionEnd time limit (the hooks reference allows up to 60 seconds). Claude Code waits for the hook when the session closes. A 5 MB synthetic session took about 2.2 seconds and a 26 MB one took about 6 seconds.

### What you see

If there are findings at or above the selected severity, the hook prints one short message to stderr and exits with code 2.
For SessionEnd, the Claude Code hooks reference says exit code 2 shows stderr to the user.
SessionEnd cannot be blocked.

Example (with `--min-severity medium`):

```text
agent-soc hook: 2 finding(s) at or above the selected severity (high: 1, medium: 1). Details: agent-soc scan --latest or agent-soc replay --latest
```

If coverage is incomplete, the same message says that the results may be partial.

If there are no findings at or above the selected severity, the hook prints nothing and exits 0.

### Change the severity

The default is `high`.
To include medium findings too:

```json
{
  "hooks": {
    "SessionEnd": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "agent-soc hook --min-severity medium",
            "timeout": 60
          }
        ]
      }
    ]
  }
}
```

Allowed values: `info`, `low`, `medium`, `high`, `critical`.

## Policy preset, config, and no-config

The hook supports the same policy options as `agent-soc scan`, allowing you to control which policy layer applies:

### `--policy-preset`

Choose a built-in preset as the lowest-precedence policy layer. Recognised values are `default`, `relaxed`, and `strict`. The preset applies before any config file or discovered policies, and CLI options (such as `--min-severity`) still override preset values.

### `--config`

Use a single explicit policy TOML file, without discovering any global or project-level policy files. When used alongside `--policy-preset`, the config overrides the preset.

### `--no-config`

Skip discovery of global (`~/.config/agent-soc/config.toml`) and project (`.agent-soc.toml`) policy files. If `--policy-preset` is also given, the preset still applies. If neither `--policy-preset` nor `--config` is given, and `--no-config` is set, the hook runs with an empty policy (same as no findings being flagged beyond the severity threshold).

Example (use the `strict` preset):

```json
{
  "hooks": {
    "SessionEnd": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "agent-soc hook --policy-preset strict --min-severity medium",
            "timeout": 60
          }
        ]
      }
    ]
  }
}
```

Example (skip all config file discovery):

```json
{
  "hooks": {
    "SessionEnd": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "agent-soc hook --no-config --min-severity medium",
            "timeout": 60
          }
        ]
      }
    ]
  }
}
```

**Important: project policy file**. If the hook reads a policy file from the project directory (`.agent-soc.toml`), it can weaken the audit since project config takes precedence over presets but is overridden by explicit `--config`. To avoid a project policy from applying unintentionally, use `--no-config` or run from a directory without a `.agent-soc.toml`.

Allowed values for `--policy-preset`: `default`, `relaxed`, `strict`.

## Suppress known findings with a baseline

Create a baseline from a session you have reviewed:

```bash
agent-soc scan "$TRANSCRIPT" --write-baseline baseline.json
```

Then pass the same baseline file to the hook:

```json
{
  "hooks": {
    "SessionEnd": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "agent-soc hook --baseline baseline.json",
            "timeout": 60
          }
        ]
      }
    ]
  }
}
```

The hook uses the same secret-free baseline format as `agent-soc scan --baseline`.
Known matching findings are suppressed. Only remaining findings are reported, and
if all findings are suppressed the hook prints nothing and exits 0. When some
findings remain, the short stderr message may append the number of suppressed
findings; it shows counts only, never paths or excerpts.

If the baseline is missing, unreadable, not a regular file, not UTF-8, invalid
JSON (including deeply nested JSON or a wrong schema), or otherwise unsupported,
the hook prints one fixed error line and exits 1 without scanning or reporting.
The error never includes the baseline path, file contents, or exception text.

## Turn it off

Remove the `agent-soc hook` entry from the settings file, or the whole `PreToolUse`,
`BeforeTool` or `SessionEnd` block if it has no other hooks.

## Privacy

- At the end of a session the hook reads only the transcript file named in the hook input.
  Before a call it reads only the hook input.
- It does not send data over the network.
- It does not write report files.
- It does not print transcript text, excerpts, file paths, session names, or values from the hook input.
- It does not print baseline paths or baseline contents; the message shows only counts and fixed text.

## Limits

- The hook reads at most 1 MB of hook input from standard input.
- It supports `PreToolUse` and `SessionEnd` from Claude Code and `BeforeTool` from Gemini
  CLI. For any other or missing `hook_event_name`, it prints one fixed error line and
  exits 1 without scanning.
- Bad or missing hook input, or a missing or unsupported transcript, makes the hook exit with code 1 and print one short error line to stderr.
- With findings the hook exits 2. Before a call this stops the call. At the end of a session it only makes Claude Code show the message. Errors never exit 2, so they never stop a call.
- A wrong hook option exits 1, so a typo in settings does not block another event.
- A missing or invalid `--baseline` file exits 1 with one fixed error line and does not fall back to a scan without a baseline.
- Large transcripts still follow the normal agent-soc read limits.
