# Claude Code hook

`agent-soc hook` checks one Claude Code session when the session ends.

It reads one SessionEnd hook JSON object from standard input.
It audits only the transcript named by `transcript_path`.
It uses the same audit engine and policy discovery as `agent-soc scan`.

## Project setup

Create `.claude/settings.json` in your project:

```json
{
  "hooks": {
    "SessionEnd": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "agent-soc hook"
          }
        ]
      }
    ]
  }
}
```

## All projects

Add the same block to `~/.claude/settings.json`.

## What you see

If there are findings at or above the selected severity, the hook prints one short message to stderr.
Claude Code shows SessionEnd hook stderr to the user.

Example:

```text
agent-soc hook: 2 finding(s) at or above the selected severity (high: 1, medium: 1). Details: agent-soc scan --latest or agent-soc replay --latest
```

If coverage is incomplete, the same message says that the results may be partial.

If there are no findings at or above the selected severity, the hook prints nothing.

## Change the severity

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
            "command": "agent-soc hook --min-severity medium"
          }
        ]
      }
    ]
  }
}
```

Allowed values: `info`, `low`, `medium`, `high`, `critical`.

## Turn it off

Remove the `agent-soc hook` entry from the settings file.
You can also remove the whole `SessionEnd` block if you do not use other SessionEnd hooks.

## Privacy

- The hook reads only the transcript file named in the hook input.
- It does not send data over the network.
- It does not write report files.
- It does not print transcript text, excerpts, file paths, session names, or values from the hook input.
- The message shows only counts and fixed text.

## Limits

- The hook reads at most 1 MB of hook input from standard input.
- It never exits with code 2, so it does not block Claude Code.
- Bad or missing hook input, or a missing or unsupported transcript, makes the hook exit with code 1 and print one short error line to stderr.
- SessionEnd hooks have a short default time limit in Claude Code. If you need more time for very large sessions, set a per-hook `timeout` or `CLAUDE_CODE_SESSIONEND_HOOKS_TIMEOUT_MS` as described in the Claude Code hooks reference.
- Large transcripts still follow the normal agent-soc read limits.
