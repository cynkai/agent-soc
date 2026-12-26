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
            "command": "agent-soc hook",
            "timeout": 60
          }
        ]
      }
    ]
  }
}
```

## All projects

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

## What you see

If there are findings at or above the selected severity, the hook prints one short message to stderr and exits with code 2.
For SessionEnd, the Claude Code hooks reference says exit code 2 shows stderr to the user.
SessionEnd cannot be blocked.

Example (with `--min-severity medium`):

```text
agent-soc hook: 2 finding(s) at or above the selected severity (high: 1, medium: 1). Details: agent-soc scan --latest or agent-soc replay --latest
```

If coverage is incomplete, the same message says that the results may be partial.

If there are no findings at or above the selected severity, the hook prints nothing and exits 0.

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
- It only supports `SessionEnd`. For any other or missing `hook_event_name`, it prints one fixed error line and exits 1 without scanning.
- Bad or missing hook input, or a missing or unsupported transcript, makes the hook exit with code 1 and print one short error line to stderr.
- For SessionEnd findings, the hook exits 2 so Claude Code shows the stderr message; SessionEnd cannot be blocked. In other cases it never exits 2.
- A wrong hook option exits 1, so a typo in settings does not block another event.
- Large transcripts still follow the normal agent-soc read limits.
