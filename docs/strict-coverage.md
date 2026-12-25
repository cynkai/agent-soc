# Require scan coverage in automation

From the repository root with `agent-soc` installed, run:

```sh
agent-soc scan --summary --strict-coverage --no-config --fail-on high tests/fixtures/claude_code_clean.jsonl
```

The synthetic fixture exits 0 with `"incomplete": false`. Replace the fixture
with a trusted input to apply the same check. `--no-config` skips automatic
project policy loading. `--summary` prints aggregate JSON only; counts may
still reveal sensitive information. When a read limit stops scanning, the
summary includes `"read_limit": true` and the GitHub Action identifies the
cutoff in its job summary. Otherwise the field is omitted. Keep detailed reports private.

| Exit | Meaning for this command |
| --- | --- |
| 0 | Coverage checks passed and no finding reached high severity. |
| 1 | An input or configuration error occurred, a file was skipped, no sessions parsed, records were partially parsed, or any session had zero recognized tool calls. |
| 2 | A finding reached high or critical severity, even if coverage was incomplete. |

Check `incomplete` even on exit 2. Without `--strict-coverage`, partial records
and sessions with zero recognized calls remain warning-only. Strict mode also
works with ordinary reports and `--quiet`. It checks selected inputs using
parser warnings and recognized calls. It cannot detect missing events that
were never recorded or guarantee that all activity was understood.
