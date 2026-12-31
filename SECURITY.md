# Security policy

agent-soc reads untrusted agent transcripts, so a malformed or hostile input
that crashes the tool, escapes masking or writes outside the requested output
path is a security bug. This page explains what is supported and how to report
a problem privately.

## Supported versions

agent-soc is pre-1.0 (0.x). Only the newest release and the `main` branch get
security fixes; there are no long-term support branches yet. Please reproduce
on the latest `main` or the newest release before reporting.

| Version | Supported |
| --- | --- |
| `main` (development) | Yes, fixes land here first |
| Latest 0.x release | Yes |
| Older 0.x releases | No, upgrade instead |

## Reporting a vulnerability

**Do not open a public issue, pull request, or discussion for a vulnerability.**

1. Preferred: use GitHub private vulnerability reporting at
   <https://github.com/cynkai/agent-soc/security/advisories/new> (also linked
   from the repository's [Security tab](https://github.com/cynkai/agent-soc/security)
   as **Report a vulnerability**, when enabled).
2. If private reporting is not available, contact the maintainer through
   [@cynkai on GitHub](https://github.com/cynkai) to arrange a private channel
   before sharing details.

Please include what you can:

- agent-soc version (`agent-soc --version`) and how it was installed
- Python version and operating system
- the affected command or component (`scan`, `replay`, the MCP server, config
  audit or the GitHub Action)
- a minimal reproduction, ideally from a **synthetic** transcript
- the impact you see: a crash, a masking bypass, a path escape, leaked data,
  code execution from a crafted transcript, and so on

Never attach real session transcripts, API keys, private keys or other live
credentials. The scanner masks known secret formats, but masking is
best-effort by design; a bug report is not a safe place for real secrets.
Replace values with obvious fakes and keep the example as small as possible.

## What to expect

This is a small, maintainer-run project without a paid bounty or a guaranteed
response time. We will acknowledge the report as soon as we can, investigate
privately, keep you updated, and credit you in the fix notes if you want.
Please allow a reasonable window for a fix before public disclosure.

## Scope

In scope: the `agent-soc` CLI and library in this repository, including the
parsers, masking, replay output, MCP server, config audit and the composite
GitHub Action.

Out of scope: a rule producing a false positive or a false negative (please
open a normal issue or feature request instead), vulnerabilities in third-party
dependencies (report them upstream; tell us if agent-soc is affected), and the
limits described in the README: agent-soc is a post-hoc audit tool that cannot
block actions or prove whether data left the machine.
