# Research notes (2026-12-23)

Pre-implementation research for `agent-soc`: who else is in this space, what
transcript formats actually look like on a real developer machine, why this can
distribute now, and where the wedge is.

## 1. Adjacent tools and competitors

Star counts are approximate values returned by the GitHub API on 2026-12-23 and
will drift. Descriptions are paraphrased from repository metadata.

| Project | Stars (approx.) | What it does | Relation to agent-soc |
| --- | --- | --- | --- |
| `promptfoo/promptfoo` | ~28.7k | Red-team / eval prompts, agents, and RAG apps | Tests model behavior before deployment; does not audit recorded local coding-agent sessions. |
| `NVIDIA/garak` | ~12.4k | LLM vulnerability scanner (jailbreaks, leakage probes) | Model-level red teaming, not transcript forensics. |
| `anthropics/claude-code-security-review` | ~7.4k | AI-powered security review GitHub Action for code changes | Reviews source diffs for vulnerabilities, not agent actions/secrets in transcripts. |
| `daaain/claude-code-log` | ~1.3k | Converts Claude Code transcript JSONL to readable HTML/Markdown | Transcript viewer; no security rules or severity/evidence model. |
| `karanb192/claude-code-hooks` | ~600 | Claude Code hooks + plugin marketplace (safety, cost, observability) | Preventive hooks / observability; not an evidence-based audit report over past sessions. |
| `solongate/solongate-audit` | ~100 | CLI auditing AI agents against OWASP Agentic Top 10 | Closest positioning overlap; framework/checklist-driven audit rather than local session-transcript forensics with masked evidence locations. |
| `slavaspitsyn/claude-code-security-hooks` | ~40 | 7 layers of defense against prompt injection in Claude Code (hooks, read guards, canaries) | Runtime prevention for prompt injection, not post-hoc session audit. |
| `badchars/mcp-security-scanner` | ~6 | MCP server security scanning (AST, config, supply chain, prompt injection) | Scans MCP servers, not what a coding agent did in a session. |
| `agentlint/agentlint` | ~4 | Repo-readiness audit for coding agents | Codebase readiness, unrelated to session security. |
| `Dasooul03/oh-my-agent` | ~1 | Cross-agent governance layer (audit, policy, context, MCP) | Early-stage governance apparatus; not focused on local transcript evidence reports. |

Related categories checked and found to be distinct: claude-code transcript
viewers/publishers (`claude-code-log`, `claude-notes`, `claude-code-viewer`,
~1.3k/—), MCP security scanners (multiple, strongest ~10s–100s stars), generic
"AI agent security audit" repos mostly checklist/framework or marketing repos,
and AI code-security reviews (source code SAST-like, not session activity).

### Gap (one sentence)

There is no widely adopted, local-first tool that takes the **actual transcript
of a coding-agent session** and produces a **masked, evidence-located security
report** (secrets, destructive commands, out-of-scope writes, exfil attempts,
self-permission changes) that an agent can also invoke itself as a skill or MCP
tool — existing tools are either preventive hooks, transcript viewers, model
red-teamers, or source-code reviewers.

### Positioning

**"A lightweight SOC for AI agents — security audit of agent sessions."**
Distribution piggybacks on the coding-agent skill/MCP ecosystem and on
practitioners already looking at `~/.claude/projects/*.jsonl`.

## 2. Local transcript format observations (schema only)

Observed on the research machine by inspecting **keys and block types only**;
no values, prompts, or real session content were copied into the repository.

- Claude Code: `~/.claude/projects/<encoded-project-dir>/<session-uuid>.jsonl`.
  - 13 project directories, multiple `.jsonl` files present.
  - Each line is a JSON object with top-level `type` (`user`, `assistant`,
    `attachment`, `bridge-session`, `queue-operation`, `custom-title`,
    `ai-title`, ...), `sessionId`, `cwd`, `timestamp`, `uuid`, `parentUuid`,
    `version`, `gitBranch`, `isSidechain`.
  - `assistant` lines: `message.content[]` blocks of `thinking`, `text`,
    `tool_use` (`id`, `name`, `input`); e.g. `Bash`, `AskUserQuestion`.
  - `user` lines: `message.content[]` blocks of `tool_result` (`tool_use_id`,
    `content` as string or block list, `is_error`), sometimes with a
    top-level `toolUseResult` object (`stdout`, `stderr`, `interrupted`,
    `isImage`, `noOutputExpected`).
  - Malformed/partial lines can appear; the parser records warnings.
- Codex: `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl.zst` — zstd-compressed
  JSONL with `session_meta` / `event_msg` payloads. Sampled files had sparse
  event records; not supported in v0.1.
- OpenCode: `~/.local/share/opencode/opencode.db` (SQLite with tables such as
  `session`, `session_message`, `session_part`, `session_v2`) plus a text log.
  Not supported in v0.1.

Because the formats are undocumented and change, fixtures in
`tests/fixtures/` are synthetic and shaped like the observed Claude Code schema.

## 3. Why now / distribution channels

- **Timing**: coding agents now run shell commands, edit files, and call MCP
  tools on real machines, while transcript files are already written locally by
  default (Claude Code JSONL). Security-conscious users want to know "what did
  the agent actually do?" without uploading logs to a SaaS.
- **Skill channels**: Claude Code and similar agents support `SKILL.md` skills;
  skill-distribution CLIs such as `npx skills add` make a repo-discoverable
  `skills/agent-soc/SKILL.md` a low-friction install path (not verified by this
  release).
- **MCP**: `agent-soc mcp` lets any MCP-capable agent call the audit on its own
  session or another transcript, which fits audit-before-sharing and
  post-session self-checks.
- **CI / hooks / pre-commit**: `agent-soc scan --fail-on high` returns exit
  code 2, so it can gate shared transcript artifacts or be invoked from agent
  stop hooks without any server.
- **GitHub**: MIT license, stdlib-only Python, synthetic test fixtures, and CI
  make the repo auditable and easy to fork.

## 4. Naming

- GitHub: `cynkai/agent-soc` was unclaimed at creation time.
- GitHub search for "agent-soc" returns unrelated projects (a social-media
  agent, AgentSociety, two "agentic SOC platform" repos), so the name is not
  unique in search results.
- PyPI (`agent-soc`) and npm (`agent-soc`) returned 404 on 2026-12-23.
- Alternatives considered: `agent-audit` (already used on GitHub),
  `agentsentinel` (multiple existing repos), `agentwatch` (existing projects).
- Decision: keep `agent-soc` as a temporary working name; re-check before any
  public launch/publishing.
