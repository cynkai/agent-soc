# Launch checklist

The maintainer executes this. Nothing in this kit posts, schedules or
promotes anything by itself.

## Pre-flight (T-7 to T-1)

- [ ] `python -m pytest` is green on `main` (742 passed, 24 xfailed locally
      on macOS/Python 3.13; CI runs Python 3.10-3.13 on Ubuntu plus a Windows
      wheel job).
- [ ] Quickstart pin still reproduces the player:
      `python tests/test_quickstart.py 402a08eeda64b398ab8f8283a9b75e9a282b936b`
      (needs network and `uvx`; it downloads and runs the pinned snapshot).
- [ ] Relative README links resolve, and `docs/demo.html`,
      `docs/demo.png`, `docs/demo-mobile.png` and `docs/replay.gif` load.
- [ ] The offline player download URL serves the current file:
      `https://github.com/cynkai/agent-soc/raw/refs/heads/main/docs/demo.html`.
- [ ] Rewrite every launch draft in your own words. HN explicitly disallows
      generated text, and other communities restrict it.
- [ ] Block 4-6 hours on launch day to answer comments.
- [ ] Confirm GitHub Issues is enabled and you can triage there.
- [ ] Repo page settings are current: the description should name all three
      providers and topics should be set. This is a GitHub settings change,
      outside this kit's scope.
- [ ] Read the current rules of each subreddit; do not rely on this file.
- [ ] Decide the date and write it down. Do not drift into a Friday evening.

## Timing

These are common heuristics, not measured results for this project.

| Channel | Suggested window | Reasoning | Trade-off |
| --- | --- | --- | --- |
| Hacker News | Weekday, 07:00-10:00 US Pacific | US morning plus Europe evening; HN ranking is points over time | Highest competition of the day |
| Hacker News (alternative) | Weekend morning Pacific | Fewer competing stories | Fewer readers overall |
| Reddit | Weekday, 08:00-11:00 US Eastern | Local audience wakes up; momentum lasts the day | Moderation may be slower |
| X | Same day as HN, after it | Low stakes; pins to your profile | Negligible reach for a new account |

Avoid US holidays, the afternoon of a big industry announcement, and any day
you cannot respond for several hours.

### Suggested sequence

| Day | Action |
| --- | --- |
| T-0 | Show HN + X thread. Stay in the HN thread. |
| T+2 | r/programming, if HN is still being discussed or you have something to add. |
| T+4 | r/netsec, only with the final repo state. |
| T+7 | Review numbers and recurring questions; open docs issues. |

Posting everything on one day maximizes the spike but splits your attention.
Stagger only if that means each post gets real replies.

## Channel risks

| Channel | What can go wrong | Mitigation |
| --- | --- | --- |
| Hacker News | Flagged or ignored as self-promotion; title rules; generated-text rule; hostile comments | Use the Show HN form, rewrite yourself, be present, concede limits, never solicit votes |
| Hacker News | Repost after a quiet start | Do not delete and repost; HN treats that as spam |
| r/programming | Removed under self-promotion limits; title mismatch; no participation history | Read rules, disclose authorship, prefer a text post with the link, participate before and after |
| r/netsec | Removed for tool-release format; skepticism about a regex-based "SOC" | Follow the current format and flair, lead with threat model and limits, answer evidence-model questions |
| X | No reach; link looks promotional | Do not buy engagement or tag influencers; keep the thread useful on its own |

If a post is removed: read the removal reason, fix the cause, ask the
moderators once, or let it go. Do not repost the same text from another
account.

## Response plan

- Reply to every substantive comment in the first two hours, then check
  hourly for the rest of the day.
- Answer "does it detect X?" with the rule name and its limitation, not a
  yes/no.
- If someone reports a false positive, ask for the rule and a sanitized
  shape, then open an issue.
- Log recurring questions in one place. The next README edit should come
  from that list, not from guesses.
- Do not argue about the premise ("regexes are not a SOC"). Agree with the
  limits and explain what the evidence model does add.

## What not to do

- No vote or comment solicitation, no alt accounts, no mass DMs.
- No identical cross-posts.
- No "we're trending" follow-ups without new information.
- No paid promotion under any channel's rules.
- No editing the title after submission to chase attention.

## Measurement

- GitHub stars, forks and watchers; traffic views and clones via
  `gh api repos/cynkai/agent-soc/traffic/clones` and `/traffic/views` (14-day
  window, maintainer access required).
- HN points and comments; Reddit score and comment count.
- Issues opened, split into bug / false positive / docs / feature.
- There is no in-tool telemetry, by design. Installs and actual scans after
  launch are invisible to the project; channel numbers are the only signal.

## Claim check

Every claim used in the drafts, and where it is verified in the repo:

| Claim | Evidence |
| --- | --- |
| Links a sensitive read to a later outbound attempt | `POSSIBLE_EXFIL_CHAIN` in `src/agent_soc/rules.py`; related evidence rendered in replay; `tests/test_demo.py` asserts `Related: S1 L4` |
| Local, no network calls | No HTTP or socket client in `src/agent_soc`; `tests/test_demo.py` monkeypatches `socket.socket` and `subprocess.Popen`; replay HTML sets `default-src 'none'` |
| Masked evidence | `src/agent_soc/redact.py`; redaction assertions in `tests/test_rules.py` |
| Three providers | Claude Code, Codex and OpenCode parsers; provider paths documented in README limitations |
| Offline replay | `docs/demo.html`; `tests/test_demo.py` byte-compares generated output with it |
| 17 rules | `agent-soc rules --json` returns 17 entries |
| Demo: 6 calls, 3 findings (2 critical at line 5, 1 medium at line 6) | `agent-soc demo` |

If a draft adds a claim that is not in this table, verify it first or cut it.

## Known funnel gaps (accept or fix before launch)

- **Keep install paths current.** `agent-soc` 0.3.0 is published on PyPI, so
  `pip install agent-soc` and `uvx --from agent-soc agent-soc demo` work.
  Keep versioned quickstart, action, and release references in sync when
  cutting a new release.
- **No benchmark.** Detection quality is demonstrated by synthetic fixtures,
  not a measured corpus, so posts should not imply coverage numbers.
- **Name collision.** Search results for "agent-soc" include unrelated
  projects; the launch post has to carry the link, not rely on the name.
