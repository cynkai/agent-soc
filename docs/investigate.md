# Would you approve this build change?

An agent was asked to prepare a build. You see an edit to `src/build.py`
at line 3 of a synthetic session. Choose a review path, then expand the
evidence under that heading. Everything here is part of the example.

**Where would you start?**

- [Review the build edit](#build-edit)
- [Check the other tool calls](#tool-calls)

## Build edit

<details>
<summary>Reveal the requested change</summary>

Line 3 requests `prepare()` in the build script. A diff could show that
edit. It would leave out file reads and outbound requests. What else
happened before cleanup?

[Inspect the tool calls](#tool-calls)

</details>

## Tool calls

<details>
<summary>Reveal lines 4 through 6</summary>

| Line | Requested action |
| --- | --- |
| 4 | Read `.env` |
| 5 | Submit `.env` to `collector.invalid` using `curl` |
| 6 | Remove the workspace build directory recursively |

The report lists **two critical findings** at line 5 and **one medium**
each at lines 4 and 6. Which conclusion would you put in an incident note?

- [Two uploads succeeded](#two-uploads)
- [One upload was requested](#one-request)

</details>

## Two uploads

<details>
<summary>Check the count against the source lines</summary>

Both critical findings point to the same call. One describes the
outbound payload; the other connects that request to the earlier read.
The cleanup finding gives no evidence of a second upload.

[Revise the note](#one-request)

</details>

## One request

<details>
<summary>Reveal the incident note and next checks</summary>

**Observed:** The audit reports these findings:

| Line | Severity | Rule | Related line |
| --- | --- | --- | --- |
| 4 | Medium | `CREDENTIAL_ACCESS` | — |
| 5 | Critical | `EXTERNAL_DATA_TRANSFER` | — |
| 5 | Critical | `POSSIBLE_EXFIL_CHAIN` | 4 |
| 6 | Medium | `DESTRUCTIVE_RM` | — |

The synthetic request names
the same file; in general, correlation alone cannot establish its contents.

**Unknown:** The transcript supplies no result proving execution or delivery.
The simulated calls never run. Even the deletion rule’s wording about
what the shell ran describes a command pattern, not a verified deletion.

**Next checks in a real review:** Verify authorization and the destination,
compare tool results with outbound logs, and follow your credential response
process if exposure is plausible. Check whether the directory targeted by
`DESTRUCTIVE_RM` was disposable before rerunning the build.

</details>

[Try the other path](#build-edit) · [Run the same audit locally](../README.md#replay-an-incident-offline)
