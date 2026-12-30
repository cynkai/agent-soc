# Releasing agent-soc

Status: 0.4.1 was published to PyPI on 2026-12-26 via the GitHub
`PYPI_API_TOKEN` repository secret, and GitHub release `v0.4.1` is published.
Trusted publishing (OIDC) was the planned upload method, but the pending
publisher failed with `invalid-publisher` for 0.3.0, so the workflow uses the
API-token fallback. Only the owner performs the steps that need credentials,
account access or PyPI settings.

- Distribution name: `agent-soc`
- Import package: `agent_soc`
- Version source of truth: `src/agent_soc/__init__.py` (`__version__`),
  read by hatchling through `[tool.hatch.version]` in `pyproject.toml`
- Automation: `.github/workflows/release.yml` (manual dispatch only)

## What the workflow does

The Release workflow is `workflow_dispatch` only. It never runs on push.

1. Build job: installs `.[dev,release]`, runs the test suite, builds the
   sdist and wheel with `python -m build`, runs `twine check --strict`,
   smoke-tests the wheel in a throwaway venv (`--version`, `demo`) and
   uploads `dist/` as an artifact.
2. Publish job (only when `dry_run` is unchecked and the dispatch ref is
   `main`): downloads `dist/` and uploads to PyPI inside the `pypi`
   GitHub environment. It uses `PYPI_API_TOKEN` when that repository
   secret exists, otherwise PyPI trusted publishing (OIDC). It never
   creates tags, releases, accounts, tokens or settings.

It does not change the version, commit, tag or create a GitHub release.

## Package names

`agent-soc` is claimed on PyPI: 0.3.0 was the first upload on 2026-12-24, so
the project name is taken permanently and the project page is
<https://pypi.org/project/agent-soc/>.

The `agent-soc` npm name was unclaimed when checked on 2026-12-23 and again
on 2026-12-24. Claiming it is a separate decision and is not covered by this
workflow. Re-check before any npm release:

```sh
curl -sS -o /dev/null -w '%{http_code}\n' https://registry.npmjs.org/agent-soc   # expect 404
```

## Owner setup for future releases

The PyPI account, the `agent-soc` project and the first publication now
exist. For future releases, keep these in place:

1. **PyPI access.** Confirm you can still sign in to the PyPI account with
   2FA enabled and manage the existing `agent-soc` project.
2. **Upload credentials.** The GitHub `pypi` environment exists and the
   `PYPI_API_TOKEN` repository secret was used so far, so the workflow
   will keep preferring that token. The trusted-publishing pending publisher
   failed with `invalid-publisher`; if you want to switch to OIDC, add or fix
   the publisher on the existing `agent-soc` PyPI project (not a pending
   publisher) for owner `cynkai`, repository `agent-soc`, workflow
   `release.yml`, environment `pypi`. Remove or empty `PYPI_API_TOKEN` only
   if you want the OIDC path to be used.
3. **Permissions.** Confirm you can push tags and dispatch workflows in
   `cynkai/agent-soc`.

## Each release

1. Start from latest `main` with green CI:
   `git switch main && git pull --ff-only`
2. In one PR, bump `__version__` in `src/agent_soc/__init__.py` (patch for
   fixes, minor for features; 0.x while pre-1.0), complete `CHANGELOG.md` from
   `git log --oneline vPREVIOUS..main`, and name the new tag in the install and
   Action examples (`docs/usage.md`, `docs/ci.md`, `docs/action.md`, `examples/`). Leave out bugs
   that appeared after the previous release, and run each example of an entry
   exactly as it is written. Merge it right before step 5, because the examples
   need the tag.
3. Verify locally from that commit:
   ```sh
   python -m venv .venv
   .venv/bin/python -m pip install '.[release]'
   .venv/bin/python -m build
   .venv/bin/python -m twine check --strict dist/*
   ```
4. Install the wheel outside the checkout and run the smoke audits:
   ```sh
   python -m venv /tmp/agent-soc-release
   /tmp/agent-soc-release/bin/python -m pip install dist/agent_soc-*.whl
   /tmp/agent-soc-release/bin/agent-soc --version
   /tmp/agent-soc-release/bin/agent-soc demo
   /tmp/agent-soc-release/bin/agent-soc rules --json > /dev/null
   /tmp/agent-soc-release/bin/agent-soc scan tests/fixtures/claude_code_clean.jsonl --quiet --fail-on low
   /tmp/agent-soc-release/bin/agent-soc scan tests/fixtures/claude_code_suspicious.jsonl --quiet --fail-on high; test $? -eq 2
   /tmp/agent-soc-release/bin/agent-soc config-audit mcp --example
   ```
   On Windows the scripts are under `Scripts\` instead of `bin/`.
5. Tag the exact merged commit and push the tag:
   ```sh
   git tag -a vX.Y.Z -m "agent-soc X.Y.Z"
   git push origin vX.Y.Z
   ```
6. Draft a GitHub release for the tag with user-facing notes.
7. Run **Actions → Release → Run workflow** on `main`:
   - first with `dry_run` checked (the default), and inspect the `dist`
     artifact and the log;
   - then again with `dry_run` unchecked to upload. Approve the `pypi`
     environment if it has required reviewers.
8. Verify the result:
   ```sh
   uvx --from agent-soc agent-soc --version
   uvx --from agent-soc agent-soc demo
   # or
   python -m pip install --no-cache-dir agent-soc
   ```
   Check <https://pypi.org/project/agent-soc/> and publish the GitHub
   release.
9. Point the pinned archive in `docs/usage.md` at the release commit. Its SHA is
   only known now. Verify it with `python tests/test_quickstart.py FULL_SHA`.

## Rollback and yanking

PyPI never allows a filename or version to be reused: a published version
cannot be fixed in place.

- **Upload failed before publishing:** nothing is on PyPI. Fix the cause and
  re-run the workflow with the same version.
- **Published but broken and harmless** (bad metadata, import error, missing
  files): yank it on PyPI (*Manage* → *Releases* → *Yank*). New installs skip
  a yanked release; existing pins and already-installed environments keep
  working. Then release a fixed patch version.
- **Published but dangerous** (wrong content, leaked secret, suspected
  compromise): yank immediately, revoke any exposed API token, release a
  fixed patch, and contact PyPI admins (`admin@pypi.org`) if deletion is
  justified. Only PyPI staff can delete files. Warn users in the GitHub
  release notes.
- **Trusted publisher misconfigured:** as with 0.3.0 (`invalid-publisher`),
  the upload fails with an OIDC error and nothing is published. Fix the PyPI
  publisher fields or fall back to an API token.
- **Workflow ran against the wrong commit:** nothing is uploaded unless the
  dispatch ref is `main` and `dry_run` is unchecked; if a wrong commit did
  get published, yank it and release the intended version.

Never re-run an upload for a version that already exists; it fails at the
upload step and does not replace the old files.

## What remains for the owner

Nothing remains to publish 0.4.1: PyPI has 0.4.1 and GitHub release `v0.4.1`
is live. For each future release only:

- Confirm access to the PyPI account with 2FA and the existing `agent-soc`
  project.
- Keep the `PYPI_API_TOKEN` repository secret working, or fix trusted
  publishing on the existing PyPI project and remove the token secret if you
  want the workflow to use OIDC.
- Decide the next version and date, merge the version bump, tag `vX.Y.Z`,
  dispatch the Release workflow (dry run first), verify the PyPI page and
  publish the GitHub release.
- Decide separately whether the npm name should be claimed.
