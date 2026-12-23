# Releasing agent-soc

Status: release preparation is complete; nothing has been published to PyPI
yet. The owner approved PyPI publishing. Only the owner performs the steps
that need credentials, account access or GitHub/PyPI settings.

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

## Name availability

`agent-soc` was unclaimed on PyPI and npm when checked on 2026-12-23 and
again on 2026-12-24. Re-check right before the first upload, because the
first upload claims the name permanently:

```sh
curl -sS -o /dev/null -w '%{http_code}\n' https://pypi.org/pypi/agent-soc/json   # expect 404
curl -sS -o /dev/null -w '%{http_code}\n' https://registry.npmjs.org/agent-soc   # expect 404
```

If PyPI returns 200, the name is taken: stop and change
`[project].name` in `pyproject.toml` (and the docs) before releasing.
npm is a separate decision and is not covered by this workflow.

## One-time owner setup

Do these once, before the first release.

1. **PyPI account.** Create or use a PyPI account with 2FA enabled and
   access to the `agent-soc` project name.
2. **Choose one upload method.**
   - **Trusted publishing (recommended, no long-lived token).** On PyPI:
     *Your projects* → *Publishing* → *Add a pending publisher* with
     project `agent-soc`, owner `cynkai`, repository `agent-soc`,
     workflow `release.yml`, environment `pypi`. Then in GitHub:
     *Settings* → *Environments* → create `pypi` (optionally add yourself
     as a required reviewer, so an upload waits for approval).
   - **API token.** On PyPI: *Account settings* → *API tokens* → create a
     token (an account token works for the first upload; a project-scoped
     token afterwards). In GitHub: *Settings* → *Secrets and variables* →
     *Actions* → new repository secret `PYPI_API_TOKEN`.
     The workflow prefers the token when both methods are configured.
3. **Permissions.** Confirm you can push tags and dispatch workflows in
   `cynkai/agent-soc`.

No token, account or environment is needed in the repository for the
trusted-publishing path; nothing is configured by this change.

## Each release

1. Start from latest `main` with green CI:
   `git switch main && git pull --ff-only`
2. Bump `__version__` in `src/agent_soc/__init__.py` in a small PR and merge
   it (patch for fixes, minor for features; 0.x while pre-1.0).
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
   # or
   python -m pip install --no-cache-dir agent-soc
   ```
   Check <https://pypi.org/project/agent-soc/> and publish the GitHub
   release.
9. If `README.md` still says nothing is published, update that sentence.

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
- **Trusted publisher misconfigured:** the upload fails with an OIDC error
  and nothing is published. Fix the PyPI publisher fields or fall back to an
  API token.
- **Workflow ran against the wrong commit:** nothing is uploaded unless the
  dispatch ref is `main` and `dry_run` is unchecked; if a wrong commit did
  get published, yank it and release the intended version.

Never re-run an upload for a version that already exists; it fails at the
upload step and does not replace the old files.

## What remains for the owner

- Create or confirm the PyPI account with 2FA.
- Configure trusted publishing on PyPI and the `pypi` GitHub environment,
  or add the `PYPI_API_TOKEN` secret.
- Decide the first release version and date, merge the version bump, tag
  `vX.Y.Z`, dispatch the workflow, and verify the PyPI page.
- Decide separately whether the npm name should be claimed.
