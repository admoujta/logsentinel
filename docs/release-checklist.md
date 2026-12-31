# Release checklist · 1.0.0

**Local preparation only.** The [changelog](../CHANGELOG.md) and [proposed notes](release-notes.md)
are review material. Record exact SHAs, checks, artifacts and approvals at
each gate. A change to the candidate invalidates approvals tied to its old SHA.

## Reproduce local verification

Use a clean checkout, the [development setup](../CONTRIBUTING.md) and a
new temporary directory. Inspect `git status --short --branch`, diffs and
the complete commit range from `275d591ed8518f7823029c1795f1be44b830b419`.
Check that the version, identity, license, CLI and release notes agree.

```bash
umask 077
stage=$(mktemp -d)
mkdir "$stage/source"
git archive HEAD | tar -xf - -C "$stage/source"
python -m venv "$stage/tools"
"$stage/tools/bin/python" -m pip install build twine
"$stage/tools/bin/python" -m build --outdir "$stage/dist" "$stage/source"
"$stage/tools/bin/twine" check --strict "$stage/dist"/*
python tools/verify_release.py "$stage/dist"
```

The verifier reads locally built archives without extracting them. It compares
payload names and bytes with the reviewed checkout, checks metadata and
prints SHA-256 fingerprints. Inspect generated metadata separately. This
does not authenticate a build or replace review for secrets.

For each of Python 3.12, 3.13 and 3.14, use a new environment per
[installation profile](installation.md). For the example below choose a
fresh `envdir` each time and adjust the extras to match the profile.
Always include `dev` for tests and add `pdf-test` when testing reporting.

```bash
envdir="$stage/full-313"
python3.13 -m venv "$envdir"
"$envdir/bin/python" -m pip install --upgrade 'pip>=26.2'
"$envdir/bin/python" -m pip install "$stage/dist/logsentinel-1.0.0-py3-none-any.whl[dev,ml,dashboard,reporting,pdf-test]"
"$envdir/bin/python" -m pip check
"$envdir/bin/logsentinel" version
"$envdir/bin/python" -m pytest -q
```

Repeat in another environment with the source archive in place of the wheel.
Confirm non-editable imports from site-packages and absent unrequested extras.
Check SQL migrations, configuration presets, logo, stylesheet, server settings,
ReportLab Vera fonts and MIT license. Check coverage and Ruff using the
[contribution guide](../CONTRIBUTING.md).

## Independent local sign-off

- [ ] Confirm the local verification record, all 601 existing tests, statement and branch coverage, all 24 wheel profiles and the source install.
- [ ] Review tracked paths, reachable history, staged content and archives for private data, credentials and generated artifacts. Recheck the [security policy](../SECURITY.md) and [audit](security-audit.md). Stop for unresolved applicable critical or high findings.
- [ ] Rehearse [both synthetic routes](demo.md), check loopback requests and scope, download and verify a pair. Review the actual screenshots, links, diagrams and scientific limitations.
- [ ] Confirm clean status, immutable history and explicit approval for the exact feature SHA.

## Pending publication and integration

1. [ ] With approval, publish only `feature/final-release` without force. Verify remote SHA and push CI.
2. [ ] Open a PR into `develop`. Obtain independent review. Confirm the base, head, mergeability and both CI events across all eight modes for Python 3.12–3.14. No auto-merge.
3. [ ] Obtain distinct integration approval, then integrate into `develop`. Verify the resulting merge SHA and post-merge CI.
4. [ ] With separate approval open a release PR from `develop` into `main`. Verify the complete diff, hosted checks and review before requesting merge approval.
5. [ ] After authorized integration verify the actual `main` SHA and its CI. Rebuild and rescreen artifacts from that exact tree. Record final hashes. Never promote unverified local files.
6. [ ] With explicit tag approval confirm the name is unused, create an annotated `v1.0.0` tag on the verified release commit, publish it and verify the dereferenced target.
7. [ ] With release approval adapt the proposed notes, resolve relative links against the verified tag, attach only approved artifacts and hashes, and publish the GitHub Release. Test public links and installs. PyPI is outside this process.
