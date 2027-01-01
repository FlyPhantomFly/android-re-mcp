# Release-check manual checklist

The script catches metadata drift. These items need a human or the full audit skill.

- [ ] The git tag you plan to push matches `python/pyproject.toml` and the top `CHANGELOG.md` entry.
- [ ] `SECURITY.md`'s supported rows (on a minor bump) and the version placeholder in `.github/ISSUE_TEMPLATE/bug_report.yml` name the new version.
- [ ] `CHANGELOG.md` has an entry for every user-visible change in the release, including new/deleted tools and pin bumps.
- [ ] `README.md` counts and `TOOLS.md` tables match `TOOL_SCHEMAS`; new tools have rows with honest "needs" columns.
- [ ] When the number of tools changed: after the release is on `master`, the GitHub description states the new number (`gh repo edit FlyPhantomFly/android-re-mcp --description "..."`; the checker's `github-description` review item shows the current text), and `docs/social-preview-*.svg` do too.
- [ ] New tools have a schema entry, a dispatch target, a real handler, and (if they write files) guard path/suffix rules.
- [ ] `check_tools` `used_by` lists cover every dependency added by the release; run `check_tool_registry.py` from the audit skill.
- [ ] If the `android-re` MCP server is live, its exposed tool count equals `TOOL_SCHEMAS` minus `guard.disabled_tools()`, and `check_tools` reports the new dependencies as available.
- [ ] The dexfile-cli pin, installer success message, `README.md`, `python/README.md`, `python/NOTICE.md` (`release_check.py` checks these), `TOOLS.md` (`check_docs_sync.py` checks it), and `CHANGELOG.md` all name the same version; installed jar SHA-256 matches the pin.
- [ ] `CHANGELOG.md`'s suite count was produced in an environment with the declared extras and a compatible `mcp` version. If not, the entry says so.
- [ ] Run `check_test_hygiene.py` from the audit skill: no new module-level `importorskip` hides unrelated tests.
- [ ] No stale numbers remain from the previous release (old tool counts, old pin versions, old "suite now" lines quoted as current).
- [ ] `--setup` docs still list every downloaded artifact the release needs.
- [ ] Tests do not assume host-only binaries or optional extras (for example `r2`, `objection`, `gcc`, `node`, `mitmproxy`, `PIL`, `keystone`, `capstone`): isolate them with monkeypatch/fakes or skip with `pytest.importorskip` / `skipif`. Run the CI-shaped suite in a fresh `[dev]`-only venv (`scripts/ci_like_run.sh . python3.11`, and `scripts/ci_like_run.sh . python3 jar` for the jar job shape) before tagging; GitHub runners lack `r2` and the extras.
- [ ] `scripts/bad_input_sweep.py` ends with 0 escaped and 0 flagged (run it with no device attached), and `scripts/check_frida_bundles.py` reports 15/15 when the Frida scripts or the bridge patch changed.
- [ ] Push the release commit to `master` and confirm all CI jobs (Python 3.11, 3.13 and 3.14, jar-gated, Frida bundles; the macOS/Windows job is informational until triaged) are green before creating the GitHub Release and approving the `pypi` deployment. Never move a tag that was already pushed; ship any fix as the next version.
