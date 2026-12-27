# Contributing
Bug reports, new detection patterns and new tools are all welcome. For anything bigger than a small fix, open an issue.

## Setting up
```bash
git clone https://github.com/FlyPhantomFly/android-re-mcp.git
cd android-re-mcp
python -m venv .venv && . .venv/bin/activate
pip install -e "python[dev]"
ruff check python && pytest python/tests
```
The server needs Python 3.11 or newer. There is no formatter run over the code, so match the style around your change; `ruff check python` must pass. CI runs ruff, the schema and docs-sync checks and pytest on Python 3.11 and 3.13, plus a job that runs the jar-gated tests against the pinned dexfile-cli and APKEditor jars.

## How the Python server is laid out
`python/src/android_re_mcp/server.py` owns the tool list: every tool has a schema entry and a dispatch entry. The work happens in `python/src/android_re_mcp/handlers/` — one module per area (`static.py` for apktool/androguard/apkleaks/quark, `dynamic.py` for Frida, `network.py` for mitmproxy, `device.py` for adb, and so on). Shared helpers: `paths.py` (scratch/data folders) and `guard.py` (path validation) sit in the package root, and `handlers/apkscan.py` holds the zero-dependency APK byte-scanning machinery (size caps, printable strings, the pattern scanner).

## Adding a tool
1. Create or extend a handler module and add a method that takes `args: dict` and returns `{"status": ..., "tool": ..., "output": ...}` (`ok` / `error` / `missing_tool`).
2. Register the method in `server.py`: the `TOOL_SCHEMAS` list (with its MCP `annotations`: read-only, destructive, idempotent, open-world) and the `_dispatch` mapping (same tool name). The default set should stay a complete workflow; a heavy or niche extra goes in an opt-in group in `guard.TOOL_GROUPS` instead, and an extra property on a default tool goes in `guard.GROUP_PROPERTIES` and `server.GROUP_SCHEMA_EXTRAS`.
3. Add a row to the matching table in `TOOLS.md`, a `used_by` entry in `setup/check_tools.py` for every program or library it runs, and a line to `CHANGELOG.md`. `python scripts/check_schema_structure.py --repo .` and `python scripts/check_docs_sync.py --repo .` must stay clean.

Return structured JSON, degrade honestly (a missing section reports the real reason), and never raise past the handler. If the tool wraps an external program, look it up with `find_cli` from `android_re_mcp.clitools` (it also finds console scripts in the server's own virtualenv) and return `missing_tool` with a hint pointing at `android-re-mcp --setup`; build argument arrays, never shell strings; validate every path with the guard (absolute, exists, inside an allowed dir).

If the tool parses the output of another program, add a fixture under `python/tests/fixtures/` taken from the real program and a test beside it. The manifest analyzer once read `aapt` output wrongly and called a bad APK clean, which is why those tests exist.

**Fixture rule:** a fixture another program produced must be live-captured — record the tool, its version, the exact command, the input file (with its sha256) and the date in a `*_PROVENANCE.md` note beside it. Never write a fixture or an expected output from memory: an idealized format that the real tool does not print makes the parser test pass while the parser is wrong (two parser bugs got through that way before this rule). Parser tests run against the captured fixture, read-only.

A test must also pass where the tool it touches is not installed: replace the lookup (`_check_tool`, `_check_adb` and `_adb_bin`, `find_cli`) or gate the test. CI runners have no mitmproxy, jadx or apktool.

## Adding a detection pattern
Secret scanning (`apk_scan_secrets`) runs [apkleaks](https://github.com/dwisiswant0/apkleaks) with its own rule set; the zero-dependency scanners carry their pattern tables beside the tool that uses them — `_SECRET_PATTERNS` in `python/src/android_re_mcp/handlers/apkdiff.py` (the `apk_diff` secret deltas) and `_GOOGLE_PATTERNS` in `python/src/android_re_mcp/handlers/googleservices.py`. Add an entry there:
```python
("My Service API Key", re.compile(r"my-service-[A-Za-z0-9]{32}"), "HIGH"),
```
Risk is one of `HIGH`, `MEDIUM` or `LOW`. To teach the native-library identification about a known library (packer, RASP, framework, SDK or runtime), add a row to `_KNOWN_ANDROID_LIBS` in `python/src/android_re_mcp/handlers/native.py` with a pattern, a label and a kind.

## Pull requests
Keep each one to a single change, say what changed and why, and run `ruff check python` and `pytest python/tests` first. If you can, try the change on a real APK, and leave sensitive details out of what you paste. Add a line to `CHANGELOG.md`.

## Releasing
This part is for maintainers. The package is published from GitHub Actions through PyPI trusted publishing (OIDC), so no PyPI token is stored in GitHub. For the first release, add a pending publisher on pypi.org under Your account, Publishing (project `android-re-mcp`, owner `FlyPhantomFly`, repository `android-re-mcp`, workflow `publish-pypi.yml`, environment `pypi`). In GitHub, create the `pypi` environment under Settings, Environments, and add yourself as a required reviewer.

For every release:
1. Update `CHANGELOG.md` (moving `[Unreleased]` to the release version with a `### Verification` suite count from a real run), set the `version` in `python/pyproject.toml`, move the supported rows in `SECURITY.md`, update the version placeholder in `.github/ISSUE_TEMPLATE/bug_report.yml`, and keep pinned-version mentions in `README.md`, `python/README.md` and `python/NOTICE.md` in step with `setup/install_tool.py`. Commit and push.
2. Tag it (`git tag -a vX.Y.Z -m "android-re-mcp X.Y.Z" && git push origin vX.Y.Z`) and create a GitHub Release for the tag.
3. The release starts `publish-pypi.yml`. Approve the deployment when GitHub asks. The workflow refuses to publish if the tag does not match `pyproject.toml`, and building distributions is part of the workflow itself.

## Reporting issues
Use the bug report template for bugs; questions and feature ideas go to Discussions. Security problems go through [SECURITY.md](SECURITY.md), not a public issue.
