---
name: android-re-mcp-docs-sync
description: Check that android-re-mcp TOOLS.md tool rows, schema descriptions, and CHANGELOG entries agree with the actual tool arguments. Use after any schema or handler change, before a release, or when asked whether TOOLS.md documents every argument, whether table rows are well-formed, or whether the changelog mentions a change. Read-only; reports each gap with file and line. Complements android-re-mcp-release-check, which covers versions and counts.
---

# Android RE MCP Docs Sync

The tool rows (README.md then, TOOLS.md since 1.18.1) and the changelog have drifted from the code twice in one session: a
changelog sentence said the MCP surface only gained `dex_convert`'s `api`, and
the rows said “written verbatim” without the era-ambiguity guard. The
`b9f88fd` rewrite also joined “optional” clauses to the preceding text. This
skill checks the prose against the schemas.

## Run it

```bash
repo=$(git rev-parse --show-toplevel)
cd "$repo"
python scripts/check_docs_sync.py --repo .
python scripts/check_docs_sync.py --repo . --strict-review
python scripts/check_docs_sync.py --repo . --all-properties
python scripts/check_docs_sync.py --repo . --all-properties --ratchet scripts/docs_sync_ratchet.json
```

The checker is tracked at `scripts/check_docs_sync.py` so CI can run it; there
is no separate copy in this skill directory.

- Default: checks arguments added since the last git tag, plus the
  `api`/`era`/`allow_ambiguous`/`scan`/`allow_cdex`/`allow_unloadable`
  controls. This is the release-window audit and stays actionable.
- `--all-properties`: checks every schema property. TOOLS.md is
  argument-complete (0 failures at this revision).
- `--ratchet FILE`: combines with `--all-properties`; failures listed in the
  tracked JSON allowlist are reported as `ratchet-allowed`, while any new
  failure fails. The allowlist is empty, so this is the merge gate for new
  arguments.
- `--strict-review`: exit 1 for review items too. Hard failures already exit 1.

## What the script checks

| Check | Class | Rule |
| --- | --- | --- |
| Argument coverage | Fail | The tool's TOOLS.md row names each release-window property (or the property is exempt as a path/content/positional value) |
| Row shape | Fail | A table row has the same cell count as its header |
| Joined phrase | Review | “optional” is not separated from the preceding clause by punctuation |
| Verbatim claim | Review | A row claiming "verbatim" also mentions era/ambiguity |
| Changelog freshness | Fail | Every property added since the last tag is named in `[Unreleased]`, or in the newest release section while that release is still pending (its version is greater than the latest tag) |
| Description drift | Review | A schema description names a `--flag` the handler never builds |
| Frida script count | Fail | TOOLS.md's `N ship with the package`, its spelled-out paragraph and its script list, and python/README.md's `N hook scripts ship`, match the catalogue in `frida_scripts/index.py` |
| Group counts | Fail | README.md and python/README.md state the default-install count and each opt-in group's size as `guard.TOOL_GROUPS` gives them (README's group table, its TOOLS.md anchors, and `N \`group\`` phrases) |
| README links | Fail | README.md links USAGE.md and TOOLS.md |
| Stale names | Fail | USAGE.md names only real tools, properties, Frida scripts, `ANDROID_RE_MCP_*` settings and `knowledge://` resources |

The script cannot tell whether the code or the docs are wrong. For each
finding, open the file and state both.

## Current status (2026-12-22)

All four modes are clean on `feat/app-pull-and-routing` (152 schemas); the
ratchet allowlist is empty. The tool rows moved from README.md to TOOLS.md in
1.18.1. Not covered by the script: the skills and knowledge packs (scan them by
hand for tool names that no longer exist) and the live-verify tool matrix
(`test_skill_scripts.py` pins that one to `TOOL_SCHEMAS`). Known non-issues:
`dex_info`'s description mentions `--setup` (an install command, filtered),
and `dex_read_pseudocode` mentions jadx's `--single-class` (not a handler
flag).

## Changelog comparison

The script uses `git describe --tags --abbrev=0 --match 'v[0-9]*'
--first-parent` and parses `TOOL_SCHEMAS` at that release tag. Local
non-release tags such as `review-baseline` are ignored. A property added after the tag must appear in the
`## [Unreleased]` block. If there is no tag or no Unreleased section, it
reports that instead of guessing. A shallow clone with no tags cannot run this
comparison; fetch tags (`git fetch --tags --unshallow`) before relying on it.

## Honesty rules

- A review item is not a failure; say whether you accept it or will fix it.
- Do not rename a TOOLS.md row to “fix” a checker false positive; fix the rule.
- This skill does not edit docs unless the user asks. Report first.

## References

- `scripts/check_docs_sync.py` — the tracked checker (repository root).
- `android-re-mcp-schema-check` skill — schema shape and handler drift.
- `android-re-mcp-release-check` skill — version/pin/count consistency.
