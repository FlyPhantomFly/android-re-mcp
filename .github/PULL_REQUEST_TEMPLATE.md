## Summary

<!-- What does this PR do? Why? -->

## Type of change

- [ ] Bug fix
- [ ] New tool
- [ ] New detection pattern
- [ ] Known-library addition (`_KNOWN_ANDROID_LIBS` in `handlers/native.py`)
- [ ] Documentation
- [ ] Refactor / cleanup

## Testing

<!-- How did you test this? Describe the APK used (redact sensitive info). -->

- [ ] Tested against a real APK
- [ ] `ruff check python` and `pytest python/tests` pass

## Checklist

- [ ] Tool registered in `server.py` (`TOOL_SCHEMAS` and `_dispatch`) (if new tool)
- [ ] Tool added to the README tools table and to `check_tools` `used_by` (if new tool)
- [ ] Pattern added beside its scanner (`_SECRET_PATTERNS` in `handlers/apkdiff.py`, `_GOOGLE_PATTERNS` in `handlers/googleservices.py`) (if new pattern)
- [ ] `scripts/check_schema_structure.py` and `scripts/check_docs_sync.py` are clean
- [ ] CHANGELOG.md updated
