# Provenance — ui/ fixtures (hand-built, not tool-captured)

`settings.xml` and `permission_dialog.xml` are hand-written, realistic
uiautomator dump shapes (the one-shot `<hierarchy>` form and the resident
service's multi-window `<window>` form). They are synthetic on purpose:
no device capture, no PII, trimmed to a few dozen nodes. The shapes follow
real `adb exec-out uiautomator dump /dev/tty` output and the resident
service's v2 emitter, and the grounding tests in
`test_ui_grounding.py` consume them read-only.
