import os, shutil
from android_re_mcp.handlers import device as device_mod

import pytest
@pytest.fixture()
def am_script2(monkeypatch, tmp_path):
    import stat
    log = tmp_path / 'argv.log'
    def install(responses=None, rc=None):
        responses = responses or {}
        rc_map = rc or {}
        bin_dir = tmp_path / f'bin-{len(list(tmp_path.iterdir()))}'
        bin_dir.mkdir()
        adb = bin_dir / 'adb'
        lines = ['#!/bin/sh', 'for a in "$@"; do printf \'%s\\n\' "$a" >> "' + '" + str(log) + "' + '"; done', 'printf \'%s\\n\' __END__ >> "' + '" + str(log) + "' + '"', 'case "$*" in']
        for pattern, payload in responses.items():
            safe = pattern.replace('"', '\\"')
            code = rc_map.get(pattern, 0)
            lines.append(f'  *"{safe}"*) printf \'%s\' "{payload}"; exit {code} ;;')
        lines.append('  *) exit 0 ;;')
        lines.append('esac')
        adb.write_text('\n'.join(lines) + '\n')
        adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv('PATH', f'{bin_dir}:{os.environ["PATH"]}')
        return log
    return install
def test_probe(am_script2):
    print("WHICH:", shutil.which("adb"))
    print("PATH head:", os.environ["PATH"].split(":")[0])
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "activity", "action": "x",
        "flags": ["FLAG_ACTIVITY_CLEAR_WHEN_TASK_RESET"],
    })
    print("RESULT:", result)
    assert True
