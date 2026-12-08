"""quark-engine's log file goes to the logs directory, never the server's working directory (pass-6 F-91).

quark/utils/logger.py opens ``<date>.quark.log`` relative to the current directory the moment it is
imported, so every quark_scan left a log in whatever directory the MCP client started the server from
(a repo checkout's root or python/ folder). Each check runs in a fresh interpreter, because which
branch runs depends on whether quark's logger module was already imported. The stand-in package below
copies the real module's pattern, so these tests run on hosts without quark-engine too (CI).
"""

import importlib.util
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
HAS_QUARK = importlib.util.find_spec("quark") is not None

# The same shape as quark/utils/logger.py (quark-engine 26.12.1): a FileHandler built at import time.
_FAKE_LOGGER = textwrap.dedent('''
    from datetime import datetime
    from logging import FileHandler, Formatter
    TIMESTAMPS = datetime.now().strftime("%Y-%m-%d")
    LOG_FILE_NAME = f"{TIMESTAMPS}.quark.log"
    defaultHandler = FileHandler(LOG_FILE_NAME, mode="w")
    defaultHandler.setFormatter(Formatter("%(message)s"))
''')


def _fake_quark(root: Path) -> Path:
    pkg = root / "fakequark" / "quark"
    (pkg / "utils").mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "utils" / "__init__.py").write_text("")
    (pkg / "utils" / "logger.py").write_text(_FAKE_LOGGER)
    return root / "fakequark"


def _run(tmp_path: Path, body: str, extra_path: Path | None = None, log_dir: Path | None = None) -> Path:
    cwd = tmp_path / "cwd"
    cwd.mkdir(exist_ok=True)
    env = {k: v for k, v in os.environ.items() if k != "ANDROID_RE_MCP_LOG_DIR"}
    env["ANDROID_RE_MCP_HOME"] = str(tmp_path / "home")
    if log_dir is not None:
        env["ANDROID_RE_MCP_LOG_DIR"] = str(log_dir)
    env["PYTHONPATH"] = os.pathsep.join(str(p) for p in (extra_path, SRC) if p is not None)
    script = textwrap.dedent('''
        import logging
        from android_re_mcp.handlers import static
    ''') + textwrap.dedent(body)
    proc = subprocess.run([sys.executable, "-c", script], cwd=cwd, env=env, capture_output=True, text=True,
                          timeout=120)
    assert proc.returncode == 0, proc.stderr
    return cwd


_EMIT = textwrap.dedent('''
    import sys
    mod = sys.modules["quark.utils.logger"]
    log = logging.getLogger("quark-test")
    log.addHandler(mod.defaultHandler)
    log.setLevel(logging.INFO)
    log.info("hello from quark")
    mod.defaultHandler.flush()
''')


def test_the_log_lands_in_the_logs_dir_not_the_working_dir(tmp_path):
    fake = _fake_quark(tmp_path)
    cwd = _run(tmp_path, "static._quark_log_into_logs_dir()\nimport quark.utils.logger\n" + _EMIT, fake)
    assert list(cwd.glob("*.quark.log")) == []
    logs = list((tmp_path / "home" / "logs").glob("*.quark.log"))
    assert len(logs) == 1 and "hello from quark" in logs[0].read_text()


def test_a_second_process_appends_instead_of_truncating(tmp_path):
    fake = _fake_quark(tmp_path)
    for _ in range(2):
        _run(tmp_path, "static._quark_log_into_logs_dir()\n" + _EMIT, fake)
    (log,) = (tmp_path / "home" / "logs").glob("*.quark.log")
    assert log.read_text().count("hello from quark") == 2


def test_an_already_imported_logger_is_repointed(tmp_path):
    fake = _fake_quark(tmp_path)
    cwd = _run(tmp_path, "import quark.utils.logger\nstatic._quark_log_into_logs_dir()\n" + _EMIT, fake)
    # the early import already created the file in the working dir; the records go to the logs dir
    (stray,) = cwd.glob("*.quark.log")
    assert "hello from quark" not in stray.read_text()
    (log,) = (tmp_path / "home" / "logs").glob("*.quark.log")
    assert "hello from quark" in log.read_text()


def test_android_re_mcp_log_dir_overrides_the_location(tmp_path):
    fake = _fake_quark(tmp_path)
    chosen = tmp_path / "repo" / "logs"
    cwd = _run(tmp_path, "static._quark_log_into_logs_dir()\n" + _EMIT, fake, log_dir=chosen)
    assert list(cwd.glob("*.quark.log")) == []
    assert len(list(chosen.glob("*.quark.log"))) == 1


def test_a_quark_without_that_module_does_not_break_the_scan(tmp_path):
    pkg = tmp_path / "bare" / "quark"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    _run(tmp_path, "static._quark_log_into_logs_dir()\nprint('still here')\n", tmp_path / "bare")


@pytest.mark.skipif(not HAS_QUARK, reason="quark-engine not installed")
def test_real_quark_script_import_leaves_the_working_dir_clean(tmp_path):
    cwd = _run(tmp_path, "static._quark_log_into_logs_dir()\nimport quark.script\n")
    assert list(cwd.glob("*.quark.log")) == []
    assert len(list((tmp_path / "home" / "logs").glob("*.quark.log"))) == 1
