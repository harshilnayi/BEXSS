"""Shared fixtures: a local lab server on 127.0.0.1 and a scratch working directory."""
import os
import shutil
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))                    # the tool's modules live in the repo root
sys.path.insert(0, str(Path(__file__).parent))   # lab_server

import lab_server  # noqa: E402


def _serve(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


@pytest.fixture()
def lab():
    """Base URL of a lab server on an OS-assigned port, stopped after the test."""
    server = lab_server.make_server(0)
    thread = _serve(server)
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


@pytest.fixture(autouse=True)
def scratch_cwd(tmp_path, monkeypatch):
    """The scanner writes its log, reports and screenshots to the working directory."""
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.fixture(autouse=True)
def reset_session():
    """A scan run with verify_tls=False must not leak into the next test."""
    import xss_scanner
    yield
    xss_scanner.SESSION.verify = True


class Log:
    """Stands in for the GUI log callback and keeps what was written."""

    def __init__(self):
        self.lines = []

    def __call__(self, msg, tag=None):
        self.lines.append(msg)

    @property
    def text(self):
        return "".join(self.lines)


@pytest.fixture()
def log():
    return Log()


def pytest_collection_modifyitems(config, items):
    """Skip browser tests when chromedriver is not installed.

    Set BEXSS_REQUIRE_BROWSER=1 (CI does) to run them regardless, so a missing
    browser fails the run and cannot pass as a skip.
    """
    if shutil.which("chromedriver") or os.environ.get("BEXSS_REQUIRE_BROWSER") == "1":
        return
    skip = pytest.mark.skip(reason="chromedriver is not on PATH")
    for item in items:
        if "dom" in item.keywords:
            item.add_marker(skip)
