"""End-to-end through the real Tk window: crawl, scan, browser pass, reports, lab demo.

Opens a window and a headless browser, so it runs only when BEXSS_GUI_TESTS=1.
CI sets that under Xvfb; an ordinary test run never opens a window.
"""
import os
import threading
import time
import urllib.request

import pytest

pytestmark = [
    pytest.mark.gui,
    pytest.mark.skipif(os.environ.get("BEXSS_GUI_TESTS") != "1",
                       reason="set BEXSS_GUI_TESTS=1 to build the window"),
]


@pytest.fixture(scope="module")
def gui():
    import gui_launcher
    yield gui_launcher
    gui_launcher.on_close()            # also stops the demo servers


def log_text(gui):
    return gui.log_box.get("1.0", "end")


def run_until(gui, done, timeout):
    """Run the Tk main loop until done() is true or the timeout passes."""
    deadline = time.time() + timeout

    def check():
        if done() or time.time() > deadline:
            gui.root.quit()
        else:
            gui.root.after(100, check)

    gui.root.after(100, check)
    gui.root.mainloop()
    return done()


def scan(gui, url):
    gui.log_box.delete("1.0", "end")
    gui.url_entry.delete(0, "end")
    gui.url_entry.insert(0, url)
    gui.start_scan()
    finished = run_until(gui, lambda: "Reports saved" in log_text(gui), timeout=180)
    assert finished, log_text(gui)
    run_until(gui, lambda: False, timeout=2)    # let the worker thread finish its last update
    return log_text(gui)


def test_scan_of_the_lab_from_the_window(gui, lab, scratch_cwd):
    text = scan(gui, lab)
    hits = [line for line in text.splitlines() if line.startswith("[VULN]")]
    assert len(hits) == 3, text
    assert all("Reflective XSS" in line for line in hits)
    assert any("/search?q=" in line for line in hits)
    assert any(line.endswith("/comment") for line in hits)
    assert any("/dom/comment?q=" in line for line in hits)
    # crawled links carry no FUZZ marker, so the browser pass has nothing to report
    assert "[!]" not in text           # no worker or browser errors
    assert (scratch_cwd / "scan_report.pdf").read_bytes().startswith(b"%PDF")


def test_dom_scan_from_the_window(gui, lab, scratch_cwd):
    text = scan(gui, f"{lab}/dom/write?q=FUZZ")
    assert "[VULN] DOM XSS" in text
    assert "[!]" not in text
    assert list((scratch_cwd / "screenshots").glob("*.png"))


def test_crawl_failure_is_shown_in_the_log(gui, monkeypatch):
    # the crawl used to run outside the try block: an exception in it ended the
    # worker thread and left the window on "Crawling…" with no message
    def broken_crawl(*args):
        raise ValueError("Invalid IPv6 URL")

    monkeypatch.setattr(gui, "crawl", broken_crawl)
    gui.log_box.delete("1.0", "end")
    gui.url_entry.delete(0, "end")
    gui.url_entry.insert(0, "http://127.0.0.1:1/")
    gui.start_scan()
    message = "[!] Scan failed: ValueError: Invalid IPv6 URL"
    assert run_until(gui, lambda: message in log_text(gui), timeout=30), log_text(gui)


def test_listener_button_shows_keys_in_the_log(gui):
    gui.log_box.delete("1.0", "end")
    gui.run("callback_listener.py", "[*] started\n")

    def send_key():                    # retried until the listener has opened its socket
        for attempt in range(60):
            try:
                urllib.request.urlopen("http://127.0.0.1:9000/log?key=z", timeout=5).close()
                return
            except OSError:
                time.sleep(0.5)

    # the request is sent from a thread so that the Tk main loop keeps running
    threading.Thread(target=send_key, daemon=True).start()
    assert run_until(gui, lambda: "[+] Keystroke: z" in log_text(gui), timeout=45), log_text(gui)
    assert "Listening on http://127.0.0.1:9000/log" in log_text(gui)
