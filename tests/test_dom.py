"""Browser pass against the local lab, in headless Chrome.

Skipped unless chromedriver is on PATH (see conftest.py).
"""
import logging
import threading
import time
from threading import Event
from urllib.parse import quote_plus

import pytest
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from werkzeug.serving import make_server

import callback_listener
import demo_payload_server
import xss_scanner
from xss_payloads import DOM, all_payloads

pytestmark = pytest.mark.dom


def scan_dom(urls, log):
    vulns = []
    xss_scanner._scan_dom(urls, all_payloads(False), set(), vulns, log, Event())
    return vulns


def test_document_write_sink_is_found(lab, log, scratch_cwd):
    vulns = scan_dom([f"{lab}/dom/write?q=FUZZ"], log)
    assert [v["type"] for v in vulns] == ["DOM"]
    assert "svg" in vulns[0]["url"]
    assert (scratch_cwd / vulns[0]["screenshot"]).stat().st_size > 0


def test_inner_html_sink_is_found_by_the_event_handler_payload(lab, log):
    vulns = scan_dom([f"{lab}/dom/inner?q=FUZZ"], log)
    assert [v["type"] for v in vulns] == ["DOM"]
    assert "onerror" in vulns[0]["url"]


def test_text_sink_with_a_console_error_is_not_flagged(lab, log):
    # the page throws, and the console message carries the URL, which contains
    # "__domxss"; that used to count as a finding
    assert scan_dom([f"{lab}/dom/text?q=FUZZ"], log) == []


def test_payload_text_in_page_source_is_not_flagged(lab, log):
    # the payload is in the page source, inside an HTML comment, and never runs
    assert scan_dom([f"{lab}/dom/comment?q=FUZZ"], log) == []


def test_parameter_that_is_not_fuzzed_is_not_flagged(lab, log):
    # without a FUZZ marker the payload is appended as the name of an extra, empty
    # query parameter (...&<payload>=); this page reads only the value of q
    assert scan_dom([f"{lab}/dom/write?q=hello"], log) == []


def test_finding_is_not_carried_over_to_a_url_that_loads_no_page(lab, log):
    # /nocontent answers 204: Chrome ends the navigation and keeps the document it
    # had. Scanned right after a finding, that document is the one with the flag set.
    vulns = scan_dom([f"{lab}/dom/write?q=FUZZ", f"{lab}/nocontent?q=FUZZ"], log)
    assert [v["url"].split("?")[0] for v in vulns] == [f"{lab}/dom/write"]


# ── the checks below drive their own browser ─────────────────────────────

@pytest.fixture()
def browser():
    opts = Options()
    opts.add_argument("--headless=new")
    opts.add_argument("--disable-gpu")
    # a made-up name for the lab, to load it as a page that is not "local"
    opts.add_argument("--host-resolver-rules=MAP lab.example.test 127.0.0.1")
    opts.set_capability("goog:loggingPrefs", {"browser": "ALL"})
    driver = webdriver.Chrome(options=opts)
    driver.set_page_load_timeout(30)
    yield driver
    driver.quit()


def test_console_error_message_contains_the_flag_name(lab, browser):
    # why the old console check was a false positive: the message of a script
    # error carries the page URL, and the URL carries the payload
    payload = quote_plus(DOM[0])
    browser.get(f"{lab}/dom/text?q={payload}")
    messages = " ".join(entry["message"] for entry in browser.get_log("browser"))
    assert "notDefined" in messages
    assert "__domxss" in messages
    assert browser.execute_script("return window.__domxss||null") is None


@pytest.fixture()
def demo_servers():
    """The two lab demo servers: script on a free port, listener on 9000 (fixed in the script)."""
    script = make_server("127.0.0.1", 0, demo_payload_server.app)
    listener = make_server("127.0.0.1", 9000, callback_listener.app)
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (script, listener)]
    for t in threads:
        t.start()
    yield f"http://127.0.0.1:{script.server_port}/keystroke_demo.js"
    for s in (script, listener):
        s.shutdown()
        s.server_close()
    for t in threads:
        t.join(timeout=5)


def _type_a_key(browser, page_url, script_url, caplog):
    """Load the lab page with the demo script injected, press a key, wait for the callback."""
    caplog.set_level(logging.INFO, logger="werkzeug")
    inject = quote_plus(f'<script src="{script_url}"></script>')
    browser.get(f"{page_url}/search?q={inject}")
    time.sleep(1)                                   # let the script load
    browser.find_element(By.TAG_NAME, "body").send_keys("k")
    time.sleep(2)                                   # let the callback arrive
    # the browser did fetch the script, so what follows is the script's own doing
    assert any("GET /keystroke_demo.js" in r.getMessage() and " 200 " in r.getMessage()
               for r in caplog.records), caplog.text


def test_keystroke_demo_reaches_the_listener_from_a_loopback_page(lab, browser, demo_servers,
                                                                 capsys, caplog):
    _type_a_key(browser, lab, demo_servers, caplog)
    assert "[+] Keystroke: k" in capsys.readouterr().out


def test_keystroke_demo_does_nothing_on_a_non_local_page(lab, browser, demo_servers,
                                                        capsys, caplog):
    port = lab.rsplit(":", 1)[1]
    _type_a_key(browser, f"http://lab.example.test:{port}", demo_servers, caplog)
    assert browser.execute_script("return location.hostname") == "lab.example.test"
    assert "Keystroke" not in capsys.readouterr().out
