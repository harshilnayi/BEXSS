"""Reflected check against the local lab: what is flagged and what is not."""
from threading import Event
from urllib.parse import parse_qs, urlparse

import xss_scanner
from xss_crawler import crawl
from xss_payloads import all_payloads


def scan_get(url, log, include_waf=False):
    vulns = []
    xss_scanner._scan_get(url, all_payloads(include_waf), set(), vulns, log, Event())
    return vulns


def scan_post(action, fields, log):
    vulns = []
    xss_scanner._scan_post(action, fields, all_payloads(False), set(), vulns, log, Event())
    return vulns


def test_every_payload_contains_markup():
    # the reflected check tells raw from escaped output by the '<' in the payload
    assert all("<" in p for p in all_payloads(include_waf=True))


def test_reflected_parameter_is_found(lab, log):
    vulns = scan_get(f"{lab}/search?q=hello&lang=en", log)
    assert len(vulns) == 1
    hit = vulns[0]
    assert hit["type"] == "Reflective"
    assert parse_qs(urlparse(hit["url"]).query)["q"] == ["<script>alert(1)</script>"]
    assert "[VULN] Reflective XSS" in log.text


def test_hit_is_written_to_the_json_log(lab, log, scratch_cwd):
    # regression: json.dumps used to fail on the response headers
    scan_get(f"{lab}/search?q=hello", log)
    logged = (scratch_cwd / "scan_log.txt").read_text(encoding="utf-8")
    assert '"type": "Reflective"' in logged
    assert "text/html" in logged


def test_fuzz_marker_is_replaced(lab, log):
    vulns = scan_get(f"{lab}/search?q=FUZZ", log)
    assert len(vulns) == 1


def test_escaped_reflection_is_not_flagged(lab, log):
    assert scan_get(f"{lab}/escaped?q=hello", log, include_waf=True) == []


def test_json_response_is_not_flagged(lab, log):
    assert scan_get(f"{lab}/api?q=hello", log, include_waf=True) == []


def test_plain_text_response_is_not_flagged(lab, log):
    assert scan_get(f"{lab}/plain?q=hello", log, include_waf=True) == []


def test_crawler_collects_links_with_query_strings(lab):
    get_urls, post_forms = crawl(lab)
    assert f"{lab}/search?q=hello&lang=en" in get_urls
    assert f"{lab}/escaped?q=hello" in get_urls
    assert (f"{lab}/comment", {"name": "guest", "message": "test"}) in post_forms


def test_malformed_link_or_form_action_does_not_stop_the_crawl(lab):
    # /malformed has href="http://[broken" and a form with the same action;
    # urljoin raises ValueError on both
    get_urls, post_forms = crawl(f"{lab}/malformed")
    assert get_urls == [f"{lab}/search?q=after"]
    assert post_forms == [(f"{lab}/comment", {"message": "test"})]


def test_form_that_posts_to_another_host_is_not_scanned(lab_with_other_host, other_host, log):
    # the index of this lab has a link and a POST form that point at other_host
    lab = lab_with_other_host
    get_urls, post_forms = crawl(lab)
    assert [action for action, _ in post_forms] == [f"{lab}/comment"]
    assert all(url.startswith(lab + "/") for url in get_urls)
    xss_scanner.full_scan(lab, get_urls, post_forms, False, log, None, Event(), dom=False)
    assert other_host.requests == []


def test_crawled_links_and_post_forms_are_scanned(lab, log, scratch_cwd):
    get_urls, post_forms = crawl(lab)
    vulns = xss_scanner.full_scan(lab, get_urls, post_forms, False, log, None, Event(),
                                  dom=False)
    found = {(urlparse(v["url"]).path, v["field"]) for v in vulns}
    # /dom/comment reflects the payload raw inside an HTML comment: the reflected
    # check reports it as a candidate, the browser pass is what shows it is inert
    assert found == {("/search", ""), ("/comment", "message"), ("/dom/comment", "")}
    assert all(v["type"] == "Reflective" for v in vulns)
    for name in ("scan_report.pdf", "scan_report.csv", "scan_report.html"):
        assert (scratch_cwd / name).stat().st_size > 0
    assert (scratch_cwd / "scan_report.pdf").read_bytes().startswith(b"%PDF")


def test_post_field_is_tested_one_at_a_time(lab, log):
    vulns = []
    xss_scanner._scan_post(f"{lab}/comment", {"name": "guest", "message": "test"},
                           all_payloads(False), set(), vulns, log, Event())
    assert [(v["field"], v["type"]) for v in vulns] == [("message", "Reflective")]


def test_redirect_on_the_same_host_is_followed(lab, log):
    # /redirect/same answers 302 to /search with the same query string
    vulns = scan_get(f"{lab}/redirect/same?q=hello", log)
    assert [v["type"] for v in vulns] == ["Reflective"]
    # 307: the form is posted again to /comment
    vulns = scan_post(f"{lab}/redirect/same", {"name": "guest", "message": "test"}, log)
    assert [(v["field"], v["type"]) for v in vulns] == [("message", "Reflective")]


def test_redirect_is_followed_when_the_host_is_typed_in_upper_case(lab, log):
    # requests sends the host in lower case, so the redirect comes back with a
    # host that is spelled differently from the URL that was entered
    upper = lab.replace("127.0.0.1", "LOCALHOST")
    assert len(scan_get(f"{upper}/redirect/same?q=hello", log)) == 1


def test_redirect_to_another_host_is_not_followed(lab_with_other_host, other_host, log):
    # the target answers with a redirect to other_host that carries the payload along
    lab = lab_with_other_host
    assert scan_get(f"{lab}/redirect/other?q=hello", log) == []
    assert scan_post(f"{lab}/redirect/other", {"email": "test"}, log) == []
    assert other_host.requests == []


def test_worker_exception_reaches_the_log(log, scratch_cwd):
    # nothing listens on port 1; the connection error must not vanish in the pool
    vulns = xss_scanner.full_scan("http://127.0.0.1:1/", ["http://127.0.0.1:1/?q=1"], [],
                                  False, log, None, Event(), dom=False)
    assert vulns == []
    assert "[!] http://127.0.0.1:1/?q=1: ConnectionError" in log.text


def test_failed_browser_start_is_logged_and_reports_are_still_written(lab, log, scratch_cwd,
                                                                    monkeypatch):
    def no_browser(*args, **kwargs):
        raise RuntimeError("no chrome here")

    monkeypatch.setattr(xss_scanner, "_scan_dom", no_browser)
    vulns = xss_scanner.full_scan(lab, [f"{lab}/search?q=hello"], [], False, log, None, Event())
    assert len(vulns) == 1
    assert "[!] DOM pass: RuntimeError: no chrome here" in log.text
    assert (scratch_cwd / "scan_report.pdf").exists()
