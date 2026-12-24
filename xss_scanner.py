"""
xss_scanner.py
• Thread‑pooled GET + POST reflected check (one requests.Session);
  redirects are followed only on the host that was asked
• DOM pass in headless Chrome: a hit means the injected script ran and
  set window.__domxss
• Saves a screenshot for each DOM hit
• Writes PDF, CSV, HTML
• Verifies TLS certificates unless the caller passes verify_tls=False
"""

from __future__ import annotations
import urllib.parse, time, os, json, csv, html, contextlib
import requests, urllib3
from threading import Event
from concurrent.futures import as_completed
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from utils import save_screenshot, pool
from xss_payloads import all_payloads, DOM
from report_generator import generate_pdf

# ── globals ────────────────────────────────────────────
SEVERITY = {"Reflective": "High", "DOM": "Moderate"}
LOGFILE  = "scan_log.txt"
HTML_TYPES = ("text/html", "application/xhtml+xml")
SESSION  = requests.Session()

# ── IO helpers ─────────────────────────────────────────
def _log_json(obj: dict): open(LOGFILE, "a", encoding="utf-8").write(
        json.dumps(obj, ensure_ascii=False) + "\n")

def _write_csv_html(rows: list[dict]):
    if not rows: return
    keys = rows[0].keys()
    # CSV
    with open("scan_report.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, keys); w.writeheader(); w.writerows(rows)
    # HTML
    with open("scan_report.html", "w", encoding="utf-8") as f:
        f.write("<html><body><h2>XSS Report</h2><table border=1>")
        f.write("<tr>" + "".join(f"<th>{html.escape(k)}</th>" for k in keys) + "</tr>")
        for r in rows:
            f.write("<tr>" + "".join("<td>"+html.escape(str(v))+"</td>" for v in r.values()) + "</tr>")
        f.write("</table></body></html>")

def _fmt(d: dict, sep="; "): return sep.join(f"{k}: {v}" for k, v in d.items())

# ── main orchestrator ─────────────────────────────────
def full_scan(base_url: str,
              get_urls: list[str],
              post_forms: list[tuple[str, dict]],
              include_waf: bool,
              log,
              pcb,
              stop_evt: Event,
              dom: bool = True,
              verify_tls: bool = True):

    open(LOGFILE, "w").close()        # reset log each run
    SESSION.verify = verify_tls
    if not verify_tls:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        log("[!] TLS certificate verification is off for this scan.\n", "vuln")
    payloads = all_payloads(include_waf)
    total    = len(get_urls) + len(post_forms) + len(get_urls)  # GET + POST + DOM pass
    vulns, seen, start, done = [], set(), time.time(), 0

    def step():
        nonlocal done
        done += 1
        if pcb:
            eta = (time.time() - start) / max(done, 1) * (total - done)
            pcb(done, total, round(max(0, eta), 1))

    # Thread‑pooled GET & POST
    with pool() as executor:
        futs = {executor.submit(_scan_get, u, payloads, seen, vulns, log, stop_evt): u
                for u in get_urls}
        futs.update({executor.submit(_scan_post, a, f, payloads, seen, vulns, log, stop_evt): a
                     for a, f in post_forms})
        for fut in as_completed(futs):
            _report_error(fut.exception(), futs[fut], log); step()

    # DOM pass (single thread)
    try:
        if dom: _scan_dom(get_urls, payloads, seen, vulns, log, stop_evt, verify_tls)
    except Exception as err:          # e.g. Chrome missing or the browser died
        _report_error(err, "DOM pass", log)
    step()

    if stop_evt.is_set():
        log("[!] Scan cancelled.\n", "safe"); return vulns

    elapsed = time.time() - start
    pdf = generate_pdf(base_url, vulns, elapsed)
    _write_csv_html(vulns)
    log(f"[✓] Done in {elapsed:.2f}s – {len(vulns)} vulns. Reports saved.\n",
        "vuln" if vulns else "safe")

    if os.name == "nt":
        with contextlib.suppress(Exception):
            os.startfile(pdf)  # type: ignore
    return vulns

# ── worker helpers ────────────────────────────────────
def _replace(url, payload): return url.replace("FUZZ", urllib.parse.quote_plus(payload))

def _request(method, url, **kw):
    """Send one scan request. A redirect is followed only while it stays on the
    host and port that was asked for, so a payload is never passed on to another site."""
    r = SESSION.request(method, url, timeout=8, allow_redirects=False, **kw)
    host = urllib.parse.urlparse(r.url).netloc      # as requests wrote it: lower case
    for _ in range(SESSION.max_redirects):
        nxt = r.next    # the request that requests would send to follow the redirect
        if nxt is None or urllib.parse.urlparse(nxt.url).netloc != host: break
        r = SESSION.send(nxt, timeout=8, allow_redirects=False,
                         **SESSION.merge_environment_settings(nxt.url, {}, None, None, None))
    return r

def _reflected(payload, resp) -> bool:
    """True when the payload comes back unchanged in a response a browser renders as HTML.

    Every payload contains '<', so a response that HTML-escapes its input does
    not match. JSON, plain text and other non-HTML content types are skipped.
    A response without a Content-Type counts as HTML because browsers sniff it.
    """
    ctype = resp.headers.get("Content-Type", "").split(";")[0].strip().lower()
    return ctype in HTML_TYPES + ("",) and payload in resp.text

def _report_error(err, where, log):
    """Show an exception from a worker in the scan log instead of dropping it."""
    if err is not None:
        log(f"[!] {where}: {type(err).__name__}: {err}\n", "vuln")

def _record(vtype, url, resp, vulns, log, seen, field="", shot=""):
    sig = url if not field else f"{url}|{field}"
    seen.add(sig)
    # "resp is not None": a requests.Response is falsy for 4xx/5xx statuses
    hdr = dict(resp.headers) if resp is not None else {}
    ck  = resp.cookies.get_dict() if resp is not None else {}
    vulns.append({"type": vtype, "severity": SEVERITY[vtype],
                  "url": url, "field": field, "headers": hdr,
                  "cookies": ck, "screenshot": shot})
    _log_json({"type": vtype, "url": url, "headers": hdr, "cookies": ck})
    log(f"[VULN] {vtype} XSS → {url}\n", "vuln")
    if hdr: log("[+] headers: "+_fmt(hdr)+"\n", "info")
    if ck:  log("[+] cookies: "+_fmt(ck, ', ')+"\n", "info")
    if shot:log(f"[+] screenshot saved: {shot}\n", "info")

# ── GET / POST scanning ──────────────────────────────
def _scan_get(url, payloads, seen, vulns, log, stop):
    parsed = urllib.parse.urlparse(url)

    # direct FUZZ replacement
    if "FUZZ" in url:
        for pl in payloads:
            if stop.is_set(): return
            tgt = _replace(url, pl)
            if tgt in seen: return
            r = _request("GET", tgt)
            if _reflected(pl, r):
                _record("Reflective", tgt, r, vulns, log, seen); return

    # parameter fuzz
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    for param in qs:
        for pl in payloads:
            if stop.is_set(): return
            fuzz = qs.copy(); fuzz[param] = pl
            tgt = urllib.parse.urlunparse(parsed._replace(
                  query=urllib.parse.urlencode(fuzz, doseq=True)))
            if tgt in seen: return
            r = _request("GET", tgt)
            if _reflected(pl, r):
                _record("Reflective", tgt, r, vulns, log, seen); return

def _scan_post(action, fields, payloads, seen, vulns, log, stop):
    for field in fields:
        for pl in payloads:
            if stop.is_set(): return
            sig = f"{action}|{field}"
            if sig in seen: return
            data = fields.copy(); data[field] = pl
            r = _request("POST", action, data=data)
            if _reflected(pl, r):
                _record("Reflective", action, r, vulns, log, seen, field); return

# ── DOM scanning ─────────────────────────────────────
def _scan_dom(urls, payloads, seen, vulns, log, stop, verify_tls=True):
    opts = Options()
    opts.add_argument("--headless=new"); opts.add_argument("--disable-gpu")
    opts.add_argument("--log-level=3")
    if not verify_tls: opts.add_argument("--ignore-certificate-errors")
    # Selenium uses the chromedriver on PATH, or downloads one that matches Chrome
    drv = webdriver.Chrome(options=opts)
    drv.set_page_load_timeout(30)

    dom_payloads = [p for p in payloads if p in DOM]
    try:
        for base_url in urls:
            if stop.is_set(): break
            base = base_url if "FUZZ" in base_url else (
                   base_url + ("&FUZZ=" if "?" in base_url else "?FUZZ="))
            for pl in dom_payloads:
                if stop.is_set(): break
                tgt = _replace(base, pl)
                if tgt in seen: continue
                try:
                    # Start from an empty page. When a load ends without a new document
                    # (204, a download) Chrome keeps the one it had, and with it a flag
                    # that an earlier finding set.
                    drv.get("about:blank")
                    drv.get(tgt)
                    time.sleep(1)  # allow scripts
                    # The only evidence accepted: the payload's script ran and set
                    # the flag. Finding the payload text in the page source or in a
                    # console message does not show that anything executed.
                    executed = drv.execute_script("return window.__domxss||null") == 1
                except Exception:
                    continue

                if executed:
                    shot = f"screenshots/{int(time.time())}.png"
                    save_screenshot(drv, shot)
                    _record("DOM", tgt, None, vulns, log, seen, shot=shot)
                    break
    finally:
        drv.quit()
