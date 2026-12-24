"""TLS verification is on by default and can be switched off explicitly."""
import shutil
import ssl
import subprocess
import threading
from threading import Event

import pytest

import lab_server
import xss_scanner
from xss_crawler import crawl


@pytest.fixture()
def https_lab(tmp_path):
    """The lab behind a self-signed certificate that no trust store knows."""
    if not shutil.which("openssl"):
        pytest.skip("openssl is needed to make a self-signed certificate")
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(cert), "-days", "1",
                    "-subj", "/CN=127.0.0.1"], check=True, capture_output=True)
    server = lab_server.make_server(0)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"https://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def test_untrusted_certificate_is_rejected_by_default(https_lab, log):
    url = f"{https_lab}/search?q=hello"
    vulns = xss_scanner.full_scan(https_lab, [url], [], False, log, None, Event(), dom=False)
    assert vulns == []
    assert "SSLError" in log.text
    assert crawl(https_lab) == ([], [])


def test_opt_out_scans_the_untrusted_host(https_lab, log):
    url = f"{https_lab}/search?q=hello"
    vulns = xss_scanner.full_scan(https_lab, [url], [], False, log, None, Event(),
                                  dom=False, verify_tls=False)
    assert [v["type"] for v in vulns] == ["Reflective"]
    assert "TLS certificate verification is off" in log.text
    get_urls, _ = crawl(https_lab, verify=False)
    assert url + "&lang=en" in get_urls
