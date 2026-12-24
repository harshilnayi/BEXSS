"""The keystroke demo is a local lab demo: loopback only, and not part of a scan."""
from pathlib import Path

import callback_listener
import demo_payload_server
import xss_payloads

ROOT = Path(__file__).resolve().parent.parent


def test_listener_prints_a_key_from_a_loopback_client(capsys):
    client = callback_listener.app.test_client()
    resp = client.get("/log?key=a", environ_base={"REMOTE_ADDR": "127.0.0.1"})
    assert resp.status_code == 204
    assert "[+] Keystroke: a" in capsys.readouterr().out


def test_listener_refuses_a_non_loopback_client(capsys):
    client = callback_listener.app.test_client()
    resp = client.get("/log?key=a", environ_base={"REMOTE_ADDR": "192.0.2.10"})
    assert resp.status_code == 403
    assert "Keystroke" not in capsys.readouterr().out


def test_payload_server_serves_the_demo_script():
    resp = demo_payload_server.app.test_client().get("/keystroke_demo.js")
    assert resp.status_code == 200
    assert resp.data == (ROOT / "keystroke_demo.js").read_bytes()


def test_demo_script_refuses_non_local_pages_and_only_calls_loopback():
    js = (ROOT / "keystroke_demo.js").read_text(encoding="utf-8")
    assert "if (!local.includes(location.hostname)) return;" in js
    assert "http://127.0.0.1:${port}/log" in js


def test_demo_servers_bind_loopback_only():
    for name in ("callback_listener.py", "demo_payload_server.py"):
        src = (ROOT / name).read_text(encoding="utf-8")
        assert 'host="127.0.0.1"' in src
        assert "0.0.0.0" not in src


def test_scan_payloads_do_not_load_remote_scripts():
    # the scanner must never inject the demo script (or any script URL) into a target
    for payload in xss_payloads.all_payloads(include_waf=True):
        assert "http://" not in payload and "https://" not in payload
        assert "keystroke" not in payload and "keylogger" not in payload
