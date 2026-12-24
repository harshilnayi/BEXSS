"""
lab_server.py - deliberately vulnerable pages for the tests and for trying the tool by hand.

Standard library only. Binds 127.0.0.1 and nothing else; do not expose it.

    python tests/lab_server.py          # free port, printed on start
    python tests/lab_server.py 8000     # fixed port
"""
from __future__ import annotations
import html
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

INDEX = """<!doctype html>
<title>BEXSS lab</title>
<h1>BEXSS lab</h1>
<ul>
  <li><a href="/search?q=hello&amp;lang=en">q reflected as it is</a></li>
  <li><a href="/escaped?q=hello">q reflected HTML-escaped</a></li>
  <li><a href="/api?q=hello">q reflected in a JSON response</a></li>
  <li><a href="/plain?q=hello">q reflected in a text/plain response</a></li>
  <li><a href="/dom/write?q=hello">q passed to document.write</a></li>
  <li><a href="/dom/inner?q=hello">q assigned to innerHTML</a></li>
  <li><a href="/dom/text?q=hello">q assigned to textContent (safe), page has a script error</a></li>
  <li><a href="/dom/comment?q=hello">q reflected inside an HTML comment</a></li>
</ul>
<form method="post" action="/comment">
  <input name="name" value="guest">
  <textarea name="message"></textarea>
  <button>Send</button>
</form>
"""

# Added to the index only when the lab is given a second origin, which the tests
# do: a link and a POST form that leave the site. The crawler must return neither.
OFFSITE = """<p><a href="{other}/landing?q=hello">a link to another origin</a></p>
<form method="post" action="{other}/subscribe">
  <input name="email">
  <button>Subscribe</button>
</form>
"""

# Not linked from the index. A link and a form action that are not valid URLs,
# each followed by a valid one that the crawler must still return.
MALFORMED = """<!doctype html>
<title>BEXSS lab</title>
<a href="http://[broken">a link that is not a valid URL</a>
<a href="/search?q=after">a valid link after it</a>
<form method="post" action="http://[broken"><input name="email"></form>
<form method="post" action="/comment"><textarea name="message"></textarea></form>
"""

# Client-side pages: the server sends the same bytes whatever q is.
DOM_PAGE = """<!doctype html>
<title>BEXSS lab</title>
<div id="out"></div>
<script>
var q = new URLSearchParams(location.search).get("q") || "";
%s
</script>
"""
DOM_SINKS = {
    "/dom/write": "document.write(q);",
    "/dom/inner": 'document.getElementById("out").innerHTML = q;',
    "/dom/text": 'document.getElementById("out").textContent = q; notDefined();',
}


class LabHandler(BaseHTTPRequestHandler):
    def _send(self, body: str, ctype: str = "text/html; charset=utf-8", status: int = 200):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, location: str, status: int = 302):
        self.send_response(status)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        url = urlparse(self.path)
        q = parse_qs(url.query).get("q", [""])[0]
        if url.path == "/":
            other = self.server.other
            self._send(INDEX + (OFFSITE.format(other=other) if other else ""))
        elif url.path == "/malformed":
            self._send(MALFORMED)
        elif url.path == "/search":
            self._send(f"<!doctype html><p>Results for {q}</p>")
        elif url.path == "/escaped":
            # & < > only, which is all a text node needs; quotes pass through
            self._send(f"<!doctype html><p>Results for {html.escape(q, quote=False)}</p>")
        elif url.path == "/api":
            self._send(json.dumps({"q": q}), "application/json")
        elif url.path == "/plain":
            self._send(f"Results for {q}", "text/plain; charset=utf-8")
        elif url.path == "/dom/comment":
            self._send(f"<!doctype html><!-- last query: {q} --><p>Nothing found.</p>")
        elif url.path in DOM_SINKS:
            self._send(DOM_PAGE % DOM_SINKS[url.path])
        elif url.path == "/nocontent":
            # 204: a browser ends the navigation and keeps the page it was showing
            self.send_response(204)
            self.end_headers()
        # Redirects that carry the query string along: to the vulnerable page on
        # this site, and to the second origin when there is one.
        elif url.path == "/redirect/same":
            self._redirect(f"/search?{url.query}")
        elif url.path == "/redirect/other" and self.server.other:
            self._redirect(f"{self.server.other}/landing?{url.query}")
        else:
            self._send("not found", "text/plain; charset=utf-8", 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
        path = urlparse(self.path).path
        # 307: the client repeats the POST, body included, at the new location
        if path == "/redirect/same":
            self._redirect("/comment", 307)
            return
        if path == "/redirect/other" and self.server.other:
            self._redirect(f"{self.server.other}/subscribe", 307)
            return
        if path != "/comment":
            self._send("not found", "text/plain; charset=utf-8", 404)
            return
        name = html.escape(form.get("name", [""])[0])       # escaped: safe
        message = form.get("message", [""])[0]              # raw: vulnerable
        self._send(f"<!doctype html><p>{name} wrote:</p><div>{message}</div>")

    def log_message(self, *args):   # keep test output quiet
        pass


class LabServer(ThreadingHTTPServer):
    # The scanner opens eight connections at once. With the default backlog
    # of 5, scans of the lab logged ConnectionErrors at random.
    request_queue_size = 128
    daemon_threads = True
    other = None    # base URL of a second origin; see OFFSITE


def make_server(port: int = 0, other: str | None = None) -> LabServer:
    """Return a server bound to 127.0.0.1; port 0 lets the OS pick a free port."""
    server = LabServer(("127.0.0.1", port), LabHandler)
    server.other = other
    return server


if __name__ == "__main__":
    server = make_server(int(sys.argv[1]) if len(sys.argv) > 1 else 0)
    print(f"[*] Lab on http://127.0.0.1:{server.server_address[1]}/ (Ctrl+C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
