"""
callback_listener.py – callback listener for the local lab demo.

One route: GET /log?key=<k> prints the value. It listens on 127.0.0.1 only
and answers 403 to any client that is not on the loopback interface.
"""
from flask import Flask, request, abort
app = Flask(__name__)

LOOPBACK = ("127.0.0.1", "::1")

@app.route('/log')
def log_key():
    if request.remote_addr not in LOOPBACK:
        abort(403)
    key = request.args.get('key', '')
    print(f"[+] Keystroke: {key}", flush=True)
    return '', 204

if __name__ == "__main__":
    print("[*] Listening on http://127.0.0.1:9000/log", flush=True)
    app.run(host="127.0.0.1", port=9000)
