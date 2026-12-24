"""
demo_payload_server.py – serves keystroke_demo.js for the local lab demo.

Listens on 127.0.0.1 only, so no other machine can load the script.
"""
from flask import Flask, send_file

app = Flask(__name__)

@app.route('/keystroke_demo.js')
def keystroke_demo():
    return send_file("keystroke_demo.js")

if __name__ == "__main__":
    print("[*] Serving http://127.0.0.1:8080/keystroke_demo.js", flush=True)
    app.run(host="127.0.0.1", port=8080)
