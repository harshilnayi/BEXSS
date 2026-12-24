import tkinter as tk
import ttkbootstrap as tb
from ttkbootstrap.constants import *
from tkinter.scrolledtext import ScrolledText
from threading import Thread, Event
import subprocess, sys, os

from xss_crawler import crawl
from xss_scanner import full_scan

root = tb.Window(themename="solar")
root.title("Browser XSS Automation Toolkit")
root.geometry("1024x720")
root.resizable(True, True)
try:
    root.state("zoomed")                    # maximise: Windows and macOS
except tk.TclError:
    try:
        root.attributes("-zoomed", True)    # maximise: X11
    except tk.TclError:
        pass                                # keep the 1024x720 window

tb.Label(root, text="Browser XSS Automation Toolkit",
         font=("Helvetica", 28, "bold"), bootstyle="danger").pack(pady=10)
frame = tb.Frame(root, padding=20); frame.pack(fill=BOTH, expand=True)

tb.Label(frame, text="Base URL:", font=("Helvetica", 14)).pack(anchor=W)
url_entry = tb.Entry(frame, width=120, font=("Helvetica", 12), bootstyle="info")
url_entry.pack(fill=X, pady=6)

row = tb.Frame(frame); row.pack(fill=X, pady=4)
depth_var = tb.IntVar(value=2)
tb.Label(row, text="Crawl Depth:", font=("Helvetica", 12)).pack(side=LEFT)
tb.Spinbox(row, from_=1, to=5, textvariable=depth_var, width=6,
           font=("Helvetica", 12), bootstyle="warning").pack(side=LEFT, padx=6)
waf_var = tb.BooleanVar()
tb.Checkbutton(row, text="Include WAF‑bypass payloads",
               variable=waf_var, bootstyle="danger").pack(side=LEFT, padx=12)
insecure_var = tb.BooleanVar()      # off: TLS certificates are verified
tb.Checkbutton(row, text="Skip TLS certificate verification",
               variable=insecure_var, bootstyle="danger").pack(side=LEFT, padx=12)

progress = tb.Progressbar(frame, mode="determinate", length=800,
                          bootstyle="success-striped", maximum=100)
progress.pack(fill=X, pady=10)
eta_lbl = tb.Label(frame, text="ETA: --", font=("Helvetica", 12, "bold"))
eta_lbl.pack(anchor=E)

log_box = ScrolledText(frame, height=18, font=("Consolas", 10),
                       bg="#0d1b2a", fg="#e0e1dd", insertbackground="white")
log_box.pack(fill=BOTH, expand=True, pady=8)
log_box.tag_config("vuln", foreground="#ff4f1a")
log_box.tag_config("safe", foreground="#3ec70b")
log_box.tag_config("info", foreground="#17a2b8")
def gui_log(msg, tag=None):
    log_box.after(0, lambda: (log_box.insert(END, msg, tag), log_box.see(END)))

def finish_bar(): progress["value"]=progress["maximum"]; eta_lbl.config(text="Done")
def pcb_factory():
    progress["value"]=0; progress["maximum"]=1; eta_lbl.config(text="ETA: --")
    def pcb(done,total,eta):
        progress.after(0, lambda:(progress.configure(value=done,maximum=total),
                                  eta_lbl.config(text=f"ETA: {eta}s" if eta else "ETA: <1s"),
                                  done>=total and finish_bar()))
    return pcb

stop_evt=Event()
def start_scan():
    base=url_entry.get().strip()
    if not base.startswith(("http://","https://")):
        gui_log("[!] Enter full http/https URL\n","safe");return
    depth, include=depth_var.get(),waf_var.get()
    verify=not insecure_var.get()
    stop_evt.clear()
    def worker():
        gui_log(f"[*] Crawling {base} (depth={depth})…\n","info")
        try:
            get_urls,post_forms=crawl(base,depth,verify)
            if base not in get_urls:          # ensure manual URL is scanned!
                get_urls.insert(0,base)
            gui_log(f"[+] GET: {len(get_urls)}  POST: {len(post_forms)} targets\n","info")
            full_scan(base,get_urls,post_forms,include,gui_log,pcb_factory(),stop_evt,
                      verify_tls=verify)
        except Exception as err:          # show the failure instead of a silent dead thread
            gui_log(f"[!] Scan failed: {type(err).__name__}: {err}\n","vuln")
        finish_bar()
    Thread(target=worker,daemon=True).start()
def stop_scan():
    stop_evt.set(); gui_log("[!] Stop requested…\n","safe")

btn_row=tb.Frame(frame); btn_row.pack(pady=10)
tb.Button(btn_row,text="Start Crawl & Scan",width=24,
          bootstyle="success-outline",command=start_scan).pack(side=LEFT,padx=10)
tb.Button(btn_row,text="Stop Scan",width=16,
          bootstyle="danger-outline",command=stop_scan).pack(side=LEFT,padx=10)

# Lab demo servers: both listen on 127.0.0.1 only; their output goes to the log box
srv=tb.Frame(frame);srv.pack(pady=6)
HERE=os.path.dirname(os.path.abspath(__file__))
procs=[]
def run(cmd,msg):
    # -u: unbuffered, so each line the server prints reaches the log at once
    proc=subprocess.Popen([sys.executable,"-u",os.path.join(HERE,cmd)],text=True,
                          stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    procs.append(proc);gui_log(msg,"info")
    def pump():
        for line in proc.stdout: gui_log(line,"info")
    Thread(target=pump,daemon=True).start()
def on_close():
    for proc in procs: proc.terminate()      # do not leave the demo servers running
    root.destroy()
root.protocol("WM_DELETE_WINDOW",on_close)
tb.Button(srv,text="Lab demo: payload server",width=26,
          bootstyle="info-outline",
          command=lambda:run("demo_payload_server.py",
          "[*] Lab demo payload server: http://127.0.0.1:8080/keystroke_demo.js\n")).pack(side=LEFT,padx=8)
tb.Button(srv,text="Lab demo: callback listener",width=26,
          bootstyle="info-outline",
          command=lambda:run("callback_listener.py",
          "[*] Lab demo callback listener: http://127.0.0.1:9000/log\n")).pack(side=LEFT,padx=8)

if __name__ == "__main__":
    root.mainloop()
