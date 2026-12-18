"""Installed-app flow with the REAL engine and a REAL external GGUF (no mock): native file dialog import -> load -> chat.
Usage: installed_real.py <installed-exe> <model.gguf> <data-dir> <out.json>
Runs only against the E2E test installer (same code as production plus a DevTools port); that installer is never published."""
import json, os, subprocess, sys, time, urllib.request, re
import websocket

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
EXE, GGUF, DATA, OUT = sys.argv[1:5]
PORT = 9222
R = {"checks": {}, "chat": {}, "load_report": None}

def check(n, ok, d=""):
    R["checks"][n] = {"ok": bool(ok), "detail": str(d)[:400]}
    print(("PASS " if ok else "FAIL ") + n, str(d)[:300], flush=True)
    return bool(ok)

def finish():
    json.dump(R, open(OUT, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    sys.exit(0 if all(v["ok"] for v in R["checks"].values()) else 1)

env = dict(os.environ, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=f"--remote-debugging-port={PORT}")
proc = subprocess.Popen([EXE], env=env)
ws = None
for _ in range(90):
    try:
        pg = [t for t in json.load(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json", timeout=2)) if t.get("type") == "page"]
        if pg:
            ws = websocket.create_connection(pg[0]["webSocketDebuggerUrl"], timeout=60); break
    except Exception:
        pass
    time.sleep(1)
if not ws:
    check("devtools_attached", False, "no page"); finish()
n = [0]
def ev(expr):
    n[0] += 1
    ws.send(json.dumps({"id": n[0], "method": "Runtime.evaluate", "params": {"expression": expr, "awaitPromise": True, "returnByValue": True}}))
    while True:
        m = json.loads(ws.recv())
        if m.get("id") == n[0]:
            r = m["result"]
            if "exceptionDetails" in r: raise RuntimeError(str(r["exceptionDetails"])[:300])
            return r["result"].get("value")
def wait(expr, secs=30):
    end = time.time() + secs
    while time.time() < end:
        try:
            v = ev(expr)
            if v: return v
        except Exception: pass
        time.sleep(0.5)
    return None
def sendkeys(text):
    ps = "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('%s')" % text.replace("'", "''")
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True)
def esc(p): return "".join("{" + c + "}" if c in "+^%~(){}[]" else c for c in p)

wait("document.getElementById('ver') && document.getElementById('ver').textContent.length>0", 40)
check("no_mock_in_this_build", ev("document.getElementById('impMock').hidden") is True, "mock button hidden")
ev("document.querySelector('[data-view=models]').click(); true"); time.sleep(1)
ev("document.querySelector('#impModel').click(); true"); time.sleep(5)
sendkeys(esc(GGUF) + "{ENTER}")
check("native_dialog_import", wait("document.querySelectorAll('#modelList button.primary').length>0", 60), ev("document.getElementById('modelList').textContent")[:200])
ev("document.querySelector('#modelList button.primary').click(); true")
done = wait("(document.getElementById('loadReport')||{}).textContent && !document.getElementById('loadReport').hidden", 300)
rep = ev("document.getElementById('loadReport').textContent") or ""
R["load_report"] = rep
low = rep.lower()
check("not_rejected_for_memory", "insufficient" not in low and "e_oom_risk" not in low and "oom" not in low, rep[:300])
li = ev("S.loaded ? JSON.stringify(S.loaded) : ''") or ""
R["loaded_state"] = li
check("model_loaded_by_real_engine", bool(done) and bool(li) and "MOCK" not in li.upper(), li[:300])
check("mock_banner_hidden", ev("document.getElementById('mockbanner').hidden") is True)

def ask(q, key):
    ev("document.querySelector('[data-view=chat]').click(); true"); time.sleep(1)
    ev("document.getElementById('newConv').click(); true"); time.sleep(1)
    t0 = time.time()
    ev("document.getElementById('input').value=%s; document.getElementById('send').click(); true" % json.dumps(q))
    ok = wait("(document.querySelector('.msg.assistant')||{}).textContent && !document.getElementById('send').hidden", 600)
    txt = ev("(document.querySelector('.msg.assistant')||{}).textContent||''") or ""
    R["chat"][key] = {"prompt": q, "reply": txt[:500], "seconds": round(time.time() - t0, 1)}
    return bool(ok) and len(txt.strip()) > 0, txt
ok, txt = ask("What is the capital of France? Answer in one word.", "en")
check("chat_english_real_reply", ok and "paris" in txt.lower(), txt[:120])
ok, txt = ask("ما هي عاصمة فرنسا؟ أجب بكلمة واحدة.", "ar")
check("chat_arabic_real_reply", ok and bool(re.search(r"[\u0600-\u06FF]", txt)), txt[:120])
lr = [os.path.join(r, f) for r, _, fs in os.walk(DATA) for f in fs if f == "load-report.log"]
R["load_report_log"] = open(lr[0], encoding="utf-8", errors="replace").read()[-4000:] if lr else None
check("load_report_log_written", bool(lr) and "available budget" in (R["load_report_log"] or "") and "MiB" in R["load_report_log"], lr[:1])
subprocess.run(["taskkill", "/PID", str(proc.pid)], capture_output=True)
finish()
