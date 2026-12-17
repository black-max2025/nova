"""Windows end-to-end smoke test driving the REAL installed NOVA UI through WebView2's DevTools protocol.
Usage: smoke.py <installed-exe> <synthetic.gguf> <data-dir>
Writes smoke-results.json. Required checks fail the run; dialog checks are reported separately and honestly."""
import json, os, subprocess, sys, time, urllib.request
import websocket  # websocket-client

EXE, GGUF, DATA = sys.argv[1], sys.argv[2], sys.argv[3]
WITH_MOCK = "--with-mock" in sys.argv
NO_UI = "--no-ui" in sys.argv
PORT = 9222
R = {"required": {}, "dialogs": {}, "notes": []}


def check(name, ok, detail=""):
    R["required"][name] = {"ok": bool(ok), "detail": str(detail)}
    print(("PASS " if ok else "FAIL ") + name, detail, flush=True)
    return ok


class Cdp:
    def __init__(self, proc=None):
        end = time.time() + 60
        while time.time() < end:
            try:
                tg = json.load(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json", timeout=2))
                page = [t for t in tg if t.get("type") == "page"]
                if page:
                    self.ws = websocket.create_connection(page[0]["webSocketDebuggerUrl"], timeout=30)
                    self.n = 0
                    return
            except Exception:
                pass
            time.sleep(1)
        alive = proc is not None and proc.poll() is None
        ports = subprocess.run(["netstat", "-ano"], capture_output=True, text=True).stdout
        print("DIAG app_alive=%s exit=%s" % (alive, None if proc is None else proc.poll()))
        print("\n".join(l for l in ports.splitlines() if "LISTEN" in l)[:1500])
        raise RuntimeError("DevTools endpoint did not appear")

    def ev(self, expr):
        self.n += 1
        self.ws.send(json.dumps({"id": self.n, "method": "Runtime.evaluate",
                                 "params": {"expression": expr, "awaitPromise": True, "returnByValue": True}}))
        while True:
            m = json.loads(self.ws.recv())
            if m.get("id") == self.n:
                r = m["result"]
                if "exceptionDetails" in r:
                    raise RuntimeError(str(r["exceptionDetails"])[:300])
                return r["result"].get("value")

    def wait(self, expr, secs=30):
        end = time.time() + secs
        while time.time() < end:
            try:
                v = self.ev(expr)
                if v:
                    return v
            except Exception:
                pass
            time.sleep(0.5)
        return None


def launch():
    env = dict(os.environ, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=f"--remote-debugging-port={PORT}")
    p = subprocess.Popen([EXE], env=env)
    c = Cdp(p)
    c.wait("document.getElementById('ver') && document.getElementById('ver').textContent.length > 0", 40)
    return p, c


def close(p):
    subprocess.run(["taskkill", "/PID", str(p.pid)], capture_output=True)  # WM_CLOSE, graceful
    try:
        p.wait(15)
    except Exception:
        p.kill(); R["notes"].append("app did not close gracefully within 15s; killed")


def sendkeys(text):
    ps = "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('%s')" % text.replace("'", "''")
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True)


def esc_path(p):
    return "".join("{" + ch + "}" if ch in "+^%~(){}[]" else ch for ch in p)


def click(c, sel):
    c.ev(f"document.querySelector({json.dumps(sel)}).click()")


if NO_UI:
    # Production build exposes no DevTools port by design, so only process/data-level checks are possible here.
    def run_once():
        pr = subprocess.Popen([EXE]); time.sleep(15); alive = pr.poll() is None
        subprocess.run(["taskkill", "/PID", str(pr.pid)], capture_output=True)
        try: pr.wait(15)
        except Exception: pr.kill(); R["notes"].append("killed after graceful-close timeout")
        return alive
    check("prod_first_launch_stays_alive_15s", run_once(), "")
    dbs = [os.path.join(r, f) for r, _, fs in os.walk(DATA) for f in fs if f.endswith(".db")]
    check("prod_database_initialized", len(dbs) >= 1, dbs[:2])
    check("prod_relaunch_stays_alive_15s", run_once(), "")
    R["notes"].append("UI-level checks (AR/EN, theme, chat) run only on the dev-mock build; production has no automation port")
    json.dump(R, open("smoke-results.json", "w"), indent=2)
    sys.exit(0 if all(v["ok"] for v in R["required"].values()) else 1)

# ---------- first launch ----------
p, c = launch()
check("first_launch_ui_loaded", c.ev("document.getElementById('ver').textContent").startswith("v0.1.0-alpha"), c.ev("document.getElementById('ver').textContent"))
check("hardware_detected", len(c.ev("document.getElementById('hwCpu').textContent")) > 1 and c.ev("document.getElementById('hwTier').textContent") in ("X0", "X1", "X2", "X3"), c.ev("document.getElementById('hwTier').textContent"))
check("monitor_running", c.wait("document.getElementById('mRamT').textContent.includes('/')", 15), "")
dbs = [os.path.join(r, f) for r, _, fs in os.walk(DATA) for f in fs if f.endswith(".db")]
check("database_initialized", len(dbs) >= 1, dbs[:2])
check("first_run_model_setup_screen", c.wait("!document.getElementById('v-setup').hidden && document.querySelectorAll('#v-setup .catalog button.primary').length > 0", 15), "")
start_lang = c.ev("document.documentElement.lang")
click(c, "#btnLang"); time.sleep(1)
flipped = c.ev("document.documentElement.lang")
check("language_switch", flipped != start_lang and c.ev("document.documentElement.dir") == ("rtl" if flipped == "ar" else "ltr"), f"{start_lang}->{flipped}")
if flipped != "ar":
    click(c, "#btnLang"); time.sleep(1)
check("arabic_rtl_active", c.ev("document.documentElement.dir") == "rtl" and "لوحة" in c.ev("document.querySelector('[data-view=dash]').textContent"), "")
t0 = c.ev("document.documentElement.dataset.theme")
click(c, "#btnTheme"); time.sleep(1)
check("theme_switch", c.ev("document.documentElement.dataset.theme") != t0, f"{t0}->{c.ev('document.documentElement.dataset.theme')}")
want_theme = c.ev("document.documentElement.dataset.theme")

# dialogs: open and cancel (native dialog must open and be dismissible without freezing the app)
for name, view, btn in (("engine_import_dialog", "engines", "#impEngine"), ("model_import_dialog", "models", "#impModel")):
    try:
        click(c, f"[data-view={view}]"); time.sleep(0.5)
        c.ev(f"window.__done=false; document.querySelector('{btn}').click(); true")
        time.sleep(4); sendkeys("{ESC}"); time.sleep(2)
        responsive = c.ev("1+1") == 2
        R["dialogs"][name] = {"opened_and_cancelled_app_responsive": responsive}
    except Exception as e:
        R["dialogs"][name] = {"error": str(e)[:200]}
close(p)

# ---------- relaunch: persistence ----------
p, c = launch()
check("persistence_language_after_restart", c.ev("document.documentElement.lang") == "ar" and c.ev("document.documentElement.dir") == "rtl", c.ev("document.documentElement.lang"))
check("persistence_theme_after_restart", c.ev("document.documentElement.dataset.theme") == want_theme, c.ev("document.documentElement.dataset.theme"))
click(c, "#btnLang"); time.sleep(1)  # back to English for the remaining steps

if not WITH_MOCK:
    close(p)
    json.dump(R, open('smoke-results.json', 'w'), indent=2)
    sys.exit(0 if all(v['ok'] for v in R['required'].values()) else 1)

# ---------- DEV-MOCK build only: mock backend + chat plumbing (NOT real inference) ----------
click(c, "[data-view=engines]"); time.sleep(0.5)
check("mock_button_visible", c.ev("!document.getElementById('impMock').hidden"), "")
click(c, "#impMock")
check("mock_engine_imported", c.wait("document.getElementById('engineList').textContent.includes('MOCK-NOT-A-REAL-ENGINE')", 30), "")
click(c, "[data-view=models]"); time.sleep(0.5)
c.ev("document.querySelector('#impModel').click(); true"); time.sleep(4)
sendkeys(esc_path(GGUF) + "{ENTER}")
ok_imp = c.wait("document.getElementById('modelList').textContent.includes('SYNTHETIC')", 30)
R["dialogs"]["model_import_via_native_dialog"] = {"imported": bool(ok_imp)}
if ok_imp:
    c.ev("document.querySelector('#modelList button.primary').click(); true")
    check("mock_model_loaded_banner_visible", c.wait("!document.getElementById('mockbanner').hidden", 40), c.ev("document.getElementById('mockbanner').textContent"))
    click(c, "[data-view=chat]"); time.sleep(1)
    c.ev("document.getElementById('newConv').click(); true"); time.sleep(1)
    c.ev("document.getElementById('input').value='smoke test message'; document.getElementById('send').click(); true")
    got = c.wait("(document.querySelector('.msg.assistant')||{}).textContent && !document.getElementById('send').hidden", 60)
    check("chat_reply_received_from_mock", got, (c.ev("(document.querySelector('.msg.assistant')||{}).textContent||''") or "")[:80])
    check("mock_banner_still_visible_in_chat", c.ev("!document.getElementById('mockbanner').hidden"), "")
else:
    check("mock_model_loaded_banner_visible", False, "synthetic model could not be imported through the native dialog (SendKeys)")
close(p)

json.dump(R, open("smoke-results.json", "w"), indent=2)
sys.exit(0 if all(v["ok"] for v in R["required"].values()) else 1)
