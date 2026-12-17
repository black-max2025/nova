"""Real chat completion through llama-server running under Intel SDE Sandy Bridge emulation (AVX1 only).
SDE's chip check aborts the process on any executed instruction that Sandy Bridge lacks.
Usage: sde_inference.py <sde.exe> <llama-server.exe> <model.gguf>"""
import json, os, subprocess, sys, time, urllib.request

sde, exe, model = sys.argv[1:4]
URL, KEY = "http://127.0.0.1:18089", "sde-test-key"
log = open("sde-server.log", "wb")
# Same flags NOVA's supervisor passes.
p = subprocess.Popen([sde, "-snb", "--", exe, "-m", model, "-c", "512", "-t", "2", "-b", "64", "-ub", "64",
                      "--host", "127.0.0.1", "--port", "18089", "--parallel", "1", "--no-webui"],
                     env=dict(os.environ, LLAMA_API_KEY=KEY), stdout=log, stderr=subprocess.STDOUT)
try:
    end = time.time() + 1200
    while True:
        if p.poll() is not None:
            sys.exit(f"server exited under SDE with code {p.returncode}")
        try:
            urllib.request.urlopen(URL + "/health", timeout=5)
            break
        except Exception:
            if time.time() > end:
                sys.exit("server not ready within 20 minutes under SDE")
            time.sleep(5)
    body = {"messages": [{"role": "user", "content": "What is the capital of France? Answer in one word."}],
            "temperature": 0, "max_tokens": 16,
            "chat_template_kwargs": {"enable_thinking": False}}
    req = urllib.request.Request(URL + "/v1/chat/completions", json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "Authorization": "Bearer " + KEY})
    reply = json.load(urllib.request.urlopen(req, timeout=900))["choices"][0]["message"]["content"]
    print("SDE -snb reply:", reply)
    if "Paris" not in reply or p.poll() is not None:
        sys.exit("unexpected reply or server died")
    print("SDE_SNB_OK")
finally:
    p.kill()
    log.close()
    sys.stdout.flush()
    os.write(1, open("sde-server.log", "rb").read()[-3000:])
