import csv, re, sys, os, glob
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs")
req = {r["Requirement_ID"]: r for r in csv.DictReader(open(f"{D}/NOVA_REQUIREMENTS_TRACEABILITY.csv", encoding="utf-8-sig"))}
mods = {i[:3] for i in req}; err = []
files = ["NOVA_MASTER_SPEC","NOVA_ARCHITECTURE","NOVA_SECURITY","NOVA_PERFORMANCE","NOVA_FEATURES","NOVA_ACCEPTANCE_TESTS","NOVA_DEVELOPMENT_PLAN","NOVA_HANDOFF_README","NOVA_DECISIONS_AND_RISKS"]
txt = {}
for n in files:
    p = f"{D}/{n}.md"
    if not os.path.exists(p) or os.path.getsize(p) < 500: err.append(f"missing/small {n}"); continue
    txt[n] = open(p, encoding="utf-8").read()
pat = re.compile(r"\b(" + "|".join(sorted(mods)) + r")-(\d{3})\b")
for n, t in txt.items():
    for m in pat.finditer(t):
        i = m.group(0)
        if i not in req: err.append(f"{n}: unknown requirement id {i}")
at = txt.get("NOVA_ACCEPTANCE_TESTS", "")
for i, r in req.items():
    if r["Acceptance_Test_ID"] != "AT-" + i: err.append(f"bad test id {i}")
    if f"| AT-{i} |" not in at: err.append(f"test missing in catalog {i}")
    if f"{i}(" not in txt.get("NOVA_DEVELOPMENT_PLAN", ""): err.append(f"not phase-mapped {i}")
    if r["Priority"] not in ("P0","P1","P2") or r["Security_Classification"] not in ("S0","S1","S2","S3","S4"): err.append(f"bad enum {i}")
perms = {"PERM_FS_READ","PERM_FS_WRITE","PERM_FS_DELETE","PERM_NET","PERM_DOWNLOAD","PERM_APP_LAUNCH","PERM_PROC_TERMINATE","PERM_UPLOAD","PERM_SYS_READ","PERM_SCHEDULE"}
for n, t in txt.items():
    for p in set(re.findall(r"(?<![A-Z_])PERM_[A-Z_]+", t)):
        if p not in perms: err.append(f"{n}: unknown permission {p}")
for n, t in txt.items():
    for a in set(re.findall(r"ADR-(\d{3})", t)):
        if f"**ADR-{a}" not in txt["NOVA_DECISIONS_AND_RISKS"]: err.append(f"{n}: ADR-{a} undefined")
    for g in set(re.findall(r"\bG(\d)\b", t)):
        pass
for s in ["engine-x0","engine-x1","engine-x2","engine-x3"]:
    if s not in txt["NOVA_MASTER_SPEC"]: err.append("tier glossary missing "+s)
for n, t in txt.items():
    for tier in set(re.findall(r"engine-x(\d)", t)):
        if tier not in "0123": err.append(f"{n}: bad tier x{tier}")
    if re.search(r"\bTODO\b|\bTBD\b", t): err.append(f"{n}: TODO/TBD present")
print("requirements:", len(req), "| docs:", len(txt))
print("ERRORS:" if err else "AUDIT PASSED: no inconsistencies found", *err[:40], sep="\n")
sys.exit(1 if err else 0)
