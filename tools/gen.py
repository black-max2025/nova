import csv, collections
MOD = {"DSK":"Desktop application","ENG":"Inference engine","MDL":"Model manager","HWO":"Hardware optimizer","CHT":"AI chat","MEM":"Persistent memory","MON":"System monitor","APP":"Application management","FIL":"File manager","NET":"Internet research","BRW":"Browser integration","REM":"Reminders and notifications","EXP":"Tables and exports","AGT":"Controlled agent","SEC":"Security","PRF":"Performance"}
def phase(i):
    m, n = i.split("-"); n = int(n)
    if m=="DSK": return 0 if n in (1,2,3,8) else (1 if n in (4,7) else 3)
    if m=="ENG": return 2
    if m=="HWO": return 3 if n in (12,13,14,15,17) else 2
    if m in ("MDL","CHT"): return 3
    if m in ("MEM","MON","AGT"): return 4
    if m in ("APP","FIL"): return 5
    if m in ("REM","EXP"): return 6
    if m in ("NET","BRW"): return 7
    if m=="SEC": return {1:1,2:1,3:0,4:2,5:1,6:2,7:1,8:1,9:7,10:0,11:1,12:9,13:8,14:7,15:9}[n]
    if m=="PRF": return 8 if n==6 else 3
rows=[l.rstrip("\n").split("|") for l in open("reqs.txt",encoding="utf-8") if l.strip()]
ids=[r[0] for r in rows]; assert len(ids)==len(set(ids)), "dup ids"
for r in rows: assert len(r)==7, r
D="../docs/"
with open(D+"NOVA_REQUIREMENTS_TRACEABILITY.csv","w",newline="",encoding="utf-8-sig") as f:
    w=csv.writer(f); w.writerow(["Requirement_ID","Requirement_Description","Related_Module","Security_Classification","Implementation_Guidance","Acceptance_Test_ID","Priority"])
    for i,d,s,g,p,t,v in rows: w.writerow([i,d,MOD[i[:3]],s,g,"AT-"+i,p])
with open(D+"NOVA_ACCEPTANCE_TESTS.md","a",encoding="utf-8") as f:
    f.write("Columns: Test ID · Level · Priority · Pass criterion. Level = Unit/Integration/Security/Hardware/Performance/UI(bilingual)/E2E.\n\n| Test ID | Req | Level | Pri | Pass criterion |\n|---|---|---|---|---|\n")
    for i,d,s,g,p,t,v in rows: f.write(f"| AT-{i} | {i} | {t} | {p} | {v} |\n")
    c=collections.Counter(r[5] for r in rows); f.write("\nCatalog totals: "+", ".join(f"{k}={v}" for k,v in sorted(c.items()))+f"; total={len(rows)}.\n")
ph=collections.defaultdict(list)
for r in rows: ph[phase(r[0])].append(r)
with open(D+"NOVA_DEVELOPMENT_PLAN.md","a",encoding="utf-8") as f:
    f.write("Every requirement is assigned to exactly one phase (where it first becomes testable); later phases may extend it. Phase names: see §2.\n\n")
    for k in sorted(ph):
        f.write(f"**Phase {k}** ({len(ph[k])}): "+", ".join(f"{r[0]}({r[4]})" for r in ph[k])+"\n\n")
    f.write(f"Total mapped: {sum(len(v) for v in ph.values())}.\n")
print(len(rows), {k:len(v) for k,v in sorted(ph.items())})
