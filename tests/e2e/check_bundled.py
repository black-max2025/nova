"""After the installed app has run: the bundled engine and model must be registered in its database."""
import os, sqlite3, sys

dbs = [os.path.join(r, f) for r, _, fs in os.walk(sys.argv[1]) for f in fs if f.endswith(".db")]
found = {}
for path in dbs:
    con = sqlite3.connect(path)
    for (name,) in con.execute("select name from sqlite_master where type='table'"):
        if name in ("engines", "models"):
            found[name] = con.execute(f"select count(*) from {name}").fetchone()[0]
    con.close()
print("registered:", found)
sys.exit(0 if found.get("engines", 0) >= 1 and found.get("models", 0) >= 1 else 1)
