"""Print the Microsoft VC runtime DLL names the engine exes import (one per line)."""
import glob, re, sys
import pefile
out = set()
for f in glob.glob(sys.argv[1] + "/*.exe"):
    for e in pefile.PE(f).DIRECTORY_ENTRY_IMPORT:
        n = e.dll.decode().lower()
        if re.match(r"(vcruntime|msvcp|concrt|vcomp)\d", n):
            out.add(n)
print("\n".join(sorted(out)))
