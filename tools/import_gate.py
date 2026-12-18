"""Fail unless every engine exe imports only Windows system DLLs, the Microsoft VC runtime DLLs, and a dynamic UCRT."""
import glob, re, sys
import pefile

OK = re.compile(r"^(kernel32|advapi32|ws2_32|bcrypt|crypt32|user32|shell32|ole32|oleaut32|iphlpapi|ntdll|psapi|ucrtbase|"
                r"api-ms-win-crt-.*|vcruntime140(_1)?|msvcp140(_\d)?)\.dll$")
bad = 0
for f in sorted(glob.glob(sys.argv[1] + "/*.exe")):
    names = {e.dll.decode().lower() for e in pefile.PE(f).DIRECTORY_ENTRY_IMPORT}
    print(f, sorted(names))
    unexpected = [n for n in names if not OK.match(n)]
    if unexpected:
        print("UNEXPECTED IMPORT", f, unexpected); bad = 1
    if not any(n.startswith("api-ms-win-crt") or n == "ucrtbase.dll" for n in names):
        print("UCRT NOT DYNAMIC", f); bad = 1
sys.exit(bad)
