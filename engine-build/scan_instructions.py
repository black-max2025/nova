#!/usr/bin/env python3
"""HWO-016 CI instruction guard.

Disassembles the code ranges of Windows PE files (using the .pdata unwind table so inline data and
jump tables are not decoded as code) and fails if an instruction outside the allowed ISA tier appears.

Tier X1 (reference i5-2400, Sandy Bridge): SSE up to 4.2, AVX (VEX 128/256-bit float), AES, PCLMUL, POPCNT.
Forbidden for X1: AVX2, FMA3, F16C, BMI1/BMI2, LZCNT/TZCNT, MOVBE, AVX-512, AVX-VNNI.

Usage: scan_instructions.py --tier x1 FILE [FILE...]
       scan_instructions.py --selftest
"""
import argparse
import struct
import sys

import capstone
import pefile
from capstone import x86_const as X

FORBID_GROUPS_X1 = ["X86_GRP_AVX2", "X86_GRP_FMA", "X86_GRP_F16C", "X86_GRP_BMI", "X86_GRP_BMI2",
                    "X86_GRP_AVX512", "X86_GRP_AVX512F", "X86_GRP_VLX", "X86_GRP_BWI", "X86_GRP_DQI", "X86_GRP_CDI"]
FORBID_MNEM_PREFIX_X1 = ("vfmadd", "vfmsub", "vfnmadd", "vfnmsub", "vfmaddsub", "vfmsubadd", "vcvtph2ps", "vcvtps2ph",
                         "andn", "bzhi", "pdep", "pext", "mulx", "rorx", "sarx", "shlx", "shrx", "blsi", "blsr", "blsmsk",
                         "bextr", "lzcnt", "tzcnt", "movbe", "vpgather", "vgather", "vpermd", "vpermq", "vperm2i128",
                         "vinserti128", "vextracti128", "vpbroadcast", "vpermps", "vpsllv", "vpsrlv", "vpsrav", "vpblendd",
                         "vpmaskmov", "vbroadcasti128", "vdpbf16", "vpdpb")
# VEX-encoded 256-bit *integer* ops are AVX2 even if capstone groups miss them
INT256 = ("vpadd", "vpsub", "vpmul", "vpand", "vpor", "vpxor", "vpcmp", "vpmin", "vpmax", "vpshuf", "vpunpck", "vpack",
          "vpsll", "vpsrl", "vpsra", "vpabs", "vpavg", "vpsad", "vpmadd", "vpalignr", "vpmovmsk", "vpmovzx", "vpmovsx",
          "vpblendv", "vpblendw", "vpsign", "vphadd", "vphsub", "vpandn")


def group_ids(names):
    return {getattr(X, n) for n in names if hasattr(X, n)}


def uses_ymm(insn):
    return any(insn.reg_name(op.reg) and insn.reg_name(op.reg).startswith("ymm")
               for op in insn.operands if op.type == X.X86_OP_REG)


def classify_x1(insn, bad_groups):
    m = insn.mnemonic.lower()
    if set(insn.groups) & bad_groups:
        return "group:" + m
    if m.startswith(FORBID_MNEM_PREFIX_X1):
        return "mnemonic:" + m
    if m.startswith(INT256) and uses_ymm(insn):
        return "ymm-integer:" + m
    return None


def code_ranges(pe):
    """Function ranges from the x64 exception directory; falls back to executable sections."""
    ranges = []
    idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[idx]
    if d.VirtualAddress and d.Size:
        raw = pe.get_data(d.VirtualAddress, d.Size)
        for i in range(0, len(raw) - 11, 12):
            b, e, _ = struct.unpack_from("<III", raw, i)
            if b and e > b:
                ranges.append((b, e))
    if ranges:
        return ranges, ".pdata"
    for s in pe.sections:
        if s.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            ranges.append((s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize))
    return ranges, "sections(fallback)"


def scan_bytes(code, base, md, bad_groups, findings, limit=50):
    off = 0
    total = 0
    for insn in md.disasm(code, base):
        total += 1
        why = classify_x1(insn, bad_groups)
        if why and len(findings) < limit:
            findings.append((insn.address, insn.mnemonic, insn.op_str, why))
    return total


def scan_file(path, tier="x1"):
    pe = pefile.PE(path, fast_load=False)
    if pe.FILE_HEADER.Machine != 0x8664:
        return {"file": path, "error": "not x64"}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    bad = group_ids(FORBID_GROUPS_X1)
    ranges, source = code_ranges(pe)
    findings, total, n_bad = [], 0, 0
    for b, e in ranges:
        code = pe.get_data(b, e - b)
        local = []
        total += scan_bytes(code, pe.OPTIONAL_HEADER.ImageBase + b, md, bad, local, limit=10**9)
        n_bad += len(local)
        findings.extend(local[: max(0, 50 - len(findings))])
    return {"file": path, "ranges": len(ranges), "source": source, "instructions": total,
            "forbidden": n_bad, "examples": findings}


def selftest():
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    bad = group_ids(FORBID_GROUPS_X1)
    cases = {
        "vfmadd231ps ymm0,ymm1,ymm2": (bytes.fromhex("c4e275b8c2"), True),
        "vpaddd ymm0,ymm1,ymm2 (AVX2)": (bytes.fromhex("c5f5fec2"), True),
        "vpaddd xmm0,xmm1,xmm2 (AVX)": (bytes.fromhex("c5f1fec2"), False),
        "vaddps ymm0,ymm1,ymm2 (AVX float)": (bytes.fromhex("c5f458c2"), False),
        "vmulps ymm0,ymm1,ymm2 (AVX float)": (bytes.fromhex("c5f459c2"), False),
        "andn rax,rbx,rcx (BMI1)": (bytes.fromhex("c4e2e0f2c1"), True),
        "vcvtph2ps ymm0,xmm1 (F16C)": (bytes.fromhex("c4e27d13c1"), True),
        "popcnt rax,rbx (allowed)": (bytes.fromhex("f3480fb8c3"), False),
        "vzeroupper (allowed)": (bytes.fromhex("c5f877"), False),
    }
    ok = True
    for name, (code, expect) in cases.items():
        found = []
        scan_bytes(code, 0, md, bad, found)
        got = bool(found)
        status = "OK " if got == expect else "FAIL"
        ok &= got == expect
        print(f"[{status}] {name}: flagged={got} expected={expect}")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tier", default="x1")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("files", nargs="*")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(0 if selftest() else 1)
    if a.tier != "x1":
        sys.exit("only tier x1 implemented")
    failed = False
    for f in a.files:
        r = scan_file(f)
        if "error" in r:
            print(f"SKIP {f}: {r['error']}")
            continue
        print(f"{f}: {r['instructions']} instructions in {r['ranges']} ranges via {r['source']}; forbidden={r['forbidden']}")
        for addr, m, ops, why in r["examples"][:20]:
            print(f"    {addr:#x}  {m} {ops}   [{why}]")
        failed |= r["forbidden"] > 0
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
