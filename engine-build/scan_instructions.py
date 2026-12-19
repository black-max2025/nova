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
import bisect
import collections
import os
import re
import struct
import sys

import capstone
import pefile
from capstone import x86_const as X

FORBID_GROUPS_X1 = ["X86_GRP_AVX2", "X86_GRP_FMA", "X86_GRP_F16C", "X86_GRP_BMI", "X86_GRP_BMI2",
                    "X86_GRP_AVX512", "X86_GRP_AVX512F", "X86_GRP_VLX", "X86_GRP_BWI", "X86_GRP_DQI", "X86_GRP_CDI"]
# Exact names: prefixes would also match SSE ops (andnps, andnpd, ...).
FORBID_MNEM_EXACT_X1 = {"andn", "bzhi", "pdep", "pext", "mulx", "rorx", "sarx", "shlx", "shrx", "blsi", "blsr", "blsmsk",
                        "bextr", "lzcnt", "movbe"}
# tzcnt (F3 0F BC) executes as BSF on CPUs without BMI1 with an identical result for non-zero input; MSVC <bit>
# guards its use with __isa_available. Reported as SOFT, never silently ignored. (lzcnt is NOT soft: LZCNT and BSR
# give different results on non-ABM CPUs.)
SOFT_MNEM_X1 = {"tzcnt"}
FORBID_MNEM_PREFIX_X1 = ("vfmadd", "vfmsub", "vfnmadd", "vfnmsub", "vfmaddsub", "vfmsubadd", "vcvtph2ps", "vcvtps2ph",
                         "vpgather", "vgather", "vpermd", "vpermq", "vperm2i128",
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
    if m in SOFT_MNEM_X1:
        return "soft:" + m
    if m in FORBID_MNEM_EXACT_X1:
        return "mnemonic:" + m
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


# Guard evidence: MSVC/CRT/STL select ISA-specific code by reading a global that startup code fills from CPUID
# (__isa_available, __favor, __use_fma3_lib, ...). A finding is labelled "guarded:<symbol>" only if the SAME code
# range contains an instruction that references one of those globals (RIP-relative operand resolved through the
# linker map) BEFORE the finding. This shows a dispatch guard exists in the function; it does not prove the guard
# dominates the instruction or that the fallback is correct. Dynamic verification (emulator / real X1 CPU) is
# still required before any X1 claim.
ISA_SYM_RE = re.compile(r"isa_available|__favor|use_fma3|use_avx|cpu_?features|cpuid|__scrt_.*isa", re.I)
RIP_RE = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+)\]")


def scan_bytes(code, base, md, bad_groups, findings, limit=50, guard_targets=None):
    total = 0
    guard = None
    for insn in md.disasm(code, base):
        total += 1
        if guard_targets and guard is None and "rip" in insn.op_str:
            m = RIP_RE.search(insn.op_str)
            if m:
                disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
                guard = guard_targets.get(insn.address + insn.size + disp)
        why = classify_x1(insn, bad_groups)
        if why and guard and not why.startswith("soft:"):
            why = "guarded:" + guard + ":" + why
        if why and len(findings) < limit:
            findings.append((insn.address, insn.mnemonic, insn.op_str, why, insn.bytes.hex()))
    return total


def scan_file(path, tier="x1", guard_targets=None):
    pe = pefile.PE(path, fast_load=False)
    if pe.FILE_HEADER.Machine != 0x8664:
        return {"file": path, "error": "not x64"}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    bad = group_ids(FORBID_GROUPS_X1)
    ranges, source = code_ranges(pe)
    findings, total = [], 0
    for b, e in ranges:
        code = pe.get_data(b, e - b)
        total += scan_bytes(code, pe.OPTIONAL_HEADER.ImageBase + b, md, bad, findings, limit=10**9, guard_targets=guard_targets)
    return {"file": path, "ranges": len(ranges), "source": source, "instructions": total,
            "forbidden": len(findings), "all": findings, "examples": findings[:20]}


MAP_LINE = re.compile(r"^\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{16})\s+((?:[fi]\s+)*)(\S+)\s*$", re.I)


def parse_map(text):
    """MSVC /MAP 'Publics by Value' -> sorted list of (va, symbol, lib_or_object)."""
    syms = []
    for line in text.splitlines():
        m = MAP_LINE.match(line)
        if not m:
            continue
        name, va, flags, obj = m.groups()
        syms.append((int(va, 16), name, obj))  # no 'f' filter: clang objects carry no function flag
    syms.sort()
    return syms


def isa_targets(text):
    out = {}
    for line in text.splitlines():
        m = MAP_LINE.match(line)
        if m and ISA_SYM_RE.search(m.group(1)):
            out[int(m.group(2), 16)] = m.group(1)
    return out


class Attributor:
    def __init__(self, syms):
        self.syms = syms
        self.addrs = [s[0] for s in syms]

    def lookup(self, va):
        i = bisect.bisect_right(self.addrs, va) - 1
        if i < 0:
            return ("?", "<no-symbol>")
        return (self.syms[i][2], self.syms[i][1])


# Microsoft CRT / STL objects: these contain runtime-dispatched code (guarded by __isa_available /
# IsProcessorFeaturePresent). Findings here are REPORTED and tracked, but proving they are never executed
# on X1 is the job of the emulator/real-hardware run, not of the static scan.
DEFAULT_ALLOW_OBJ = r"(?!x)x"  # nothing is allowed by library name; only guard evidence or an explicit --allow-obj


def lib_of(obj):
    return obj.split(":")[0] if ":" in obj else obj


UPSTREAM_GUARDED = []  # (mnemonic, symbol-regex): upstream code that checks cpuid itself before executing the instruction


def upstream_guarded(m, sym):
    return any(m == mn and re.search(rx, sym) for mn, rx in UPSTREAM_GUARDED)


def summarize(findings_all, attr, allow_re):
    """findings_all: list of (addr, mnemonic, ops, why). Returns (by_obj, bad_count, allowed_count)."""
    by = collections.defaultdict(lambda: collections.Counter())
    samples = {}
    bad = allowed = soft = 0
    unguarded = set()
    guarded_n = summarize.guarded_n = [0]
    for addr, m, ops, why, _raw in findings_all:
        obj, sym = attr.lookup(addr) if attr else ("<no-map>", "?")
        key = (obj, sym)
        by[key][m] += 1
        samples.setdefault(key, (addr, _raw))
        if why.startswith("soft:"):
            soft += 1
        elif why.startswith("guarded:"):
            guarded_n[0] += 1
        elif upstream_guarded(m, sym):
            guarded_n[0] += 1
            why = "guarded:upstream"
        elif attr and allow_re.search(lib_of(obj)):
            allowed += 1
        else:
            bad += 1
        if not why.startswith(("soft:", "guarded:")) and not upstream_guarded(m, sym):
            unguarded.add(key)
    summarize.unguarded = unguarded
    return by, samples, bad, allowed, soft


# ---- dispatch proof (cross-reference analysis) ---------------------------------------------------------------
# CRT variant functions (e.g. memcpy_avx512_ermsb_amd) contain forbidden instructions by design; the safety argument is
# that they are only reachable through a dispatcher that first reads a CPU-feature global. This pass proves that
# structurally: every reference (call/jmp/lea) into a flagged function group from OUTSIDE the group must come from a
# function that loads an ISA global BEFORE the reference. References from data (relocations) or no reference at all
# leave the group UNPROVEN, i.e. still a violation. It proves the guard exists and dominates by address order only;
# it does not evaluate the guard condition, so SDE / real hardware remain mandatory.
REF_MNEM = ("call", "jmp")


def sweep(code, base, md):
    """Linear sweep that resynchronises after undecodable bytes (data in code)."""
    off = 0
    while off < len(code):
        last = off
        for insn in md.disasm(code[off:], base + off):
            yield insn
            last = insn.address + insn.size - base
        off = last if last > off else off + 1


def xref_bytes(code, base, md, guard_targets, refs, guard_first, fn_of, writes=None):
    """Collect (target -> [src]) for call/jmp/jcc immediates and rip-relative lea; first guard-global load per function."""
    for insn in sweep(code, base, md):
        m = insn.mnemonic
        tgt = None
        if (m in REF_MNEM or m.startswith("j")) and insn.operands and insn.operands[0].type == X.X86_OP_IMM:
            tgt = insn.operands[0].imm
        elif m == "lea" and "rip" in insn.op_str:
            mm = RIP_RE.search(insn.op_str)
            if mm:
                tgt = insn.address + insn.size + int(mm.group(2), 16) * (1 if mm.group(1) == "+" else -1)
        if tgt is not None:
            refs.setdefault(tgt, []).append(insn.address)
        if writes is not None and insn.operands and insn.operands[0].type == X.X86_OP_MEM \
                and insn.operands[0].mem.base == X.X86_REG_RIP and (insn.operands[0].access & 2) and m != "cmp" and m != "test":
            writes.setdefault(insn.address + insn.size + insn.operands[0].mem.disp, []).append(insn.address)
        if guard_targets and "rip" in insn.op_str:
            mm = RIP_RE.search(insn.op_str)
            if mm:
                d = int(mm.group(2), 16) * (1 if mm.group(1) == "+" else -1)
                g = guard_targets.get(insn.address + insn.size + d)
                f = fn_of(insn.address)
                if g and f is not None and f[0] not in guard_first:
                    guard_first[f[0]] = (insn.address, g)


def build_xrefs(path, guard_targets, attr):
    """Spans = consecutive map symbols (covers pdata-less asm leaf routines); sweep every executable section."""
    pe = pefile.PE(path, fast_load=False)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ib = pe.OPTIONAL_HEADER.ImageBase
    starts = sorted({sv for sv, _, _ in attr.syms})
    spans = list(zip(starts, starts[1:] + [1 << 62]))

    def fn_of(addr):
        i = bisect.bisect_right(starts, addr) - 1
        return spans[i] if i >= 0 else None

    refs, guard_first, writes = {}, {}, {}
    for sec in pe.sections:
        if sec.Characteristics & 0x20000000:
            n = min(sec.Misc_VirtualSize, sec.SizeOfRawData) or sec.Misc_VirtualSize
            xref_bytes(pe.get_data(sec.VirtualAddress, n), ib + sec.VirtualAddress, md, guard_targets, refs, guard_first, fn_of, writes)
    ptr_targets = set()
    ptr_where = {}
    for sec in pe.sections:
        nm = sec.Name.rstrip(bytes(1)).decode(errors="replace")
        if sec.Characteristics & 0x20000000 or nm in (".pdata", ".xdata"):
            continue  # unwind tables list every function and say nothing about reachability
        data = sec.get_data()
        for i in range(0, len(data) - 7, 4):
            for v in ((struct.unpack_from("<Q", data, i)[0],) if i % 8 == 0 else ()) + (ib + struct.unpack_from("<I", data, i)[0],):
                ptr_targets.add(v)  # absolute pointers and 32-bit RVA tables (any 4-byte alignment)
                ptr_where.setdefault(v, ib + sec.VirtualAddress + i)
    return {"refs": refs, "guard_first": guard_first, "ranges": spans, "reloc": ptr_targets, "ptr_where": ptr_where, "writes": writes, "fn_of": fn_of, "pe": pe, "ib": ib}


def range_of(ranges, addr, fn_of=None):
    if fn_of:
        return fn_of(addr)
    i = bisect.bisect_right([r[0] for r in ranges], addr) - 1
    if i >= 0 and ranges[i][0] <= addr < ranges[i][1]:
        return ranges[i]
    return None


def prove_group(group_ranges, xr, attr):
    """R2 (object-level): NOTHING outside the CRT object references ANY function of it (code refs, data pointers to a function
    entry; unwind tables excluded) -> the whole object is statically unreachable.
    R1: otherwise every reference into the flagged functions from outside the flagged group must come from a function that
    loaded an ISA global earlier (guarded dispatcher). Data pointers to a flagged function entry from other objects fail."""
    ev, ok, external = [], True, 0
    gset = set(group_ranges)
    objs = {attr.lookup(gs)[0] for gs, _ in gset} if attr else set()
    # ---- R2 over the whole object(s)
    if attr and objs:
        reach = []
        for tgt, srcs in xr["refs"].items():
            if attr.lookup(tgt)[0] in objs:
                reach += [(sr, tgt) for sr in srcs if attr.lookup(sr)[0] not in objs]
        span_starts = {sp[0] for sp in xr["ranges"] if attr.lookup(sp[0])[0] in objs}
        for t in xr["reloc"]:
            if t in span_starts:
                where = xr.get("ptr_where", {}).get(t)
                if where is None or attr.lookup(where)[0] not in objs:
                    reach.append((where or 0, t))
        if not reach:
            return True, ["    no code reference and no data pointer from outside this object to any of its functions: statically unreachable"]
        ev.append(f"    object is referenced from outside ({len(reach)} refs, e.g. {reach[0][0]:#x} -> {reach[0][1]:#x}); checking guards")
    # ---- R1 on the flagged functions
    for (gs, ge) in sorted(gset):
        for tgt, srcs in xr["refs"].items():
            if not (gs <= tgt < ge):
                continue
            for src in srcs:
                sr = range_of(xr["ranges"], src, xr.get("fn_of"))
                if sr is not None and sr in gset:
                    continue
                external += 1
                gf = xr["guard_first"].get(sr[0]) if sr else None
                name = attr.lookup(src) if attr else ("?", "?")
                if gf and gf[0] < src:
                    ev.append(f"    ref {src:#x} -> {tgt:#x} from {name[0]}::{name[1]} guarded by {gf[1]} @ {gf[0]:#x}")
                else:
                    ok = False
                    ev.append(f"    ref {src:#x} -> {tgt:#x} from {name[0]}::{name[1]} NOT GUARDED")
        if gs in xr["reloc"]:
            where = xr.get("ptr_where", {}).get(gs)
            wobj = attr.lookup(where)[0] if (attr and where) else None
            if wobj not in objs:
                external += 1
                ok = False
                ev.append(f"    data pointer/RVA entry to function {gs:#x} at {where and hex(where)} ({wobj}): NOT PROVEN")
    return (ok and external > 0), ev


def guard_global_proof(xr, attr, md, span, first_bad):
    """R3: function opens with `cmp/test [rip+G]` + je/jz that skips over the flagged instruction, and G is only ever
    written by functions that loaded an ISA global first (or is never written and starts as 0)."""
    pe, ib = xr["pe"], xr["ib"]
    st, en = span
    code = pe.get_data(st - ib, min(en - st, 4096))
    seq = []
    for insn in md.disasm(code, st):
        if insn.address >= first_bad:
            break
        seq.append(insn)
    for i, insn in enumerate(seq):
        if insn.mnemonic in ("cmp", "test") and "rip" in insn.op_str:
            mm = RIP_RE.search(insn.op_str)
            if not mm:
                continue
            g = insn.address + insn.size + int(mm.group(2), 16) * (1 if mm.group(1) == "+" else -1)
            for j in seq[i + 1:i + 6]:
                if j.mnemonic in ("je", "jz") and j.operands and j.operands[0].type == X.X86_OP_IMM and j.operands[0].imm > first_bad:
                    writers = xr["writes"].get(g, [])
                    gname = attr.lookup(g)[1]
                    bad = []
                    for w in writers:
                        f = xr["fn_of"](w)
                        gf = xr["guard_first"].get(f[0]) if f else None
                        if not (gf and gf[0] < w):
                            bad.append(w)
                    if bad:
                        return False, f"    guard global {gname} @ {g:#x} has writers not behind an ISA guard: {[hex(b) for b in bad[:3]]}"
                    init = 0
                    try:
                        init = int.from_bytes(pe.get_data(g - ib, 1), "little")
                    except Exception:
                        pass
                    if not writers and init != 0:
                        return False, f"    guard global {gname} never written and initial value non-zero"
                    return True, (f"    guard global {gname} @ {g:#x} checked at {insn.address:#x}, `{j.mnemonic}` @ {j.address:#x} skips {first_bad:#x}; "
                                  f"{len(writers)} writer(s) all behind an ISA-global guard")
    return False, "    no leading `cmp/test [global]; je` guard found"


def md_for_dump():
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    return md


def dump_unproven(xr, attr, md, spans):
    """Diagnostics for a group that could not be proven: where are the entry points referenced from, and what does the code look like."""
    pe, ib = xr["pe"], xr["ib"]
    for (st, en) in spans:
        obj, sym = attr.lookup(st)
        print(f"    -- {obj}::{sym} span {st:#x}-{en:#x}")
        raw_va = struct.pack("<Q", st)
        raw_rva = struct.pack("<I", st - ib)
        for sec in pe.sections:
            d = sec.get_data()
            for needle, kind in ((raw_va, "abs64"), (raw_rva, "rva32")):
                i = d.find(needle)
                while i >= 0 and i < len(d):
                    where = ib + sec.VirtualAddress + i
                    print(f"       {kind} at {where:#x} in {sec.Name.rstrip(bytes(1)).decode(errors='replace')} ({attr.lookup(where)[0]}::{attr.lookup(where)[1]})")
                    i = d.find(needle, i + 1)
                    if i > 0 and kind == "abs64" and i > 10**9:
                        break
        try:
            code = pe.get_data(st - ib, min(en - st, 160))
            for k, insn in enumerate(md.disasm(code, st)):
                if k >= 28:
                    break
                print(f"       {insn.address:#x} {insn.mnemonic} {insn.op_str}")
        except Exception as e:
            print("       (disassembly failed:", e, ")")


def guard_selftest(md, bad):
    ok = True
    mov_isa = "448b25f90f0000"  # mov r12d,[rip+0xff9] at 0x1000 -> target 0x2000
    for name, hexs, tg, want in [
        ("unguarded vpsravd", "c4c27146c2", {0x2000: "__isa_available"}, False),
        ("vpsravd after load of __isa_available", mov_isa + "c4c27146c2", {0x2000: "__isa_available"}, True),
        ("same load but target is not an ISA symbol", mov_isa + "c4c27146c2", {0x3000: "__isa_available"}, False),
    ]:
        f = []
        scan_bytes(bytes.fromhex(hexs), 0x1000, md, bad, f, limit=10, guard_targets=tg)
        why = f[0][3] if f else ""
        good = why.startswith("guarded:") == want and why != ""
        print(("[OK]   " if good else "[FAIL] ") + name + " -> " + why)
        ok &= good
    return ok


def dispatch_selftest(md):
    gt = {0x2000: "__isa_available"}
    disp_guarded = bytes.fromhex("833df90f000005" + "e9f4000000" + "c3")  # cmp [isa],5 ; jmp 0x1100 ; ret   @0x1000
    variant = bytes.fromhex("62f27d487ac0" + "c3")                         # vpbroadcastb zmm0,eax ; ret   @0x1100
    disp_plain = bytes.fromhex("e9fbfeffff" + "c3")                         # jmp 0x1100 (no guard)        @0x1200
    def run(parts, grp, reloc=frozenset()):
        refs, gf = {}, {}
        rg = []
        for base, code in parts:
            rg.append((base, base + len(code)))
            xref_bytes(code, base, md, gt, refs, gf, lambda a, rg=tuple(rg): next((r for r in rg if r[0] <= a < r[1]), None))
        return prove_group({grp}, {"refs": refs, "guard_first": gf, "ranges": rg, "reloc": reloc}, None)[0]
    cases = [
        ("variant reached only through guarded dispatcher", run([(0x1000, disp_guarded), (0x1100, variant)], (0x1100, 0x1107)), True),
        ("variant also reached from an unguarded caller", run([(0x1000, disp_guarded), (0x1100, variant), (0x1200, disp_plain)], (0x1100, 0x1107)), False),
        ("variant with no reference anywhere (no map: object-level proof unavailable)", run([(0x1100, variant)], (0x1100, 0x1107)), False),
        ("unreferenced in code but a data pointer targets it", run([(0x1100, variant)], (0x1100, 0x1107), {0x1100}), False),
    ]
    # object-level proof with a linker map: entry(0x1000)->variant(0x1100) both in libx:dead.obj
    at = Attributor([(0x1000, "entry", "libx:dead.obj"), (0x1100, "variant", "libx:dead.obj"), (0x1200, "other", "main.obj")])
    jmp_variant = bytes.fromhex("e9fb000000" + "c3")   # @0x1000: jmp 0x1100
    call_entry = bytes.fromhex("e8fbfdffff" + "c3")      # @0x1200: call 0x1000

    def run_obj(parts, reloc=frozenset()):
        refs, gf = {}, {}
        rg = [(b, b + len(c)) for b, c in parts]
        for base, code in parts:
            xref_bytes(code, base, md, gt, refs, gf, lambda a, rg=tuple(rg): next((r for r in rg if r[0] <= a < r[1]), None))
        xr = {"refs": refs, "guard_first": gf, "ranges": rg, "reloc": reloc, "ptr_where": {},
              "fn_of": lambda a: next((r for r in rg if r[0] <= a < r[1]), None)}
        return prove_group({(0x1100, 0x1107)}, xr, at)[0]
    cases += [
        ("object-level: whole object unreferenced from outside", run_obj([(0x1000, jmp_variant), (0x1100, variant)]), True),
        ("object-level: another object calls the object's entry", run_obj([(0x1000, jmp_variant), (0x1100, variant), (0x1200, call_entry)]), False),
    ]
    ok = True
    for name, got, want in cases:
        print(("[OK]   " if got == want else "[FAIL] ") + "dispatch proof: " + name + f" -> proven={got}")
        ok &= got == want
    return ok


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
        "andnps xmm0,xmm1 (SSE, allowed)": (bytes.fromhex("0f55c1"), False),
        "lzcnt rax,rbx (ABM)": (bytes.fromhex("f3480fbdc3"), True),
        "popcnt rax,rbx (allowed)": (bytes.fromhex("f3480fb8c3"), False),
        "vzeroupper (allowed)": (bytes.fromhex("c5f877"), False),
    }
    ok = True
    sample = """ Address         Publics by Value              Rva+Base               Lib:Object

 0001:00001000       main                       0000000140001000 f   main.obj
 0001:00002000       __std_find_trivial_1       0000000140002000 f   libcpmt:vector_algorithms.obj
 0001:00003000       ggml_vec_dot_q4_0          0000000140003000 f   ggml-cpu.c.obj
 0002:00000010       some_data                  0000000140010010     main.obj
"""
    a = Attributor(parse_map(sample))
    got = [a.lookup(0x140002010), a.lookup(0x140003fff), a.lookup(0x140001000)]
    exp = [("libcpmt:vector_algorithms.obj", "__std_find_trivial_1"), ("ggml-cpu.c.obj", "ggml_vec_dot_q4_0"), ("main.obj", "main")]
    mp = got == exp and lib_of("libcpmt:x.obj") == "libcpmt" and not re.search(DEFAULT_ALLOW_OBJ, "libcpmt")
    print(f"[{'OK ' if mp else 'FAIL'}] map parsing/attribution/allow-list: {got}")
    ok &= bool(mp)
    for name, (code, expect) in cases.items():
        found = []
        scan_bytes(code, 0, md, bad, found)
        got = bool(found)
        status = "OK " if got == expect else "FAIL"
        ok &= got == expect
        print(f"[{status}] {name}: flagged={got} expected={expect}")
    ok &= guard_selftest(md, bad)
    ok &= dispatch_selftest(md)
    return ok


def print_context(path, r, attr, allow_re, n):
    """Evidence dump: show whether a finding sits behind an ISA-availability guard (cmp [__isa_available], N)."""
    pe = pefile.PE(path)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ranges, _ = code_ranges(pe)
    base = pe.OPTIONAL_HEADER.ImageBase
    seen, shown = set(), 0
    for addr, m, ops, why, _raw in r["all"]:
        if why.startswith("soft:") or shown >= 8:
            continue
        sym = attr.lookup(addr) if attr else None
        key = (sym[0], sym[1]) if sym else None
        if key in seen or (sym and allow_re.search(lib_of(sym[0]))):
            continue
        seen.add(key)
        shown += 1
        for b, e in ranges:
            if base + b <= addr < base + e:
                # decode from the range start up to addr (function ranges start on instruction boundaries)
                code = pe.get_data(b, e - b)
                prev = []
                for insn in md.disasm(code, base + b):
                    if insn.address >= addr:
                        break
                    prev.append(insn)
                    if len(prev) > 4000:
                        prev = prev[-n:]
                print(f"--- context for {key} {m} @ {addr:#x}")
                for insn in prev[-n:]:
                    print(f"    {insn.address:#x}  {insn.mnemonic} {insn.op_str}")
                print(f"  > {addr:#x}  {m} {ops}")
                break


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tier", default="x1")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--map-dir", help="directory with <exe>.map files from the MSVC linker (/MAP)")
    ap.add_argument("--allow-obj", default=DEFAULT_ALLOW_OBJ, help="regex of libs whose findings are reported, not failed")
    ap.add_argument("--context", type=int, default=0, help="print N preceding instructions for first finding of each distinct non-CRT symbol (max 8 symbols)")
    ap.add_argument("--upstream-guarded", action="append", default=[], metavar="MNEMONIC:SYMREGEX",
                    help="findings of MNEMONIC in symbols matching SYMREGEX are guarded by upstream cpuid checks (reported, not failed)")
    ap.add_argument("--dispatch-proof-libs", default="libvcruntime,libcpmt,libucrt",
                    help="Microsoft CRT libs whose flagged functions may be cleared ONLY by a structural dispatch proof (engine-owned objects never)")
    ap.add_argument("files", nargs="*")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(0 if selftest() else 1)
    if a.tier != "x1":
        sys.exit("only tier x1 implemented")
    for spec in a.upstream_guarded:
        mn, rx = spec.split(":", 1)
        UPSTREAM_GUARDED.append((mn, rx))
    failed = False
    allow_re = re.compile(a.allow_obj, re.I)
    for f in a.files:
        mp = os.path.join(a.map_dir, os.path.splitext(os.path.basename(f))[0] + ".map") if a.map_dir else None
        map_text = open(mp, encoding="utf-8", errors="replace").read() if mp and os.path.isfile(mp) else None
        r = scan_file(f, guard_targets=isa_targets(map_text) if map_text else None)
        if "error" in r:
            print(f"SKIP {f}: {r['error']}")
            continue
        print(f"{f}: {r['instructions']} instructions in {r['ranges']} ranges via {r['source']}; forbidden={r['forbidden']}")
        attr = None
        if map_text:
            attr = Attributor(parse_map(map_text))
            print(f"  attribution via {mp}: {len(attr.syms)} function symbols")
        else:
            print("  NO linker map: findings cannot be attributed and all count as failures")
        by, samples, bad, allowed, soft = summarize(r["all"], attr, allow_re)
        for (obj, sym), c in sorted(by.items(), key=lambda kv: -sum(kv[1].values())):
            only_soft = all(k in SOFT_MNEM_X1 for k in c)
            only_guard = (obj, sym) not in summarize.unguarded and not only_soft and not (attr and allow_re.search(lib_of(obj)))
            tag = "SOFT" if only_soft else ("GUARDED-ISA" if only_guard else "ALLOWED-CRT" if attr and allow_re.search(lib_of(obj)) else "VIOLATION")
            a0, raw = samples[(obj, sym)]
            print(f"  [{tag}] {obj} :: {sym[:70]}  first@{a0:#x} bytes={raw}  {dict(c)}")
        proven_n = 0
        proof_libs = set(a.dispatch_proof_libs.split(","))
        if attr and bad:
            xr = build_xrefs(f, isa_targets(map_text), attr)
            by_obj = collections.defaultdict(list)
            for (obj, sym), c in by.items():
                if (obj, sym) in summarize.unguarded and not all(k in SOFT_MNEM_X1 for k in c) and lib_of(obj) in proof_libs:
                    by_obj[obj].append((sym, sum(c.values()), samples[(obj, sym)][0]))
            for obj, items in sorted(by_obj.items()):
                grp = {range_of(xr["ranges"], addr, xr["fn_of"]) for _, _, addr in items}
                if None in grp:
                    print(f"  [DISPATCH-UNPROVEN] {obj}: a flagged address is outside any function range")
                    continue
                okp, ev = prove_group(grp, xr, attr)
                if not okp:
                    md3 = md_for_dump()
                    r3 = []
                    for sym, cnt, addr in items:
                        r3.append(guard_global_proof(xr, attr, md3, xr["fn_of"](addr), addr))
                    ev = ev + [m for _, m in r3]
                    okp = all(x for x, _ in r3)
                n = sum(cnt for _, cnt, _ in items)
                print(f"  [{'DISPATCH-PROVEN' if okp else 'DISPATCH-UNPROVEN'}] {obj}: {len(items)} functions, {n} findings")
                print("\n".join(ev[:12]))
                if not okp:
                    dump_unproven(xr, attr, md_for_dump(), sorted(grp)[:3])
                if okp:
                    proven_n += n
        bad -= proven_n
        print(f"  => violations={bad} allowed_crt_runtime_dispatch={allowed} soft_tzcnt={soft} guarded_isa_dispatch={summarize.guarded_n[0]} dispatch_proven={proven_n}")
        failed |= bad > 0
        if a.context:
            print_context(f, r, attr, allow_re, a.context)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
