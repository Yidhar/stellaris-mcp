"""Stage 2d: addresses derived from already-located code rather than from commands.

Some engine data is never touched by a command method, so globals.py cannot vote on it. Each
entry here starts from something already found (a buildable's token getter, a function from
functions.json, a database from globals.json) and follows the code from there:

  * buildable vtables: the class whose token getter (`mov eax, <token>; ret`) sits in the
    GetToken slot; the slot index is the one where every buildable vtable starts with a
    scalar deleting destructor.
  * buildable vtable slots: CalcProgressionTimeNeeded is the slot calling CBuildingType::
    CalcBuildTime (base build time +0x54, build speed modifier 0x9D); by declaration order
    CalcProgressionSpeed and CalcCost are the two slots before it.
  * TGameDatabase<CBuildingTypeDatabase>: the first database load in CBuildingType::CalcBuildSpeed
    (the CalcProgressionSpeed slot's callee).
  * TPdxRef<CZone>: in CBuildableBuilding's zone-aware slots, the ref database loaded right after
    the colony database.
  * CStrategicResourceDatabase: in CCountry::CanChangeGovernment, the global whose +0x70 (unity)
    is read.
  * script databases by folder: each database's loader references its "common/<folder>" path
    (out/linux_anchors.json names the Linux function). A constructor `CX::CX` is inlined into
    TGameDatabase<CX>::CreateInstance on Windows, which stores the fresh allocation into
    `_pInstance` right away; an `Init`/`InitInstance` loader reads its own `CX::_pInstance` first.
  * runtime fields: CGalacticObject's cached owner is the TPdxRef<CCountry> that
    CCountry::HasAutoSurveyedSystem compares with the country (`mov r8d, [system + X]` after it
    loads the country database).
  * TPdxRef<X> databases no command touches: CGameStateDatabase constructs its ref databases in
    the same order on both platforms and Windows inlines each constructor down to its
    `_pDatabase` store. Known databases anchor the two sequences; a gap between two anchors is
    named only when both sides have the same length.

Every lookup in REQUIRED must produce exactly one answer or the stage fails.

Usage: python tools/sdk_dumper/anchors.py   -> out/anchors.json
"""
import collections
import json
import re
import runpy
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "out"

wx = runpy.run_path(str(HERE / "win_extract.py"), run_name="sdk_anchors")
Image, EXE, token_names, find_calls_to = wx["Image"], wx["EXE"], wx["token_names"], wx["find_calls_to"]

BUILDABLES = {
    "CBuildableBuilding": "buildable_planet_building",
    "CBuildableUpgradeBuilding": "buildable_planet_upgrade_building",
    "CBuildableClearDepositBlocker": "buildable_clear_deposit_blocker",
    "CBuildableArmy": "buildable_army",
    "CBuildableZone": "buildable_zone",
    "CBuildableDistrict": "buildable_district",
}


# symbols the bridge uses; the folder / ref-order rules name many more, best effort
REQUIRED = [
    "TGameDatabase<CTraditionTypeDatabase>::_pInstance",
    "TGameDatabase<CDecisionsDatabase>::_pInstance",
    "TGameDatabase<CAstralActionsDatabase>::_pInstance",
    "TGameDatabase<CArtifactActionsDatabase>::_pInstance",
    "TGameDatabase<CSubSpeciesIntegrationTypeDatabase>::_pInstance",
    "TGameDatabase<CSlaveryTypeDatabase>::_pInstance",
    "TGameDatabase<CPurgeTypeDatabase>::_pInstance",
    "TGameDatabase<CPopulationControlDatabase>::_pInstance",
    "TGameDatabase<CMilitaryServiceTypeDatabase>::_pInstance",
    "TGameDatabase<CMigrationControlDatabase>::_pInstance",
    "TGameDatabase<CLivingStandardDatabase>::_pInstance",
    "TGameDatabase<CColonizationControlDatabase>::_pInstance",
    "TGameDatabase<CCitizenshipTypeDatabase>::_pInstance",
    "TGameDatabase<CArmyTypeDatabase>::_pInstance",
    "TGameDatabase<CBuildingTypeDatabase>::_pInstance",
    # 4.6.0 made these three singletons TGameDatabase<X> (4.5: X::_pInstance)
    "TGameDatabase<CTerraformDatabase>::_pInstance",
    "CModifier::_Definitions",
    "TGameDatabase<CTraitDatabase>::_pInstance",
    "TGameDatabase<CShipDesignTemplatesDatabase>::_pInstance",
    "TPdxRef<CDeposit>::_pDatabase",
    "TPdxRef<CPopJob>::_pDatabase",
    "TPdxRef<CShipDesign>::_pDatabase",
    "TPdxRef<CDistrict>::_pDatabase",
    "TPdxRef<CSituation>::_pDatabase",
    "CConsole::_pInstance",
    "g_bFrameSmoothing",
]


class Fail(Exception):
    pass


def rva(im, i):
    return i.address - im.ib if i.address > im.ib else i.address


def rip_target(im, i):
    m = re.search(r"rip \+ (0x[0-9a-f]+)\]", i.op_str)
    return rva(im, i) + i.size + int(m.group(1), 16) if m else None


def rbp_off(op):
    """Signed displacement of the first [rbp +/- d] operand, or None."""
    m = re.search(r"\[rbp(?: ([+-]) (0x[0-9a-f]+|\d+))?\]", op)
    return None if not m else (0 if not m.group(1) else int(m.group(2), 0) * (1 if m.group(1) == "+" else -1))


def rsp_off(op):
    """Displacement of the first [rsp + d] operand, or None."""
    m = re.search(r"\[rsp(?: \+ (0x[0-9a-f]+|\d+))?\]", op)
    return None if not m else int(m.group(1) or "0", 0)


def data_range(im):
    s = next(s for s in im.pe.sections if s.Name.startswith(b".data"))
    return s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize


def is_deleting_dtor(im, fn):
    """MSVC's deleting destructor tests the flags argument (edx, or the register it was saved in) for 1."""
    ins = im.disasm_fn(fn, 0x40)[:10]
    flag_regs = {"dl"}
    for i in ins:
        m = re.match(r"^(e\w\w|r\d+d), edx$", i.op_str)
        if i.mnemonic == "mov" and m:
            r = m.group(1)
            flag_regs.add({"ebx": "bl", "esi": "sil", "edi": "dil", "ecx": "cl", "eax": "al"}.get(r, r.replace("d", "b")))
    return any(i.mnemonic == "test" and any(i.op_str == f"{r}, 1" for r in flag_regs) for i in ins)


def buildable_vtables(im, tokens):
    text = im.img[im.text0:im.text1]
    refs = {}
    for cls, tok_name in BUILDABLES.items():
        tok = tokens.get(tok_name)
        if tok is None:
            raise Fail(f"token {tok_name} not registered")
        getters = [im.text0 + m.start() for m in re.finditer(re.escape(b"\xB8" + struct.pack("<I", tok) + b"\xC3"), text)]
        ptrs = set()
        for g in getters:
            ptrs |= {m.start() for m in re.finditer(re.escape(struct.pack("<Q", im.ib + g)), im.img)
                     if im.rdata0 <= m.start() < im.rdata1}
        refs[cls] = ptrs
    # the GetToken slot: the index at which every buildable's vtable begins with a deleting dtor
    for slot in range(4, 40):
        vts = {}
        for cls, ptrs in refs.items():
            cands = [p - slot * 8 for p in ptrs if is_deleting_dtor(im, im.q(p - slot * 8) - im.ib)]
            if len(cands) != 1:
                break
            vts[cls] = cands[0]
        else:
            return slot, vts
    raise Fail("no GetToken slot index fits every buildable vtable")


def slot_fn(im, vt, k):
    return im.q(vt + k * 8) - im.ib


def calls_of(im, fn, n=200):
    return [int(i.op_str, 16) - im.ib for i in im.disasm_fn(fn, 0x800)[:n] if i.mnemonic == "call" and i.op_str.startswith("0x")]


def is_calc_build_time(im, fn):
    """CBuildingType::CalcBuildTime: the type's days scaled to fixed point (`movsxd rax, dword ptr
    [rcx + D]; imul r, rax, 0x186a0`), then the build-time modifier looked up in the owner's modifier
    (`cmp dword ptr [r + rcx*4], M`) and handed to the tooltip helper (`mov r8d, M`). D and M change
    between patches (+0x54 / 0x9d up to 4.5.4, +0x8c / 0xa0 in 4.6.0)."""
    j = " | ".join(f"{i.mnemonic} {i.op_str}" for i in im.disasm_fn(fn, 0x300)[:60])
    if not re.search(r"movsxd rax, dword ptr \[rcx \+ 0x[0-9a-f]+\] \| imul \w+, rax, 0x186a0", j):
        return False
    ids = set(re.findall(r"cmp dword ptr \[\w+ \+ rcx\*4\], (0x[0-9a-f]+)", j))
    return any(f"mov r8d, {m}" in j for m in ids)


# TGameDatabase<T>: its types (a CPdxArray<T*>: data, count 0xC further). +0x50 / +0x5C up to 4.5.4,
# +0x58 / +0x64 in 4.6.0; main() measures it (game_db_layout) before anything relies on it
GAME_DB = {"items": 0x50, "count": 0x5C}


def game_db_layout(im, dbs):
    """(items, count) offsets of TGameDatabase, from the code that iterates the given instances:
    `mov R, [rip + G]` followed by a qword `[R + D]` and a dword `[R + D + 0xC]`, the offset pair
    most of the databases agree on."""
    dbs = set(dbs)
    text = im.img[im.text0:im.text1]
    per_db = collections.defaultdict(collections.Counter)
    for m in re.finditer(rb"[\x48\x4C]\x8B[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]", text):
        at = im.text0 + m.start()
        g = at + 7 + struct.unpack_from("<i", im.img, at + 3)[0]
        if g not in dbs:
            continue
        ins = list(im.md.disasm(im.img[at:at + 100], im.ib + at))
        if not ins:
            continue
        reg = ins[0].op_str.split(",")[0].strip()
        qw, dw = set(), set()
        for i in ins[1:14]:
            for x in re.finditer(r"(qword|dword) ptr \[" + reg + r" \+ (0x[0-9a-f]+)\]", i.op_str):
                (qw if x.group(1) == "qword" else dw).add(int(x.group(2), 16))
        for d in qw:
            if d + 0xC in dw:
                per_db[g][(d, d + 0xC)] += 1
    votes = collections.Counter(c.most_common(1)[0][0] for c in per_db.values())
    top = votes.most_common(2)
    if not top or top[0][1] * 2 < len(per_db) or (len(top) > 1 and top[1][1] * 5 > top[0][1]):
        raise Fail(f"TGameDatabase layout: {top} over {len(per_db)} databases")
    return top[0][0]


def db_loads(im, fn, n=400):
    """(global, shape) for each .data global loaded into a register: 'ref' for a TPdxRefDatabase
    (capacity at +0x20 compared), 'game' for a TGameDatabase (GAME_DB items / count)."""
    d0, d1 = data_range(im)
    ins = im.disasm_fn(fn, 0x1000)[:n]
    out = []
    for k, i in enumerate(ins):
        if i.mnemonic != "mov" or "rip + " not in i.op_str:
            continue
        t = rip_target(im, i)
        if not (d0 <= t < d1):
            continue
        reg = i.op_str.split(",")[0].strip()
        win = " | ".join(f"{x.mnemonic} {x.op_str}" for x in ins[k + 1:k + 30])
        shape = ("ref" if f"[{reg} + 0x20]" in win else
                 "game" if f"[{reg} + {GAME_DB['items']:#x}]" in win or f"[{reg} + {GAME_DB['count']:#x}]" in win else "")
        out.append((t, shape))
    return out


def used_as_game_db(im, g, limit=400):
    """Whether some rip-relative load of global g is followed by a TGameDatabase access."""
    text = im.img[im.text0:im.text1]
    hits = 0
    for m in re.finditer(rb"\x48\x8B[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]|\x4C\x8B[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]", text):
        p = im.text0 + m.start()
        if p + 7 + struct.unpack_from("<i", im.img, p + 3)[0] != g:
            continue
        hits += 1
        if hits > limit:
            break
        ins = list(im.md.disasm(im.img[p:p + 80], im.ib + p))
        if not ins:
            continue
        reg = ins[0].op_str.split(",")[0].strip()
        win = " | ".join(i.op_str for i in ins[1:12])
        if f"[{reg} + {GAME_DB['count']:#x}]" in win or f"[{reg} + {GAME_DB['items']:#x}]" in win:
            return True
    return False


def string_xrefs(im, strings):
    """{string: {function start}} for rip-relative references (lea / mov / movups) to each C string."""
    import numpy as np
    t = np.frombuffer(im.img[im.text0:im.text1], dtype=np.uint8)
    n = len(t) - 4
    disp = (t[:n].astype(np.int64) | (t[1:n + 1].astype(np.int64) << 8) |
            (t[2:n + 2].astype(np.int64) << 16) | (t[3:n + 3].astype(np.int64) << 24))
    disp = np.where(disp >= 2 ** 31, disp - 2 ** 32, disp)
    target = np.arange(n, dtype=np.int64) + im.text0 + 4 + disp
    at = {}
    for s in strings:
        for m in re.finditer(re.escape(s.encode() + b"\x00"), im.img[im.rdata0:im.rdata1]):
            if im.img[im.rdata0 + m.start() - 1] == 0:  # whole string, not a suffix of a longer one
                at[im.rdata0 + m.start()] = s
    out = {s: set() for s in strings}
    for h in np.nonzero(np.isin(target, list(at)))[0]:
        f = im.fn_of(im.text0 + int(h))
        if f is not None:
            out[at[int(target[h])]].add(f)
    return out


def alloc_store(im, fn, n=16):
    """CreateInstance shape: the first .data store in fn is `mov [rip+G], rax|rbx` of the result
    of a call before it (the allocation). A singleton's creator may construct it at length
    first; pass a larger n for those."""
    d0, d1 = data_range(im)
    called = False
    for i in im.disasm_fn(fn, 0x1000)[:n]:
        if i.mnemonic == "call":
            called = True
        if i.mnemonic == "mov" and i.op_str.startswith("qword ptr [rip + "):
            g = rip_target(im, i)
            if d0 <= g < d1:
                return g if called and i.op_str.endswith(("rax", "rbx")) else None
    return None


def stores_to(im, g):
    text = im.img[im.text0:im.text1]
    for m in re.finditer(rb"[\x48\x4C]\x89[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]", text):
        p = im.text0 + m.start()
        if p + 7 + struct.unpack_from("<i", im.img, p + 3)[0] == g:
            yield p


def first_data_load(im, fn):
    d0, d1 = data_range(im)
    for i in im.disasm_fn(fn, 0x3000)[:400]:
        if i.mnemonic == "mov" and ", qword ptr [rip + " in i.op_str:
            g = rip_target(im, i)
            if d0 <= g < d1:
                return g
    return None


def databases_by_folder(im, linux):
    """{symbol: global} for every "common/<folder>" whose Linux loader is unique."""
    paths = {p: fns[0] for p, fns in linux.get("db_paths", {}).items() if len(fns) == 1}
    xrefs = string_xrefs(im, paths)
    # a registry function that names every folder is not a loader
    per_fn = {}
    for fns in xrefs.values():
        for f in fns:
            per_fn[f] = per_fn.get(f, 0) + 1
    xrefs = {p: {f for f in fns if per_fn[f] <= 3} for p, fns in xrefs.items()}
    out = {}
    for p, lfn in paths.items():
        cls, meth = lfn.rsplit("::", 1)
        if not re.fullmatch(r"C\w+", cls):
            continue
        if meth == cls:
            sym = f"TGameDatabase<{cls}>::_pInstance"
            # 4.6.0: CreateInstance first destroys the old instance (a longer prologue), and often calls the
            # constructor instead of inlining it: then the instance is stored by the constructor's caller
            hits = {alloc_store(im, f, 40) for f in xrefs[p]} - {None}
            if not hits:
                callers = {im.fn_of(c) for f in xrefs[p] for c in wx["find_calls_to"](im, f)}
                hits = {alloc_store(im, c, 40) for c in callers - {None}} - {None}
        elif meth in ("Init", "InitInstance"):
            # the loader reads its own instance first; a singleton is allocated and stored somewhere
            sym = f"{cls}::_pInstance"
            hits = {g for g in (first_data_load(im, f) for f in xrefs[p])
                    if g and any(alloc_store(im, im.fn_of(q), 200) == g for q in stores_to(im, g))}
        else:
            continue
        if len(hits) == 1:
            out[sym] = hits.pop()
    return out


def game_state_stores(im, colony):
    """The .data globals the inlined CGameStateDatabase constructor stores, in order: the function that stores
    TPdxRef<CColony> with the most of them."""
    d0, d1 = data_range(im)
    best = []
    for p in stores_to(im, colony):
        seq = []
        for i in im.disasm_fn(im.fn_of(p), 0x8000):
            if i.mnemonic == "mov" and i.op_str.startswith("qword ptr [rip + "):
                g = rip_target(im, i)
                if d0 <= g < d1 and g not in seq:
                    seq.append(g)
        if len(seq) > len(best):
            best = seq
    return best


def loaders_of(im, targets):
    """{global: {function}} for the rip-relative loads (`mov r64, [rip + G]`) of each global in targets."""
    text = im.img[im.text0:im.text1]
    out = {g: set() for g in targets}
    for m in re.finditer(rb"[\x48\x4C]\x8B[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]", text):
        p = im.text0 + m.start()
        g = p + 7 + struct.unpack_from("<i", im.img, p + 3)[0]
        if g in out:
            f = im.fn_of(p)
            if f is not None:
                out[g].add(f)
    return out


def zone_slot_layout(im, known):
    """4.6.0's district zone slots (CDistrict::zone_slots lists CDistrictZoneSlot ids, each slot {zone_slot type, zone}).
    The database is one of the CGameStateDatabase stores the Linux order cannot name (its stretch has more members
    than Windows stores there): the one whose loaders mostly look a zone up as well (TPdxRef<CZone>), by far. From
    those loaders, the slot's id (the `cmp dword ptr [slot + ID], r32` right after the database's load) and its zone
    (the `mov r32, dword ptr [slot + Z]` right before the zone database's load). Checked against a 4.6 save in a running
    game: 235 slots, the zone at +0x20 equal to the save's in all of them, 0xFFFFFFFF for an empty slot."""
    colony, zone = known.get("TPdxRef<CColony>::_pDatabase"), known.get("TPdxRef<CZone>::_pDatabase")
    if colony is None or zone is None:
        raise Fail("CDistrictZoneSlot: no TPdxRef<CColony> or TPdxRef<CZone>")
    named = set(known.values())
    unnamed = [g for g in game_state_stores(im, colony) if g not in named]
    loads = loaders_of(im, unnamed + [zone])
    share = sorted(((len(loads[g] & loads[zone]), len(loads[g]), g) for g in unnamed), reverse=True)
    if not share or share[0][0] < 20 or share[0][0] * 2 < share[0][1] or (len(share) > 1 and share[0][0] < 10 * max(share[1][0], 1)):
        raise Fail(f"CDistrictZoneSlot database: no clear candidate {[(hex(g), a, b) for a, b, g in share[:4]]}")
    slot = share[0][2]
    ids, zones = collections.Counter(), collections.Counter()
    for f in loads[slot]:
        ins = im.disasm_fn(f, 0x2000)
        for k, i in enumerate(ins):
            if i.mnemonic != "mov" or "rip + " not in i.op_str:
                continue
            g = rip_target(im, i)
            if g == slot:
                for j in ins[k + 1:k + 14]:
                    m = re.fullmatch(r"dword ptr \[(r\w+) \+ (0x[0-9a-f]+)\], (e\w\w|r\d+d)", j.op_str)
                    if j.mnemonic == "cmp" and m and int(m.group(2), 16) < 0x40:
                        ids[int(m.group(2), 16)] += 1
                        break
            elif g == zone and f in loads[zone]:
                for j in ins[max(0, k - 10):k]:
                    m = re.fullmatch(r"(e\w\w|r\d+d), dword ptr \[(r\w+) \+ (0x[0-9a-f]+)\]", j.op_str)
                    if j.mnemonic == "mov" and m and int(m.group(3), 16) < 0x80:
                        zones[int(m.group(3), 16)] += 1
    (id_off, n_id), = ids.most_common(1) or [(None, 0)]
    (zone_off, n_zone), = zones.most_common(1) or [(None, 0)]
    if id_off is None or n_id < 0.8 * sum(ids.values()) or zone_off is None or n_zone < 3 or n_zone < 0.8 * sum(zones.values()) or zone_off <= id_off:
        raise Fail(f"CDistrictZoneSlot layout: id {dict(ids)} zone {dict(zones)}")
    return slot, id_off, zone_off


def game_state_refs(im, linux, known):
    """TPdxRef<X>::_pDatabase by aligning Windows' inlined CGameStateDatabase constructor stores
    with the Linux constructor order. known: {symbol: rva} already located."""
    order = linux.get("game_state_ref_order", [])
    by_rva = {v: k for k, v in known.items()}
    colony = known.get("TPdxRef<CColony>::_pDatabase")
    if not order or colony is None:
        raise Fail("no Linux CGameStateDatabase order or no TPdxRef<CColony>")
    best = game_state_stores(im, colony)
    lin = [f"TPdxRef<{x}>::_pDatabase" for x in order]
    # MSVC emits the members in a rotated order: start the Linux list at the first Windows anchor
    first = next((by_rva[g] for g in best if by_rva.get(g) in lin), None)
    if first is None:
        raise Fail("no known database among the CGameStateDatabase stores")
    k0 = lin.index(first)
    lin = lin[k0:] + lin[:k0]
    pairs = [(lin.index(by_rva[g]), j) for j, g in enumerate(best) if by_rva.get(g) in lin]
    # A vote can swap two databases that always occur together (4.6.1: CEspionageOperation / CSpyNetwork):
    # align on the longest run of anchors in Linux order and treat the rest as suspect votes.
    run = []  # longest increasing subsequence of the Linux indices (pairs are already in store order)
    for p in pairs:
        cands = [r for r in run if r[-1][0] < p[0]]
        run.append(max(cands, key=len, default=[]) + [p])
    keep = max(run, key=len, default=[])
    dropped = [p for p in pairs if p not in keep]
    if len(keep) < 10 or len(dropped) > 3:
        raise Fail(f"CGameStateDatabase store order does not follow Linux ({len(keep)} of {len(pairs)} anchors)")
    # the in-order anchors are confirmed by the order too: listing them lets emit_sdk.py drop another name
    # voted onto the same address
    out = {lin[i]: best[j] for i, j in keep}
    for (i0, j0), (i1, j1) in zip(keep, keep[1:]):
        if i1 - i0 == j1 - j0:
            for k in range(1, i1 - i0):
                out[lin[i0 + k]] = best[j0 + k]
    for i, j in dropped:
        print(f"  CGameStateDatabase order: vote {lin[i]} = 0x{best[j]:X} is out of order"
              + (f", the order names it {next(s for s, g in out.items() if g == best[j])}" if best[j] in out.values() else ""))
        out.setdefault(lin[i], None)  # None: the vote is wrong and nothing in the order replaces it
    return out


def country_relics(im, result, failures):
    """CCountry's owned relics (runtime, not serialized): CCountry::AddRelic appends the relic to the array object
    (`add rcx, R` / `lea rcx, [this + R]`, then the array's push) and stores it as last_received_relic (an SDK field)
    right after. The array object is {vtable, data +8, capacity +0x10, size +0x14} (the push reads and grows those).
    The bridge hard-coded this offset before; 4.6.2 moved CCountry's tail by 0x40."""
    ents = json.loads((OUT / "sdk.json").read_text(encoding="utf-8"))["entities"]
    lrr = next((f["abs"] for f in ents.get("CCountry", {}).get("fields", []) if f["name"] == "last_received_relic"), None)
    if lrr is None:
        failures.append("CCountry_relics: no CCountry::last_received_relic in sdk.json")
        return
    text = im.img[im.text0:im.text1]
    found = set()
    for m in re.finditer(re.escape(struct.pack("<I", lrr)), text):
        f = im.fn_of(im.text0 + m.start())
        if f is None:
            continue
        ins = im.disasm_fn(im.primary(f), 0x800)
        for k, i in enumerate(ins):
            st = re.fullmatch(rf"qword ptr \[(\w+) \+ {lrr:#x}\], \w+", i.op_str)
            if i.mnemonic != "mov" or not st:
                continue
            this = st.group(1)
            for p in reversed(ins[max(0, k - 8):k]):
                a = re.fullmatch(r"rcx, (0x[0-9a-f]+)", p.op_str) if p.mnemonic == "add" else \
                    re.fullmatch(rf"rcx, \[{this} \+ (0x[0-9a-f]+)\]", p.op_str) if p.mnemonic == "lea" else None
                if a and lrr - 0x100 < int(a.group(1), 16) < lrr:
                    found.add(int(a.group(1), 16))
                    break
    if len(found) != 1:
        failures.append(f"CCountry_relics: {[hex(x) for x in found]}")
        return
    result["fields"]["CCountry_relics"] = found.pop()
    print(f"CCountry relics array +0x{result['fields']['CCountry_relics']:X}")


def perf_layouts(im, funcs, globs, result, failures):
    """Layouts the stellaris-perf plugin reads or writes (D:\\stellaris-perf), each read out of the engine function
    that uses it, so that the plugin carries no offset, slot index or token id of its own:

      * CPdxParallelForDescriptor: the task count its constructor stores right before dividing the range by it
        (`mov [desc + T], ecx` ... `idiv ecx`); the per-country virtual the AI's parallel-for runs is the
        `mov rcx, [rax + rcx*8]; mov rax, [rcx]; call [rax + S]` of the runner called after that constructor.
      * CColony: InvalidateModifier starts with `lea R, [rcx + NODE]`; OnAddPops tests bit B of `[colony + FLAGS]`
        to pick the node's Clear or Update and then hands `[colony + MODIFIER]` to MicroUpdateCachedValues.
      * CModifierNodeBase::Update: id (`cmp dword ptr [rcx + ID], -1`), the calc delegate (`mov rcx, [rbx + CALC]`
        ... `call [rax + 8*S]`); Invalidate passes `[type + CATEGORY]` to AddInvalid, the type being `[node]`.
        The manager's slot table (every `and eax, MASK; ...; lea rdx, [rax + rax*2]; ... [rcx + rdx*8 + NODE]`).
      * CModifier: AddModifierInternal walks the entries (`shl R, 4`; `movsxd rax, [entry + TYPE]`;
        `imul rcx, rax, DEFINITION_SIZE`) and appends a parent record through the array insert that stores
        clone, multiplier, name and category; the name it leaves behind is CPdxModifierName::_EmptyName, whose
        vtable's `xor eax, eax; ret` slot is CalcHash. LogDefinitions prints each definition's token.
      * CEventScope::Copy: type, id, local object, root / from / prev, the parameter array and its count.
      * the save writer: CMemoryFile::WriteData (blob, position, the GetSize slot), CBlob::Append and its grow
        (data, size, capacity), CFile::Write(const char*) (`jmp [vt + WriteData]`), the three in the memory
        file's vtable; CWriter::WriteIndent (binary, depth, the indent token), the token write it calls (the
        fixed-point token, the file, Write(const char*)'s slot), WriteString (the end-of-line token),
        WriteTokenText (the token table's entries, counts, entry size, a CString's text).
      * CPopFaction::UpdateSupportAndApproval: `movups [faction + SUPPORT], xmm0; ...; mov [faction + APPROVAL], R`.
      * CScriptedRule::Evaluate: the rule's index and the index -> token table; the token table object;
        the console variable UseSavedRandom (`lea rdx, [the bool]; lea rcx, "UseSavedRandom"`).
      * CTooltipManager::Update: the slots of its two provider calls (the hovered object's handler getter, the
        idler's BuildToolTip) and the static CToolTip both fill; CToolTip::Clear, called on that object, ends each of
        its strings and zeroes the state behind them, and the CString the update clears next gives its size.
        The update loads the idler it works on (g_CurrentIdler), `[idler + GUI]` and that GUI's hovered object, and
        asks `[idler + INPUT]` for the mouse position through a virtual.
      * a fleet's CSelectable base: the handlers that look their fleet up by id in the fleet database (at CFleet_id)
        and tail-jump to CInGameIdler::Select with `lea rdx, [fleet + BASE]`. That lookup is every reference
        database's: `and eax, MASK; cmp eax, [db + CAPACITY]; ...; mov rax, [db + SLOTS]; add rcx, rcx;
        mov rcx, [rax + rcx*8 + OBJECT]` (slots of 16 bytes).
      * the unit a ship design's upkeep is asked of (CShipGrowthStageEconomicUnit: country id, growth stage, modifier),
        from the loads at the start of CalcResource<upkeep>; the result object CCountry::GetLatestShipDesign fills
        (design id, growth stage index), from the "no design" it starts with.
    """
    D = r"(0x[0-9a-f]+|\d+)"  # a displacement or immediate as capstone prints it

    def fn(name):
        r = funcs.get(name, {}).get("rva")
        if r is None:
            raise Fail(f"{name} is not located")
        return r

    def ops(f, n, limit=0x800):
        ins = im.disasm_fn(f, limit)[:n]
        return ins, [f"{i.mnemonic} {i.op_str}" for i in ins]

    def num(s):
        return int(s, 0)

    def one(label, values):
        vals = sorted(set(v for v in values if v is not None))
        if len(vals) != 1:
            raise Fail(f"{label}: {[hex(v) for v in vals]}")
        return vals[0]

    def first(label, rx, lst):
        for x in lst:
            m = re.match(rx, x)
            if m:
                return num(m.group(1))
        raise Fail(f"{label}: no `{rx}`")

    def target(i):
        return int(i.op_str, 16) - im.ib if i.mnemonic in ("call", "jmp") and i.op_str.startswith("0x") else None

    def around(site, before, after):
        f = im.primary(im.fn_of(site))
        ins = im.disasm_fn(f, 0x4000)
        k = next((n for n, i in enumerate(ins) if rva(im, i) == site), None)
        if k is None:
            raise Fail(f"site 0x{site:X} is not an instruction of 0x{f:X}")
        o = [f"{i.mnemonic} {i.op_str}" for i in ins]
        return o[max(k - before, 0):k], o[k + 1:k + 1 + after]

    def group(label, body):
        try:
            fields, slots, globs = body()
        except Fail as e:
            failures.append(f"{label}: {e}")
            return
        result["fields"].update(fields)
        result["slots"].update(slots)
        result["globals"].update(globs)
        print(f"{label}: " + ", ".join([f"{k}=0x{v:X}" for k, v in fields.items()] + [f"{k}=slot {v}" for k, v in slots.items()] +
                                      [f"{k}=0x{v:X}" for k, v in globs.items()]))

    def parallel_for():
        ctor = fn("CPdxParallelForDescriptor_Ctor")
        _, o = ops(ctor, 120, 0x200)
        k = next((n for n, x in enumerate(o) if x == "idiv ecx"), None)
        if k is None:
            raise Fail("no `idiv ecx` in the descriptor's constructor")
        tasks = one("task count store", [num(m.group(1)) for x in o[max(k - 5, 0):k]
                                         for m in [re.match(r"^mov dword ptr \[r\w+ \+ " + D + r"\], ecx$", x)] if m])
        helpers = [t for t in dict.fromkeys(target(i) for i in im.disasm_fn(fn("UpdateAIParallel"), 0x800)[:200])
                   if t and ctor in calls_of(im, t, 120)]
        slots = []
        for helper in helpers:
            seq = [target(i) for i in im.disasm_fn(helper, 0x400)[:120] if i.mnemonic == "call"]
            runner = seq[seq.index(ctor) + 1] if seq.index(ctor) + 1 < len(seq) else None
            if not runner:
                raise Fail(f"no call after the descriptor's constructor in 0x{helper:X}")
            _, r = ops(runner, 400, 0x1000)
            slots += [num(m.group(1)) // 8 for a, b, c in zip(r, r[1:], r[2:])
                      for m in [re.match(r"^call qword ptr \[rax \+ " + D + r"\]$", c)]
                      if m and a == "mov rcx, qword ptr [rax + rcx*8]" and b == "mov rax, qword ptr [rcx]"]
        return {"CPdxParallelForDescriptor_tasks": tasks}, {"CCountryAI_Update": one("per-country virtual call", slots)}, {}

    def colony():
        _, o = ops(fn("CColony_InvalidateModifier"), 8, 0x80)
        node = first("the colony's node", r"^lea r\w+, \[rcx \+ " + D + r"\]$", o)
        before, after = around(fn("CColony_OnAddPops_NodeUpdate"), 10, 4)
        m = re.search(r"mov eax, dword ptr \[(r\w+) \+ " + D + r"\] \| lea rcx, \[\1 \+ " + D + r"\] \| shr eax, (\d+) \| test al, 1 \|",
                      " | ".join(before) + " |")
        if not m or num(m.group(3)) != node:
            raise Fail(f"OnAddPops does not test a flag before the node at +0x{node:X}: {before}")
        modifier = first("the modifier handed to MicroUpdateCachedValues", r"^lea rdx, \[" + m.group(1) + r" \+ " + D + r"\]$", after)
        if modifier != node + result["fields"].get("CModifierNode_modifier", -1):
            raise Fail(f"the cached values' modifier +0x{modifier:X} is not the node's (+0x{node:X})")
        return {"CColony_modifier_node": node, "CColony_modifier": modifier, "CColony_flags": num(m.group(2)),
                "CColony_flags_clear_node_bit": int(m.group(4))}, {}, {}

    def nodes():
        _, o = ops(fn("CModifierNodeBase_Update"), 40, 0x100)
        nid = first("node id", r"^cmp dword ptr \[rcx \+ " + D + r"\], -1$", o[:8])
        calc = set()
        for n, x in enumerate(o):
            c = re.match(r"^call qword ptr \[rax \+ " + D + r"\]$", x)
            for p in o[max(n - 5, 0):n] if c else []:
                m = re.match(r"^mov rcx, qword ptr \[rbx \+ " + D + r"\]$", p)
                if m:
                    calc.add((num(m.group(1)), num(c.group(1)) // 8))
        if len(calc) != 1:
            raise Fail(f"calc delegate call: {sorted(calc)}")
        calc_off, call_slot = calc.pop()
        before, _ = around(fn("CModifierNodeBase_Invalidate_AddInvalid"), 5, 0)
        m = re.search(r"mov rax, qword ptr \[(r\w+)\] \| mov edx, dword ptr \[\1 \+ " + D + r"\] \|.*mov r8d, dword ptr \[rax \+ " + D + r"\]$",
                      " | ".join(before))
        if not m or num(m.group(2)) != nid:
            raise Fail(f"Invalidate does not pass (id, type category) to AddInvalid: {before}")
        fields = {"CModifierNode_id": nid, "CModifierNode_calc": calc_off, "CModifierNodeType_category": num(m.group(3))}
        # the slot table lookup (the same sites the slot fields come from): index mask and slot size
        text = im.img[im.text0:im.text1]
        shapes = set()
        for s in re.finditer(rb"\x25(....)\x48\x8B\x0D....\x3B\x41.\x73.\x48\x8D\x14\x40\x48\x8B\x49.", text, re.S):
            tail = list(im.md.disasm(text[s.start():s.end() + 16], im.ib + im.text0 + s.start()))
            j = " | ".join(f"{i.mnemonic} {i.op_str}" for i in tail)
            t = re.search(r"lea rdx, \[rax \+ rax\*(\d)\] \|.*\[rcx \+ rdx\*(\d)(?: \+ " + D + r")?\]", j)
            if t:
                shapes.add((struct.unpack("<I", s.group(1))[0], (1 + int(t.group(1))) * int(t.group(2))))
        if len(shapes) != 1:
            raise Fail(f"slot table lookups: {sorted(shapes)}")
        mask, size = shapes.pop()
        fields.update({"CModifierNodeManager_index_mask": mask, "CModifierNodeManager_slot_size": size})
        return fields, {"CModifierNodeCalc_Call": call_slot}, {}

    def modifier():
        f = result["fields"]
        if "CModifier_entry_count" not in f or "CModifier_parents" not in f:
            raise Fail("CModifier_entries / CModifier_parents are not located")
        ins, o = ops(fn("CPdxModifier_AddModifierInternal"), 140, 0x400)
        entry = [1 << int(b.group(2)) for x, y in zip(o, o[1:])
                 for a, b in [(re.match(r"^movsxd (r\w+), dword ptr \[r\w+ \+ " + D + r"\]$", x), re.match(r"^shl (r\w+), (\d+)$", y))]
                 if a and b and a.group(1) == b.group(1) and num(a.group(2)) == f["CModifier_entry_count"]]
        typ = [(num(a.group(1)), num(b.group(1))) for x, y in zip(o, o[1:])
               for a, b in [(re.match(r"^movsxd rax, dword ptr \[r\w+ \+ " + D + r"\]$", x), re.match(r"^imul r\w+, rax, " + D + r"$", y))]
               if a and b]
        if len(set(typ)) != 1:
            raise Fail(f"entry type / definition size: {typ}")
        inserts = [target(ins[n + 1]) for n, x in enumerate(o[:-1])
                   for m in [re.match(r"^lea rcx, \[rsi \+ " + D + r"\]$", x)] if m and num(m.group(1)) + 8 == f["CModifier_parents"]]
        insert = one("the parent records' insert", inserts)
        pins, p = ops(insert, 70, 0x200)
        k = next((n for n, x in enumerate(p) if x == "mul rcx"), None)
        size = first("parent record size", r"^mov eax, " + D + r"$", p[max(k - 3, 0):k]) if k else None
        if not size:
            raise Fail("no `mov eax, SIZE; ...; mul rcx` in the parent records' insert")
        j = " | ".join(p)
        m = re.search(r"mov (r\w+), qword ptr \[r\w+\] \| mov qword ptr \[(r\w+ \+ r\w+) \+ " + D + r"\], \1 \| mov qword ptr \[\2\], r\w+ \| "
                      r"mov \1, qword ptr \[(r\w+)\] \| mov qword ptr \[\2 \+ " + D + r"\], \1 \| (lea r\w+, \[rip \+ 0x[0-9a-f]+\]) \| "
                      r"mov qword ptr \[\4\], r\w+ \| mov dword ptr \[r\w+ \+ r\w+ \+ " + D + r"\], r\w+d", j)
        if not m:
            raise Fail("the parent records' insert does not store clone, multiplier, name and category as expected")
        empty = rip_target(im, pins[p.index(m.group(6))])
        vt = im.q(empty) - im.ib
        if not (im.rdata0 <= vt < im.rdata1):
            raise Fail(f"CPdxModifierName::_EmptyName 0x{empty:X} has no static vtable")
        hashes = []
        for s in range(16):
            sf = slot_fn(im, vt, s)
            if not (im.text0 <= sf < im.text1):
                break
            if [f"{i.mnemonic} {i.op_str}".strip() for i in im.disasm_fn(sf, 0x10)[:2]] == ["xor eax, eax", "ret"]:
                hashes.append(s)
        # CModifier::LogDefinitions: the definitions array's count next to its data pointer, each definition's token
        log = string_xrefs(im, ["Printing Modifier Definitions:"])["Printing Modifier Definitions:"]
        if len(log) != 1:
            raise Fail(f"CModifier::LogDefinitions: {len(log)} functions")
        lins, lo = ops(next(iter(log)), 120, 0x400)
        dsize = one("definition size", [num(a.group(1)) for x in lo for a in [re.match(r"^imul r\w+, rax, " + D + r"$", x)] if a] + [typ[0][1]])
        defs = result["globals"].get("CModifier::_Definitions")
        count = [rip_target(im, i) - defs for i, x in zip(lins, lo) if defs and re.match(r"^movsxd r\w+, dword ptr \[rip \+ ", x)
                 and 0 < rip_target(im, i) - defs < 0x20]
        token = [num(a.group(2)) - num(b.group(1)) for x in lo for a in [re.match(r"^lea (r\w+), \[rdx \+ " + D + r"\]$", x)] if a
                 for y in lo for b in [re.match(r"^movsxd r\w+, dword ptr \[" + a.group(1) + r" - " + D + r"\]$", y)] if b]
        return ({"CModifier_entry_size": one("entry size", entry), "CModifierEntry_type": typ[0][0], "CModifier_parent_size": size,
                 "CModifierParent_multiplier": num(m.group(3)), "CModifierParent_name": num(m.group(5)),
                 "CModifierParent_category": num(m.group(7)), "CModifierDefinition_size": dsize,
                 "CModifierDefinition_token": one("definition token", token), "CModifierDefinitions_count": one("definition count", count)},
                {"CPdxModifierName_CalcHash": one("CPdxModifierName::CalcHash slot", hashes)}, {"CPdxModifierName::_EmptyName": empty})

    def scope():
        _, o = ops(fn("CEventScope_Copy"), 140, 0x400)
        links = [num(m.group(1)) for x, y in zip(o, o[1:]) for m in [re.match(r"^mov rax, qword ptr \[rdx \+ " + D + r"\]$", x)]
                 if m and y == f"mov qword ptr [rcx + {m.group(1)}], rax"]
        if len(links) < 3 or links[1] != result["fields"].get("CEventScope_from"):
            raise Fail(f"root / from / prev copies: {links}")
        typ = one("scope type", [num(m.group(1)) for x in o for m in [re.match(r"^mov r8, qword ptr \[rdx \+ " + D + r"\]$", x)]
                                 if m and f"mov qword ptr [rcx + {m.group(1)}], r8" in o])
        sid = one("scope id", [num(m.group(1)) for x in o for m in [re.match(r"^mov edx, dword ptr \[rdx \+ " + D + r"\]$", x)]
                               if m and any(re.match(r"^mov dword ptr \[rcx \+ " + re.escape(m.group(1)) + r"\], r\w+$", y) for y in o)])
        k = o.index(f"mov qword ptr [rcx + {typ}], r8") if typ < 10 else o.index(f"mov qword ptr [rcx + {hex(typ)}], r8")
        local = first("scope local object", r"^mov rcx, qword ptr \[rdx \+ " + D + r"\]$", o[k:k + 6])
        if not any(re.match(r"^mov qword ptr \[r\w+ \+ " + (str(local) if local < 10 else hex(local)) + r"\], r\w+$", y) for y in o):
            raise Fail(f"no store to the local object at +0x{local:X}")
        params = [num(a.group(1)) + num(b.group(1)) for x, y in zip(o, o[1:])
                  for a in [re.match(r"^lea r10, \[r\w+ \+ " + D + r"\]$", x)]
                  if a and re.match(r"^lea r\w+, \[r\w+ \+ " + re.escape(a.group(1)) + r"\]$", y)
                  for z in o for b in [re.match(r"^movsxd r\w+, dword ptr \[r10 \+ " + D + r"\]$", z)] if b]
        return {"CEventScope_type": typ, "CEventScope_id": sid, "CEventScope_local": local, "CEventScope_root": links[0],
                "CEventScope_prev": links[2], "CEventScope_param_count": one("parameter count", params)}, {}, {}

    def writer():
        def disp(v):
            return str(v) if v < 10 else hex(v)

        wd, wcs, gsz = fn("CMemoryFile_WriteData"), fn("CFile_WriteCStr"), fn("CMemoryFile_GetSize")
        ins, o = ops(wd, 40, 0x200)
        blob = first("the file's blob", r"^cmp qword ptr \[rcx \+ " + D + r"\], 0$", o[:8])
        size_slot = first("GetSize call", r"^call qword ptr \[rax \+ " + D + r"\]$", o[:14]) // 8
        pos = first("the file's position", r"^movsxd rcx, dword ptr \[rbx \+ " + D + r"\]$", o[:16])
        data = one("the blob's data", [num(m.group(1)) for n, x in enumerate(o) if x == f"mov rax, qword ptr [rbx + {disp(blob)}]"
                                       for y in o[n + 1:n + 5] for m in [re.match(r"^add rcx, qword ptr \[rax \+ " + D + r"\]$", y)] if m])
        append = one("CBlob::Append", [target(i) for n, i in enumerate(ins)
                                       if i.mnemonic == "call" and f"mov rcx, qword ptr [rbx + {disp(blob)}]" in o[max(n - 4, 0):n]])
        ains, a = ops(append, 30, 0x100)
        size = first("the blob's size", r"^movsxd r\w+, dword ptr \[rcx \+ " + D + r"\]$", a[:14])
        if not any(re.match(r"^add rcx, qword ptr \[r\w+ \+ " + disp(data) + r"\]$", x) for x in a):
            raise Fail("CBlob::Append does not add to the data pointer")
        grow = next((target(i) for i in ains if i.mnemonic == "call" and target(i)), None)
        _, g = ops(grow, 8, 0x80) if grow else (None, [])
        capacity = [num(m.group(1)) for x in g for m in [re.match(r"^mov eax, dword ptr \[rcx \+ " + D + r"\]$", x)]
                    if m and "cmp edx, eax" in g]
        _, s = ops(gsz, 6, 0x40)
        if first("GetSize's blob", r"^mov rax, qword ptr \[rcx \+ " + D + r"\]$", s) != blob or \
                first("GetSize's size", r"^mov eax, dword ptr \[rax \+ " + D + r"\]$", s) != size:
            raise Fail("CMemoryFile::GetSize does not return the blob's size")
        _, c = ops(wcs, 12, 0x40)
        data_slot = first("Write(const char*)'s tail call", r"^jmp qword ptr \[rax \+ " + D + r"\]$", c) // 8
        needle, vts, p = struct.pack("<Q", im.ib + wd), [], im.rdata0
        while True:
            p = im.img.find(needle, p, im.rdata1)
            if p == -1:
                break
            vts.append(p - 8 * data_slot)
            p += 8

        def index_in(vt, f):
            return next((k for k in range(48) if slot_fn(im, vt, k) == f), None)

        cstr_slot = one("Write(const char*) slot", [index_in(vt, wcs) for vt in vts])
        if one("GetSize slot", [index_in(vt, gsz) for vt in vts]) != size_slot:
            raise Fail("the vtable's GetSize slot is not the one WriteData calls")
        # the text writer
        wi, wt = fn("CWriter_WriteIndent"), fn("CWriter_WriteTokenText")
        iins, i_ = ops(wi, 80, 0x200)
        binary = first("the writer's binary flag", r"^cmp byte ptr \[rcx \+ " + D + r"\], 0$", i_[:14])
        depth = first("the writer's depth", r"^mov e\w+, dword ptr \[rcx \+ " + D + r"\]$", i_[:14])
        indent = [(num(a.group(1)), num(b.group(1))) for x, y in zip(i_, i_[1:])
                  for a, b in [(re.match(r"^mov eax, dword ptr \[rax \+ " + D + r"\]$", x), re.match(r"^cmp eax, " + D + r"$", y))] if a and b]
        if len(set(indent)) != 1:
            raise Fail(f"the indent token: {indent}")
        fixed, file_ = [], []
        for t in dict.fromkeys(target(i) for i in iins if i.mnemonic == "call"):
            if not t:
                continue
            j = " | ".join(ops(t, 60, 0x200)[1])
            m = re.search(r"cmp byte ptr \[rbx \+ " + D + r"\], 0 \| jne 0x[0-9a-f]+ \| cmp edi, " + D + r" \|", j)
            if m and num(m.group(1)) == binary:
                fixed.append(num(m.group(2)))
                file_ += [(num(q.group(1)), num(q.group(2)) // 8) for q in re.finditer(
                    r"mov rcx, qword ptr \[rbx \+ " + D + r"\] \| mov rax, qword ptr \[rcx\] \| lea rdx, \[[^\]]+\] \| "
                    r"call qword ptr \[rax \+ " + D + r"\]", j)]
        if len(set(file_)) != 1 or file_[0][1] != cstr_slot:
            raise Fail(f"the token write's file and Write(const char*) call: {file_} (vtable slot {cstr_slot})")
        sins, s_ = ops(fn("CWriter_WriteString"), 400, 0x800)
        k = next((n for n, i in enumerate(sins) if i.mnemonic == "call" and target(i) == wt), None)
        eol = first("the end-of-line token", r"^mov edx, " + D + r"$", s_[max(k - 3, 0):k]) if k else None
        if eol is None:
            raise Fail("CWriter::WriteString does not call WriteTokenText")
        _, t_ = ops(wt, 48, 0x100)
        built = first("the token table's built count", r"^mov eax, dword ptr \[rax \+ " + D + r"\]$", t_)
        wanted = first("the token table's wanted count", r"^cmp eax, dword ptr \[rbx \+ " + D + r"\]$", t_)
        entries = first("the token table's entries", r"^add rcx, qword ptr \[rbx \+ " + D + r"\]$", t_)
        esize = [(1 + int(a.group(1))) << int(b.group(1)) for x, y in zip(t_, t_[1:])
                 for a, b in [(re.match(r"^lea rcx, \[rdi \+ rdi\*(\d)\]$", x), re.match(r"^shl rcx, (\d+)$", y))] if a and b]
        k = next(n for n, x in enumerate(t_) if x.startswith("add rcx, qword ptr [rbx + "))
        text_off = first("a CString's text", r"^lea r\w+, \[rcx \+ " + D + r"\]$", t_[k:k + 20])
        if built != indent[0][0]:
            raise Fail("WriteIndent and WriteTokenText disagree on the token table's built count")
        lins, l_ = ops(fn("CStaticLexer_Table"), 24, 0x80)
        table = one("the token table object", [rip_target(im, i) for i, x in zip(lins, l_) if x.startswith("lea rax, [rip + ")])
        return ({"CMemoryFile_blob": blob, "CMemoryFile_pos": pos, "CBlob_data": data, "CBlob_size": size,
                 "CBlob_capacity": one("the blob's capacity", capacity), "CWriter_binary": binary, "CWriter_depth": depth,
                 "CWriter_file": file_[0][0], "CWriter_token_eol": eol, "CWriter_token_indent": indent[0][1],
                 "CWriter_token_fixed_point": one("the fixed-point token", fixed), "CStaticLexer_entries": entries,
                 "CStaticLexer_built": built, "CStaticLexer_wanted": wanted, "CStaticLexer_entry_size": one("token entry size", esize),
                 "CString_text": text_off},
                {"CFile_WriteCStr": cstr_slot, "CFile_WriteData": data_slot, "CFile_GetSize": size_slot},
                {"CStaticLexer_Instance": table})

    def faction():
        _, o = ops(fn("CPopFaction_UpdateSupportAndApproval"), 120, 0x400)
        pairs = {(num(m.group(2)), num(a.group(1))) for n, x in enumerate(o)
                 for m in [re.match(r"^movups xmmword ptr \[(r\w+) \+ " + D + r"\], xmm\d+$", x)] if m
                 for y in o[n + 1:n + 5] for a in [re.match(r"^mov qword ptr \[" + m.group(1) + r" \+ " + D + r"\], r\w+$", y)] if a}
        if len(pairs) != 1:
            raise Fail(f"support / approval stores: {sorted(pairs)}")
        support, approval = pairs.pop()
        return {"CPopFaction_support": support, "CPopFaction_approval": approval}, {}, {}

    def misc():
        ins, o = ops(fn("CScriptedRule_Evaluate"), 60, 0x200)
        rule = [(num(m.group(1)) if m.group(1) else 0, rip_target(im, ins[n + 1])) for n, x in enumerate(o[:-2])
                for m in [re.match(r"^movsxd rax, dword ptr \[rcx(?: \+ " + D + r")?\]$", x)]
                if m and o[n + 1].startswith("lea rcx, [rip + ") and re.match(r"^movsxd r\w+, dword ptr \[rcx \+ rax\*4\]$", o[n + 2])]
        if len(set(rule)) != 1:
            raise Fail(f"CScriptedRule::Evaluate's index lookup: {rule}")
        d0, d1 = data_range(im)
        s = im.img.find(b"\x00UseSavedRandom\x00", im.rdata0, im.rdata1) + 1
        saved = set()
        for r in im.lea_index().get(s, []) if s > 0 else []:
            prev = next(im.md.disasm(im.img[r - 7:r], im.ib + r - 7), None)
            if prev is not None and prev.mnemonic == "lea" and prev.op_str.startswith("rdx, [rip + "):
                g = rip_target(im, prev)
                if d0 <= g < d1:
                    saved.add(g)
        return ({"CScriptedRule_index": rule[0][0]}, {},
                {"CScriptedRule_TokenByIndex": rule[0][1], "UseSavedRandom": one("the UseSavedRandom console variable", saved)})

    def tooltip():
        ins, o = ops(fn("CTooltipManager_Update"), 400, 0x1000)
        at = {rva(im, i): n for n, i in enumerate(ins)}
        a, b = at.get(fn("CTooltipManager_Update_GetHandler")), at.get(fn("CTooltipManager_Update_BuildToolTip"))
        if a is None or b is None:
            raise Fail("the provider calls are not among the update's first instructions")

        def slot(n):
            m = re.match(r"^call qword ptr \[rax \+ " + D + r"\]$", o[n])
            if not m or num(m.group(1)) % 8 or ins[n].size < 5:
                raise Fail(f"not a virtual call a 5-byte jump fits in: {o[n]}")
            return num(m.group(1)) // 8

        # the static CToolTip both providers fill: r8 of the handler's slot 0 and of the idler's call
        tips = [rip_target(im, ins[k]) for k in list(range(a, min(a + 18, len(o)))) + list(range(max(b - 4, 0), b))
                if o[k].startswith("lea r8, [rip + ")]
        if len(tips) != 2:
            raise Fail(f"the tooltip argument of the two provider calls: {[hex(t) for t in tips]}")
        tip = one("the manager's static tooltip", tips)
        # CToolTip::Clear is called on it when the update resets its holder; the CString cleared next starts where it ends
        k = next((n for n in range(a) if o[n].startswith("lea rcx, [rip + ") and rip_target(im, ins[n]) == tip and target(ins[n + 1])), None)
        if k is None:
            raise Fail("no call on the static tooltip before the provider calls (CToolTip::Clear)")
        text = result["fields"]["CString_text"]
        nxt = next((rip_target(im, ins[n]) for n in range(k + 2, a) if o[n].startswith("lea rcx, [rip + ")), None)
        if nxt is None:
            raise Fail("no string cleared after the static tooltip")
        size = nxt - text - tip
        _, c = ops(target(ins[k + 1]), 40, 0x100)
        if c[-1].split()[0] != "ret":
            raise Fail(f"CToolTip::Clear is longer than expected: {len(c)} instructions")
        q = [num(m.group(1)) for x in c for m in [re.match(r"^mov qword ptr \[rcx \+ " + D + r"\], rdx$", x)] if m]
        w = [num(m.group(2)) + {"byte": 1, "word": 2, "dword": 4}[m.group(1)] for x in c
             for m in [re.match(r"^mov (byte|word|dword) ptr \[rcx \+ " + D + r"\], " + D + r"$", x)] if m]
        ends = sum(1 for x in c if x == "mov byte ptr [rax], dl")
        if ends < 2 or len(q) != ends + 1 or not w:
            raise Fail(f"CToolTip::Clear: {ends} strings ended, sizes / state stored at {[hex(v) for v in q]}, state ends {w}")
        starts = [v - text - 0x10 for v in q[:ends]]  # a std::string's size follows its 16-byte buffer
        stride = one("the tooltip's string stride", [y - x for x, y in zip(starts, starts[1:])])
        if stride != result["fields"]["CStaticLexer_entry_size"] or q[ends] != starts[0] + ends * stride:
            raise Fail(f"CToolTip::Clear: strings at {[hex(v) for v in starts]}, state at +0x{q[ends]:X}")
        if not (q[ends] < max(w) <= size) or size - q[ends] > 0x40:
            raise Fail(f"CToolTip: state +0x{q[ends]:X}..+0x{max(w):X}, size 0x{size:X}")
        # the idler the update works on (g_CurrentIdler): its GUI, whose hovered object is the one asked about, and its
        # input, whose position getter the update calls first
        def at(rx, width, stop):
            for n in range(stop):
                m = re.match(rx, " | ".join(o[n:n + width]))
                if m:
                    return n, m
            raise Fail(f"no `{rx}` in the update")

        n1, m = at(r"^mov rax, qword ptr \[rip \+ " + D + r"\] \| mov (r\w+), qword ptr \[rax \+ " + D + r"\] \| "
                   r"mov r\w+, qword ptr \[\2 \+ " + D + r"\] \| mov (r\w+), qword ptr \[\2 \+ " + D + r"\]$", 4, 40)
        n2, g = at(r"^mov rax, qword ptr \[rip \+ " + D + r"\] \| mov rcx, qword ptr \[rax \+ " + D + r"\] \| mov rax, qword ptr \[rcx\] \| "
                   r"lea rdx, \[rbp - " + D + r"\] \| call qword ptr \[rax \+ " + D + r"\]$", 5, a)
        if o[a - 1] != f"mov rcx, {m.group(5)}" or num(g.group(4)) % 8 or not o[b - 4].startswith("mov rcx, qword ptr [rip + "):
            raise Fail(f"the update's idler: hovered object in {m.group(5)}, getter slot {g.group(4)}, before the idler's call: {o[b - 4]}")
        idler = one("the idler the tooltip update works on", [rip_target(im, ins[n1]), rip_target(im, ins[n2]), rip_target(im, ins[b - 4])])
        return ({"CToolTip_strings": starts[0], "CToolTip_string_count": ends, "CToolTip_state": q[ends], "CToolTip_size": size,
                 "CGameIdler_gui": num(m.group(3)), "CGui_hovered_object": num(m.group(6)), "CGameIdler_input": num(g.group(2))},
                {"CGuiObject_GetToolTipHandler": slot(a), "CGameIdler_BuildToolTip": slot(b),
                 "CInput_GetMousePosition": num(g.group(4)) // 8}, {"g_CurrentIdler": idler})

    def selection():
        sel = fn("CInGameIdler_Select")
        db = globs.get("TPdxRef<CFleet>::_pDatabase", {}).get("rva")
        if db is None:
            raise Fail("TPdxRef<CFleet>::_pDatabase is not located")
        pairs, lookups = set(), set()
        for m in re.finditer(rb"\xe9", im.img[im.text0:im.text1]):
            s = im.text0 + m.start()
            if s + 5 + struct.unpack_from("<i", im.img, s + 1)[0] != sel:
                continue
            f = im.fn_of(s)
            if f is None or s - f > 0x100:
                continue
            ins, o = ops(f, 60, 0x100)
            if not ins or rva(im, ins[-1]) != s or not any(rip_target(im, i) == db for i in ins):
                continue
            ids = [num(x.group(1)) for y in o for x in [re.match(r"^cmp dword ptr \[rcx \+ " + D + r"\], r\d+d$", y)] if x]
            bases = [num(x.group(1)) for y in o for x in [re.match(r"^lea rdx, \[rcx \+ " + D + r"\]$", y)] if x]
            # the lookup by id: index = id & MASK, checked against the capacity, then slots[index] (16 bytes each)'s object
            look = re.search(r"and e\w+, " + D + r" \| cmp e\w+, dword ptr \[(r\w+) \+ " + D + r"\] \| jae \w+ \| mov e\w+, e\w+ \| "
                             r"mov (r\w+), qword ptr \[\2 \+ " + D + r"\] \| add (r\w+), \6 \| "
                             r"mov r\w+, qword ptr \[\4 \+ \6\*8 \+ " + D + r"\]", " | ".join(o))
            if len(ids) == 1 and len(bases) == 1 and look:
                pairs.add((ids[0], bases[0]))
                lookups.add((num(look.group(1)), num(look.group(3)), num(look.group(5)), num(look.group(7))))
        if len(pairs) != 1 or len(lookups) != 1:
            raise Fail(f"handlers that select their fleet: (id, CSelectable base) {sorted(pairs)}, lookups {sorted(lookups)}")
        fleet_id, base = pairs.pop()
        mask, capacity, slots, obj = lookups.pop()
        if fleet_id != result["fields"].get("CFleet_id"):
            raise Fail(f"the handlers compare the fleet's id at +0x{fleet_id:X}, CFleet_id is {result['fields'].get('CFleet_id')}")
        return ({"CFleet_selectable": base, "TPdxRef_index_mask": mask, "TPdxRefDatabase_capacity": capacity,
                 "TPdxRefDatabase_slots": slots, "TPdxRefDatabase_slot_size": 16, "TPdxRefDatabase_slot_object": obj}, {}, {})

    def design():
        # the unit a design's upkeep is asked of. CalcResource<upkeep> loads its growth stage, builds the stage's scope
        # (a local object, type 0x8000000000) and the owner's from its country id, then swaps the unit for its
        # modifier and asks that a virtual
        _, o = ops(fn("CShipGrowthStageEconomicUnit_CalcUpkeepResource"), 500, 0x1000)
        m = re.search(r"mov r\w+, qword ptr \[(r\w+) \+ " + D + r"\] \| movabs rax, 0x8000000000 \| (?:[^|]+ \| ){0,8}?"
                      r"mov eax, dword ptr \[\1(?: \+ " + D + r")?\] \| (?:[^|]+ \| ){0,10}?"
                      r"mov \1, qword ptr \[\1 \+ " + D + r"\] \| mov rax, qword ptr \[\1\] \| mov rcx, \1 \| call qword ptr \[rax \+ ",
                      " | ".join(o))
        if not m:
            raise Fail("no `stage = [unit + S]; scope 0x8000000000; eax = [unit + C]; unit = [unit + M]` in CalcResource<upkeep>")
        stage, country, modifier = num(m.group(2)), num(m.group(3)) if m.group(3) else 0, num(m.group(4))
        if sorted((country, stage, modifier)) != [country, stage, modifier] or stage - country != 8 or modifier - stage != 8:
            raise Fail(f"the unit's fields: country +0x{country:X}, stage +0x{stage:X}, modifier +0x{modifier:X}")
        # GetLatestShipDesign's result (the hidden return object in rdx) starts as "no design": id -1, growth stage 0
        _, p = ops(fn("CCountry_GetLatestShipDesign"), 40, 0x100)
        stores = sorted((num(s.group(2)) if s.group(2) else 0, {"dword": 4, "qword": 8}[s.group(1)], s.group(3)) for x in p
                        for s in [re.match(r"^mov (dword|qword) ptr \[rdx(?: \+ " + D + r")?\], (\w+)$", x)] if s)
        if len(stores) != 2 or stores[0][:2] != (0, 4) or stores[0][2] != "0xffffffff" or stores[1][:2] != (4, 4):
            raise Fail(f"the result's initial stores: {stores}")
        return ({"CShipGrowthStageEconomicUnit_country": country, "CShipGrowthStageEconomicUnit_stage": stage,
                 "CShipGrowthStageEconomicUnit_modifier": modifier, "SLatestShipDesign_design": stores[0][0],
                 "SLatestShipDesign_stage": stores[1][0], "SLatestShipDesign_size": stores[1][0] + stores[1][1]}, {}, {})

    def startup():
        # the variable lookup's scan: `movsxd rax, [arr + COUNT]; ...; mov r8, [arr + DATA]; ...; lea rax, [r8 + TOKEN];
        # cmp [rax], ecx; ...; add rax, SIZE`; the effect database's instance removal reads the same array layout
        _, o = ops(fn("CReader_FindVariable"), 17, 0x100)
        count = first("variable count", r"^movsxd rax, dword ptr \[rdx \+ " + D + r"\]$", o)
        data = first("variable data", r"^mov r8, qword ptr \[rdx \+ " + D + r"\]$", o)
        token = first("variable token", r"^lea rax, \[r8 \+ " + D + r"\]$", o)
        size = first("variable size", r"^add rax, " + D + r"$", o)
        _, e = ops(fn("CEffectDatabase_RemoveInstance"), 23, 0x100)
        ecount = first("instance count", r"^movsxd rdx, dword ptr \[rcx \+ " + D + r"\]$", e)
        edata = first("instance data", r"^mov rax, qword ptr \[rcx \+ " + D + r"\]$", e)
        if (ecount, edata) != (count, data):
            raise Fail(f"array layouts differ: variables data +0x{data:X} count +0x{count:X}, instances +0x{edata:X} +0x{ecount:X}")
        # the deferred resolver: Unregister walks its array of pending references from the back, `mov r14d, [res + COUNT];
        # ...; imul r15, rax, SIZE; ...; mov rax, [res + DATA]; cmp [rax + r15 + OWNER], rdx`
        _, u = ops(fn("CDeferredResolver_Unregister"), 40, 0x200)
        ucount = first("reference count", r"^mov r14d, dword ptr \[rcx \+ " + D + r"\]$", u)
        udata = first("reference data", r"^mov rax, qword ptr \[rcx \+ " + D + r"\]$", u)
        rsize = first("reference size", r"^imul r15, rax, " + D + r"$", u)
        owner = first("reference owner", r"^cmp qword ptr \[rax \+ r15 \+ " + D + r"\], rdx$", u)
        if (ucount, udata) != (count, data):
            raise Fail(f"array layouts differ: variables data +0x{data:X} count +0x{count:X}, references +0x{udata:X} +0x{ucount:X}")
        return ({"CPdxArray_data": data, "CPdxArray_count": count, "CScriptedVariable_token": token,
                 "CScriptedVariable_size": size, "SDatabaseObjectReference_size": rsize,
                 "SDatabaseObjectReference_owner": owner}, {}, {})

    def script():
        text = result["fields"]["CString_text"]
        data, count = result["fields"]["CPdxArray_data"], result["fields"]["CPdxArray_count"]

        def rip_load(ins, o, rx, label):
            hits = [rip_target(im, i) for i, x in zip(ins, o) if re.match(rx, x)]
            return one(label, hits)

        # the trait lookup: `mov r9, [db + GROUPS]` (the table's slots), `cmp byte ptr [r9 + USED], 0`, `add rbx, SLOT`,
        # the end = slots + ([db + MASK] + byte [db + EXTRA] + 1) * SLOT, per slot `movsxd rax, [slot + COUNT]`,
        # `mov rsi, [slot + DATA]`, per trait `add rcx, KEY + text`; absent: `mov rax, [the null trait]`
        tins, t = ops(fn("CTraitDatabase_FindByName"), 90, 0x200)
        groups = first("trait groups", r"^mov r9, qword ptr \[rcx \+ " + D + r"\]$", t)
        used = first("slot used", r"^cmp byte ptr \[r9 \+ " + D + r"\], 0$", t)
        slot = first("slot size", r"^add rbx, " + D + r"$", t)
        extra = first("table extra", r"^movzx ecx, byte ptr \[rcx \+ " + D + r"\]$", t)
        mask = first("table mask", r"^mov eax, dword ptr \[r8 \+ " + D + r"\]$", t)
        tcount = first("slot trait count", r"^movsxd rax, dword ptr \[rbx \+ " + D + r"\]$", t)
        tdata = first("slot trait data", r"^mov rsi, qword ptr \[rbx \+ " + D + r"\]$", t)
        tkey = first("trait key text", r"^add rcx, " + D + r"$", t)
        if tcount - tdata != count - data or "lea rcx, [rax + rax*4]" not in t or "shl rcx, 4" not in t or slot != 0x50:
            raise Fail(f"trait table: slot 0x{slot:X}, traits data +0x{tdata:X} count +0x{tcount:X}")
        null_trait = rip_load(tins, t, r"^mov rax, qword ptr \[rip \+ ", "the null trait")
        if result["fields"].get("CTrait_key", tkey) != tkey:  # the key's text (CTraitSet readers)
            raise Fail(f"a trait's key text: +0x{tkey:X} here, CTrait_key is 0x{result['fields']['CTrait_key']:X}")

        # ProcessSourceForArguments: `imul r15, rax, PLACE` (from the last place), `mov r9d, [place + START]` (the
        # prefix's length), `mov ecx, [place + END]` (where the rest starts)
        _, p = ops(fn("CMetaScriptTemplate_ProcessSourceForArguments"), 60, 0x200)
        place = first("place size", r"^imul r15, rax, " + D + r"$", p)
        start = first("place start", r"^mov r9d, dword ptr \[rbx \+ " + D + r"\]$", p)
        end = first("place end", r"^mov ecx, dword ptr \[rbx \+ " + D + r"\]$", p)
        if end != start + 4:
            raise Fail(f"argument place: start +0x{start:X}, end +0x{end:X}")

        # RebuildLookup: the lexer from its getter; `mov rdx, [lexer + NAMES.data]; movsxd rcx, [lexer + NAMES.count];
        # lea r9, [rcx + rcx*2]; shl r9, 4` (a name = one CString), `mov edx, [lexer + TOTAL]; lea rcx, [lexer + NAMES]`
        # for the resize, then the dynamic tokens `cmp [lexer + DYNAMIC.count], r14d`, `mov rax, [lexer + DYNAMIC.data]`,
        # each a pointer to (id at +0, text at +TEXT)
        _, r = ops(fn("CStaticLexer_RebuildLookup"), 80, 0x200)
        names = first("lexer names", r"^lea rcx, \[rdi \+ " + D + r"\]$", r)
        ndata = first("lexer names data", r"^mov rdx, qword ptr \[rax \+ " + D + r"\]$", r)
        ncount = first("lexer names count", r"^movsxd rcx, dword ptr \[rax \+ " + D + r"\]$", r)
        total = first("lexer token count", r"^mov edx, dword ptr \[rdi \+ " + D + r"\]$", r)
        dcount = first("dynamic count", r"^cmp dword ptr \[rdi \+ " + D + r"\], r14d$", r)
        ddata = first("dynamic data", r"^mov rax, qword ptr \[rdi \+ " + D + r"\]$", r)
        dtext = first("dynamic token text", r"^mov rdx, qword ptr \[rcx \+ " + D + r"\]$", r)
        if (ndata, ncount) != (names + data, names + count) or dcount - ddata != count - data:
            raise Fail(f"lexer: names +0x{names:X} (data +0x{ndata:X}, count +0x{ncount:X}), dynamic data +0x{ddata:X} count +0x{dcount:X}")
        k = next((n for n, x in enumerate(r) if x == "lea r9, [rcx + rcx*2]"), None)
        if k is None or r[k + 1] != "shl r9, 4" or "movsxd rax, dword ptr [rcx]" not in r:
            raise Fail("lexer: no `lea r9, [rcx + rcx*2]; shl r9, 4` (a name's size) or `movsxd rax, dword ptr [rcx]` (a token's id)")

        # the static modifier lookup: `mov ebp, [db + OBJECTS.count]`, `mov r14, [db + OBJECTS.data]`, per object
        # `lea rcx, [obj + KEY + text]`, found `cmp byte ptr [obj + REMOVED], 0`, else `mov rax, [the null object]`
        sins, s = ops(fn("CStaticModifierDatabase_Find"), 50, 0x100)
        ocount = first("object count", r"^mov ebp, dword ptr \[rcx \+ " + D + r"\]$", s)
        odata = first("object data", r"^mov r14, qword ptr \[rcx \+ " + D + r"\]$", s)
        okey = first("object key text", r"^lea rcx, \[rdi \+ " + D + r"\]$", s)
        removed = first("object removed", r"^cmp byte ptr \[rdi \+ " + D + r"\], 0$", s)
        if ocount - odata != count - data:
            raise Fail(f"game database objects: data +0x{odata:X}, count +0x{ocount:X}")
        null_static = rip_load(sins, s, r"^mov rax, qword ptr \[rip \+ ", "the null static modifier")

        # the @variable reader: after its call to the lookup, `lea rax, [the global variables]; cmp rbx, rax`
        look = fn("CReader_FindVariable")
        vins = im.disasm_fn(fn("CReader_ReadVariable"), 0x1000)
        glob = [rip_target(im, b) for a, b, c in zip(vins, vins[3:], vins[4:]) if target(a) == look and b.mnemonic == "lea"
                and b.op_str.startswith("rax, [rip") and f"{c.mnemonic} {c.op_str}" == "cmp rbx, rax"]
        return ({"CTraitDatabase_groups": groups, "CTraitDatabase_groups_mask": mask, "CTraitDatabase_groups_extra": extra,
                 "CTraitGroupSlot_size": slot, "CTraitGroupSlot_used": used, "CTraitGroupSlot_traits": tdata - data,
                 "SArgumentData_size": place, "SArgumentData_start": start, "SArgumentData_end": end,
                 "CString_size": 0x30, "CStaticLexer_names": names, "CStaticLexer_token_count": total,
                 "CStaticLexer_dynamic": ddata - data, "CToken_text": dtext, "CGameDatabase_objects": odata - data,
                 "CGameDatabaseObject_key": okey - text, "CGameDatabaseObject_removed": removed}, {},
                {"TPdxNullObject<CTrait>::_pInstance": null_trait, "TPdxNullObject<CStaticModifier>::_pInstance": null_static,
                 "CReader::_GlobalVariables": one("the global scripted variables", glob)})

    def trigger():
        # CTrigger::Evaluate: `cmp byte ptr [the script profiler's switch], bpl`, then `call [vt + IsScopeOk]` and
        # `call [vt + ActualEvaluate]`. IsScopeOk: `call [vt + GetSupportedScopes]`, `test [scope + TYPE], rax`,
        # `call [scope vt + IsValid]`, `call [vt + AnyScope]` (the class's constant: true = never a wrong scope).
        # The AND body: `movsxd r15, [trigger + CHILDREN.count]`, `mov rax, [trigger + CHILDREN.data]`,
        # `cmp byte ptr [trigger + OWNS_MAP], 0`, `cmp qword ptr [trigger + MAP], 0`, `call [vt + Evaluate]` per child;
        # the OR / NOR / NAND bodies read the same array. The scripted trigger's body: `mov rcx, [trigger + INNER]`,
        # `movzx eax, byte ptr [trigger + MODE]`, `cmp byte ptr [trigger + EXPECTED], al`.
        data, count = result["fields"]["CPdxArray_data"], result["fields"]["CPdxArray_count"]
        vcall = r"^call qword ptr \[rax \+ " + D + r"\]$"

        def vcalls(o):
            return [num(m.group(1)) // 8 for x in o for m in [re.match(vcall, x)] if m]

        eins, e = ops(fn("CTrigger_Evaluate"), 60, 0x100)
        profiler = one("the script profiler's switch",
                       [rip_target(im, i) for i, x in zip(eins, e) if re.match(r"^cmp byte ptr \[rip \+ 0x[0-9a-f]+\], bpl$", x)])
        ev = vcalls(e)
        if len(ev) < 2:
            raise Fail(f"CTrigger::Evaluate: virtual calls {ev}")
        scope_ok, actual = ev[0], ev[1]
        _, s = ops(fn("CTrigger_IsScopeOk"), 40, 0x100)
        k = next((n for n, x in enumerate(s) if re.match(r"^test qword ptr \[r\w+ \+ " + D + r"\], rax$", x)), None)
        if k is None:
            raise Fail("IsScopeOk: no `test [scope + type], rax`")
        scope_type = num(re.match(r"^test qword ptr \[r\w+ \+ " + D + r"\], rax$", s[k]).group(1))
        supported = one("GetSupportedScopes", vcalls(s[:k]))
        is_valid = first("the scope's IsValid", r"^call qword ptr \[rdx \+ " + D + r"\]$", s[k:k + 6]) // 8
        any_scope = vcalls(s[k:])
        if not any_scope or scope_type != result["fields"].get("CEventScope_type"):
            raise Fail(f"IsScopeOk: scope type +0x{scope_type:X}, virtual calls after the mask test {any_scope}")

        bodies = {}
        for name, cnt_rx, data_rx in (("CAndTrigger_ActualEvaluate", r"^movsxd r15, dword ptr \[rcx \+ " + D + r"\]$", r"^mov rax, qword ptr \[rdi \+ " + D + r"\]$"),
                                      ("COrTrigger_ActualEvaluate", r"^movsxd rdi, dword ptr \[rcx \+ " + D + r"\]$", r"^mov rax, qword ptr \[rsi \+ " + D + r"\]$"),
                                      ("CNorTrigger_ActualEvaluate", r"^movsxd rdi, dword ptr \[rcx \+ " + D + r"\]$", r"^mov rax, qword ptr \[rsi \+ " + D + r"\]$"),
                                      ("CNandTrigger_ActualEvaluate", r"^movsxd rdi, dword ptr \[rcx \+ " + D + r"\]$", r"^mov rax, qword ptr \[rsi \+ " + D + r"\]$")):
            _, o = ops(fn(name), 40, 0x100)
            c, d = first(name + " count", cnt_rx, o), first(name + " data", data_rx, o)
            if c - count != d - data:
                raise Fail(f"{name}: children data +0x{d:X}, count +0x{c:X}")
            bodies[name] = (d - data, one(name + " child call", vcalls(o)), o)
        children = one("the children array", [b[0] for b in bodies.values()])
        a = bodies["CAndTrigger_ActualEvaluate"][2]
        owns = first("owns a map", r"^cmp byte ptr \[rdi \+ " + D + r"\], 0$", a)
        map_ptr = first("the map handed down", r"^cmp qword ptr \[rdi \+ " + D + r"\], 0$", a)
        _, t = ops(fn("CScriptedTrigger_ActualEvaluate"), 30, 0x130)
        inner = first("scripted inner", r"^mov rcx, qword ptr \[rcx \+ " + D + r"\]$", t)
        mode = first("scripted mode", r"^movzx eax, byte ptr \[rbx \+ " + D + r"\]$", t)
        expected = first("scripted expected", r"^cmp byte ptr \[rbx \+ " + D + r"\], al$", t)
        evaluate = one("the Evaluate slot", [b[1] for b in bodies.values()] + vcalls(t)[:1])
        # CTrigger_IsScopeOk is the function 21 slots after Evaluate in the vtables (its rule); the calls must agree
        if scope_ok - evaluate != 21 or len({evaluate, actual, supported, any_scope[0], scope_ok}) != 5:
            raise Fail(f"trigger slots: Evaluate {evaluate}, ActualEvaluate {actual}, GetSupportedScopes {supported}, "
                       f"any scope {any_scope[0]}, IsScopeOk {scope_ok}")
        return ({"CTrigger_children": children, "CTrigger_owns_map": owns, "CTrigger_map": map_ptr,
                 "CScriptedTrigger_inner": inner, "CScriptedTrigger_mode": mode, "CScriptedTrigger_expected": expected},
                {"CTrigger_Evaluate": evaluate, "CTrigger_ActualEvaluate": actual, "CTrigger_GetSupportedScopes": supported,
                 "CTrigger_AnyScope": any_scope[0], "CTrigger_IsScopeOk": scope_ok, "CEventScope_IsValid": is_valid},
                {"g_ScriptProfiler": profiler})

    def ship_update():
        # CRandom::GetIntegersForMacro, per value: `mov r8d, [counter]; mov ecx, [seed]; imul eax, r8d, K; inc r8d;
        # mov [counter], r8d; mov [the count's shadow], r8d` ... `btr R, 31`, then `cmp byte ptr [log enabled], 0` and
        # `cmp byte ptr [history enabled], 0`.
        # UpdateShipParallel: `movsxd R, [ship array + count]` first; the functor's closure at [rbp + K] (the
        # `lea rcx, [rbp + K]` before the serial call of the functor) is filled by `lea rax, [rip + X]; mov [rbp + ..], rax`:
        # the ship array object at K, the combat participants map at K + 0x10; the first byte it reads is the log switch.
        # The functor: `mov rax, [r13]` (the ship array object), `mov rax, [r13 + RAND]`, `mov r9, [r13 + MAP]`, and
        # `mov rax / rdx, [rax + DATA]` for the arrays' data.
        usp, grn, fc = fn("CGameState_UpdateShipParallel"), fn("CRandom_GetIntegersForMacro"), fn("CShipUpdateParallelFunc_operator")
        data, count = result["fields"]["CPdxArray_data"], result["fields"]["CPdxArray_count"]
        ins, o = ops(grn, 140, 0x400)
        j = one("the counter's increment", [n for n, x in enumerate(o) if x == "inc r8d" and re.match(r"^imul eax, r8d, 0x[0-9a-f]+$", o[n - 1])])
        counter, seed = rip_target(im, ins[j - 3]), rip_target(im, ins[j - 2])
        if not (o[j - 3].startswith("mov r8d, dword ptr [rip") and o[j - 2].startswith("mov ecx, dword ptr [rip") and
                o[j + 1].startswith("mov dword ptr [rip") and o[j + 1].endswith(", r8d") and rip_target(im, ins[j + 1]) == counter and
                o[j + 2].startswith("mov dword ptr [rip") and o[j + 2].endswith(", r8d") and seed == counter + 4):
            raise Fail(f"random counter / seed / shadow: {o[j - 3:j + 3]}")
        shadow = rip_target(im, ins[j + 2])
        b = one("btr", [n for n, x in enumerate(o) if re.match(r"^btr \w+, 0x1f$", x)])
        flags = [rip_target(im, ins[n]) for n in range(b + 1, len(o)) if re.match(r"^cmp byte ptr \[rip \+ 0x[0-9a-f]+\], 0$", o[n])]
        if len(flags) < 2 or flags[0] == flags[1]:
            raise Fail(f"random log / history switches: {[hex(x) for x in flags]}")
        log_on, history_on = flags[0], flags[1]

        ins, o = ops(usp, 400, 0x400)
        k = next((n for n, x in enumerate(o) if re.match(r"^movsxd r\w+, dword ptr \[rip \+ 0x[0-9a-f]+\]$", x)), None)
        c = one("the functor's serial call", [n for n, i in enumerate(ins) if target(i) == fc])
        closure = one("the closure", [num(m.group(1)) for x in o[max(c - 4, 0):c] for m in [re.match(r"^lea rcx, \[rbp \+ " + D + r"\]$", x)] if m])
        stores = {num(m.group(1)): rip_target(im, ins[n - 1]) for n in range(1, len(o))
                  for m in [re.match(r"^mov qword ptr \[rbp \+ " + D + r"\], rax$", o[n])] if m and o[n - 1].startswith("lea rax, [rip + ")}
        first_byte = next((rip_target(im, i) for i, x in zip(ins, o) if x.startswith("movzx edi, byte ptr [rip")), None)

        _, f = ops(fc, 400, 0x800)
        if not any(x == "mov rax, qword ptr [r13]" for x in f):
            raise Fail("the functor does not read the ship array object at [closure]")
        rand_at = one("the closure's random array", [num(m.group(1)) for x in f for m in [re.match(r"^mov rax, qword ptr \[r13 \+ " + D + r"\]$", x)] if m])
        map_at = one("the closure's map", [num(m.group(1)) for x in f for m in [re.match(r"^mov r9, qword ptr \[r13 \+ " + D + r"\]$", x)] if m])
        fdata = one("the arrays' data", [num(m.group(1)) for x in f[:260] for m in [re.match(r"^mov r(?:ax|dx), qword ptr \[rax \+ " + D + r"\]$", x)] if m])
        if k is None or closure not in stores or closure + map_at not in stores or first_byte != log_on or fdata != data:
            raise Fail(f"UpdateShipParallel: closure at rbp+0x{closure:X}, stores {sorted(stores)}, first byte {first_byte}, array data +0x{fdata:X}")
        ships = stores[closure]
        if rip_target(im, ins[k]) != ships + count or result["globals"].get("CRandom_Forbidden") is None:
            raise Fail(f"the ship array object 0x{ships:X} is not the one whose count is read first")
        # how many ticks make a turn: `mov r8d, [rip + T]` ... `cmp r8d, 1` picks the descriptor form of the parallel-for
        ticks = one("ticks per turn", [rip_target(im, ins[n]) for n in range(len(o))
                                        if o[n].startswith("mov r8d, dword ptr [rip") and "cmp r8d, 1" in o[n + 1:n + 60]])
        # the descriptor's chunk size: the constructor's last stores are `mov [desc + CHUNK], r8d; mov [desc + MODE], esi`
        _, d = ops(fn("CPdxParallelForDescriptor_Ctor"), 120, 0x200)
        r = next((n for n, x in enumerate(d) if x.startswith("ret")), None)
        if r is None:
            raise Fail("the descriptor's constructor has no ret in 120 instructions")
        chunk = one("descriptor chunk", [num(m.group(1)) for x in d[r - 8:r] for m in [re.match(r"^mov dword ptr \[r11 \+ " + D + r"\], r8d$", x)] if m])
        if chunk != result["fields"].get("CPdxParallelForDescriptor_tasks", -1) + 4:
            raise Fail(f"descriptor chunk +0x{chunk:X} does not follow the task count")
        return ({"CShipUpdateParallelFunc_ships": 0, "CShipUpdateParallelFunc_rand": rand_at, "CShipUpdateParallelFunc_map": map_at,
                 "CPdxParallelForDescriptor_chunk": chunk}, {},
                {"g_nTicksPerTurn": ticks, "CRandom_counter": counter, "CSystem_RandomCount": shadow, "CRandom_LogEnabled": log_on,
                 "CRandom_HistoryEnabled": history_on, "CGameState_ShipArray": ships, "CombatParticipantsPerFleet": stores[closure + map_at]})

    def frame_pacing():
        # IsRenderNeeded loads graphics from the idler, settings from graphics and subtracts
        # the last-present time from the system clock. PresentScene must write that same field.
        _, test = ops(fn("CInGameIdler_IsRenderNeeded"), 64, 0x100)
        graphics = first("idler graphics", r"^mov r9, qword ptr \[rbx \+ " + D + r"\]$", test)
        settings = first("graphics settings", r"^mov rax, qword ptr \[r9 \+ " + D + r"\]$", test)
        last = first("last present", r"^subsd xmm\d+, qword ptr \[r9 \+ " + D + r"\]$", test)
        # The two dword displacements belong to the serialized CGraphicsSettings fields
        # refreshRate and refreshCap (sdk::ent). The minimum is a separate engine constant.
        floor = first("refresh floor", r"^mov r8d, " + D + r"$", test)
        if not floor or not re.search(
                r"mov edx, dword ptr \[rax \+ " + D + r"\] \| mov ecx, dword ptr \[rax \+ " + D +
                r"\] \| mov eax, r8d \| cmp ecx, eax \| cmovg eax, ecx \| cmp edx, r8d \| cmovg r8d, edx"
                r" \| cmp eax, r8d \| cmovl r8d, eax \| movd xmm0, r8d", " | ".join(test)):
            raise Fail("unexpected refreshRate / refreshCap calculation")
        _, present = ops(fn("CGraphics_PresentScene"), 300, 0x400)
        if not any(re.match(r"^movsd qword ptr \[r\w+ \+ " + hex(last) + r"\], xmm0$", x) for x in present):
            raise Fail("PresentScene does not update the timestamp used by IsRenderNeeded")
        # The same byte tested by the non-inlined predicate is saved and set in RenderFrame.
        _, render = ops(fn("CGameState_RenderFrame"), 120, 0x200)
        scope = first("nested frame scope", r"^mov byte ptr \[rax \+ " + D + r"\], 1$", render)
        _, pred = ops(fn("CGameState_IsRenderFrameNeeded"), 64, 0x100)
        flags = [num(m.group(1)) for x in pred for m in [re.match(r"^cmp byte ptr \[r(?!ip)\w+ \+ " + D + r"\], 0$", x)] if m]
        if len(flags) != 3 or flags[1] != scope:
            raise Fail(f"unexpected render predicate flags: {flags}")
        return ({"CGameIdler_graphics": graphics, "CGraphics_settings": settings, "CGraphics_last_present": last,
                 "CInGameIdler_render_rate_floor": floor,
                 "CInGameIdler_render_blocked": flags[0], "CInGameIdler_frame_scope": scope,
                 "CGameState_render_enabled": flags[2]}, {}, {})

    def frame_walks():
        # Each iteration begins with a vptr load from RBX and a copy to RCX.
        # Verify the loop back edge as well as the call and following child test.
        site = fn("CGuiGraphics_Render2dTree_Visible")
        ins, o = ops(fn("CGuiGraphics_Render2dTree"), 600, 0x1000)
        k = next((i for i, op in enumerate(ins) if rva(im, op) == site), None)
        if k is None or k < 2 or o[k-2:k] != ["mov rax, qword ptr [rbx]", "mov rcx, rbx"]:
            raise Fail("unexpected 2D sibling visibility test")
        head = rva(im, ins[k - 2])
        if f"jne {hex(im.ib + head)}" not in o[k + 1:]:
            raise Fail("no sibling loop back edge")
        slot = first("visibility slot", r"^call qword ptr \[rax \+ " + D + r"\]$", o[k:k+1])
        child = first("first child", r"^cmp qword ptr \[rbx \+ " + D + r"\], 0$", o[k+1:k+2])
        if slot % 8 or site - head != 6:
            raise Fail("unsupported visibility call layout")
        return ({"CGraphicalObject_first_child": child}, {"CGraphicalObject_visible": slot // 8},
                {"CGuiGraphics_VisitNode": head})


    def task_wait():
        # Cross-check the two loads in the non-rendering join against the inline
        # loop's status scan. The two terminal values are tested by subtraction.
        _, wait = ops(fn("CPdxTask_Wait"), 80, 0x100)
        task = first("handle task", r"^mov rbx, qword ptr \[rcx \+ " + D + r"\]$", wait)
        state = first("task state", r"^movzx eax, byte ptr \[rbx \+ " + D + r"\]$", wait)
        terminal = first("terminal state", r"^sub al, " + D + r"$", wait)
        for runner in ("UpdateAIParallel_Run", "CShipUpdateParallelFunc_Run"):
            _, block = ops(fn(runner), 900, 0x900)
            if not re.search(r"mov rdx, qword ptr \[rax \+ " + hex(task) + r"\] \| test rdx, rdx \| je 0x\w+ \| "
                             r"movzx eax, byte ptr \[rdx \+ " + hex(state) + r"\] \| sub al, " + str(terminal) +
                             r" \| cmp al, 1 \| ja ", " | ".join(block)):
                raise Fail(f"task state reads do not match {runner}")
        return {"CPdxTaskHandle_task": task, "CPdxTask_state": state, "CPdxTask_first_terminal": terminal}, {}, {}

    def frame_guards():
        # CheckTick closes two permissions while advancing the session. A nested frame
        # reopens both; GetPlayerCountry independently identifies the player permission.
        def stores(name, size, value):
            ins, o = ops(fn(name), 800, 0x1000)
            return {rip_target(im, i) for i, x in zip(ins, o)
                    if re.match(r"^mov " + size + r" ptr \[rip \+ 0x[0-9a-f]+\], " + value + r"$", x)}

        permissions = stores("CGameState_RenderFrame", "byte", "1") & stores("CInGameIdler_CheckTick", "byte", "0")
        player = one("player access", permissions & stores("GetPlayerCountry", "byte", "1"))
        post = one("post to session", permissions - {player})
        access = one("global game state access", stores("CGameState_ProcessAI", "byte", "0") &
                     stores("UpdateAIParallel", "byte", "1") & stores("CInGameIdler_CheckTick", "byte", "1"))
        for key, address in (("g_AllowGetPlayer", player), ("g_AllowGlobalGameStateAccess", access)):
            if globs.get(key, {}).get("rva") != address:
                raise Fail(f"{key} does not agree with the scoped stores")
        # Both the main-thread work-stealing loop and RenderInternal save and restore this word.
        safety = one("thread safety state", stores("CInGameIdler_RenderInternal", "dword", "1") &
                     stores("CShipUpdateParallelFunc_Run", "dword", r"\w+d?"))
        return {}, {}, {"g_AllowPostCommandToSession": post, "g_nThreadSafetyState": safety}

    def fleet_daily():
        # CFleet::DailyUpdateSerial asks the fleet's leader for nothing: `call [rax + 8]` (the origin's IsValid);
        # `test al, al; je X`; `mov rcx, fleet; call GetLeader; lea rcx, [rax + D]; mov rax, [rcx]; call [rax + 8]`; X is
        # the next instruction, where the result is dropped. The site is that `je` (two bytes).
        ins, o = ops(fn("CFleet_DailyUpdateSerial"), 400, 0x400)
        sites = []
        for n in range(1, len(o) - 7):
            if (o[n - 1] == "call qword ptr [rax + 8]" and o[n] == "test al, al" and o[n + 1].startswith("je 0x") and
                    re.match(r"^mov rcx, r\w+$", o[n + 2]) and target(ins[n + 3]) and re.match(r"^lea rcx, \[rax \+ " + D + r"\]$", o[n + 4]) and
                    o[n + 5] == "mov rax, qword ptr [rcx]" and o[n + 6] == "call qword ptr [rax + 8]" and
                    int(ins[n + 1].op_str, 16) == ins[n + 7].address and ins[n + 1].size == 2):
                sites.append(rva(im, ins[n + 1]))
        return {}, {}, {"CFleet_DailyUpdateSerial_LeaderBranch": one("the leader branch", sites)}

    def gateway_paths():
        # The country and fleet A* instantiations both create a linked result
        # from the predecessor chain. Verify can inspect it without committing
        # a second solution to the path or to the country's distance cache.
        _, c = ops(fn("CountryBypass_Finish"), 422, 0x1000)
        _, f = ops(fn("FleetBypass_Finish"), 49, 0x200)
        _, table = ops(fn("BypassIds_Contains"), 41, 0x100)
        _, find = ops(fn("FleetBypass_FindPath"), 101, 0x300)
        # Both policies have large dynamic stack allocations. Check the
        # caller's x64 argument locations rather than inferring arity from
        # the last register load or the number of non-dead parameters.
        before, _ = around(fn("CountryBypass_Materialize"), 8, 1)
        if (before[1] != "mov qword ptr [rsp + 0x30], rax" or
                before[3] != "mov qword ptr [rsp + 0x28], rax" or
                before[5] != "mov rdx, r13" or before[-1] != "mov rcx, rbx"):
            raise Fail("country path/cache/lock ABI changed")
        before, after = around(fn("FleetBypass_Materialize"), 2, 1)
        if (not before[0].startswith("mov r8, qword ptr [rbp + ") or
                before[1] != "mov rcx, r13" or after[0] != "mov rcx, qword ptr [rax]"):
            raise Fail("fleet path/goal/result ABI changed")
        fields = {}
        def agree(key, left, right):
            fields[key] = one(key, (left, right))
        agree("AStarNode_method",
              first("country method", r"mov ecx, dword ptr \[rdi \+ " + D + r"\]$", c),
              first("fleet method", r"mov edx, dword ptr \[rbx \+ " + D + r"\]$", f))
        agree("AStarNode_prev",
              first("country predecessor", r"mov rdi, qword ptr \[rdi \+ " + D + r"\]$", c),
              first("fleet predecessor", r"mov rbx, qword ptr \[rbx \+ " + D + r"\]$", f))
        pos = next((i for i, x in enumerate(c) if x == "dec cx"), None)
        if pos is None or "mov rax, qword ptr [rdi]" not in c or "mov rax, qword ptr [rbx]" not in f:
            raise Fail("missing hop count or system pointer")
        fields["AStarNode_system"] = 0  # the two [reg] loads checked above
        agree("AStarNode_cost",
              first("country distance", r"mov rax, qword ptr \[rax \+ " + D + r"\]$", c[pos:pos+6]),
              first("fleet distance", r"lea rax, \[rbp \+ " + D + r"\]$", f))
        fields["SDistanceJumpInfo_jumps"] = first("jumps", r"mov word ptr \[r13 \+ " + D + r"\], cx$", c[pos:pos+6])
        if c[pos+3] != "mov qword ptr [r13], rax":
            raise Fail("distance is not the first result member")
        fields["SDistanceJumpInfo_cost"] = 0
        fields["BypassIds_data"] = first("sorted ids data", r"mov r10, qword ptr \[rcx \+ " + D + r"\]$", table)
        fields["BypassIds_count"] = first("sorted ids count", r"movsxd r9, dword ptr \[rcx \+ " + D + r"\]$", table)
        # The two xmmword loads that copy SFleetPathfindData from its constructor.
        if "movups xmm0, xmmword ptr [rax]" not in find:
            raise Fail("missing first half of fleet search data")
        fields["SFleetPathfindData_bytes"] = 16 + first("fleet search data", r"movups xmm1, xmmword ptr \[rax \+ " + D + r"\]$", find)
        # The optimized arm folds three pure tests into a single predicate.
        # It receives the original arguments plus RBX (source) and R12 (owner
        # address). Refuse a build unless the two short-circuits have a shared
        # failure continuation and the compiler still uses these registers.
        link = fn("CountryBypass_Connected")
        src = fn("CountryBypass_SourceUsable")
        dst = fn("CountryBypass_TargetUsable")
        ins, ops_edge = ops(fn("CountryBypass_ValidateEdge"), 120, 0x300)
        callpos = [j for j, i in enumerate(ins) if target(i) == fn("BypassIds_Contains")]
        if len(callpos) != 3 or [rva(im, ins[j]) for j in callpos] != [link, src, dst]:
            raise Fail("not the expected three member tests")
        a, b, d = callpos
        fixed = [
            "test al, al", "je", "mov eax, dword ptr [rbx + ", "lea rdx, [rsp + ",
            "mov rbx, qword ptr [r12]", "mov dword ptr [rsp + ", "lea rcx, [rbx + ",
            "call ", "test al, al", "je", "lea rdx, [rsp + ", "mov dword ptr [rsp + ",
            "lea rcx, [rbx + ", "call ", "test al, al", "jne"]
        seq = ops_edge[a+1:d+3]
        if (len(seq) != len(fixed) or not all(x.startswith(y) for x, y in zip(seq, fixed))
                or ins[a+2].op_str != ins[b+2].op_str
                or int(ins[a+2].op_str, 16) - im.ib != rva(im, ins[d+3])
                or "mov r12, r9" not in ops_edge[:a] or not seq[11].endswith(", r15d")
                or not ops_edge[a-2].startswith("lea rcx, [rbx + ")):
            raise Fail("country endpoint predicate changed")
        # Hash the exact instructions from the first array LEA through the
        # last conditional branch (all relative displacements are image-local).
        beg, end = rva(im, ins[a-2]), rva(im, ins[d+3])
        fingerprint = 2166136261
        for byte in im.img[beg:end]:
            fingerprint = ((fingerprint ^ byte) * 16777619) & 0xffffffff
        fields.update(BypassPredicate_prefix=link-beg, BypassPredicate_size=end-beg,
                      BypassPredicate_checksum=fingerprint)
        return fields, {}, {}

    def border_prefix():
        # At a successful country search, R12, R14 and R15 hold the node array,
        # visited-state array and slot count. This is NOT true of fleet A*.
        entry = fn("CountryBypass_Search")
        ins, o = ops(entry, 1000, 0x1000)
        index = next((i for i, x in enumerate(ins) if rva(im, x) == fn("CountryBypass_Materialize")), None)
        if index is None:
            raise Fail("missing materialization call")
        body = o[:index]
        def sequence(seq):
            if not any(body[i:i+len(seq)] == seq for i in range(len(body))):
                raise Fail("border source layout changed: " + str(seq))
        mask = first("country source index", r"and esi, " + D + r"$", body)
        shift = first("settled node index", r"shl r13, " + D + r"$", body)
        flags = first("state element size", r"lea rax, \[rbx\*" + D + r"\]$", body)
        closed = first("settled flag", r"mov byte ptr \[r14 \+ r8\*4\], " + D + r"$", body)
        if (flags, shift, closed) != (4, 5, 2):
            raise Fail("unexpected node/state geometry")
        sequence(["inc r15d", "mov dword ptr [rbp + 0x30], r15d", "movsxd rbx, r15d"])
        sequence(["sub rsp, rax", "lea r14, [rsp + 0x40]"])
        sequence(["lea r12, [rsp + 0x40]", "mov qword ptr [rbp + 0x48], r12"])
        sequence(["mov r15d, dword ptr [rbp + 0x30]", "mov r12, qword ptr [rbp + 0x48]"])
        sequence(["mov byte ptr [r14 + r8*4], 2", "shl r13, 5", "add r13, r12", "mov rcx, qword ptr [r13]",
                  "cmp rcx, qword ptr [rbp + 0xd0]"])
        # No reference to the goal outside the post-pop exit test.
        if (body[1] != "mov qword ptr [rsp + 0x18], r8" or
                sum("[rbp + 0xd0]" in x for x in body) != 1 or
                sum(target(i) == fn("CountryBypass_Cost") for i in ins[:index]) != 2):
            raise Fail("goal or edge-cost dataflow changed")
        cmp_at = body.index("cmp rcx, qword ptr [rbp + 0xd0]")
        if ins[cmp_at+1].mnemonic != "je" or int(ins[cmp_at+1].op_str, 16) != ins[index-8].address:
            raise Fail("goal no longer exits at materialization")
        _, finish = ops(fn("CountryBypass_Finish"), 422, 0x1000)
        if ("sub rcx, rbx" not in finish or "sub r11w, r14w" not in finish or
                "cmovb edx, r9d" not in finish or "cmove r9d, r8d" not in finish or
                "shl rdx, 0x20" not in finish or "or rdx, rax" not in finish):
            raise Fail("subpath sequence or key changed")
        result = dict(AStarNode_stride=1 << shift, AStarState_stride=flags,
                      AStarState_closed=closed, AStarSystem_index_mask=mask)
        for which in ["Search", "Finish", "ValidateEdge", "Cost"]:
            start = fn("CountryBypass_" + which)
            end = im.fend[start]
            while end in im.fend and im.primary(end) == start:
                end = im.fend[end]
            if not 0 < end-start < 0x4000:
                raise Fail("invalid country function extent")
            fingerprint = 2166136261
            for byte in im.img[start:end]:
                fingerprint = ((fingerprint ^ byte) * 16777619) & 0xffffffff
            result["Border" + which + "_size"] = end-start
            result["Border" + which + "_checksum"] = fingerprint
        return result, {}, {}

    group("gateway path membership and validation", gateway_paths)
    group("country search settled prefixes", border_prefix)

    def auto_design():
        # Never cache a generic scripted predicate. These offsets implement
        # only the non-tooltip, direct technology leaf in the AND visitor.
        _, tech = ops(fn("Auto_Tech"), 46)
        _, root = ops(fn("Auto_And"), 60)
        _, available = ops(fn("Auto_Available"), 45)
        _, weight = ops(fn("Auto_Weight"), 120)
        _, factor = ops(fn("CMeanTimeToHappen_GetRawFactor"), 31)
        if ("lea rcx, [rdx + rdx*4]" not in tech or "movsxd rdx, dword ptr [rax + rcx*4]" not in tech
                or "setge dil" not in tech or "test r14, r14" not in tech
                or "test rsi, rsi" not in root or "lea r15, [rbx + rax*8]" not in root):
            raise Fail("technology lookup or prerequisite traversal changed")
        p, _ = around(fn("Auto_CheckTech"), 4, 1)
        if p[-3:] != ["xor r9d, r9d", "xor r8d, r8d", "mov rdx, rbx"]:
            raise Fail("tooltip or nonzero depth at component eligibility")
        fields = dict(
            AutoAnd_data=first("AND children", r"mov rbx, qword ptr \[r12 \+ " + D + r"\]",root),
            AutoAnd_n=first("AND size",r"movsxd rax, dword ptr \[r12 \+ " + D + r"\]",root),
            AutoTech_level=first("required level",r"mov r8d, dword ptr \[rcx \+ " + D + r"\]",tech),
            AutoTech_tech=first("technology",r"mov rax, qword ptr \[rcx \+ " + D + r"\]",tech),
            AutoTech_id=first("tech id",r"movsxd rax, dword ptr \[rax \+ " + D + r"\]",tech),
            AutoLevel_count=first("index size",r"mov ecx, dword ptr \[rdx \+ " + D + r"\]",tech),
            AutoLevel_index=first("index",r"mov rax, qword ptr \[rdx \+ " + D + r"\]",tech),
            AutoLevel_table=first("levels",r"mov rax, qword ptr \[rbx \+ " + D + r"\]",tech),
            AutoLevel_value=first("level",r"cmp dword ptr \[rax \+ rcx\*8 \+ " + D + r"\], r8d",tech),
            AutoLevel_stride=(1+4)*8,
            AutoWeight_factor=first("ai factor",r"lea rcx, \[r14 \+ " + D + r"\]",weight),
            AutoWeight_base=first("base",r"mov rax, qword ptr \[rcx \+ " + D + r"\]",factor),
            AutoWeight_n=first("modifier count",r"movsxd rax, dword ptr \[rcx \+ " + D + r"\]",factor))
        check = first("tech visitor", r"call qword ptr \[rax \+ " + D + r"\]",root)
        ins,_ = ops(fn("Auto_Weight"),24)
        prof = one("weight profiling flag", [im.rip_target(i) for i in ins if i.mnemonic=="cmp" and i.op_str.endswith(", dil")])
        return fields, {"AutoPrereq_check":check//8}, {"AutoWeight_profiler":prof}

    def row_layout():
        _, write = ops(fn("Gate_Write"), 24)
        _, collect = ops(fn("Gate_Collect"), 56)
        _, search = ops(fn("CountryBypass_Search"), 380,0x800)
        if ("mov rcx, qword ptr [r13]" not in search or "mov r9d, dword ptr [rbx + 0x4c]" not in collect
                or "mov r8, qword ptr [rbx + 0x40]" not in collect or "mov rcx, rbp" not in collect):
            raise Fail("country row or source register changed")
        k = first("bypass type key",r"lea rdx, \[rbx \+ "+D+r"\]",write)
        cap = first("key capacity",r"cmp qword ptr \[rbx \+ "+D+r"\], 0x10",write)
        if cap-k != 24: raise Fail("type key storage changed")
        _, cost = ops(fn("CountryBypass_Cost"),160,0x400)
        tail = next((i for i,x in enumerate(cost) if x.startswith("add ecx, dword ptr [rax + ")),None)
        if not tail or "imul rax, rax, 0x186a0" not in cost: raise Fail("bypass cost changed")
        return dict(GateType_key=k, GateType_capacity=cap, GateType_inline=16,
                    GateType_time_a=first("gate time",r"mov ecx, dword ptr \[rax \+ "+D+r"\]",cost[tail-1:tail]),
                    GateType_time_b=first("gate time",r"add ecx, dword ptr \[rax \+ "+D+r"\]",cost[tail:]),
                    GateType_scale=first("fixed unit",r"imul rax, rax, "+D+r"$",cost[tail:])), {}, {}

    def guard_bodies():
        fields={}
        for key in sorted(k for k in funcs if k.startswith("Auto_") and k!="Auto_CheckTech" or k in ("Gate_Collect","Gate_Append")):
            start=fn(key)
            end=im.fend[start]
            while end in im.fend and im.primary(end)==start:
                end=im.fend[end]
            if not 0 < end-start < 0x8000: raise Fail("unexpected extent "+key)
            value=2166136261
            for byte in im.img[start:end]:
                value=((value^byte)*16777619)&0xffffffff
            fields[key+"_bytes"]=end-start
            fields[key+"_fingerprint"]=value
        return fields,{},{}

    group("design generation technology leaves",auto_design)
    group("country row geometry",row_layout)
    group("automatic design and gateway guards",guard_bodies)
    group("parallel-for descriptor, AI update slot", parallel_for)
    group("colony modifier node", colony)
    group("modifier node", nodes)
    group("modifier content", modifier)
    group("event scope", scope)
    group("save writer", writer)
    group("pop faction", faction)
    group("scripted rule, UseSavedRandom", misc)
    group("tooltip manager", tooltip)
    group("fleet selection", selection)
    group("design upkeep unit, latest design result", design)
    group("startup lookups (variables, effect instances)", startup)
    group("script reading (traits, argument places, lexer names, static modifiers, global variables)", script)
    group("trigger evaluation", trigger)
    group("fleet daily update (the unused leader lookup)", fleet_daily)
    group("per-ship micro update (random counter, ship array, functor closure)", ship_update)
    group("frame pacing and presentation", frame_pacing)
    group("display object walks", frame_walks)
    group("parallel task wait", task_wait)
    group("nested frame permissions", frame_guards)


def main():
    im = Image(EXE)
    r = token_names(im, set())
    names = next(x for x in r if isinstance(x, dict))
    tokens = {v: k for k, v in names.items()}
    globs = json.loads(((OUT / "globals_verified.json") if (OUT / "globals_verified.json").exists()
                        else (OUT / "globals.json")).read_text(encoding="utf-8"))
    funcs = json.loads((OUT / "functions.json").read_text(encoding="utf-8"))
    result = {"vtables": {}, "slots": {}, "globals": {}, "fields": {}, "functions": {}}
    failures = []

    # script databases by their "common/<folder>" loader, and the TGameDatabase layout they show
    linux = json.loads((OUT / "linux_anchors.json").read_text(encoding="utf-8"))
    found = databases_by_folder(im, linux)
    try:
        items, count = game_db_layout(im, [g for k, g in found.items() if k.startswith("TGameDatabase<")])
        GAME_DB.update(items=items, count=count)
        result["fields"].update({"TGameDatabase_items": items, "TGameDatabase_count": count})
        print(f"TGameDatabase layout: items 0x{items:X}, count 0x{count:X}")
    except Fail as e:
        failures.append(str(e))

    try:
        token_slot, vts = buildable_vtables(im, tokens)
        result["slots"]["CBuildableBase_GetToken"] = token_slot
        for cls, vt in vts.items():
            result["vtables"][cls] = vt
            print(f"vtable {cls}: 0x{vt:X}")
    except Fail as e:
        failures.append(str(e))
        vts = {}

    bvt = vts.get("CBuildableBuilding")
    if bvt:
        time_slots = [k for k in range(token_slot) if any(is_calc_build_time(im, c) for c in calls_of(im, slot_fn(im, bvt, k), 40))]
        if len(time_slots) != 1:
            failures.append(f"CalcProgressionTimeNeeded slot: {time_slots}")
        else:
            t = time_slots[0]
            result["slots"].update({"CBuildableBase_CalcProgressionTimeNeeded": t,
                                    "CBuildableBase_CalcProgressionSpeed": t - 1,
                                    "CBuildableBase_CalcCost": t - 2})
            print(f"slots: CalcCost {t - 2}, CalcProgressionSpeed {t - 1}, CalcProgressionTimeNeeded {t}")
            # CBuildingType::CalcBuildSpeed (the speed slot's callee) loads the database first
            # (it reads a per-type table at +0x90); confirm the global is used as a
            # TGameDatabase (GAME_DB items / count) somewhere in the image.
            speed_calls = calls_of(im, slot_fn(im, bvt, t - 1), 40)
            first = [loads[0][0] for loads in (db_loads(im, c, 20) for c in speed_calls) if loads]
            bdb = [g for g in dict.fromkeys(first) if used_as_game_db(im, g)]
            if len(set(bdb)) != 1:
                failures.append(f"TGameDatabase<CBuildingTypeDatabase>: {[hex(x) for x in bdb]}")
            else:
                result["globals"]["TGameDatabase<CBuildingTypeDatabase>::_pInstance"] = bdb[0]
                print(f"TGameDatabase<CBuildingTypeDatabase>: 0x{bdb[0]:X}")

        # TPdxRef<CZone>: the ref database loaded after the colony database in zone-aware slots
        colony_db = globs.get("TPdxRef<CColony>::_pDatabase", {}).get("rva")
        zone = set()
        for k in range(token_slot):
            loads = [g for g, shape in db_loads(im, slot_fn(im, bvt, k)) if shape == "ref"]
            if colony_db in loads:
                after = [g for g in loads[loads.index(colony_db) + 1:] if g != colony_db and g not in
                         {v["rva"] for v in globs.values()}]
                if after:
                    zone.add(after[0])
        if len(zone) != 1:
            failures.append(f"TPdxRef<CZone>: {[hex(x) for x in zone]}")
        else:
            z = zone.pop()
            result["globals"]["TPdxRef<CZone>::_pDatabase"] = z
            print(f"TPdxRef<CZone>: 0x{z:X}")

    # g_bFrameSmoothing: the `smooth` console command's handler toggles it with `sete byte [rip+X]`.
    # Console commands are {name, ..., help, handler} records; the handler pointer follows the
    # pointer to the command's help text.
    help_rva = im.img.find(b"Toggle framesmoothing\x00")
    handler = None
    if im.rdata0 <= help_rva < im.rdata1:
        p = im.img.find(struct.pack("<Q", im.ib + help_rva))
        if p != -1:
            handler = struct.unpack_from("<Q", im.img, p + 8)[0] - im.ib
    toggles = [rip_target(im, i) for i in (im.disasm_fn(handler, 0x400) if handler else [])
               if i.mnemonic == "sete" and "rip + " in i.op_str]
    if len(set(toggles)) != 1:
        failures.append(f"g_bFrameSmoothing: {[hex(x) for x in toggles if x]}")
    else:
        result["globals"]["g_bFrameSmoothing"] = toggles[0]
        print(f"g_bFrameSmoothing: 0x{toggles[0]:X}")

    # CConsole::_pInstance: callers do `mov rcx, [rip+X]` right before `call RunCommandNow`
    run_cmd = funcs.get("CConsole_RunCommandNow", {}).get("rva")
    if run_cmd:
        text = im.img[im.text0:im.text1]
        seen = {}
        for m in re.finditer(rb"\xe8", text):
            i = m.start()
            if i + 5 > len(text) or im.text0 + i + 5 + struct.unpack_from("<i", text, i + 1)[0] != run_cmd:
                continue
            c = im.text0 + i
            pre = list(im.md.disasm(im.img[c - 0x20:c + 5], im.ib + c - 0x20))
            loads = [rip_target(im, x) for x in pre if x.mnemonic == "mov" and x.op_str.startswith("rcx, qword ptr [rip")]
            if loads:
                seen[loads[-1]] = seen.get(loads[-1], 0) + 1
        best = sorted(seen.items(), key=lambda kv: -kv[1])
        if not best or best[0][1] < 2 or (len(best) > 1 and best[1][1] == best[0][1]):
            failures.append(f"CConsole::_pInstance: {[(hex(k), v) for k, v in best]}")
        else:
            result["globals"]["CConsole::_pInstance"] = best[0][0]
            print(f"CConsole::_pInstance: 0x{best[0][0]:X} ({best[0][1]} call sites)")
    else:
        failures.append("CConsole_RunCommandNow not in functions.json")

    # CStrategicResourceDatabase (a TGameDatabase since 4.6.0; the folder rule below names it): in
    # CanChangeGovernment, `mov rax, [rip+X]` then `mov r8, [rax + K]` (unity; 0x70 in 4.5, 0xE8 in 4.6.0).
    # Kept as a cross-check of the folder rule.
    ccg = funcs.get("CCountry_CanChangeGovernment", {}).get("rva")
    if ccg:
        ins = im.disasm_fn(ccg, 0x800)
        strategic_resource_db = {rip_target(im, a) for a, b in zip(ins, ins[1:])
                                 if a.mnemonic == "mov" and a.op_str.startswith("rax, qword ptr [rip + ")
                                 and re.fullmatch(r"r8, qword ptr \[rax \+ 0x[0-9a-f]+\]", b.op_str)}
    else:
        strategic_resource_db = None
        failures.append("CCountry_CanChangeGovernment not in functions.json")

    # CGalacticObject owner: the id HasAutoSurveyedSystem looks up in TPdxRef<CCountry>
    has_auto = funcs.get("CCountry_HasAutoSurveyedSystem", {}).get("rva")
    country_db = globs.get("TPdxRef<CCountry>::_pDatabase", {}).get("rva")
    if has_auto and country_db:
        ins = im.disasm_fn(has_auto, 0x200)
        k = next((n for n, i in enumerate(ins) if i.mnemonic == "mov" and rip_target(im, i) == country_db), None)
        owner = [re.search(r"\[(?:rdi|rdx|rsi|rbx) \+ (0x[0-9a-f]+)\]", i.op_str)
                 for i in (ins[k + 1:k + 5] if k is not None else []) if i.mnemonic == "mov"]
        owner = [int(m.group(1), 16) for m in owner if m]
        if len(owner) != 1:
            failures.append(f"CGalacticObject owner field: {owner}")
        else:
            result["fields"]["CGalacticObject_owner"] = owner[0]
            print(f"CGalacticObject owner field: 0x{owner[0]:X}")
    else:
        failures.append("CGalacticObject owner field: HasAutoSurveyedSystem or TPdxRef<CCountry> missing")

    # CFleetManagerView reinforce flag: Update stores NGuiUtil::ShouldUpdateExpensiveThisFrame(8)
    # (inlined: `(int)(clock * 100) % 8 == 0`, i.e. `and eax, 0x80000007` ... `sete al`) in a bool
    # member and runs CalcAllShipsToReinforce only when it is set
    fm_update = funcs.get("CFleetManagerView_Update", {}).get("rva")
    if fm_update:
        ins = im.disasm_fn(fm_update, 0x800)
        k = next((n for n, i in enumerate(ins) if i.mnemonic == "and" and i.op_str.endswith(", 0x80000007")), None)
        due = [re.search(r"^byte ptr \[r\w+ \+ (0x[0-9a-f]+)\], al$", i.op_str)
               for i in (ins[k + 1:k + 10] if k is not None else []) if i.mnemonic == "mov"]
        due = [int(m.group(1), 16) for m in due if m]
        if len(due) != 1:
            failures.append(f"CFleetManagerView reinforce flag: {due}")
        else:
            result["fields"]["CFleetManagerView_reinforce_due"] = due[0]
            print(f"CFleetManagerView reinforce flag: 0x{due[0]:X}")
    else:
        failures.append("CFleetManagerView reinforce flag: CFleetManagerView_Update missing")

    # CInGameIdler paused flag / speed: SetGameSpeed opens with `cmp byte ptr [rcx + P], 0` (only a
    # running game restarts its timer) and `mov edx, dword ptr [rcx + S]` (the old speed)
    set_speed = funcs.get("CInGameIdler_SetGameSpeed", {}).get("rva")
    if set_speed:
        ins = im.disasm_fn(set_speed, 0x80)[:8]
        paused = [int(m.group(1), 16) for i in ins
                  for m in [re.search(r"^byte ptr \[rcx \+ (0x[0-9a-f]+)\], 0$", i.op_str)] if i.mnemonic == "cmp" and m]
        speed = [int(m.group(1), 16) for i in ins
                 for m in [re.search(r"^edx, dword ptr \[rcx \+ (0x[0-9a-f]+)\]$", i.op_str)] if i.mnemonic == "mov" and m]
        if len(paused) != 1 or len(speed) != 1:
            failures.append(f"CInGameIdler paused/speed: {paused} {speed}")
        else:
            result["fields"]["CInGameIdler_paused"] = paused[0]
            result["fields"]["CInGameIdler_speed"] = speed[0]
            print(f"CInGameIdler paused 0x{paused[0]:X}, speed 0x{speed[0]:X}")
    else:
        failures.append("CInGameIdler paused/speed: CInGameIdler_SetGameSpeed missing")

    # CGameIdler multiplayer flag: the is_multiplayer trigger tests `cmp byte ptr [rax + M], 0` on the
    # idler (CGameIdler::IsMultiplayer is a one-byte getter, inlined everywhere)
    is_mp = funcs.get("CIsMultiplayerTrigger_ActualEvaluate", {}).get("rva")
    if is_mp:
        ins = im.disasm_fn(is_mp, 0x60)[:8]
        mp = [int(m.group(1), 16) for i in ins
              for m in [re.search(r"^byte ptr \[rax \+ (0x[0-9a-f]+)\], 0$", i.op_str)] if i.mnemonic == "cmp" and m]
        if len(mp) != 1:
            failures.append(f"CGameIdler multiplayer flag: {mp}")
        else:
            result["fields"]["CGameIdler_is_multiplayer"] = mp[0]
            print(f"CGameIdler multiplayer flag 0x{mp[0]:X}")
    else:
        failures.append("CGameIdler multiplayer flag: CIsMultiplayerTrigger_ActualEvaluate missing")

    # CInGameIdler views: the idler's builder allocates each window view and stores it in a member
    # (`call <ctor>; nop; mov qword ptr [reg + X], rax`). A view's constructor names its gui window
    # and installs the class vtable right after the base constructor.
    views = {"CStartScreenWindow": "start_screen_window", "CAnomalyWindow": "anomaly_view_window",
             "CFirstContactView": "first_contact_view", "CAlertIconsWindow": "alerticon_window"}
    xrefs = string_xrefs(im, list(views.values()))
    builders = collections.defaultdict(dict)
    for cls, gui in views.items():
        for ctor in xrefs[gui]:
            head = im.disasm_fn(ctor, 0x200)[:24]
            vt = None
            for a, b in zip(head, head[1:]):
                if (a.mnemonic == "lea" and a.op_str.startswith("rax, [rip + ") and b.mnemonic == "mov"
                        and re.match(r"^qword ptr \[r\w+\], rax$", b.op_str)):
                    vt = rip_target(im, a)
                    break
            if vt is None:
                continue
            for site in find_calls_to(im, ctor):
                after = list(im.md.disasm(im.img[site:site + 0x20], im.ib + site))[1:3]
                if (len(after) == 2 and after[0].mnemonic == "nop" and after[1].mnemonic == "mov"):
                    m = re.match(r"^qword ptr \[r\w+ \+ (0x[0-9a-f]+)\], rax$", after[1].op_str)
                    if m:
                        builders[im.fn_of(site)][cls] = (int(m.group(1), 16), vt)
    full = [b for b, v in builders.items() if len(v) == len(views)]
    if len(full) != 1:
        failures.append(f"CInGameIdler views: builders {[hex(b) for b in builders]}")
    else:
        for cls, (off, vt) in builders[full[0]].items():
            result["fields"][f"CInGameIdler_{cls}"] = off
            result["vtables"][cls] = vt
            print(f"CInGameIdler {cls} at +0x{off:X}, vtable 0x{vt:X}")
        # CGuiView::Hide: the slot CAnomalyWindow overrides with OnLeaveBe's body (hide the gui
        # window at +0x78 when visible, clear the shown flag at +0x90, return)
        avt = builders[full[0]]["CAnomalyWindow"][1]
        hide = []
        for k in range(40):
            body = " | ".join(f"{i.mnemonic} {i.op_str}" for i in im.disasm_fn(slot_fn(im, avt, k), 0x60)[:14])
            if re.search(r"mov rcx, qword ptr \[rcx \+ 0x78\] \| .*cmp byte ptr \[rcx \+ 0x41\], 0 \| .*"
                         r"call qword ptr \[rax \+ 0x[0-9a-f]+\] \| mov byte ptr \[rbx \+ 0x90\], 0 \| add rsp, 0x20 \| pop rbx \| ret", body):
                hide.append(k)
        if len(hide) != 1:
            failures.append(f"CGuiView::Hide slot: {hide}")
        else:
            result["slots"]["CGuiView_Hide"] = hide[0]
            print(f"slots: CGuiView::Hide {hide[0]}")

    # CModifier definitions: CPdxArray<CPdxModifierDefinition> {data, capacity +8, size +0xC} that
    # CModifier::LogDefinitions walks (stride 0xB0)
    log_defs = string_xrefs(im, ["Printing Modifier Definitions:"])["Printing Modifier Definitions:"]
    d0, d1 = data_range(im)
    loads = collections.defaultdict(set)
    for f in log_defs:
        for i in im.disasm_fn(f, 0x400)[:120]:
            if i.mnemonic in ("mov", "movsxd") and "ptr [rip + " in i.op_str:
                g = rip_target(im, i)
                if d0 <= g < d1:
                    loads[i.op_str.split(",")[1].split()[0]].add(g)
    arr = [g for g in loads["qword"] if g + 0xC in loads["dword"]]
    if len(log_defs) != 1 or len(arr) != 1:
        failures.append(f"CModifier definitions: fns {len(log_defs)} arrays {[hex(g) for g in arr]}")
    else:
        result["globals"]["CModifier::_Definitions"] = arr[0]
        print(f"CModifier definitions 0x{arr[0]:X}")

    # CGameState date in hours: HandleTurnTick advances it with `add dword ptr [reg], 0x18` after
    # `lea reg, [state + X]`
    turn_tick = funcs.get("CGameState_HandleTurnTick", {}).get("rva")
    if turn_tick:
        ins = im.disasm_fn(turn_tick, 0x3000)
        date = set()
        for k, i in enumerate(ins):
            m = re.search(r"^dword ptr \[(r\w+)\], 0x18$", i.op_str)
            if i.mnemonic == "add" and m:
                for j in range(k - 1, max(k - 300, 0), -1):
                    lm = re.search(r"^" + m.group(1) + r", \[r\w+ \+ (0x[0-9a-f]+)\]$", ins[j].op_str)
                    if ins[j].mnemonic == "lea" and lm:
                        date.add(int(lm.group(1), 16))
                        break
        if len(date) != 1:
            failures.append(f"CGameState date: {sorted(date)}")
        else:
            result["fields"]["CGameState_date_hours"] = date.pop()
            print(f"CGameState date (hours): 0x{result['fields']['CGameState_date_hours']:X}")
    else:
        failures.append("CGameState date: CGameState_HandleTurnTick missing")

    # has_*_flag: CHasFlagTrigger::ActualEvaluate reads the dynamic base-name size (`cmp qword ptr
    # [rcx + D], 0`), the static id (`movzx ebx, word ptr [rcx + F]`), calls GetFlags through the
    # vtable (`call qword ptr [rax + V]`), then scans the container: count (`movsxd rcx, dword ptr
    # [rax + C]`) and ids (`mov rax, qword ptr [rax + I]`). UpdateFlags reads days (`mov rcx,
    # qword ptr [rbx + Y]`) with the same count
    has_flag = funcs.get("CHasFlagTrigger_ActualEvaluate", {}).get("rva")
    upd_flags = funcs.get("CPdxIntegerFlags_UpdateFlags", {}).get("rva")
    if has_flag and upd_flags:
        ops = [f"{i.mnemonic} {i.op_str}" for i in im.disasm_fn(has_flag, 0x100)[:40]]

        def first(rx):
            return next((int(m.group(1), 16) for o in ops for m in [re.search(rx, o)] if m), None)

        vals = {
            "CHasFlagTrigger_dynamic_size": first(r"^cmp qword ptr \[rcx \+ (0x[0-9a-f]+)\], 0$"),
            "CHasFlagTrigger_flag": first(r"^movzx ebx, word ptr \[rcx \+ (0x[0-9a-f]+)\]$"),
            "CHasFlagTrigger_vt_GetFlags": first(r"^call qword ptr \[rax \+ (0x[0-9a-f]+)\]$"),
            "CPdxIntegerFlags_count": first(r"^movsxd rcx, dword ptr \[rax \+ (0x[0-9a-f]+)\]$"),
            "CPdxIntegerFlags_ids": first(r"^mov rax, qword ptr \[rax \+ (0x[0-9a-f]+)\]$"),
        }
        uops = [f"{i.mnemonic} {i.op_str}" for i in im.disasm_fn(upd_flags, 0x80)[:20]]
        vals["CPdxIntegerFlags_days"] = next((int(m.group(1), 16) for o in uops
                                             for m in [re.search(r"^mov rcx, qword ptr \[rbx \+ (0x[0-9a-f]+)\]$", o)] if m), None)
        ucount = next((int(m.group(1), 16) for o in uops
                       for m in [re.search(r"^mov esi, dword ptr \[rcx \+ (0x[0-9a-f]+)\]$", o)] if m), None)
        if None in vals.values() or ucount != vals["CPdxIntegerFlags_count"]:
            failures.append(f"flag container fields: {vals} (UpdateFlags count {ucount})")
        else:
            result["fields"].update(vals)
            print("flag fields: " + ", ".join(f"{k}=0x{v:X}" for k, v in vals.items()))
    else:
        failures.append("flag container fields: CHasFlagTrigger_ActualEvaluate / CPdxIntegerFlags_UpdateFlags missing")

    # Modifier graph flush (CModifierNodeManager::Update): batch byte (`cmp byte ptr [rcx + B], 0`),
    # busy and has-invalid bytes (the two `xchg byte ptr [rcx + X], al`), masked-invalidate byte
    # (`lea r14, [rcx + M]`), the RNG-forbidden global (`movzx eax, byte ptr [rip + F]` then
    # `mov byte ptr [rip + F], 1`) and the random-log config field (`mov ebx, dword ptr [rax + L]`
    # after the first call, then `or ebx, 2`)
    mupd = funcs.get("CModifierNodeManager_Update", {}).get("rva")
    nupd = funcs.get("CModifierNodeBase_Update", {}).get("rva")
    addmod = funcs.get("CPdxModifier_AddModifierInternal", {}).get("rva")
    if mupd and nupd and addmod:
        ins = im.disasm_fn(mupd, 0x200)[:40]
        ops = [f"{i.mnemonic} {i.op_str}" for i in ins]
        vals, glob = {}, None

        def disp(rx, lst=ops):
            return [int(m.group(1), 16) for o in lst for m in [re.search(rx, o)] if m]

        vals["CModifierNodeManager_batch"] = (disp(r"^cmp byte ptr \[rcx \+ (0x[0-9a-f]+)\], 0$") or [None])[0]
        xchg = disp(r"^xchg byte ptr \[rcx \+ (0x[0-9a-f]+)\], al$")
        vals["CModifierNodeManager_busy"], vals["CModifierNodeManager_has_invalid"] = (xchg + [None, None])[:2]
        vals["CModifierNodeManager_masked"] = (disp(r"^lea r14, \[rcx \+ (0x[0-9a-f]+)\]$") or [None])[0]
        vals["CRandomLog_config"] = (disp(r"^mov ebx, dword ptr \[rax \+ (0x[0-9a-f]+)\]$") or [None])[0]
        for k, a in enumerate(ins):
            if a.mnemonic == "movzx" and "rip + " in a.op_str:
                for b in ins[k + 1:k + 4]:  # the saved value is spilled to the stack in between
                    if b.mnemonic == "mov" and b.op_str.endswith("], 1") and "rip + " in b.op_str \
                            and rip_target(im, a) == rip_target(im, b):
                        glob = rip_target(im, a)
        # node fields (CModifierNodeBase::Update): dirty byte, embedded CModifier (`lea rcx, [rbx + X]`
        # right before a vcall on it)
        nops = [f"{i.mnemonic} {i.op_str}" for i in im.disasm_fn(nupd, 0x100)[:30]]
        vals["CModifierNode_dirty"] = (disp(r"^movzx eax, byte ptr \[rcx \+ (0x[0-9a-f]+)\]$", nops) or [None])[0]
        # (the vcall is slot +0x80 up to 4.5.4, +0x68 in 4.6.0: take the one made on `[rcx]` of that lea)
        k = next((n for n, o in enumerate(nops) if re.fullmatch(r"call qword ptr \[rax \+ 0x[0-9a-f]+\]", o)
                  and "mov rax, qword ptr [rcx]" in nops[max(n - 3, 0):n]), None)
        mod = [int(m.group(1), 16) for o in (nops[max(k - 4, 0):k] if k else [])
               for m in [re.search(r"^lea rcx, \[rbx \+ (0x[0-9a-f]+)\]$", o)] if m]
        vals["CModifierNode_modifier"] = mod[0] if len(mod) == 1 else None
        # CModifier: entries data/count (`mov R, qword ptr [S + D]` then `movsxd R2, dword ptr [S + C]`,
        # the source's entries) and parents (`mov edx, dword ptr [rsi + P]` then `lea rcx, [rsi + A]`,
        # a CPdxArray: data at A + 8, count at A + 0x14 == P)
        aops = [f"{i.mnemonic} {i.op_str}" for i in im.disasm_fn(addmod, 0x400)[:120]]
        for a, b in zip(aops, aops[1:]):
            m1 = re.search(r"^mov \w+, qword ptr \[(\w+) \+ (0x[0-9a-f]+)\]$", a)
            m2 = re.search(r"^movsxd \w+, dword ptr \[(\w+) \+ (0x[0-9a-f]+)\]$", b)
            if m1 and m2 and m1.group(1) == m2.group(1) and "CModifier_entries" not in vals:
                vals["CModifier_entries"], vals["CModifier_entry_count"] = int(m1.group(2), 16), int(m2.group(2), 16)
            m3 = re.search(r"^mov edx, dword ptr \[rsi \+ (0x[0-9a-f]+)\]$", a)
            m4 = re.search(r"^lea rcx, \[rsi \+ (0x[0-9a-f]+)\]$", b)
            if m3 and m4 and "CModifier_parents" not in vals:
                if int(m4.group(1), 16) + 0x14 == int(m3.group(1), 16):
                    vals["CModifier_parents"], vals["CModifier_parent_count"] = int(m4.group(1), 16) + 8, int(m3.group(1), 16)
        # node slot table: `and eax, 0xfffff; mov rcx, [rip+mgr]; cmp eax, [rcx + COUNT]; jae;
        # lea rdx, [rax + rax*2]; mov rcx, [rcx + SLOTS]; cmp dword ptr [rcx + rdx*8], id; jne;
        # mov rcx, [rcx + rdx*8 + NODE]` (every match in the exe must agree)
        text = im.img[im.text0:im.text1]
        slots = set()
        for m in re.finditer(rb"\x25\xFF\xFF\x0F\x00\x48\x8B\x0D....\x3B\x41(.)\x73.\x48\x8D\x14\x40\x48\x8B\x49(.)",
                             text, re.S):
            tail = text[m.end():m.end() + 16]
            n = re.search(rb"\x48\x8B\x4C\xD1(.)", tail, re.S)
            if n:
                slots.add((m.group(1)[0], m.group(2)[0], n.group(1)[0]))
        if len(slots) == 1:
            c, sl, nd = slots.pop()
            vals.update({"CModifierNodeManager_slot_count": c, "CModifierNodeManager_slots": sl,
                         "CModifierNodeManager_slot_node": nd})
        if None in vals.values() or glob is None or len(vals) != 14:
            failures.append(f"modifier flush fields: {vals} forbidden={glob} slots={slots}")
        else:
            result["fields"].update(vals)
            result["globals"]["CRandom_Forbidden"] = glob
            print("modifier flush fields: " + ", ".join(f"{k}=0x{v:X}" for k, v in vals.items()) + f", CRandom_Forbidden=0x{glob:X}")
    else:
        failures.append("modifier flush fields: CModifierNodeManager_Update / CModifierNodeBase_Update / AddModifierInternal missing")

    # Ship parallel-for chunk size (inlined CPdxParallelForDescriptor, partition mode 1; the count is
    # the ship array's): tasks = threads + 1; chunk = max(1, ships / tasks / 3):
    #   idiv ecx; mov ecx, eax; mov eax, 0x55555556; imul ecx; ... mov eax, 1; cmp edx, eax; cmovg eax, edx
    # The 5-byte `cmp edx, eax; cmovg eax, edx` (3B D0 0F 4F C2) is the clamp stellaris_perf.dll
    # replaces by `mov eax, N` (its ship_parallel_chunk: N ships per chunk).
    usp = funcs.get("CGameState_UpdateShipParallel", {}).get("rva")
    if usp:
        ins = im.disasm_fn(usp, 0x800)
        site = None
        for k, i in enumerate(ins):
            if i.mnemonic == "mov" and i.op_str == "eax, 0x55555556" and k + 8 < len(ins) \
                    and any(x.mnemonic == "idiv" for x in ins[max(k - 4, 0):k]):
                for j in range(k + 1, k + 9):
                    if ins[j].mnemonic == "cmp" and ins[j].op_str == "edx, eax" and ins[j + 1].mnemonic == "cmovg" \
                            and ins[j + 1].op_str == "eax, edx":
                        a = ins[j].address - im.ib if ins[j].address > im.ib else ins[j].address
                        if im.img[a:a + 5] == b"\x3B\xD0\x0F\x4F\xC2":
                            site = a
                        break
                break
        if site is None:
            failures.append("UpdateShipParallel grain clamp not found")
        else:
            result["globals"]["UpdateShipParallel_GrainClamp"] = site
            print(f"UpdateShipParallel grain clamp: 0x{site:X}")
    else:
        failures.append("UpdateShipParallel grain clamp: CGameState_UpdateShipParallel missing")

    # Fleet paths (DrawMovementDebugLines inlines CFleetMovementManager::CalcPath): the call to
    # CFleetPath::Create takes `lea rcx, [rbp + P]` (path), `lea rdx, [rbp + F]` (from) and
    # `lea r8, [rbp + T]` (to); the vtables are the rip-relative leas stored to [rbp + P] (CFleetPath),
    # [rbp + P + 8] (its CPdxArray<SNode>) and [rbp + T] (CCelestialCoordinate). Node count is the
    # `cmp dword ptr [rbp + P + C], 0` after Create, the node array the `mov rcx, [rbp + P + D]` freed
    # right after it (4.6.0: the first qword read between P + 8 and P + C), the node stride the
    # `add R, S` after `inc reg` in the ETA-label loop. The fleet's position is a vcall `lea rcx, [rdi + B]; mov rax, [rcx]; call [rax + 8k]` whose result is copied at once (a secondary base)
    # A node's jump method (EPathJumpMethod) is what CalcEstimatedDays copies into its CFTLJump.
    ddl = funcs.get("DrawMovementDebugLines", {}).get("rva")
    create = funcs.get("CFleetPath_Create", {}).get("rva")
    if ddl and create:
        ins = im.disasm_fn(ddl, 0x3000)
        ops = [f"{i.mnemonic} {i.op_str}" for i in ins]
        k = next((n for n, i in enumerate(ins) if i.mnemonic == "call" and i.op_str.startswith("0x")
                  and int(i.op_str, 16) - im.ib == create), None)
        vals, vts = {}, {}
        if k is not None:
            args = {}
            for o in ops[max(k - 12, 0):k]:
                m = re.search(r"^lea (rcx|rdx|r8), \[rbp(?: \+ (0x[0-9a-f]+))?\]$", o)
                if m:
                    args[m.group(1)] = int(m.group(2) or "0", 16)
            stores, regs = {}, {}
            for i, o in zip(ins[:k], ops[:k]):
                m = re.search(r"^lea (\w+), \[rip \+ 0x[0-9a-f]+\]$", o)
                if m:
                    regs[m.group(1)] = rip_target(im, i)
                    continue
                m = re.search(r"^mov qword ptr \[rbp(?: \+ (0x[0-9a-f]+))?\], (\w+)$", o)
                if m and m.group(2) in regs:
                    stores[int(m.group(1) or "0", 16)] = regs[m.group(2)]
            p, t = args.get("rcx"), args.get("r8")
            if p is not None and t is not None:
                vts = {"CFleetPath": stores.get(p), "CPdxArray_CFleetPath_SNode": stores.get(p + 8),
                       "CCelestialCoordinate": stores.get(t)}
                after = ops[k + 1:k + 12]
                cnt = [int(m.group(1), 16) - p for o in after for m in [re.search(r"^cmp dword ptr \[rbp \+ (0x[0-9a-f]+)\], 0$", o)] if m]
                data = [int(m.group(1), 16) - p for o in after for m in [re.search(r"^mov rcx, qword ptr \[rbp \+ (0x[0-9a-f]+)\]$", o)] if m]
                if not data and cnt:
                    # 4.6.0 no longer frees the array right after Create: the node array is the first
                    # qword read from inside the path's CPdxArray (between its vtable and the count)
                    data = [int(m.group(1), 16) - p for o in ops[k + 1:k + 200]
                            for m in [re.search(r"^mov r\w+, qword ptr \[rbp \+ (0x[0-9a-f]+)\]$", o)] if m
                            and 8 < int(m.group(1), 16) - p < cnt[0]][:1]
                vals["CFleetPath_node_count"] = cnt[0] if cnt else None
                vals["CFleetPath_nodes"] = data[0] if data else None
            stride = [int(m.group(1), 16) for a, b in zip(ops, ops[1:]) if re.match(r"^inc r\w+$", a)
                      for m in [re.search(r"^add \w+, (0x[0-9a-f]+)$", b)] if m]
            vals["CFleetPath_node_size"] = stride[0] if stride else None
            for j, (a, b, c) in enumerate(zip(ops, ops[1:], ops[2:])):
                m = re.search(r"^lea rcx, \[rdi \+ (0x[0-9a-f]+)\]$", a)
                n = re.search(r"^call qword ptr \[rax(?: \+ (0x[0-9a-f]+|\d+))?\]$", c)
                # the returned coordinate is copied right away (x/y at [rax + 8])
                if m and b == "mov rax, qword ptr [rcx]" and n and any("[rax + 8]" in o for o in ops[j + 3:j + 6]):
                    vals["CFleet_coordinate_base"] = int(m.group(1), 16)
                    result["slots"]["CFleet_GetCoordinate"] = int(n.group(1) or "0", 0) // 8
                    break
        # node jump method (EPathJumpMethod: jump_hyperlane / jump_bypass): CalcEstimatedDays builds
        # a CFTLJump on the stack (`lea R, [rip + CFTLJump vtable]; mov [rbp + B], R`) and stores
        # `mov dword ptr [rbp + B + jump_method], R32` loaded by `mov R32, dword ptr [node + J]`
        ced = funcs.get("CFleetPath_CalcEstimatedDays", {}).get("rva")
        lay = json.loads((OUT / "win_layouts.json").read_text(encoding="utf-8"))["layouts"].get("CFTLJump::WriteMembers", {})
        ftl_vt = (lay.get("vtables") or [[None]])[0][0]
        jm = next((f["win_off"] for f in lay.get("fields", []) if f["name"] == "jump_method"), None)
        vals["CFleetPath_node_jump_method"] = None
        if ced and ftl_vt and jm is not None:
            cins = im.disasm_fn(ced, 0x1400)
            cops = [f"{i.mnemonic} {i.op_str}" for i in cins]

            base_off = None
            for j, i in enumerate(cins):
                if i.mnemonic == "lea" and rip_target(im, i) == ftl_vt:
                    reg = i.op_str.split(",")[0]
                    nxt = cops[j + 1] if j + 1 < len(cops) else ""
                    if nxt.startswith("mov qword ptr [rbp") and nxt.endswith(", " + reg):
                        base_off = rbp_off(nxt)
                        break
            if base_off is not None:
                for j, o in enumerate(cops):
                    m = re.search(r"^mov dword ptr \[rbp[^\]]*\], (\w+)$", o)
                    if m and rbp_off(o) == base_off + jm:
                        for o2 in reversed(cops[max(j - 40, 0):j]):
                            m2 = re.search(r"^mov " + m.group(1) + r", dword ptr \[\w+ \+ \w+\*8 \+ (0x[0-9a-f]+)\]$", o2)
                            if m2:
                                vals["CFleetPath_node_jump_method"] = int(m2.group(1), 16)
                                break
                        break
        # node bypass (the gateway / wormhole / relay used): CFleetPath::Create fills a CFTLJump at
        # [rbp + F] and copies its fields into the node it inserts (`lea r8, [rsp + N]` before the
        # insert call): `mov eax, dword ptr [rbp + F + bypass_to]; mov dword ptr [rsp + N + K], eax`
        # for an entry node; K must sit next to the jump method copied the same way
        bto = next((f["win_off"] for f in lay.get("fields", []) if f["name"] == "bypass_to"), None)
        vals["CFleetPath_node_bypass"] = None
        if create and ftl_vt and jm is not None and bto is not None:
            kins = im.disasm_fn(create, 0x1400)
            kops = [f"{i.mnemonic} {i.op_str}" for i in kins]
            fbase = None
            for j, i in enumerate(kins):
                if i.mnemonic == "lea" and rip_target(im, i) == ftl_vt and j + 1 < len(kops) \
                        and kops[j + 1].startswith("mov qword ptr [rbp"):
                    fbase = rbp_off(kops[j + 1])
                    break

            if fbase is not None:
                for j in range(len(kops) - 1):
                    a, b = kops[j], kops[j + 1]
                    if a.startswith("mov eax, dword ptr [rbp") and rbp_off(a) == fbase + bto and \
                            b.startswith("mov dword ptr [rsp") and b.endswith(", eax"):
                        node = next((rsp_off(o) for o in kops[j + 2:j + 8] if o.startswith("lea r8, [rsp")), None)
                        jm_node = [rsp_off(kops[k + 1]) - node for k in range(max(j - 8, 0), j)
                                   if node is not None and kops[k].startswith("mov eax, dword ptr [rbp")
                                   and rbp_off(kops[k]) == fbase + jm and kops[k + 1].startswith("mov dword ptr [rsp")]
                        if node is not None and jm_node == [vals["CFleetPath_node_jump_method"]]:
                            vals["CFleetPath_node_bypass"] = rsp_off(b) - node
                        break
        if len(vals) != 6 or None in vals.values() or not vts or None in vts.values() \
                or "CFleet_GetCoordinate" not in result["slots"]:
            failures.append(f"fleet path: {vals} vtables={vts}")
        else:
            result["fields"].update(vals)
            result["vtables"].update(vts)
            print("fleet path: " + ", ".join(f"{k}=0x{v:X}" for k, v in {**vals, **vts}.items())
                  + f", GetCoordinate slot {result['slots']['CFleet_GetCoordinate']}")
    else:
        failures.append("fleet path: DrawMovementDebugLines / CFleetPath_Create missing")

    # Ship design layout, read from the designer's own edit path:
    #   CShipDesign::CalcLongName: `mov rax, [design + S]; ... mov rcx, [rax + Z]` (stage 0, its hull)
    #   CShipGrowthStage::UpdateResources: core components `mov rax, [stage + CD]` / `movsxd r, [stage + CC]`,
    #     sections `mov rax, [stage + SD]` / `movsxd r, [stage + SC]`, section template `mov rdx, [sec + T]`
    #   CShipDesignSection::SetComponentOnSlot: components `mov rsi, [sec + D]` / `movsxd r13, [sec + C]`,
    #     element `shl rbx, 5`, `mov [rbx + TT], rax` (template), `mov [rbx + SL], rax` (slot, after the
    #     CSectionTemplate::GetComponentSlot call on `[sec + T]`)
    #   CSectionTemplate::GetComponentSlot: slots `mov r15, [tmpl + SD]` / `mov ebp, [tmpl + SC]`, `imul r, r, STRIDE`,
    #     name `lea rcx, [slot + N]`
    #   CShipDesignerBase::SetComponentOnSlot: `mov rax, [component + SET]; mov rcx, [rax + K]` (component set)
    fn_names = ["CShipDesign_CalcLongName", "CShipGrowthStage_UpdateResources", "CShipDesignSection_SetComponentOnSlot",
                "CShipDesignerBase_SetComponentOnSlot"]
    if all(funcs.get(n) for n in fn_names):
        def ops_of(rva_, n=120):
            return [f"{i.mnemonic} {i.op_str}" for i in im.disasm_fn(rva_, 0x1000)[:n]]

        def hexs(m):
            return int(m.group(1), 16)

        sd = {}
        cl = ops_of(funcs["CShipDesign_CalcLongName"]["rva"], 40)
        for k, a in enumerate(cl):
            m1 = re.search(r"^mov rax, qword ptr \[rcx \+ (0x[0-9a-f]+)\]$", a)
            if m1:
                for b in cl[k + 1:k + 4]:
                    m2 = re.search(r"^mov rcx, qword ptr \[rax \+ (0x[0-9a-f]+|\d+)\]$", b)
                    if m2:
                        sd["CShipDesign_stages"] = hexs(m1)
                        sd["CShipGrowthStage_ship_size"] = int(m2.group(1), 0)
                        break
                if "CShipDesign_stages" in sd:
                    break
        ur = ops_of(funcs["CShipGrowthStage_UpdateResources"]["rva"], 80)
        loads = [(o, re.search(r"^(mov|movsxd) \w+, (qword|dword) ptr \[(r\w+) \+ (0x[0-9a-f]+)\]$", o)) for o in ur]
        pairs = [(m.group(1), m.group(3), int(m.group(4), 16)) for o, m in loads if m]
        # the stage register is the base of both `movsxd` counts
        counts = [(base, off) for kind, base, off in pairs if kind == "movsxd"]
        if len(counts) >= 2 and counts[0][0] == counts[1][0]:
            stage_reg = counts[0][0]
            datas = [off for kind, base, off in pairs if kind == "mov" and base == stage_reg]
            if len(datas) >= 2:
                sd["CShipGrowthStage_component_count"], sd["CShipGrowthStage_components"] = counts[0][1], datas[0]
                sd["CShipGrowthStage_section_count"], sd["CShipGrowthStage_sections"] = counts[1][1], datas[1]
        sc = ops_of(funcs["CShipDesignSection_SetComponentOnSlot"]["rva"], 90)
        get_slot = None
        for k, o in enumerate(sc):
            m = re.search(r"^movsxd r13, dword ptr \[rbp \+ (0x[0-9a-f]+)\]$", o)
            if m:
                sd["CShipDesignSection_component_count"] = hexs(m)
            m = re.search(r"^mov rsi, qword ptr \[rbp \+ (0x[0-9a-f]+)\]$", o)
            if m and "CShipDesignSection_components" not in sd:
                sd["CShipDesignSection_components"] = hexs(m)
            m = re.search(r"^shl rbx, (\d+)$", o)
            if m:
                sd["CShipDesignComponent_size"] = 1 << int(m.group(1))
            m = re.search(r"^mov qword ptr \[rbx \+ (0x[0-9a-f]+|\d+)\], rax$", o)
            if m and "CShipDesignComponent_template" not in sd:
                sd["CShipDesignComponent_template"] = int(m.group(1), 0)
            m = re.search(r"^mov rcx, qword ptr \[rbp \+ (0x[0-9a-f]+)\]$", o)
            if m and k + 1 < len(sc) and sc[k + 1].startswith("call 0x"):
                sd["CShipDesignSection_template"] = hexs(m)
                get_slot = int(sc[k + 1].split()[1], 16) - im.ib
            m = re.search(r"^mov qword ptr \[rbx \+ (0x[0-9a-f]+|\d+)\], rax$", o)
            if m and get_slot and "CShipDesignComponent_slot" not in sd:
                sd["CShipDesignComponent_slot"] = int(m.group(1), 0)
        if get_slot:
            gs = ops_of(get_slot, 40)
            for o in gs:
                m = re.search(r"^mov e\w+, dword ptr \[rcx \+ (0x[0-9a-f]+)\]$", o)
                if m and "CSectionTemplate_slot_count" not in sd:
                    sd["CSectionTemplate_slot_count"] = hexs(m)
                m = re.search(r"^mov r\w+, qword ptr \[rcx \+ (0x[0-9a-f]+)\]$", o)
                if m and "CSectionTemplate_slots" not in sd:
                    sd["CSectionTemplate_slots"] = hexs(m)
                m = re.search(r"^imul \w+, \w+, (0x[0-9a-f]+)$", o)
                if m:
                    sd["CComponentSlot_size"] = hexs(m)
                m = re.search(r"^lea rcx, \[rdi \+ (0x[0-9a-f]+)\]$", o)
                if m and "CComponentSlot_name" not in sd:
                    sd["CComponentSlot_name"] = hexs(m)
        ui = ops_of(funcs["CShipDesignerBase_SetComponentOnSlot"]["rva"], 80)
        for a, b in zip(ui, ui[1:]):
            m1 = re.search(r"^mov rax, qword ptr \[r\w+ \+ (0x[0-9a-f]+)\]$", a)
            # the set's field read next was +0xc8 up to 4.5.4, +0x110 in 4.6.0
            if m1 and re.fullmatch(r"mov rcx, qword ptr \[rax \+ 0x[0-9a-f]+\]", b):
                sd["CComponentTemplate_component_set"] = hexs(m1)
                break
        # hull flags (is_designable is bit 1, CShipSize::ReadMember token 0x31fe): the save check
        # starts with `mov rcx, [stage + 8]; mov eax, dword ptr [rcx + F]; and eax, 0xc0000`
        vs = funcs.get("CShipGrowthStage_IsValidToSaveForCountry", {}).get("rva")
        if vs:
            vo = ops_of(vs, 40)
            for a, b in zip(vo, vo[1:]):
                m = re.search(r"^mov eax, dword ptr \[rcx \+ (0x[0-9a-f]+)\]$", a)
                if m and b == "and eax, 0xc0000":
                    sd["CShipSize_flags"] = hexs(m)
                    break
        # slot compatibility (CShipDesignerBase::ComponentIsAllowedOnSlot): `movzx eax, [slot + SS];
        # cmp al, [component + CS]; ... cmp al, ANY_SIZE` then the same for the slot type
        ca = funcs.get("CShipDesignerBase_ComponentIsAllowedOnSlot", {}).get("rva")
        if ca:
            co = ops_of(ca, 30)
            slot_b = [int(m.group(1), 16) for o in co for m in [re.search(r"^movzx eax, byte ptr \[r8 \+ (0x[0-9a-f]+)\]$", o)] if m]
            comp_b = [int(m.group(1), 16) for o in co for m in [re.search(r"^cmp al, byte ptr \[rdx \+ (0x[0-9a-f]+)\]$", o)] if m]
            anys = [int(m.group(1), 0) for o in co for m in [re.search(r"^cmp al, (0x[0-9a-f]+|\d+)$", o)] if m]
            if len(slot_b) >= 2 and len(comp_b) >= 2 and len(anys) >= 2:
                sd.update({"CComponentSlot_size_kind": slot_b[0], "CComponentSlot_type_kind": slot_b[1],
                           "CComponentTemplate_size_kind": comp_b[0], "CComponentTemplate_type_kind": comp_b[1],
                           "kComponentSizeAny": anys[0], "kComponentTypeAny": anys[1]})
        need = ["CComponentSlot_size_kind", "CComponentSlot_type_kind", "CComponentTemplate_size_kind",
                "CComponentTemplate_type_kind", "kComponentSizeAny", "kComponentTypeAny",
                "CShipSize_flags", "CShipDesign_stages", "CShipGrowthStage_ship_size", "CShipGrowthStage_components",
                "CShipGrowthStage_component_count", "CShipGrowthStage_sections", "CShipGrowthStage_section_count",
                "CShipDesignSection_template", "CShipDesignSection_components", "CShipDesignSection_component_count",
                "CShipDesignComponent_size", "CShipDesignComponent_template", "CShipDesignComponent_slot",
                "CSectionTemplate_slots", "CSectionTemplate_slot_count", "CComponentSlot_size", "CComponentSlot_name",
                "CComponentTemplate_component_set"]
        if any(n not in sd for n in need) or sd["CShipDesignComponent_slot"] == sd["CShipDesignComponent_template"]:
            failures.append(f"ship design layout: {sd}")
        else:
            result["fields"].update(sd)
            print("ship design layout: " + ", ".join(f"{k}=0x{v:X}" for k, v in sd.items()))
    else:
        failures.append("ship design layout: designer functions missing")

    # CGoMIACommand's EMiaType: its serializer converts it with an out-of-line EnumToToken, which
    # win_extract cannot pair with the token; IsValid starts with `cmp dword ptr [rcx + X], 9`
    # (9 = no MIA type)
    sdk_cmds = json.loads((OUT / "sdk.json").read_text(encoding="utf-8"))["commands"]
    mia = next((c for c in sdk_cmds if c["token_name"] == "mia_command"), None)
    mia_type = None
    if mia:
        for i in im.disasm_fn(slot_fn(im, mia["vtable"], 8), 0x40)[:8]:
            m = re.search(r"^dword ptr \[rcx \+ (0x[0-9a-f]+)\], 9$", i.op_str)
            if i.mnemonic == "cmp" and m:
                mia_type = int(m.group(1), 16)
                break
    if mia_type is None:
        failures.append("mia_command mia_type: not found")
    else:
        result["fields"]["CGoMIACommand_mia_type"] = mia_type
        print(f"mia_command mia_type: 0x{mia_type:X}")

    # Event targets. CEventTarget: the "is event_target" and "? optional" bytes are the two adjacent
    # `cmp byte ptr [r13 + X], 0` flags in GetScope. CEventScope (CEventScope::Copy): root/from/prev
    # are the three `mov rax, [rdx + N]; mov [rcx + N], rax` pairs at the entry (from = the middle one),
    # the event target container is `mov rbx, [r15 + C]` right before `mov ecx, 0x58` (its allocation)
    gs_fn = funcs.get("CEventTarget_GetScope", {}).get("rva")
    copy_fn = funcs.get("CEventScope_Copy", {}).get("rva")
    if gs_fn and copy_fn:
        flags = sorted({int(m.group(1), 16) for i in im.disasm_fn(gs_fn, 0x6000)
                        for m in [re.search(r"^byte ptr \[r13 \+ (0x[0-9a-f]+)\], 0$", i.op_str)] if i.mnemonic == "cmp" and m})
        pair = [x for x in flags if x + 1 in flags]
        cins = im.disasm_fn(copy_fn, 0x200)[:60]
        links = [int(m.group(1), 16) for a, b in zip(cins, cins[1:])
                 for m in [re.search(r"^rax, qword ptr \[rdx \+ (0x[0-9a-f]+)\]$", a.op_str)]
                 if m and a.mnemonic == "mov" and b.mnemonic == "mov" and b.op_str == f"qword ptr [rcx + {m.group(1)}], rax"]
        cont = None
        for k, i in enumerate(cins):
            m = re.search(r"^rbx, qword ptr \[r15 \+ (0x[0-9a-f]+)\]$", i.op_str)
            if i.mnemonic == "mov" and m and any(x.mnemonic == "mov" and x.op_str == "ecx, 0x58" for x in cins[k + 1:k + 5]):
                cont = int(m.group(1), 16)
                break
        if len(pair) != 1 or len(links) < 3 or cont is None:
            failures.append(f"event target fields: flags={flags} links={links} container={cont}")
        else:
            result["fields"].update({"CEventTarget_is_event_target": pair[0], "CEventTarget_optional": pair[0] + 1,
                                     "CEventScope_from": links[1], "CEventScope_event_targets": cont})
            print(f"event target fields: is_event_target=0x{pair[0]:X} from=0x{links[1]:X} container=0x{cont:X}")
    else:
        failures.append("event target fields: CEventTarget_GetScope / CEventScope_Copy missing")

    bdb = result["globals"].get("TGameDatabase<CBuildingTypeDatabase>::_pInstance")
    if bdb is not None and found.get("TGameDatabase<CBuildingTypeDatabase>::_pInstance") not in (None, bdb):
        failures.append("TGameDatabase<CBuildingTypeDatabase>: folder rule disagrees with CalcBuildSpeed")
    for sym, g in found.items():
        result["globals"].setdefault(sym, g)
    print(f"script databases by folder: {len(found)}")
    srd = found.get("TGameDatabase<CStrategicResourceDatabase>::_pInstance")
    if strategic_resource_db is not None and srd not in strategic_resource_db:
        failures.append(f"CStrategicResourceDatabase: folder rule {srd and hex(srd)} not loaded by CanChangeGovernment "
                        f"{[hex(x) for x in strategic_resource_db]}")
    # The ship design templates database (a TGameDatabase since 4.6.0) reads common/section_templates,
    # component_sets and component_templates in one method whose callers pass the instance as rcx
    # (`mov rcx, [rip + G]; call loader`)
    try:
        sym = "TGameDatabase<CShipDesignTemplatesDatabase>::_pInstance"
        xr = string_xrefs(im, {p: None for p in ("common/section_templates", "common/component_sets",
                                                  "common/component_templates")})
        loaders = set.intersection(*[set(v) for v in xr.values()]) if xr else set()
        per_fn = collections.Counter(f for v in string_xrefs(im, {p: None for p in linux.get("db_paths", {})}).values() for f in v)
        loaders = {f for f in loaders if per_fn[f] <= 3}  # not the registry naming every folder
        d0, d1 = data_range(im)
        hits = set()
        for f in loaders:
            for c in wx["find_calls_to"](im, f):
                fn = im.fn_of(c)
                prev = [i for i in im.disasm_fn(fn, 0x4000) if i.address - im.ib < c][-4:]
                for i in prev:
                    if i.mnemonic == "mov" and i.op_str.startswith("rcx, qword ptr [rip + "):
                        g = rip_target(im, i)
                        if d0 <= g < d1:
                            hits.add(g)
        if len(hits) != 1:
            raise Fail(f"{sym}: {[hex(h) for h in hits]} from loaders {[hex(f) for f in loaders]}")
        result["globals"].setdefault(sym, hits.pop())
        print(f"{sym}: 0x{result['globals'][sym]:X}")
    except Fail as e:
        failures.append(str(e))
    try:
        known = {k: v["rva"] for k, v in globs.items()}
        known.update(result["globals"])
        refs = game_state_refs(im, linux, known)
        for sym, g in refs.items():
            if g is not None:
                # also when a vote already agrees: emit_sdk.py keeps the anchor and drops any other vote that
                # named this address (4.6.2 live: CEspionageOperation's vote sat on CSpyNetwork's database)
                result["globals"][sym] = g
        print(f"CGameStateDatabase ref databases: {len(refs)}")
    except Fail as e:
        failures.append(str(e))
    if "CDistrictZoneSlot" in linux.get("game_state_ref_order", []):  # 4.6.0 on
        try:
            known = {k: v["rva"] for k, v in globs.items()}
            known.update(result["globals"])
            slot, id_off, zone_off = zone_slot_layout(im, known)
            result["globals"].setdefault("TPdxRef<CDistrictZoneSlot>::_pDatabase", slot)
            result["fields"]["CDistrictZoneSlot_id"] = id_off
            result["fields"]["CDistrictZoneSlot_zone"] = zone_off
            print(f"TPdxRef<CDistrictZoneSlot>: 0x{slot:X}, id +0x{id_off:X}, zone +0x{zone_off:X}")
        except Fail as e:
            failures.append(str(e))

    # TPdxRef<X> databases and X's id offset from command ref fields: a command's IsValid resolves
    # its `ref<CX>` field with `mov rA, [rip + G]; ... mov rV, dword ptr [this' + field]; ...
    # cmp eax, [rA + 0x20]` (the slot count) and then `cmp dword ptr [obj + ID], rV` (the object's
    # own id). Every command naming CX must agree; G must be CX's known database or unnamed.
    known = {k: v["rva"] for k, v in globs.items()}
    known.update(result["globals"])
    taken = set(known.values())
    votes, id_votes = {}, {}
    for c in sdk_cmds:
        refs_f = {f["win_off"]: f["ref"] for f in c["fields"] if f["kind"] == "ref" and f.get("ref") and f["win_off"] is not None}
        if not refs_f:
            continue
        ins = im.disasm_fn(slot_fn(im, c["vtable"], 8), 0x800)[:300]
        for k, i in enumerate(ins):
            m = re.search(r"^(r\w+), qword ptr \[rip \+ 0x[0-9a-f]+\]$", i.op_str)
            if i.mnemonic != "mov" or not m:
                continue
            ra, g = m.group(1), rip_target(im, i)
            field = reg = None
            for j in ins[k + 1:k + 6]:
                mf = re.search(r"^(\w+), dword ptr \[r\w+ \+ (0x[0-9a-f]+)\]$", j.op_str)
                if j.mnemonic == "mov" and mf and int(mf.group(2), 16) in refs_f:
                    field, reg = int(mf.group(2), 16), mf.group(1)
                    break
            if field is None or not any(j.mnemonic == "cmp" and j.op_str == f"eax, dword ptr [{ra} + 0x20]"
                                        for j in ins[k + 1:k + 10]):
                continue
            t = refs_f[field]
            sym = f"TPdxRef<{t}>::_pDatabase"
            if sym in known and known[sym] != g:
                continue  # some other database load; not this field's lookup
            if sym not in known:
                votes.setdefault(t, set()).add(g)
            for j in ins[k + 1:k + 16]:
                mi = re.search(r"^dword ptr \[r\w+ \+ (0x[0-9a-f]+|\d+)\], " + reg + "$", j.op_str)
                if j.mnemonic == "cmp" and mi:
                    id_votes.setdefault(t, set()).add(int(mi.group(1), 0))
                    break
    added = 0
    for t, gs in sorted(votes.items()):
        sym = f"TPdxRef<{t}>::_pDatabase"
        if len(gs) == 1 and next(iter(gs)) not in taken:
            result["globals"][sym] = next(iter(gs))
            taken.add(next(iter(gs)))
            added += 1
    print(f"ref databases from command IsValid: {added} ({', '.join(sorted(t for t, g in votes.items() if len(g) == 1))})")
    # every other inlined lookup of a known ref database in the image votes too: `mov rA, [rip + G];
    # ... cmp eax, [rA + 0x20]; ... mov rB, [rA + 0x18]; mov rO, [rB + rI*8 + 8]; ... cmp dword ptr
    # [rO + ID], rV` (classes no command references, such as CDebris via special projects)
    text = im.img[im.text0:im.text1]
    db_of = {v: k[len("TPdxRef<"):-len(">::_pDatabase")] for k, v in {**known, **result["globals"]}.items()
             if k.startswith("TPdxRef<") and k.endswith(">::_pDatabase")}
    site_votes = {}
    for mt in re.finditer(rb"[\x48\x4C]\x8B[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]", text):
        at = mt.start()
        g = im.text0 + at + 7 + struct.unpack_from("<i", text, at + 3)[0]
        t = db_of.get(g)
        if t is None:
            continue
        ins = list(im.md.disasm(im.img[im.text0 + at:im.text0 + at + 0x60], im.ib + im.text0 + at))[:18]
        if not ins or ins[0].mnemonic != "mov":
            continue
        ra = ins[0].op_str.split(",")[0]
        if not any(i.mnemonic == "cmp" and i.op_str.endswith(f"dword ptr [{ra} + 0x20]") for i in ins[1:8]):
            continue
        obj = None
        for i in ins[1:14]:
            mo = re.search(r"^(r\w+), qword ptr \[r\w+ \+ r\w+\*8 \+ 8\]$", i.op_str)
            if i.mnemonic == "mov" and mo:
                obj = mo.group(1)
                continue
            mi = re.search(r"^dword ptr \[" + (obj or "@") + r" \+ (0x[0-9a-f]+|\d+)\], \w+$", i.op_str)
            if obj and i.mnemonic == "cmp" and mi:
                site_votes.setdefault(t, collections.Counter())[int(mi.group(1), 0)] += 1
                break
    for t, cnt in site_votes.items():
        off, n = cnt.most_common(1)[0]
        if n >= 3 and n >= 0.9 * sum(cnt.values()):
            id_votes.setdefault(t, set()).add(off)
    ids = {t: next(iter(o)) for t, o in id_votes.items() if len(o) == 1}
    for t, off in ids.items():
        result["fields"][f"{t}_id"] = off
    print("object id offsets: " + ", ".join(f"{t}=0x{o:X}" for t, o in sorted(ids.items())))
    # Event options, from CEventWindow::Setup's call of the shown-options loop:
    # `lea rcx, [window + S]` (its scope), `movzx edx, byte ptr [window + F]` (the flag it passes),
    # `lea r8, [event + O]` (the event's options array); and the option's name object, which the
    # button builder passes to CEventOption::GetName as `lea rcx, [option + N]` (4.6.0: the option itself, N = 0)
    setup = funcs.get("CEventWindow_Setup", {}).get("rva")
    each = funcs.get("CEventWindow_ForEachShownOption", {}).get("rva")
    got = {}
    if setup and each:
        ins = im.disasm_fn(setup, 0x4000)
        for k, i in enumerate(ins):
            if i.mnemonic == "call" and i.op_str.startswith("0x") and int(i.op_str, 16) - im.ib == each:
                for j in ins[max(0, k - 8):k]:
                    o = f"{j.mnemonic} {j.op_str}"
                    m = re.match(r"^lea rcx, \[r\w+ \+ (0x[0-9a-f]+)\]$", o)
                    if m:
                        got["CEventWindow_scope"] = int(m.group(1), 16)
                    m = re.match(r"^movzx edx, byte ptr \[r\w+ \+ (0x[0-9a-f]+)\]$", o)
                    if m:
                        got["CEventWindow_option_flag"] = int(m.group(1), 16)
                    m = re.match(r"^lea r8, \[r\w+ \+ (0x[0-9a-f]+)\]$", o)
                    if m:
                        got["CEvent_options"] = int(m.group(1), 16)
                break
    add = funcs.get("CEventWindow_AddOptionButton", {}).get("rva")
    get_name = funcs.get("CEventOption_GetName", {}).get("rva")
    if add and get_name:
        ins = im.disasm_fn(add, 0x1400)
        for k, i in enumerate(ins):
            if i.mnemonic == "call" and i.op_str.startswith("0x") and int(i.op_str, 16) - im.ib == get_name:
                for j in ins[max(0, k - 6):k]:
                    o = f"{j.mnemonic} {j.op_str}"
                    m = re.match(r"^lea rcx, \[r\w+ \+ (0x[0-9a-f]+)\]$", o)
                    if m:
                        got["CEventOption_name"] = int(m.group(1), 16)
                    elif re.match(r"^mov rcx, r\w+$", o):
                        got["CEventOption_name"] = 0  # 4.6.0: GetName takes the option itself
                break
    if len(got) != 4:
        failures.append(f"event options: {got}")
    else:
        result["fields"].update(got)
        print("event options:", {k: hex(v) for k, v in got.items()})

    # CShipDesignImplementation: the vtable its constructor installs last, the deleting destructor slot
    # of that vtable (first slot that is one) and the object size the destructor frees
    ctor = funcs.get("CShipDesignImplementation_Ctor", {}).get("rva")
    got = {}
    if ctor:
        ins = im.disasm_fn(ctor, 0x200)
        vt = None
        for a, b in zip(ins, ins[1:]):
            if a.mnemonic == "lea" and a.op_str.startswith("rax, [rip + ") and b.mnemonic == "mov" \
                    and re.match(r"^qword ptr \[r\w+\], rax$", b.op_str):
                vt = rip_target(im, a)  # the last one is the derived class
        if vt:
            for k in range(0, 8):
                f = slot_fn(im, vt, k)
                if is_deleting_dtor(im, f):
                    got["slot"] = k
                    for i in im.disasm_fn(f, 0x100)[:24]:
                        m = re.match(r"^edx, (0x[0-9a-f]+)$", i.op_str)
                        if i.mnemonic == "mov" and m:
                            got["size"] = int(m.group(1), 16)
                    break
            got["vt"] = vt
    # the design id the constructor stores (`mov dword ptr [impl + D], <register holding edx>`) and
    # where the ship buildables keep their implementation (`lea rax, [impl vtable]; mov [this + K], rax`
    # in the constructors CreateBuildable calls)
    if ctor and got.get("vt"):
        ins = im.disasm_fn(ctor, 0x200)
        held = None
        for i in ins:
            m = re.match(r"^(e\w\w|r\d+d), edx$", i.op_str)
            if i.mnemonic == "mov" and m and held is None:
                held = m.group(1)
            m = re.match(r"^dword ptr \[r\w+ \+ (0x[0-9a-f]+)\], (\w+)$", i.op_str)
            if i.mnemonic == "mov" and m and held and m.group(2) == held:
                result["fields"]["CShipDesignImplementation_design"] = int(m.group(1), 16)
        create = funcs.get("NConstruction_CreateShipBuildable", {}).get("rva")
        offs = set()
        ship_vts = []
        if create:
            for i in im.disasm_fn(create, 0x1000):
                if i.mnemonic != "call" or not i.op_str.startswith("0x"):
                    continue
                callee = int(i.op_str, 16) - im.ib
                cins = im.disasm_fn(callee, 0x200)[:60]
                hit = False
                final_vt = None
                last_lea = None  # rax's vtable; an unrelated instruction may sit before its store
                for i2 in cins:
                    if i2.mnemonic == "lea" and i2.op_str.startswith("rax, [rip + "):
                        last_lea = rip_target(im, i2)
                    elif i2.mnemonic == "mov" and last_lea is not None and i2.op_str.endswith(", rax"):
                        m = re.match(r"^qword ptr \[r\w+ \+ (0x[0-9a-f]+|\d+)\], rax$", i2.op_str)
                        if last_lea == got["vt"] and m:
                            offs.add(int(m.group(1), 0))
                            hit = True
                        elif re.match(r"^qword ptr \[r\w+\], rax$", i2.op_str):
                            final_vt = last_lea  # the class's own vtable, stored last
                        last_lea = None
                if hit and final_vt:
                    ship_vts.append(final_vt)
        # a ship buildable's GetToken slot is `mov eax, TOKEN; ret` with one of the ship tokens (the
        # linear sweep may run into the next function, whose vtables are not)
        ship_tokens = {tokens.get(n) for n in ("buildable_ship", "buildable_federation_ship",
                                               "buildable_galactic_community_ship")} - {None}
        token_slot = result["slots"].get("CBuildableBase_GetToken")

        def buildable_token(vt):
            if token_slot is None:
                return None
            b = im.img[slot_fn(im, vt, token_slot):][:6]
            return struct.unpack_from("<I", b, 1)[0] if b[0] == 0xB8 and b[5] == 0xC3 else None

        # the vtables the objects end up with: CreateBuildable stores them at [object] itself after
        # each constructor returns (the constructors' own last stores are their base classes)
        ship_vts = []
        if create:
            last_lea = None
            for i2 in im.disasm_fn(create, 0x1000):
                if i2.mnemonic == "lea" and i2.op_str.startswith("rax, [rip + "):
                    last_lea = rip_target(im, i2)
                elif i2.mnemonic == "mov" and last_lea is not None and re.match(r"^qword ptr \[r\w+\], rax$", i2.op_str):
                    if last_lea not in ship_vts and buildable_token(last_lea) in ship_tokens:
                        ship_vts.append(last_lea)
                    last_lea = None
        if len(offs) == 1 and ship_vts and "CShipDesignImplementation_design" in result["fields"]:
            # the ship buildables' tokens (what their GetToken slot returns): a queue item's buildable
            # is a ship when its token is one of these
            for n in ("buildable_ship", "buildable_federation_ship", "buildable_galactic_community_ship",
                      "buildable_colony_ship"):
                if tokens.get(n) is not None:
                    result["fields"][f"Token_{n}"] = tokens[n]
            result["fields"]["CBuildableShip_implementation"] = offs.pop()
            print(f"ship buildable: implementation +0x{result['fields']['CBuildableShip_implementation']:X}, "
                  f"design +0x{result['fields']['CShipDesignImplementation_design']:X}")
        else:
            failures.append(f"ship buildable implementation: {offs}")
    # the colony ship buildable: the vtable the constructor CreateBuildable's colony overload calls
    # stores last at [this]
    colony_create = funcs.get("NConstruction_CreateColonyShipBuildable", {}).get("rva")
    colony_vts = set()
    if colony_create:
        for i in im.disasm_fn(colony_create, 0x400):
            if i.mnemonic != "call" or not i.op_str.startswith("0x"):
                continue
            last_lea, final_vt = None, None
            for i2 in im.disasm_fn(int(i.op_str, 16) - im.ib, 0x200)[:60]:
                if i2.mnemonic == "lea" and i2.op_str.startswith("rax, [rip + "):
                    last_lea = rip_target(im, i2)
                elif i2.mnemonic == "mov" and last_lea is not None and re.match(r"^qword ptr \[r\w+\], rax$", i2.op_str):
                    final_vt = last_lea
            if final_vt:
                colony_vts.add(final_vt)
    if len(colony_vts) != 1:
        failures.append(f"CBuildableColonyShip vtable: {[hex(v) for v in colony_vts]}")
    else:
        result["vtables"]["CBuildableColonyShip"] = colony_vts.pop()
        print(f"CBuildableColonyShip vtable 0x{result['vtables']['CBuildableColonyShip']:X}")
    if len(got) != 3:
        failures.append(f"CShipDesignImplementation layout: {got}")
    else:
        result["vtables"]["CShipDesignImplementation"] = got["vt"]
        result["slots"]["CShipDesignImplementation_Destroy"] = got["slot"]
        result["fields"]["CShipDesignImplementation_size"] = got["size"]
        print(f"CShipDesignImplementation vtable 0x{got['vt']:X}, destroy slot {got['slot']}, size 0x{got['size']:X}")

    # A design's ship class (EShipClass; 2 = colony ship) inside its implementation: CFleet::UpdateShipClass
    # copies the ship's `movzx R, byte ptr [ship + K]` into `mov byte ptr [fleet + ship_class], R`;
    # the ship embeds its implementation at CShip::ship_design_implementation
    sdk_text = (HERE.parent.parent / "stellaris_bridge" / "include" / "sdk" / "stellaris_sdk.hpp").read_text(encoding="utf-8")
    fleet_cls = re.search(r"namespace CFleet \{.*?ship_class = (0x[0-9A-F]+);", sdk_text, re.S)
    ship_impl = re.search(r"namespace CShip \{.*?ship_design_implementation = (0x[0-9A-F]+);", sdk_text, re.S)
    votes = collections.Counter()
    if fleet_cls and ship_impl:
        fc, si = int(fleet_cls.group(1), 16), int(ship_impl.group(1), 16)
        text = im.img[im.text0:im.text1]
        for m in re.finditer(re.escape(struct.pack("<I", fc)), text):
            at = im.text0 + m.start()
            ins = list(im.md.disasm(im.img[at - 24:at + 8], im.ib + at - 24))
            store = [i for i in ins if i.mnemonic == "mov" and re.match(r"^byte ptr \[r\w+ \+ " + hex(fc) + r"\], \w+$", i.op_str)]
            if not store:
                continue
            for i in ins:
                mm = re.match(r"^\w+, byte ptr \[r\w+ \+ (0x[0-9a-f]+)\]$", i.op_str)
                # a byte inside the ship's embedded implementation (CShipDesignImplementation_size)
                k = int(mm.group(1), 16) - si if mm else -1
                if i.mnemonic in ("movzx", "mov") and 0 < k < 0x1000:
                    votes[k] += 1
    if not votes:
        failures.append("CShipDesignImplementation ship class: no CFleet::UpdateShipClass copy")
    else:
        result["fields"]["CShipDesignImplementation_ship_class"] = votes.most_common(1)[0][0]
        print(f"implementation ship class +0x{votes.most_common(1)[0][0]:X} (votes {dict(votes)})")

    # TPdxNullObject<CColonyType>::_pInstance: SColonizationData's default designation, the global a
    # default-constructed one reads (`mov R, [rip + G]; mov [data + designation], R; mov ..., -1` for
    # the species) right after allocating it
    nulls = collections.Counter()
    text = im.img[im.text0:im.text1]
    for m in re.finditer(rb"\xB9\x18\x00\x00\x00\xE8", text):  # mov ecx, 0x18; call alloc
        at = im.text0 + m.start()
        ins = list(im.md.disasm(im.img[at:at + 0x40], im.ib + at))[:9]
        ops = [f"{i.mnemonic} {i.op_str}" for i in ins]
        joined = " | ".join(ops)
        if "+ 8], r" in joined and "0x10], " in joined and "0x14], 0" in joined and "0xffffffff" in joined:
            for i in ins:
                if i.mnemonic == "mov" and "qword ptr [rip + " in i.op_str and not i.op_str.startswith("qword"):
                    nulls[rip_target(im, i)] += 1
                    break
    if len(nulls) != 1:
        failures.append(f"TPdxNullObject<CColonyType>: {[hex(k) for k in nulls]}")
    else:
        result["globals"]["TPdxNullObject<CColonyType>::_pInstance"] = next(iter(nulls))
        print(f"TPdxNullObject<CColonyType> 0x{next(iter(nulls)):X}")

    # Economic scopes the megastructure costs are computed in: the CalcTable unit is {country id,
    # -1, scope, type}. The upgrade command's Execute takes `lea rdx, [megastructure + K]`, the
    # type's CanAfford `lea rcx, [country + K]`, both right before the call.
    calc_table = funcs.get("CMegaStructureType_CalcCostTable", {}).get("rva")
    can_afford = funcs.get("CMegaStructureType_CanAfford", {}).get("rva")
    sdk_json = json.loads((OUT / "sdk.json").read_text(encoding="utf-8"))
    up_vt = [c["vtable"] for c in sdk_json["commands"] if c["token_name"] == "upgrade_megastructure_command"]
    scopes = {}
    for name, fn, rx in (("CMegaStructure_economic_scope", im.q(up_vt[0] + 9 * 8) - im.ib if len(up_vt) == 1 else None,
                          r"^rdx, \[rbx \+ (0x[0-9a-f]+)\]$"),
                         ("CCountry_economic_scope", can_afford, r"^rcx, \[rdx \+ (0x[0-9a-f]+)\]$")):
        if fn is None or calc_table is None:
            continue
        last = None
        for i in im.disasm_fn(fn, 0x400):
            mm = re.match(rx, i.op_str) if i.mnemonic == "lea" else None
            if mm:
                last = int(mm.group(1), 16)
            if i.mnemonic == "call" and i.op_str.startswith("0x") and int(i.op_str, 16) - im.ib in (calc_table,) and last:
                scopes[name] = last
                break
            if i.mnemonic == "ret":
                break
    for name in ("CMegaStructure_economic_scope", "CCountry_economic_scope"):
        if name in scopes:
            result["fields"][name] = scopes[name]
            print(f"{name} +0x{scopes[name]:X}")
        else:
            failures.append(f"{name}: no lea before CalcTable")

    # A megastructure type's build type (0 at a planet, else a point in the system: the script's
    # inside / outside_gravity_well) and placement rules, as the build menu's per-planet check
    # reads them: `cmp dword ptr [type + K], 0` then `lea rcx, [type + K]` for CPlacementRules::IsPossible
    has_for_planet = funcs.get("CCountry_HasPotentiallyBuildableMegaStructureForPlanet", {}).get("rva")
    got_bt = {}
    if has_for_planet is not None:
        for i in im.disasm_fn(has_for_planet, 0x200):
            mm = re.match(r"^dword ptr \[rdi \+ (0x[0-9a-f]+)\], 0$", i.op_str) if i.mnemonic == "cmp" else None
            if mm and "CMegaStructureType_build_type" not in got_bt:
                got_bt["CMegaStructureType_build_type"] = int(mm.group(1), 16)
            mm = re.match(r"^rcx, \[rdi \+ (0x[0-9a-f]+)\]$", i.op_str) if i.mnemonic == "lea" else None
            if mm and "CMegaStructureType_placement_rules" not in got_bt:
                got_bt["CMegaStructureType_placement_rules"] = int(mm.group(1), 16)
            if i.mnemonic == "ret":
                break
    for name in ("CMegaStructureType_build_type", "CMegaStructureType_placement_rules"):
        if name in got_bt:
            result["fields"][name] = got_bt[name]
            print(f"{name} +0x{got_bt[name]:X}")
        else:
            failures.append(f"{name}: not in HasPotentiallyBuildableMegaStructureForPlanet")

    # Engine defines (NDefines) the bridge reads: each is registered by a thunk
    # `mov rcx, rdx; lea r9, [variable]; lea rdx, [category]; lea r8, [name]; jmp Read<T>`
    for define in ("DEEPSPACE_CITADEL_INNER_RADIUS_PERCENTAGE",):
        at = im.img.find(define.encode() + b"\x00", im.rdata0, im.rdata1)
        found = set()
        for r in (im.lea_index().get(at, []) if at != -1 else []):
            back = list(im.md.disasm(im.img[r - 0x10:r], im.ib + r - 0x10))
            lea_r9 = [i for i in back if i.mnemonic == "lea" and i.op_str.startswith("r9, [rip + ")]
            if lea_r9:
                found.add(rip_target(im, lea_r9[-1]))
        if len(found) == 1:
            result["globals"][f"NDefines::{define}"] = found.pop()
            print(f"define {define} 0x{result['globals'][f'NDefines::{define}']:X}")
        else:
            failures.append(f"define {define}: {[hex(v) for v in found]}")

    # Saves, loading and the main menu. All from code located by its strings and by the calls
    # between them:
    #  - the main menu's update (it reads both "latest" and "save games") copies the save to
    #    continue into the CString g_QuickStartSave (`lea rcx, [rip + G]; call CString_Assign`) and raises
    #    g_bQuickStart (`mov byte ptr [rip + flag], 1`); the same update then loads that save
    #  - both load paths ("LOAD_SAVE_GAME") set and clear s_pLoadGameProgress besides rebuilding
    #    g_CurrentGameState: non-null while a save or a new galaxy is loading
    #  - CInGameIdler::DoResign: the function that clears g_bQuickStart and starts with
    #    `cmp byte ptr [rcx + resigned], 0`; while the idler is busy (`cmp byte ptr [rdi + busy], 0`)
    #    it only sets `[rdi + pending] = 1`, which the idler's update turns into a resign
    #  - saving: StartSaveToPath references "save games" and ".sav"; CSaveGameTaskManager::Start
    #    calls it; CInGameIdler::SaveGame is `mov rcx, [rcx + manager]; jmp Start`
    def fns_with_strings(*strings):
        lea = im.lea_index()
        sets = []
        for s in strings:
            got, start = set(), im.rdata0
            while True:
                at = im.img.find(s.encode() + b"\x00", start, im.rdata1)
                if at == -1:
                    break
                if im.img[at - 1] == 0:
                    got |= {im.fn_of(r) for r in lea.get(at, [])}
                start = at + 1
            sets.append(got - {None})
        return set.intersection(*sets) if sets else set()

    def direct_callers(target):
        text = im.img[im.text0:im.text1]
        out = []
        for m in re.finditer(rb"[\xe8\xe9]", text):
            i = m.start()
            if i + 5 > len(text):
                break
            if im.text0 + i + 5 + struct.unpack_from("<i", text, i + 1)[0] == target:
                out.append((im.text0 + i, text[i] == 0xE9))
        return out

    assign = funcs.get("CString_Assign", {}).get("rva")
    front = sorted(fns_with_strings("latest", "save games"))
    qs_text = qs_flag = None
    if len(front) == 1 and assign is not None:
        ins = im.disasm_fn(front[0], 0x8000)
        for n, i in enumerate(ins[:-2]):
            if (i.mnemonic == "lea" and i.op_str.startswith("rcx, [rip + ") and ins[n + 1].mnemonic == "call"
                    and ins[n + 1].op_str.startswith("0x") and int(ins[n + 1].op_str, 16) - im.ib == assign
                    and ins[n + 2].mnemonic == "mov" and re.match(r"^byte ptr \[rip \+ 0x[0-9a-f]+\], 1$", ins[n + 2].op_str)):
                qs_text, qs_flag = rip_target(im, i), rip_target(im, ins[n + 2])
                break
    if qs_text is None:
        failures.append(f"g_QuickStartSave / g_bQuickStart: main menu update {[hex(f) for f in front]}")
    else:
        result["globals"]["g_QuickStartSave"] = qs_text
        result["globals"]["g_bQuickStart"] = qs_flag
        print(f"g_QuickStartSave 0x{qs_text:X}, g_bQuickStart 0x{qs_flag:X}")

    gs = globs.get("g_CurrentGameState", {}).get("rva")
    loaders = sorted(fns_with_strings("LOAD_SAVE_GAME"))
    per_fn = []
    for f in loaders:
        stored = {rip_target(im, i) for i in im.disasm_fn(f, 0x4000)
                  if i.mnemonic == "mov" and i.op_str.startswith("qword ptr [rip + ")}
        if gs in stored:
            per_fn.append(stored - {gs})
    common = set.intersection(*per_fn) if len(per_fn) >= 2 else set()
    if len(common) != 1:
        failures.append(f"s_pLoadGameProgress: {[hex(x) for x in common]} from {[hex(f) for f in loaders]}")
    else:
        result["globals"]["s_pLoadGameProgress"] = common.pop()
        print(f"s_pLoadGameProgress 0x{result['globals']['s_pLoadGameProgress']:X}")

    resign = []
    if qs_flag is not None:
        text = im.img[im.text0:im.text1]
        clearers = set()
        for m in re.finditer(rb"\xC6\x05(....)\x00", text, re.S):
            at = im.text0 + m.start()
            if at + 7 + struct.unpack("<i", m.group(1))[0] == qs_flag:
                clearers.add(im.fn_of(at))
        for f in sorted(clearers - {None}):
            ins = im.disasm_fn(f, 0x800)[:200]
            first = next((i for i in ins[:16] if i.mnemonic == "cmp" and re.match(r"^byte ptr \[rcx \+ 0x[0-9a-f]+\], \w+$", i.op_str)), None)
            if first is None:
                continue
            for n, i in enumerate(ins[:-3]):
                mb = re.match(r"^byte ptr \[(r\w+) \+ (0x[0-9a-f]+)\], 0$", i.op_str) if i.mnemonic == "cmp" else None
                if not mb:
                    continue
                st = next((j for j in ins[n + 1:n + 4] if j.mnemonic == "mov"
                           and re.match(r"^byte ptr \[" + mb.group(1) + r" \+ 0x[0-9a-f]+\], 1$", j.op_str)), None)
                if st:
                    resign.append((f, int(first.op_str.split("+ ")[1].split("]")[0], 16), int(mb.group(2), 16),
                                   int(st.op_str.split("+ ")[1].split("]")[0], 16)))
                    break
    if len(resign) != 1:
        failures.append(f"CInGameIdler::DoResign: {[(hex(r[0]),) for r in resign]}")
    else:
        f, resigned, busy, pending = resign[0]
        result["functions"]["CInGameIdler_DoResign"] = {
            "rva": f, "linux": "CInGameIdler::DoResign()",
            "signature": "void (*)(void* in_game_idler)  -- leaves for the main menu (the resign dialog's accept)"}
        result["fields"]["CInGameIdler_resigned"] = resigned
        result["fields"]["CInGameIdler_busy"] = busy
        result["fields"]["CInGameIdler_resign_pending"] = pending
        print(f"DoResign 0x{f:X}: resigned +0x{resigned:X}, busy +0x{busy:X}, pending +0x{pending:X}")

    to_path = sorted(fns_with_strings("save games", ".sav"))
    start = wrapper = manager = None
    if len(to_path) == 1:
        for at, _ in direct_callers(to_path[0]):
            f = im.fn_of(at)
            for at2, is_jmp in direct_callers(f) if f is not None else []:
                back = list(im.md.disasm(im.img[at2 - 7:at2 + 5], im.ib + at2 - 7))
                if is_jmp and len(back) == 2 and back[0].mnemonic == "mov" and re.match(r"^rcx, qword ptr \[rcx \+ 0x[0-9a-f]+\]$", back[0].op_str):
                    start, wrapper, manager = f, at2 - 7, int(back[0].op_str.split("+ ")[1].rstrip("]"), 16)
    if wrapper is None:
        failures.append(f"CInGameIdler::SaveGame: StartSaveToPath {[hex(f) for f in to_path]}")
    else:
        result["functions"]["CSaveGameTaskManager_StartSaveToPath"] = {
            "rva": to_path[0], "linux": "CSaveGameTaskManager::StartSaveToPath(CString const&, bool, bool, bool)",
            "signature": "int (*)(void* manager, const void* path_cstring, bool cloud, bool overwrite, bool dump)"}
        result["functions"]["CSaveGameTaskManager_Start"] = {
            "rva": start, "linux": "CSaveGameTaskManager::Start(CString const&, bool, bool)",
            "signature": "int (*)(void* manager, const void* name_cstring, bool cloud, bool overwrite)  -- 0 queued, 1 exists, 2 too many saves"}
        result["functions"]["CInGameIdler_SaveGame"] = {
            "rva": wrapper, "linux": "CInGameIdler::SaveGame(CString const&, bool, bool)",
            "signature": "int (*)(void* in_game_idler, const void* name_cstring, bool cloud, bool overwrite)"}
        result["fields"]["CInGameIdler_save_manager"] = manager
        print(f"SaveGame 0x{wrapper:X} -> Start 0x{start:X} -> StartSaveToPath 0x{to_path[0]:X}; manager +0x{manager:X}")

    # Empire designs. CEmpireDesignDatabase::CreateInstance references "default" (the database is
    # itself the default design): `mov rcx, [rip + G]` first (the old instance), then it builds the
    # design arrays (prescripted, user, ... in that order: each `mov [rbx + X], rcx` of the array
    # vtable) and stores `mov [rip + G], rbx`. The empire list (CSelectEmpireDesignView::RefreshList,
    # it reads "empire_list_width_min_max") validates every prescripted design the way the game
    # does: SScopedFakeCountry built once (`lea rcx, [rbp + fc]; call ctor`), per design
    # IsPlayable (`mov rcx, [rax + rsi*8]; call`), the fake country rebuilt from the design
    # (`mov r8b, 1; ... lea rcx, [rbp + fc]; call`), IsEmpireDesignValid(3, design, country, reason)
    # (`mov cl, 3; call`), and the fake country destroyed after the loop (`lea rcx, [rbp + fc]; call`)
    design_db = arrays = None
    for f in sorted(fns_with_strings("default")):
        ins = im.disasm_fn(f, 0x200)[:60]
        ret = next((n for n, i in enumerate(ins) if i.mnemonic == "ret"), len(ins))
        body = ins[:ret]
        first = next((i for i in body[:4] if i.mnemonic == "mov" and i.op_str.startswith("rcx, qword ptr [rip + ")), None)
        store = next((i for i in body if i.mnemonic == "mov" and re.match(r"^qword ptr \[rip \+ 0x[0-9a-f]+\], rbx$", i.op_str)), None)
        if not first or not store or rip_target(im, first) != rip_target(im, store):
            continue
        vt_stores = [int(m.group(1), 16) for i in body
                     for m in [re.match(r"^qword ptr \[rbx \+ (0x[0-9a-f]+)\], rcx$", i.op_str)] if i.mnemonic == "mov" and m]
        if len(vt_stores) >= 2:
            design_db, arrays = rip_target(im, store), sorted(vt_stores)
            break
    if design_db is None:
        # 4.6.0: CreateInstance (`mov rcx, [rip + G]` to destroy the old one, allocate, `mov [rip + G], rax`)
        # calls the constructor, which references "default" and ends with the design arrays: `mov [rdi + X], rV`
        # of one register (the array vtable) at each array, with zero stores in between. The short string is copied
        # inline (`mov eax, dword ptr [rip + s]`, ...), so look for any reference to it, not a lea
        for f in sorted(string_xrefs(im, {"default": None}).get("default", ())):
            ins = im.disasm_fn(f, 0x1000)
            ret = next((n for n, i in enumerate(ins) if i.mnemonic == "ret"), None)
            if ret is None:
                continue
            tail = [m for i in ins[max(0, ret - 14):ret] if i.mnemonic == "mov"
                    for m in [re.match(r"^qword ptr \[rdi \+ (0x[0-9a-f]+)\], (r\w+)$", i.op_str)] if m]
            # each array: its vtable register first, then the zeroed data and size
            vt_stores = [int(m.group(1), 16) for m in tail if tail and m.group(2) == tail[0].group(2)]
            if len(vt_stores) < 2:
                continue
            for c in wx["find_calls_to"](im, f):
                cf = im.fn_of(c)
                body = im.disasm_fn(cf, 0x200)[:40]
                first = next((i for i in body[:4] if i.mnemonic == "mov" and i.op_str.startswith("rcx, qword ptr [rip + ")), None)
                store = next((i for i in body if i.mnemonic == "mov" and re.match(r"^qword ptr \[rip \+ 0x[0-9a-f]+\], rax$", i.op_str)), None)
                if first and store and rip_target(im, first) == rip_target(im, store):
                    design_db, arrays = rip_target(im, store), sorted(vt_stores)
                    break
            if design_db is not None:
                break
    if design_db is None:
        failures.append("CEmpireDesignDatabase: no CreateInstance")
    else:
        result["globals"]["CEmpireDesignDatabase::_pInstance"] = design_db
        # which array holds the user designs is decided by DeleteUserDesign (design saving, below)
        print(f"CEmpireDesignDatabase 0x{design_db:X}: arrays {[hex(a) for a in arrays]}")

    # the list: among the functions that load the design database, the one with that sequence
    refresh, got = [], {}
    if design_db is not None:
        text = im.img[im.text0:im.text1]
        for m in re.finditer(rb"\x48\x8B(.)(....)", text, re.S):
            at = im.text0 + m.start()
            if (m.group(1)[0] & 0xC7) == 0x05 and at + 7 + struct.unpack("<i", m.group(2))[0] == design_db:
                f = im.fn_of(at)
                if f is not None and f not in refresh:
                    refresh.append(f)
    for f in sorted(refresh):
        got = {}
        ins = im.disasm_fn(f, 0x4000)
        calls = [(n, i) for n, i in enumerate(ins) if i.mnemonic == "call" and i.op_str.startswith("0x")]
        tgt = lambda i: int(i.op_str, 16) - im.ib
        for n, i in calls:
            prev = ins[n - 1].op_str if n else ""
            if prev == "cl, 3" and "valid" not in got:
                got["valid"] = (tgt(i), n)
        if "valid" in got:
            vn = got["valid"][1]
            regen = next(((tgt(i), n) for n, i in reversed(calls) if n < vn
                          and any(ins[k].op_str == "r8b, 1" for k in range(max(0, n - 6), n))), None)
            if regen:
                fc = re.match(r"^rcx, \[rbp \+ (0x[0-9a-f]+)\]$", ins[regen[1] - 1].op_str)
                got["regen"] = regen
                lea_fc = ins[regen[1] - 1].op_str
                ctor = next(((tgt(i), n) for n, i in calls if n < regen[1] and ins[n - 1].op_str == lea_fc), None)
                dtor = next(((tgt(i), n) for n, i in calls if n > vn and ins[n - 1].op_str == lea_fc
                             and tgt(i) not in (regen[0], ctor[0] if ctor else None)), None)
                # the design: read from the array right before the call, or (4.6.0) the register the
                # regeneration also passes as rdx
                design_reg = next((m.group(1) for k in range(max(0, regen[1] - 5), regen[1])
                                   for m in [re.match(r"^rdx, (r\w+)$", ins[k].op_str)] if ins[k].mnemonic == "mov" and m), None)
                playable = next(((tgt(i), n) for n, i in reversed(calls) if n < regen[1]
                                 and (re.match(r"^rcx, qword ptr \[rax \+ r\w+\*8\]$", ins[n - 1].op_str)
                                      or (design_reg and ins[n - 1].mnemonic == "mov" and ins[n - 1].op_str == f"rcx, {design_reg}"))), None)
                if ctor: got["ctor"] = ctor
                if dtor: got["dtor"] = dtor
                if playable: got["playable"] = playable
        if set(got) == {"valid", "regen", "ctor", "dtor", "playable"}:
            break
    if set(got) != {"valid", "regen", "ctor", "dtor", "playable"}:
        failures.append(f"empire design validation: {sorted(got)} from {len(refresh)} functions")
    else:
        result["functions"]["IsEmpireDesignValid"] = {
            "rva": got["valid"][0], "linux": "IsEmpireDesignValid(EEmpireDesignValidationReason, CEmpireDesign const&, CCountry const*, CString*)",
            "signature": "bool (*)(uint8_t reason /*3 = game setup*/, const void* design, const void* country, void* reason_cstring)"}
        result["functions"]["CEmpireDesign_IsPlayable"] = {
            "rva": got["playable"][0], "linux": "CEmpireDesign::IsPlayable() const",
            "signature": "bool (*)(const void* design)  -- the design's playable trigger"}
        result["functions"]["SScopedFakeCountry_Create"] = {
            "rva": got["ctor"][0], "linux": "NGameUtil::SScopedFakeCountry::SScopedFakeCountry (creates the country)",
            "signature": "void (*)(void* fake_country)  -- country id at +0"}
        result["functions"]["SScopedFakeCountry_SetDesign"] = {
            "rva": got["regen"][0], "linux": "NGameUtil::SScopedFakeCountry: regenerate the country from a design",
            "signature": "void (*)(void* fake_country, const void* design, bool)"}
        result["functions"]["SScopedFakeCountry_Destroy"] = {
            "rva": got["dtor"][0], "linux": "NGameUtil::SScopedFakeCountry::~SScopedFakeCountry",
            "signature": "void (*)(void* fake_country)"}
        print("design validation:", {k: hex(v[0]) for k, v in got.items()})

    # Saving user designs. UserDesignsFileNames is the CPdxArray<CString> the static initializer naming
    # "user_empire_designs.txt" sets up (`lea rcx, [rip + A]`, size at A + 0x14). SaveUserFile reads
    # that size to write the newest name, and three functions end in it: DeleteUserDesign (stores the
    # user array's new size, `mov dword ptr [db + U + 0x14], r`, and deletes the design through its
    # vtable, `mov edx, 1; call [rax + 8k]`), SaveDesign (allocates a design, `mov ecx, SIZE`) and
    # PostReadInit (CEmpireDesign::PostReadInit on every design, `mov rcx, [r + r*8]; call`). The user
    # array is the one Delete shrinks (the second up to 4.5.4, the first in 4.6.0). InitFromFile is the
    # function another reader of the size (Init up to 4.5.4, the newest-file helper in 4.6.0) calls that
    # allocates a design of the same SIZE. The bridge keeps the file to itself: SaveUserFile rewrites
    # every user design from memory and so drops the parts an unloaded mod defined
    def rip_readers(target):
        """Functions reading the dword/qword at target: `mov r, [rip + d]` / `movsxd r64, [rip + d]`,
        scanned overlapping (every opcode byte)."""
        text = im.img[im.text0:im.text1]
        out = set()
        for m in re.finditer(rb"(?=[\x8B\x63](.)(....))", text, re.S):
            modrm, disp = m.group(1)[0], m.group(2)
            if (modrm & 0xC7) == 0x05 and im.text0 + m.start() + 6 + struct.unpack("<i", disp)[0] == target:
                f = im.fn_of(im.text0 + m.start())
                if f is not None:
                    out.add(f)
        return out

    def design_allocs(body):
        return {int(m.group(1), 16) for i in body if i.mnemonic == "mov"
                for m in [re.match(r"^ecx, (0x[0-9a-f]{3,})$", i.op_str)] if m}

    if design_db is not None:
        got = {}
        name_arrays = set()
        for f in sorted(set().union(*string_xrefs(im, ["user_empire_designs.txt"]).values())):
            for i in im.disasm_fn(f, 0x1000):
                if i.mnemonic == "lea" and i.op_str.startswith("rcx, [rip + "):
                    name_arrays.add(rip_target(im, i))
        sizes = {arr + 0x14: arr for arr in arrays}
        for name_arr in sorted(name_arrays):
            readers = rip_readers(name_arr + 0x14)
            for f in sorted(readers):
                kinds = {}
                for c in sorted({im.primary(im.fn_of(x)) for x, _ in direct_callers(f) if im.fn_of(x) is not None}):
                    # up to its (tail) call of SaveUserFile (the disassembly runs on into the next function)
                    body = im.disasm_fn(c, 0x400)
                    body = body[:next((n for n, i in enumerate(body) if i.mnemonic in ("jmp", "call")
                                       and i.op_str == hex(im.ib + f)), len(body)) + 1]
                    shrunk = [sizes[int(m.group(1), 16)] for i in body if i.mnemonic == "mov"
                              for m in [re.match(r"^dword ptr \[r\w+ \+ (0x[0-9a-f]+)\], r\w+$", i.op_str)]
                              if m and int(m.group(1), 16) in sizes]
                    if shrunk:
                        kinds["delete"], kinds["user"] = c, shrunk[0]
                        for n, i in enumerate(body):
                            m = re.match(r"^qword ptr \[rax(?: \+ (0x[0-9a-f]+|\d+))?\]$", i.op_str)
                            if i.mnemonic == "call" and m and any(body[k].op_str == "edx, 1" for k in range(max(0, n - 3), n)):
                                kinds["delete_slot"] = int(m.group(1) or "0", 0) // 8
                    elif design_allocs(body):
                        kinds["save"], kinds["design_size"] = c, max(design_allocs(body))
                    else:
                        per = {int(i.op_str, 16) - im.ib for n, i in enumerate(body) if n and i.mnemonic == "call"
                               and i.op_str.startswith("0x") and re.match(r"^rcx, qword ptr \[r\w+ \+ r\w+\*8\]$", body[n - 1].op_str)}
                        if len(per) == 1:
                            kinds["post_read"] = per.pop()
                if {"save", "delete", "delete_slot", "post_read"} <= set(kinds):
                    got.update(kinds, save_file=f, names=name_arr)
                    loaders = {t for r in sorted(readers - {f}) for t in calls_of(im, r, 2000)
                               if kinds["design_size"] in design_allocs(im.disasm_fn(t, 0x600)[:160])}
                    if len(loaders) == 1:
                        got["init_from_file"] = loaders.pop()
                    break
            if "save_file" in got:
                break
        if set(got) != {"init_from_file", "names", "save_file", "save", "delete", "delete_slot", "post_read",
                        "user", "design_size"}:
            failures.append(f"empire design saving: {sorted(got)}")
        else:
            result["globals"]["UserDesignsFileNames"] = got["names"]
            result["fields"]["CEmpireDesignDatabase_user"] = got["user"]
            result["fields"]["CEmpireDesignDatabase_prescripted"] = next(x for x in arrays if x != got["user"])
            result["functions"]["CEmpireDesignDatabase_InitFromFile"] = {
                "rva": got["init_from_file"], "linux": "CEmpireDesignDatabase::InitFromFile (unnamed in 4.6.0)",
                "signature": "void (*)(void* db, const char* vfs_path, void* unused, bool suffixed)  -- appends each design "
                             "in the file to the user designs (4.5.4: (db, path, bool user)); suffixed: the newest file name "
                             "carried a suffix, handed to each design's constructor"}
            result["functions"]["CEmpireDesignDatabase_SaveUserFile"] = {
                "rva": got["save_file"], "linux": "CEmpireDesignDatabase::SaveUserFile()",
                "signature": "void (*)(void* db)  -- rewrites the whole newest UserDesignsFileNames from memory: drops what unloaded mods defined"}
            result["functions"]["CEmpireDesignDatabase_SaveDesign"] = {
                "rva": got["save"], "linux": "CEmpireDesignDatabase::SaveDesign(CEmpireDesign&)",
                "signature": "void (*)(void* db, void* design)  -- copies it over the user design with its key, or adds a copy; then SaveUserFile"}
            result["functions"]["CEmpireDesignDatabase_DeleteUserDesign"] = {
                "rva": got["delete"], "linux": "CEmpireDesignDatabase::DeleteUserDesign(CEmpireDesign const*)",
                "signature": "void (*)(void* db, const void* design)  -- removes and deletes it; then SaveUserFile"}
            result["functions"]["CEmpireDesign_PostReadInit"] = {
                "rva": got["post_read"], "linux": "CEmpireDesign::PostReadInit()",
                "signature": "bool (*)(void* design)  -- the fix-ups the game runs on every design after reading; true when it changed one"}
            result["slots"]["CEmpireDesign_Delete"] = got["delete_slot"]
            print("design saving:", {k: hex(v) for k, v in got.items()})

    # CInGameIdler "paused by a popup" (SetAutoPausedWithPopup): the in-game update resumes the game
    # once no popup holds it: `cmp byte ptr [idler + F], 0; ...` (IsAutoPausedByMessagePopup,
    # inlined), then not multiplayer (`cmp byte ptr [rax + is_multiplayer], 0`) and CSettings
    # auto_unpause, then it builds a CPauseGame (the pausegame command's constructor)
    sdk_cmds = json.loads((OUT / "sdk.json").read_text(encoding="utf-8")).get("commands", [])
    pause_vt = next((c.get("vtable") for c in sdk_cmds if c.get("token_name") == "pausegame"), None)
    is_mp_off = result["fields"].get("CGameIdler_is_multiplayer")
    auto = set()
    if pause_vt and is_mp_off is not None:
        text = im.img[im.text0:im.text1]
        lea = im.lea_index()
        for ctor in sorted({im.fn_of(r) for r in lea.get(pause_vt, [])} - {None}):
            for a, _ in direct_callers(ctor):
                c = im.fn_of(a)
                if c is None:
                    continue
                body = im.disasm_fn(c, 0x9000)
                at = next((n for n, x in enumerate(body) if x.address - im.ib == a), None)
                if at is None:
                    continue
                window = body[max(0, at - 30):at]
                tests = [(k, re.match(r"^byte ptr \[(\w+) \+ (0x[0-9a-f]+)\], 0$", x.op_str)) for k, x in enumerate(window) if x.mnemonic == "cmp"]
                tests = [(k, m) for k, m in tests if m]
                mp = next((k for k, m in tests if m.group(1) == "rax" and int(m.group(2), 16) == is_mp_off), None)
                if mp is None:
                    continue
                before = [m for k, m in tests if k < mp and m.group(1) != "rax"]
                if before:
                    auto.add(int(before[-1].group(2), 16))
    if len(auto) != 1:
        failures.append(f"CInGameIdler auto-paused-by-popup flag: {sorted(hex(x) for x in auto)}")
    else:
        result["fields"]["CInGameIdler_auto_paused_by_popup"] = auto.pop()
        print(f"CInGameIdler auto-paused-by-popup flag 0x{result['fields']['CInGameIdler_auto_paused_by_popup']:X}")

    # Diplomatic actions. The diplomacy view lists them (CDiplomacyView::ShowDiplomaticActions, its
    # window has "favors_container" up to 4.5.4, "diplo_actions_window" in 4.6.0): for each CDiplomaticActionType of the database,
    # `call NDiplomacyUtil::CreateDiplomaticAction(type, country, target); test rax, rax`, then the
    # action's virtuals: `mov r8, [rcx + P]; xor edx, edx; call r8` (shown at all), deleted with
    # `mov edx, 1; call [r8 + D]` when not, else `xor edx, edx; call [r8 + Q]` (selectable)
    action_db = result["globals"].get("TGameDatabase<CDiplomaticActionTypeDatabase>::_pInstance") or \
        globs.get("TGameDatabase<CDiplomaticActionTypeDatabase>::_pInstance", {}).get("rva")
    got = {}
    views = set().union(*string_xrefs(im, ["favors_container", "diplo_actions_window"]).values())
    for f in sorted(views) if action_db else []:
        ins = im.disasm_fn(f, 0x4000)
        loads = [n for n, i in enumerate(ins) if "[rip + " in i.op_str and rip_target(im, i) == action_db]
        if not loads:
            continue
        for n in range(loads[0], min(len(ins) - 12, loads[0] + 80)):
            i = ins[n]
            if not (i.mnemonic == "call" and i.op_str.startswith("0x") and ins[n + 2].op_str == "rax, rax"):
                continue
            tail = ins[n + 3:n + 24]
            pot = next((re.match(r"^r8, qword ptr \[rcx \+ (0x[0-9a-f]+)\]$", x.op_str) for x in tail
                        if x.mnemonic == "mov" and re.match(r"^r8, qword ptr \[rcx \+ 0x[0-9a-f]+\]$", x.op_str)), None)
            dele = next((k for k, x in enumerate(tail) if x.op_str == "edx, 1"), None)
            if pot is None or dele is None:
                continue
            dcall = next((x for x in tail[dele + 1:dele + 3] if x.mnemonic == "call"), None)
            qcall = next((x for x in tail[dele + 3:] if x.mnemonic == "call" and re.match(r"^qword ptr \[r8(?: \+ 0x[0-9a-f]+)?\]$", x.op_str)), None)
            dm = re.match(r"^qword ptr \[r8(?: \+ (0x[0-9a-f]+))?\]$", dcall.op_str) if dcall else None
            qm = re.match(r"^qword ptr \[r8(?: \+ (0x[0-9a-f]+))?\]$", qcall.op_str) if qcall else None
            if dm and qm:
                got = {"create": int(i.op_str, 16) - im.ib, "potential": int(pot.group(1), 16) // 8,
                       "delete": int(dm.group(1) or "0", 16) // 8, "possible": int(qm.group(1) or "0", 16) // 8}
                break
        if got:
            break
    if not got:
        failures.append("diplomatic actions: NDiplomacyUtil::CreateDiplomaticAction / CDiplomaticAction slots")
    else:
        result["functions"]["NDiplomacyUtil_CreateDiplomaticAction"] = {
            "rva": got["create"], "linux": "NDiplomacyUtil::CreateDiplomaticAction(CDiplomaticActionType const*, CCountry const*, CCountry const*)",
            "signature": "void* (*)(const void* action_type, const void* actor_country, const void* recipient_country)  -- a new CDiplomaticAction, or null"}
        result["slots"]["CDiplomaticAction_IsPotential"] = got["potential"]
        result["slots"]["CDiplomaticAction_Delete"] = got["delete"]
        result["slots"]["CDiplomaticAction_IsPossible"] = got["possible"]
        print("diplomatic actions:", {k: hex(v) for k, v in got.items()})

    # New game. The galaxy setup's pickers write the single-player galaxy settings in CSettings
    # (SGalaxyConfigSettingsSP at galaxy_config_sp) and LaunchNewGame reads them from there, so
    # CSettings::_pInstance is the global loaded right before `lea r, [reg + galaxy_config_sp]`.
    # Its CFixedPoint members (unset = -100000, the template's value) are not in the Linux index
    # (the decompile drops the value argument); the Windows serializer spells each one
    # `cmp qword ptr [rdi + X], -0x186a0; ... mov edx, token`.
    sdk_json = json.loads((OUT / "sdk.json").read_text(encoding="utf-8"))["entities"]
    sp_off = next((f["abs"] for f in sdk_json.get("CSettings", {}).get("fields", []) if f["name"] == "galaxy_config_sp"), None)
    settings_globals = collections.Counter()
    if sp_off is not None:
        text = im.img[im.text0:im.text1]
        lea = re.compile(rb"\x48\x8D[\x80-\xBF]" + struct.pack("<I", sp_off))
        for m in lea.finditer(text):
            f = im.fn_of(im.text0 + m.start())
            if f is None:
                continue
            body = im.disasm_fn(f, 0x2000)
            for n, i in enumerate(body):
                if i.address - im.ib != im.text0 + m.start():
                    continue
                for p in body[max(0, n - 6):n]:
                    mm = re.match(r"^(\w+), qword ptr \[rip \+ 0x[0-9a-f]+\]$", p.op_str)
                    if p.mnemonic == "mov" and mm and f"[{mm.group(1)} + {sp_off:#x}]" in i.op_str:
                        settings_globals[rip_target(im, p)] += 1
    if len(settings_globals) != 1:
        failures.append(f"CSettings::_pInstance: {dict(settings_globals)}")
    else:
        result["globals"]["CSettings::_pInstance"] = next(iter(settings_globals))
        print(f"CSettings::_pInstance 0x{next(iter(settings_globals)):X}")
    gcs = sdk_json.get("SGalaxyConfigSettings", {}).get("serializer_rva")
    fixed = {}
    if gcs:
        body = im.disasm_fn(gcs, 0x3000)
        for n, i in enumerate(body):
            m = re.match(r"^qword ptr \[rdi \+ (0x[0-9a-f]+)\], -0x186a0$", i.op_str)
            if i.mnemonic != "cmp" or not m:
                continue
            for k in body[n + 1:n + 6]:
                t = re.match(r"^edx, (0x[0-9a-f]+)$", k.op_str)
                if k.mnemonic == "mov" and t and int(t.group(1), 16) in names:
                    fixed[names[int(t.group(1), 16)]] = int(m.group(1), 16)
                    break
    if len(fixed) < 10:
        failures.append(f"galaxy settings fixed-point fields: {fixed}")
    else:
        for name, off in fixed.items():
            result["fields"][f"SGalaxyConfigSettings_{name}"] = off
        print(f"galaxy settings fixed-point fields: {len(fixed)}")

    # The main menu's quick start of a new game (CFrontEndIdler::UpdateInternal, the function that
    # reads "latest" and "save games"): with g_bQuickStart set and no save named, it adds a human
    # with a random design, then `mov rcx, [rip + g_CurrentGameState]; call AccessLocalHuman;
    # ...; mov rcx, rax; call CHuman::SetDesign; ...; call LaunchGame`, and LaunchGame (the main
    # menu's start button) sets `mov word ptr [rbx + X], 0x101`: StartNewGame runs on the next update
    got = {}
    for f in sorted(fns_with_strings("latest", "save games")):
        body = im.disasm_fn(f, 0x8000)
        calls = [(n, int(i.op_str, 16) - im.ib) for n, i in enumerate(body) if i.mnemonic == "call" and i.op_str.startswith("0x")]
        for n, t in calls:
            tb = im.disasm_fn(t, 0x60)[:20]
            st = next((re.match(r"^word ptr \[r\w+ \+ (0x[0-9a-f]+)\], 0x101$", x.op_str) for x in tb
                       if x.mnemonic == "mov" and re.match(r"^word ptr \[r\w+ \+ 0x[0-9a-f]+\], 0x101$", x.op_str)), None)
            if not st:
                continue
            prev = [(m, u) for m, u in calls if m < n][-2:]
            if len(prev) == 2 and any(body[k].mnemonic == "mov" and body[k].op_str == "rcx, rax"
                                      for k in range(prev[0][0] + 1, prev[1][0])):
                got = {"launch": t, "field": int(st.group(1), 16), "set_design": prev[1][1], "local_human": prev[0][1]}
                break
        if got:
            break
    if not got:
        failures.append("main menu quick start: LaunchGame / AccessLocalHuman / CHuman::SetDesign")
    else:
        result["fields"]["CFrontEndIdler_launch"] = got["field"]
        result["functions"]["CFrontEndIdler_LaunchGame"] = {
            "rva": got["launch"], "linux": "CFrontEndIdler::LaunchGame()",
            "signature": "void (*)(void* front_end_idler)  -- the start button: StartNewGame on the next update"}
        result["functions"]["CGameState_AccessLocalHuman"] = {
            "rva": got["local_human"], "linux": "CGameState::AccessLocalHuman()",
            "signature": "void* (*)(void* game_state)  -- the local CHuman"}
        result["functions"]["CHuman_SetDesign"] = {
            "rva": got["set_design"], "linux": "CHuman::SetDesign(CEmpireDesign const&)",
            "signature": "void (*)(void* human, const void* design)  -- copies the design into the human's setup"}
        print("quick start:", {k: hex(v) for k, v in got.items()})

    # the galaxy settings' enums, value -> name. The loc keys CGalaxyConfiguration::Get*LocKey returns
    # come from the Windows switch (4.6.0's Linux decompile merges its cases and loses the strings),
    # either a jump table (`cmp eax, N; ja; lea rdx, [image base]; mov ecx, [rdx + rax*4 + T];
    # add rcx, rdx; jmp rcx`) or, for a few values, a compare chain on the loaded value (`test edx, edx;
    # je; sub edx, 1; je; cmp edx, 1; je`). Each case block copies one key: the first rip-relative
    # reference to a whole string with the enum's prefix. Cases past the last key (a value whose key is
    # "RT_ERROR") are left out. The scaling tokens are scaling_off + value, read from the Linux decompile
    # (GetScalingTypeTokenFromEnum, or its inverse GetScalingTypeEnumFromToken: `param_1 - BASE < N`)
    src = Path(__file__).resolve().parents[2] / "source" / "stellaris_4.6_source.cpp"
    enums = {}
    loc_keys = {"Difficulty": ("DIFFICULTY_CADET", "DIFFICULTY_"), "Aggressiveness": ("AGGRESSIVENESS_LOW", "AGGRESSIVENESS_"),
                "CrisisType": ("CRISIS_TYPE_PRETHORYN", "CRISIS_TYPE_"), "TechScaling": ("DIFF_TECH_SCALING_OFF", "DIFF_TECH_SCALING_")}

    def case_blocks(f):
        """{case value: block rva} of the switch at the top of f."""
        body = im.disasm_fn(f, 0x100)[:40]
        bops = [f"{i.mnemonic} {i.op_str}" for i in body]
        n = next((int(m.group(1), 0) for o in bops for m in [re.match(r"^cmp eax, (0x[0-9a-f]+|\d+)$", o)] if m), None)
        tab = next((int(m.group(1), 16) for o in bops
                    for m in [re.match(r"^mov ecx, dword ptr \[rdx \+ rax\*4 \+ (0x[0-9a-f]+)\]$", o)] if m), None)
        if n is not None and tab is not None and any(re.match(r"^lea rdx, \[rip - 0x[0-9a-f]+\]$", o) for o in bops):
            return {k: struct.unpack_from("<I", im.img, tab + 4 * k)[0] for k in range(n + 1)}
        blocks, v, reg = {}, 0, None
        for i, o in zip(body, bops):
            m = re.match(r"^mov (e\w+), dword ptr \[rcx \+ 0x[0-9a-f]+\]$", o)
            if reg is None:
                reg = m.group(1) if m else None
                continue
            if o == f"test {reg}, {reg}":
                last = v
            elif m := re.match(rf"^sub {reg}, (0x[0-9a-f]+|\d+)$", o):
                v += int(m.group(1), 0)
                last = v
            elif m := re.match(rf"^cmp {reg}, (0x[0-9a-f]+|\d+)$", o):
                last = v + int(m.group(1), 0)
            elif i.mnemonic == "je" and i.op_str.startswith("0x"):
                blocks.setdefault(last, int(i.op_str, 16) - im.ib)
            elif i.mnemonic != "jne":
                break
        return blocks if blocks and sorted(blocks) == list(range(len(blocks))) else {}

    owners = string_xrefs(im, [k for k, _ in loc_keys.values()])
    for enum, (key, prefix) in loc_keys.items():
        if len(owners[key]) != 1:
            continue
        vals = []
        for k, block in sorted(case_blocks(next(iter(owners[key]))).items()):
            name = None
            for i in im.disasm_fn(block, 0x200)[:40]:
                t = im.rip_target(i)
                if t and im.img[t - 1] == 0 and im.cstr(t).startswith(prefix):
                    name = im.cstr(t)
                    break
            vals.append(name)
        while vals and vals[-1] is None:
            vals.pop()
        if vals and None not in vals and len(set(vals)) == len(vals):
            enums[enum] = vals
    if src.exists():
        import mmap
        with open(src, "rb") as fh:
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            linux_names = json.loads((HERE / "linux_tokens.json").read_text(encoding="utf-8"))["tokens"]
            scaling = None  # (base token, count)
            s = mm.find(b"\n/* GetScalingTypeTokenFromEnum")
            if s >= 0:
                body = mm[s:mm.find(b"End ===", s)].decode("utf-8", "replace")
                lim, base = re.search(r"param_1 < (\d+)", body), re.search(r"param_1 \+ (0x[0-9a-f]+)", body)
                if lim and base:
                    scaling = int(base.group(1), 16), int(lim.group(1))
            s = mm.find(b"\n/* GetScalingTypeEnumFromToken") if scaling is None else -1
            if s >= 0:
                body = mm[s:mm.find(b"End ===", s)].decode("utf-8", "replace")
                m = re.search(r"param_1 - (0x[0-9a-f]+)U? < (\d+)\)", body)
                if m:
                    scaling = int(m.group(1), 16), int(m.group(2))
            if scaling:
                enums["Scaling"] = [linux_names.get(hex(scaling[0] + k), "") for k in range(scaling[1])]
    # EEnvoyAssignment (a leader location's sub-kind for envoys), by the script tokens
    # TokenToEnum<EEnvoyAssignment> reads: `if (iVar1 == TOKEN) { return N; }`
    if src.exists():
        s = mm.find(b"\n/* EEnvoyAssignment TokenToEnum<EEnvoyAssignment>")
        if s >= 0:
            body = mm[s:mm.find(b"End ===", s)].decode("utf-8", "replace")
            linux_names = json.loads((HERE / "linux_tokens.json").read_text(encoding="utf-8"))["tokens"]
            vals = {}
            for tok, n in re.findall(r"iVar1 == (0x[0-9a-f]+)\)\)? \{\s*return (\d+);", body):
                vals.setdefault(int(n), linux_names.get(tok, ""))
            if vals and sorted(vals) == list(range(len(vals))) and all(vals.values()):
                enums["EnvoyAssignment"] = [vals[k] for k in range(len(vals))]
    if set(enums) != {"Difficulty", "Aggressiveness", "CrisisType", "TechScaling", "Scaling", "EnvoyAssignment"}:
        failures.append(f"galaxy settings enums: {sorted(enums)}")
    result["enums"] = enums
    print("galaxy settings enums:", enums)

    # Species rights and modification, from the code that uses them.
    layouts = json.loads((OUT / "win_layouts.json").read_text(encoding="utf-8"))["layouts"]
    cmds = json.loads((OUT / "sdk.json").read_text(encoding="utf-8")).get("commands", [])
    rights_vt = next((c["vtable"] for c in cmds if c.get("token_name") == "set_species_right_command"), None)

    # CCountry::GetSpeciesRightsModule, inlined into CCountrySetSpeciesRightsCommand::IsValid: the
    # member is loaded, a virtual check on it decides, and the same member is loaded again (else a
    # null object)
    module = set()
    if rights_vt:
        ins = im.disasm_fn(slot_fn(im, rights_vt, 8), 0x800)
        ops = [f"{i.mnemonic} {i.op_str}" for i in ins]
        for k in range(len(ops) - 5):
            m = re.match(r"^mov rcx, qword ptr \[(r\w+) \+ (0x[0-9a-f]+)\]$", ops[k])
            if (m and ops[k + 1] == "mov rax, qword ptr [rcx]" and ops[k + 2].startswith("call qword ptr [rax + ")
                    and ops[k + 3] == "test al, al" and ops[k + 4].startswith("je ")
                    and ops[k + 5] == f"mov rcx, qword ptr [{m.group(1)} + {m.group(2)}]"):
                module.add(int(m.group(2), 16))
    if len(module) != 1:
        failures.append(f"CCountry species rights module: {sorted(module)}")
    else:
        result["fields"]["CCountry_species_rights_module"] = module.pop()
        print(f"CCountry species rights module +0x{result['fields']['CCountry_species_rights_module']:X}")

    # CSpeciesRightsCountryConfiguration::CopySettingsFrom: per category `mov R, [rdx + P]; cmp [this
    # + P], R; mov dword ptr [this + D], eax` stamps the date the category may change again. Reached
    # from the rights command's vtable (its Execute calls it)
    pairs = {}
    if rights_vt:
        seen = set()
        for slot in range(4, 24):
            f = slot_fn(im, rights_vt, slot)
            for g in [f] + [int(i.op_str, 16) - im.ib for i in im.disasm_fn(f, 0x1000)
                            if i.mnemonic == "call" and i.op_str.startswith("0x")]:
                if g in seen or not (im.text0 <= g < im.text1):
                    continue
                seen.add(g)
                ops = [f"{i.mnemonic} {i.op_str}" for i in im.disasm_fn(g, 0x600)]
                found = {}
                for k in range(len(ops) - 3):
                    a = re.match(r"^mov (r\w+), qword ptr \[rdx \+ (0x[0-9a-f]+)\]$", ops[k])
                    if not a:
                        continue
                    b = re.match(r"^cmp qword ptr \[(r\w+) \+ (0x[0-9a-f]+)\], (r\w+)$", ops[k + 1])
                    st = k + 3 if ops[k + 2].startswith("je ") and k + 3 < len(ops) else k + 2
                    d = re.match(r"^mov dword ptr \[(r\w+) \+ (0x[0-9a-f]+)\], eax$", ops[st])
                    if b and d and b.group(2) == a.group(2) and b.group(3) == a.group(1) and b.group(1) == d.group(1):
                        found.setdefault(int(a.group(2), 16), int(d.group(2), 16))
                if len(found) >= 6:
                    pairs[g] = found
    conf = layouts.get("CSpeciesRightsCountryConfiguration::WriteMembers", {})
    names = {}
    for fld in conf.get("fields", []):
        if fld.get("found") and not fld["name"].startswith("former_"):
            names.setdefault(fld["win_off"], fld["name"])
    if len(pairs) != 1:
        failures.append(f"CSpeciesRightsCountryConfiguration::CopySettingsFrom: {[hex(g) for g in pairs]}")
    else:
        for ptr_off, date_off in sorted(pairs.popitem()[1].items()):
            if ptr_off in names:
                result["fields"][f"CSpeciesRightsCountryConfiguration_changed_{names[ptr_off]}"] = date_off
        print("species rights change dates:", {k: hex(v) for k, v in result["fields"].items() if "_changed_" in k})
        # the serializer writes these dates in another order than the categories, so pairing by
        # position put the wrong names on them: drop every last_changed_<category> the code contradicts
        bad = []
        for fld in conf.get("fields", []):
            if not fld["name"].startswith("last_changed_"):
                continue
            category = fld["name"][len("last_changed_"):].removesuffix("_type")
            real = result["fields"].get(f"CSpeciesRightsCountryConfiguration_changed_{category}")
            if real is None or real != fld.get("win_off"):
                bad.append(fld["name"])
        if bad:
            result.setdefault("rejected_fields", {})["CSpeciesRightsCountryConfiguration"] = bad
            print("rejected serializer fields:", bad)
    # the right types the configuration points to are written as their key
    key = {fld.get("indirect_off") for fld in conf.get("fields", []) if fld.get("kind") == "string" and fld.get("found")}
    key.discard(None)
    if len(key) != 1:
        failures.append(f"species right type key: {key}")
    else:
        result["fields"]["CSpeciesRightType_key"] = key.pop()
    # every engine call of CSpeciesRightBase::IsAllowed passes the right type's CSpeciesRightBase
    # part: `lea rcx, [type + B]` right before the call
    allowed = funcs.get("CSpeciesRightBase_IsAllowed", {}).get("rva")
    votes = collections.Counter()
    if allowed:
        for site in find_calls_to(im, allowed):
            for i in list(im.md.disasm(im.img[site - 0x30:site + 5], im.ib + site - 0x30)):
                m = re.match(r"^rcx, \[r\w+ \+ (0x[0-9a-f]+)\]$", i.op_str)
                if i.mnemonic == "lea" and m:
                    votes[int(m.group(1), 16)] += 1
    if not votes or (len(votes) > 1 and votes.most_common(2)[1][1] * 4 > votes.most_common(1)[0][1]):
        failures.append(f"CSpeciesRightType right base: {votes}")
    else:
        result["fields"]["CSpeciesRightType_right_base"] = votes.most_common(1)[0][0]
        print(f"species right type: key +0x{result['fields']['CSpeciesRightType_key']:X}, "
              f"CSpeciesRightBase +0x{result['fields']['CSpeciesRightType_right_base']:X}")

    # CTraitSet::WriteMembers: `movsxd R, dword ptr [rcx + N]` count, `mov rax, [set + D]` data,
    # and each trait written as its key `lea rdx, [trait + K]`
    ts = layouts.get("CTraitSet::WriteMembers", {})
    tfn = ts.get("win_fn")
    got = {}
    if tfn:
        for i in im.disasm_fn(tfn, 0x400)[:80]:
            o = f"{i.mnemonic} {i.op_str}"
            m = re.match(r"^movsxd r\w+, dword ptr \[rcx \+ (0x[0-9a-f]+)\]$", o)
            if m and "count" not in got:
                got["count"] = int(m.group(1), 16)
            m = re.match(r"^mov rax, qword ptr \[r\w+ \+ (0x[0-9a-f]+)\]$", o)
            if m and "count" in got and "data" not in got:
                got["data"] = int(m.group(1), 16)
            m = re.match(r"^lea rdx, \[r\w+ \+ (0x[0-9a-f]+)\]$", o)
            if m and "data" in got and "key" not in got:
                got["key"] = int(m.group(1), 16)
    if len(got) != 3:
        failures.append(f"CTraitSet layout: {got}")
    else:
        result["fields"]["CTraitSet_traits_data"] = got["data"]
        result["fields"]["CTraitSet_traits_count"] = got["count"]
        result["fields"]["CTrait_key"] = got["key"]
        print(f"CTraitSet traits data +0x{got['data']:X} count +0x{got['count']:X}; CTrait key +0x{got['key']:X}")

    # the trait database (TGameDatabase<CTraitDatabase>::_pInstance since 4.6.0): the trait array {data, capacity, size}
    # its readers walk
    tdb = next((g for g in (result["globals"].get(k) or (globs.get(k) or {}).get("rva")
                            for k in ("TGameDatabase<CTraitDatabase>::_pInstance", "CTraitDatabase::_pInstance")) if g), None)
    arr = collections.Counter()
    if tdb:
        text = im.img[im.text0:im.text1]
        for m in re.finditer(rb"[\x48\x4C]\x8B[\x05\x0D\x15\x1D\x25\x2D\x35\x3D]", text):
            at = im.text0 + m.start()
            if at + 7 + struct.unpack_from("<i", im.img, at + 3)[0] != tdb:
                continue
            ins = list(im.md.disasm(im.img[at:at + 0x30], im.ib + at))
            reg = ins[0].op_str.split(",")[0]
            loads = [re.match(r"^(\w+), (q|d)word ptr \[" + reg + r" \+ (0x[0-9a-f]+)\]$", i.op_str) for i in ins[1:6]
                     if i.mnemonic in ("mov", "movsxd")]
            q = {int(x.group(3), 16) for x in loads if x and x.group(2) == "q"}
            d = {int(x.group(3), 16) for x in loads if x and x.group(2) == "d"}
            for off in q:
                if off + 0xC in d:
                    arr[off] += 1
    if not arr:
        failures.append("CTraitDatabase trait array: no reader")
    else:
        result["fields"]["CTraitDatabase_traits"] = arr.most_common(1)[0][0]
        print(f"CTraitDatabase traits at +0x{arr.most_common(1)[0][0]:X} (votes {dict(arr)})")

    # NSpeciesModification::SSpeciesColonyPair: the element vtable the special project's colony list
    # is built of
    pair = layouts.get("NSpeciesModification::SSpeciesColonyPair::WriteMembers", {})
    pvt = (pair.get("vtables") or [[None]])[0][0]
    if pvt is None:
        failures.append("SSpeciesColonyPair vtable")
    else:
        result["vtables"]["NSpeciesModification_SSpeciesColonyPair"] = pvt
        print(f"SSpeciesColonyPair vtable 0x{pvt:X}")

    perf_layouts(im, funcs, globs, result, failures)
    country_relics(im, result, failures)

    have = set(result["globals"]) | set(globs)
    failures += [f"{sym}: not located" for sym in REQUIRED if sym not in have]
    for sym in REQUIRED:
        if sym in result["globals"]:
            print(f"  {sym}: 0x{result['globals'][sym]:X}")

    (OUT / "anchors.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    if failures:
        print("FAILED:", *failures, sep="\n  ")
        sys.exit(1)


if __name__ == "__main__":
    main()
