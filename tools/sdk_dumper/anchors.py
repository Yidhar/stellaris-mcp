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


def prescripted_design_array(ins, playable_index):
    """Use the array whose elements feed the menu's IsPlayable loop.

    In 4.6.2 the constructor's trailing arrays include the user designs
    and another list, while the prescripted designs live much earlier.
    """
    before = ins[max(0, playable_index - 24):playable_index]
    for n, load in reversed(list(enumerate(before))):
        m = re.fullmatch(r"(r\w+), qword ptr \[(r\w+) \+ (0x[0-9a-f]+)\]", load.op_str)
        if load.mnemonic != "mov" or not m:
            continue
        data, db, disp = m.groups()
        base = int(disp, 16) - 8
        if base < 0 or not any(f"[{data} + " in i.op_str and "*8]" in i.op_str for i in before[n+1:]):
            continue
        if any(f"dword ptr [{db} + {base + 0x14:#x}]" in i.op_str for i in before[:n]):
            return base
    return None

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



def sensor_storm_layout(im, fn, result, globs):
    """The exact joined pass, the rule index read at its selector and the storm leaf's virtual table."""
    def check(ok, what):
        if not ok:
            raise Fail("daily sensor: " + what)

    def unique(xs, what):
        check(len(xs) == 1, f"{what}: {xs}")
        return xs[0]

    def glob(name):
        p = result["globals"].get(name, globs.get(name, {}).get("rva"))
        check(p, "missing " + name)
        return p

    def field(name):
        p = result["fields"].get(name)
        check(p is not None, "missing " + name)
        return p

    def position(ins, name):
        site = fn(name)
        return unique([k for k, i in enumerate(ins) if rva(im, i) == site], name)

    rule = fn("CGameRules_CanForceSeeFleetsInSystem")
    country = fn("CCountry_UpdateFleetsInSensorRange")
    parallel = fn("Sensor_ParallelFor")
    storm = fn("CIsInsideStormTrigger_ActualEvaluate")
    # A stale call-site discovery must fail here even when the corresponding
    # target moved or the code was folded between the two dump stages.
    calls = []
    for name, target in (("Rule", rule), ("Serial", country), ("Worker", country), ("Daily", parallel),
                         ("Lookup", fn("CGameRules_Lookup")), ("Evaluate", fn("CScriptedRule_Evaluate"))):
        pc = fn("Sensor_" + name)
        i = next(iter(im.md.disasm(im.img[pc:pc + 15], im.ib + pc, count=1)), None)
        check(i and i.mnemonic == "call" and i.bytes[0] == 0xE8 and i.imm_size == 4 and
              int(i.op_str, 16) - im.ib == target, name + " direct call")
        calls.append((i.size, i.imm_offset, i.bytes[0]))
    width, disp, opcode = unique(sorted(set(calls)), "call layout")

    # MSVC builds the from and this scopes from exactly the same system id.
    # The selector supplies the current rule slot (normal or override).
    ins = im.disasm_fn(rule, 0x800)
    k = position(ins, "Sensor_Lookup")
    ev = position(ins, "Sensor_Evaluate")
    check(k >= 7 and ev == k + 6 and ins[k - 2].mnemonic == "lea" and
          ins[k - 2].disp == field("CGameRules_rule_table") and
          ins[k - 1].mnemonic == "mov" and ins[k - 1].op_str.startswith("edx, 0x") and
          ins[k + 3].op_str == "r8d, r8d", "lookup, rule index, no reason")
    index = int(ins[k - 1].op_str.split(", ")[1], 0)
    check(index > 0, "empty rule index")
    id_offset = field("CGalacticObject_id")
    scope_types = [int(b.op_str.split(", ")[1], 0) for a, b, c in zip(ins, ins[1:], ins[2:])
                   if a.mnemonic == "mov" and a.op_str.startswith("eax, dword ptr [rsi + ") and a.disp == id_offset
                   and b.mnemonic == "mov" and b.op_str.startswith("qword ptr [r") and b.op_str.endswith(", 0x80")
                   and c.mnemonic == "mov" and c.op_str.endswith("], eax")
                   and c.disp - b.disp == field("CEventScope_id") - field("CEventScope_type")]
    check(len(scope_types) == 2 and scope_types[0] == scope_types[1], "system scope pair")

    # The global state and both parts of the system array are loaded together.
    ins = im.disasm_fn(country, 0x200)
    n = position(ins, "Sensor_Rule")
    check(n >= 2 and rip_target(im, ins[n - 1]) == glob("CGameRules_Instance") and
          rip_target(im, ins[n - 2]) == glob("TPdxNullObject<CGalacticObject>::_pInstance") and
          any(rip_target(im, i) == glob("TPdxRef<CGalacticObject>::_pDatabase")
              for i in ins[:n] if i.op_str.startswith("rdx, qword ptr [rip")), "rules, null and ref database")
    systems, count = unique([(a.disp, b.disp) for g, a, b, c in zip(ins[:n], ins[1:n], ins[2:n], ins[3:n])
                             if g.mnemonic == "mov" and g.op_str.startswith("r15, qword ptr [rip")
                             and rip_target(im, g) == glob("g_CurrentGameState")
                             and a.mnemonic == "mov" and a.op_str.startswith("rbx, qword ptr [r15 + ")
                             and b.mnemonic == "movsxd" and b.op_str.startswith("rax, dword ptr [r15 + ")
                             and c.mnemonic == "lea" and c.op_str == "rdi, [rbx + rax*4]"], "system list")
    check(count - systems == field("CPdxArray_count") - field("CPdxArray_data"), "array stride")
    # The wrapper disables global RNG for the complete dispatch and join.
    ins = im.disasm_fn(parallel, 0x200)
    lock = glob("CRandom_Forbidden")
    edges = [(j, i.op_str.split(", ")[-1]) for j, i in enumerate(ins) if i.mnemonic == "mov"
             and i.op_str.startswith("byte ptr [rip") and rip_target(im, i) == lock]
    check(len(edges) == 2 and edges[0][1] == "1" and edges[1][1] == "dil" and
          any(i.mnemonic == "movzx" and i.op_str.startswith("edi, byte ptr [rip") and rip_target(im, i) == lock
              for i in ins[:edges[0][0]]) and
          fn("Sensor_Run") in calls_of(im, parallel) and
          any(i.mnemonic == "call" and i.op_str == hex(im.ib + fn("Sensor_Run"))
              for i in ins[edges[0][0]:edges[1][0]]), "RNG permission around dispatch and join")

    # Recover the vptr from the actual slot already derived by trigger(), then
    # confirm Evaluate, IsScopeOk, the supported mask, and a real constructor reference.
    slots = result["slots"]
    for method in ("CTrigger_ActualEvaluate", "CTrigger_Evaluate", "CTrigger_IsScopeOk", "CTrigger_GetSupportedScopes"):
        check(method in slots, "missing " + method)
    ptr = re.compile(re.escape(struct.pack("<Q", im.ib + storm)))
    vt = unique([m.start() - 8 * slots["CTrigger_ActualEvaluate"] for m in ptr.finditer(im.img, im.rdata0, im.rdata1)
                 if not m.start() % 8], "storm virtual table")
    check(vt in im.lea_index() and slot_fn(im, vt, slots["CTrigger_Evaluate"]) == fn("CTrigger_Evaluate") and
          slot_fn(im, vt, slots["CTrigger_IsScopeOk"]) == fn("CTrigger_IsScopeOk"), "storm virtual entry")
    getter = slot_fn(im, vt, slots["CTrigger_GetSupportedScopes"])
    mask = im.disasm_fn(getter, 16)
    check(len(mask) == 2 and mask[0].mnemonic == "mov" and mask[0].op_str == f"eax, {scope_types[0]:#x}" and
          mask[1].mnemonic == "ret", "storm system-only scope")
    body = im.disasm_fn(storm, 0x400)
    args = [i.disp for i in body if i.mnemonic == "mov" and
            i.op_str.startswith(("rcx, qword ptr [rsi + ", "r8, qword ptr [rsi + "))]
    check(len(args) == 2 and args[0] == args[1] and
          sum(rip_target(im, i) == glob("TPdxRef<CCosmicStorm>::_pDatabase") for i in body) == 2 and
          any(rip_target(im, i) == glob("TGameDatabase<CStormTypeDatabase>::_pInstance") for i in body),
          "storm type argument and databases")
    return ({"Sensor_RuleIndex": index, "Sensor_Systems": systems, "Sensor_SystemCount": count,
             "Sensor_RuleHead": im.q(rule), "Sensor_UpdateHead": im.q(country),
             "Sensor_ParallelHead": im.q(parallel), "Sensor_CallSize": width, "Sensor_CallDisplacement": disp,
             "Sensor_CallOpcode": opcode, "CIsInsideStormTrigger_vtable": vt, "CIsInsideStormTrigger_argument": args[0]}, {}, {})



def market_rule_layout(im, fn, result):
    """Trace the market rule arguments and the earlier caller's stack frame from the active binary."""
    def check(ok, why):
        if not ok:
            raise Fail("market rule: " + why)

    def one(xs, why):
        xs = set(xs)
        check(len(xs) == 1, f"{why}: {xs}")
        return xs.pop()

    def ins(name):
        return im.disasm_fn(fn(name), 0x4000)

    def texts(seq):
        return [x.mnemonic + ' ' + x.op_str for x in seq]

    def field(seq, expr):
        matches = [int(m[1], 0) for a in texts(seq) if (m := re.fullmatch(expr, a))]
        return one(matches, expr)

    def site(seq, name):
        return one([n for n, x in enumerate(seq) if rva(im, x) == fn(name)], name)

    def branch(name, dest, jump=False):
        pc = fn(name)
        opcode = 0xe9 if jump else 0xe8
        check(im.img[pc] == opcode and pc + 5 + struct.unpack_from("<i", im.img, pc+1)[0] == fn(dest), name)
        return 5

    v = result["slots"]
    fields = {}
    # Independent of compiler function ordering: the ActualEvaluate slot
    # derived by the trigger group must also belong to this base class.
    def vtable(name):
        f = fn(name)
        needle = struct.pack("<Q", im.ib + f)
        ats = []
        p = im.img.find(needle, im.rdata0, im.rdata1)
        while p >= 0:
            vt = p - 8 * v["CTrigger_ActualEvaluate"]
            if (vt % 8 == 0 and im.rdata0 <= vt < im.rdata1 - 8 * v["CTrigger_IsScopeOk"] and
                    im.q(vt + 8 * v["CTrigger_Evaluate"]) == im.ib + fn("CTrigger_Evaluate") and
                    im.q(vt + 8 * v["CTrigger_IsScopeOk"]) == im.ib + fn("CTrigger_IsScopeOk")):
                ats.append(vt)
            p = im.img.find(needle, p+1, im.rdata1)
        return one(ats, name + " vtable")

    for leaf in ("CIsCountryTypeTrigger", "CHasCivicTrigger", "CHasValidCivicTrigger",
                 "CHasCrisisPerkTrigger", "CScriptedTrigger"):
        fields["Market_" + leaf + "_vtable"] = vtable(leaf + "_ActualEvaluate")

    zero = im.ib + fn("Market_ZeroMask")
    for vt in (fields["Market_CScriptedTrigger_vtable"], result["fields"]["CAndTrigger_vtable"]):
        check(im.q(vt + 8 * v["CTrigger_GetSupportedScopes"]) == zero, "unexpected wrapper scope mask")
    script = ins("CScriptedTrigger_ActualEvaluate")
    gate = [s for a, s, t in zip(script, script[1:], script[2:]) if a.mnemonic == "call" and
            a.op_str.startswith("qword ptr [rax + ") and a.disp == v["CTrigger_Evaluate"] * 8 and s.mnemonic == "cmp" and
            s.op_str.startswith("byte ptr [rbx + ") and s.disp == result["fields"]["CScriptedTrigger_mode"] and
            t.mnemonic == "jne"]
    direct = one([int(x.op_str.split(", ")[1], 0) for x in gate], "direct script comparison")
    check(f"cmp al, {direct}" in texts(script[:16]), "script mode branch changed")
    fields["Market_script_direct"] = direct

    buy = "CCanBuyOnMarketTrigger_ActualEvaluate"
    valid = "CMarket_IsValidResource"
    rule = "CGameRules_EvaluateWithCountryAsThis"
    perk = "CHasCrisisPerkTrigger_ActualEvaluate"
    query = ins(valid)
    i = site(query, "Market_Query")
    pre = texts(query[i-4:i])
    check(i > 4 and pre[:2] == ["xor r9d, r9d", "mov r8, rdi"] and
          pre[2].startswith("lea edx, [r9 + ") and pre[3].startswith("mov rcx, qword ptr [rip ") and
          im.rip_target(query[i-1]) == result["globals"]["CGameRules_Instance"] and
          texts(query[i+1:i+2]) == ["test al, al"], "market country/enum or reason changed")
    fields["Market_rule_index"] = query[i-2].disp
    check(0 < fields["Market_rule_index"] < 0x10000, "rule enum outside range")
    wrapper = ins(rule)
    j = site(wrapper, "Market_Lookup")
    check(texts(wrapper[10:14]) == ["mov r14, r9", "mov r15, r8", "movsxd rsi, edx", "mov r13, rcx"] and
          texts(wrapper[j-2:j]) == [f"lea rcx, [r13 + {result['fields']['CGameRules_rule_table']:#x}]", "mov edx, esi"] and
          texts(wrapper[j+1:j+4]) == ["mov byte ptr [rsp + 0x20], 0", "xor r9d, r9d", "mov r8, r14"] and
          site(wrapper, "Market_Evaluate") == j+6 and texts(wrapper[j+7:j+8]) == ["movzx edi, al"],
          "EvaluateWithCountryAsThis ABI changed")
    lookup = ins("CGameRules_Lookup")
    check(lookup[0].mnemonic == "cmp" and lookup[0].op_str.startswith("qword ptr [rip + ") and
          lookup[0].op_str.endswith(", 0"), "override guard missing")
    override = im.rip_target(lookup[0])
    lo, hi = data_range(im)
    check(override and lo <= override < hi, "override guard outside .data")

    # The Market::IsValidResource frame must stay intact through this
    # nested call. Include entry return, every push, and the local allocation.
    adjust = [x for x in query[:i] if x.mnemonic in ("push", "pop") or x.op_str.startswith("rsp, ")]
    check(texts(adjust[:-1]) == ["push rbp", "push r12", "push r13", "push r14", "push r15"] and
          adjust[-1].mnemonic == "sub" and adjust[-1].op_str.startswith("rsp, 0x") and
          "mov rdi, r8" in texts(query[:20]) and "mov rsi, rcx" in texts(query[:20]),
          "resource frame changed")
    parent = len(adjust) * 8 + int(adjust[-1].op_str.split(", ")[1], 0)
    check(parent % 16 == 0, "unaligned country return")
    fields["Market_parent_return"] = parent
    resource = ins(buy)
    j = site(resource, "Market_Resource")
    check(texts(resource[j-4:j]) == ["mov r8, rax", "mov rcx, rbx", "mov qword ptr [rsp + 0x20], 0", "xor r9d, r9d"],
          "can_buy_on_market resource arguments changed")
    calls = [("Market_Resource", valid), ("Market_Query", rule), ("Market_Lookup", "CGameRules_Lookup"),
             ("Market_Evaluate", "CScriptedRule_Evaluate")]
    for kind in ("Ordinary", "Power", "Upgrade"):
        name = "Market_" + kind
        pc = fn(name)
        seq = im.disasm_fn(im.primary(im.fn_of(pc)), 0x4000)
        j = site(seq, name)
        stores = {x.disp for x in seq[max(0, j-14):j] if x.mnemonic == "mov" and
                  re.match(r"^(dword|qword) ptr \[rsp \+ ", x.op_str)}
        check(set(range(0x20,0x50,8)) <= stores, "candidate stack arguments: " + kind)
        calls.append((name, "Auto_Candidates"))
    fields["Market_call_size"] = one([branch(k, f) for k, f in calls], "call encoding")
    branch("Market_PerkTail", "CCountry_HasCrisisPerk", True)
    fields["Market_call_opcode"] = one([im.img[fn(k)] for k, _ in calls], "market call opcode")
    fields["Market_jump_opcode"] = im.img[fn("Market_PerkTail")]
    fields["Market_rel32_offset"] = fields["Market_call_size"] - struct.calcsize("<i")

    # These four independently resolved predicates must agree on the
    # location of their single immutable definition reference.
    tp = ins("CIsCountryTypeTrigger_ActualEvaluate")
    c = ins("CHasCivicTrigger_ActualEvaluate")
    vc = ins("CHasValidCivicTrigger_ActualEvaluate")
    pk = ins(perk)
    D = r"(0x[0-9a-f]+|\d+)"
    arg = [field(tp,r"mov rcx, qword ptr \[r8 \+ "+D+r"\]"),
           field(c,r"mov rdx, qword ptr \[rdi \+ "+D+r"\]"),
           field(vc,r"mov rdx, qword ptr \[rsi \+ "+D+r"\]"),
           field(pk,r"mov rdx, qword ptr \[rbx \+ "+D+r"\]")]
    fields["Market_predicate_definition"] = one(arg, "predicate argument")
    fields["Market_country_type"] = one([
        field(tp,r"cmp qword ptr \[rax \+ "+D+r"\], rcx"),
        field(c,r"mov rcx, qword ptr \[rbx \+ "+D+r"\]"),
        field(vc,r"mov rcx, qword ptr \[rbx \+ "+D+r"\]")], "country type")
    fields["Market_country_government"] = one([
        field(c,r"mov rbx, qword ptr \[rbx \+ "+D+r"\]"),
        field(vc,r"mov rdi, qword ptr \[rbx \+ "+D+r"\]")], "country government")
    gov = ins("CGovernment_HasCivic")
    crisis = ins("CCountry_HasCrisisPerk")
    check("cmp qword ptr [rax], rdx" in texts(gov) and "cmp qword ptr [rax], r10" in texts(crisis) and
          "lea r11, [r8 + rax*8]" in texts(crisis), "membership traversal changed")
    fields["Market_country_crisis"] = field(crisis, r"mov rax, qword ptr \[rcx \+ "+D+r"\]")
    fields["Market_civic_data"] = field(gov,r"mov rax, qword ptr \[rcx \+ "+D+r"\]")
    fields["Market_civic_count"] = field(gov,r"movsxd rax, dword ptr \[rcx \+ "+D+r"\]")
    fields["Market_level_data"] = field(crisis,r"mov r8, qword ptr \[rax \+ "+D+r"\]")
    fields["Market_level_count"] = field(crisis,r"movsxd rax, dword ptr \[rax \+ "+D+r"\]")
    for kind in ("civic","level"):
        check(fields[f"Market_{kind}_count"] - fields[f"Market_{kind}_data"] ==
              result["fields"]["CPdxArray_count"] - result["fields"]["CPdxArray_data"],
              kind + " list layout changed")

    # Known script shapes, not ordinals of engine code. This list is a restriction
    # on the pure subset only. A recognized shape still needs every predicate
    # to pass the native class, virtual slot and effective-input checks.
    for variant, leaves in (
        ("base", "type civic civic civic civic civic"),
        ("extended", "type type type valid valid valid valid valid perk")):
        for kind in ("type","civic","valid","perk"):
            fields[f"Market_{variant}_{kind}"] = leaves.split().count(kind)

    # Preserve an exact byte check of the ABI-critical regions. Include
    # each entry to the end of its guarded call, and both sides of the
    # crisis-perk tail. Entire leaf bodies are hashed, not just their first bytes.
    for tag, name, stop in (("buy",buy,"Market_Resource"), ("resource",valid,"Market_Query"),
                            ("country",rule,"Market_Evaluate"), ("perk",perk,"Market_PerkTail"),
                            ("check_perk","CCountry_HasCrisisPerk",None)):
        start = fn(name)
        body = ins(name)
        last = body[site(body, stop)] if stop else body[-1]
        length = rva(im,last) + last.size - start
        check(8 <= length <= 0x4000, "invalid code extent: " + name)
        h = 2166136261
        for b in im.img[start:start+length]:
            h = ((h ^ b) * 16777619) & 0xffffffff
        fields[f"Market_{tag}_bytes"] = length
        fields[f"Market_{tag}_fingerprint"] = h
    return fields, {}, {"CGameRules_override": override}


def combat_targets_layout(im, fn):
    """Keep the descriptor's pool, the notify loop and the immediate join tied to the same path."""
    def check(value, why):
        if not value:
            raise Fail("combat target dispatch: " + why)

    def at(name):
        return fn("CombatTargets_" + name)

    def lines(name):
        return im.disasm_fn(at(name), 0x2000)

    def site(body, label):
        where = [j for j, x in enumerate(body) if rva(im, x) == at(label)]
        check(len(where)==1 and where[0]>=5, label + " is not in the expected body")
        return where[0]

    def text(i):
        return i.mnemonic + " " + i.op_str

    def jump(i):
        return int(i.op_str,16)-im.ib if i.op_str.startswith("0x") else None

    # All six direct calls must still point to the correct target. Return PCs
    # are site + call_size. No copied Windows addresses or field offsets.
    queue = fn("CPdxSignalQueue_Notify")
    shapes = set()
    for label,target in (("Micro",at("Build")), ("Parallel",at("Run")), ("Publish",at("AddTasks")),
                         ("NotifyAll",queue), ("NotifyOne",queue), ("Wait",fn("CPdxTask_Wait"))):
        pc=at(label)
        ins=next(iter(im.md.disasm(im.img[pc:pc+15], im.ib+pc, count=1)), None)
        check(ins and ins.mnemonic=="call" and jump(ins)==target and ins.bytes[0]==0xe8 and ins.imm_size==4,
              label+" rel32")
        shapes.add((ins.size,ins.imm_offset,ins.bytes[0]))
    check(len(shapes)==1,"call layout")
    width,disp,opcode = shapes.pop()

    run=lines("Run")
    post=site(run,"Publish")
    wait=site(run,"Wait")
    check(post<wait and text(run[post-3])=="mov r9d, r14d" and
          text(run[post-2]).startswith("lea rdx, [") and text(run[post-1]).startswith("mov rcx, qword ptr [rip") and
          text(run[post-4]).startswith("mov qword ptr [rsp + ") and text(run[post-6]).startswith("mov dword ptr [rsp + "),
          "publisher ABI")
    pool=int(run[post-6].op_str.split(", ")[1],0)
    check(pool==1 and text(run[wait-1])=="mov rcx, rbx" and run[wait-2].mnemonic=="call" and
          text(run[wait+1])=="add rdi, 8" and text(run[wait+2])=="cmp rdi, rsi" and
          run[wait+3].mnemonic=="jne" and jump(run[wait+3])==rva(im,run[wait-4]),
          "pool or claim/wait loop")

    add=lines("AddTasks")
    broad=site(add,"NotifyAll")
    one=site(add,"NotifyOne")
    check(one==broad+5 and text(add[broad-2])=="mov edx, r12d" and text(add[broad-1])=="mov rcx, rbx" and
          text(add[broad-4]).startswith("cmp edi, eax") and add[broad-3].mnemonic=="jl" and
          jump(add[broad-3])==rva(im,add[broad+1]) and
          text(add[one-2])=="xor edx, edx" and text(add[one-1])=="mov rcx, rbx" and
          text(add[one+1])=="sub rdi, r12" and add[one+2].mnemonic=="jne" and
          jump(add[one+2])==rva(im,add[one-2]),"one/all mode or loop")
    check(sum(text(x)=="mov r12d, 1" for x in add[:broad])==1 and
          sum(text(x)=="mov r14d, r9d" for x in add[:broad])==1,"one or task count")
    fields = {"CombatTargets_call_size":width,"CombatTargets_call_opcode":opcode,
              "CombatTargets_call_disp":disp,"CombatTargets_pool":pool,
              }
    queue_body=im.disasm_fn(queue,0x200)
    num=[i.disp for i in queue_body[:12] if text(i).startswith("movsxd rax, dword ptr [rcx + ")]
    count=[i.disp for i in add[broad-8:broad] if text(i).startswith("mov eax, dword ptr [rbx + ")]
    check(len(num)==1 and num==count, "worker count at producer and signal array")
    all_mode=[int(i.op_str.split(", ")[-1],0) for i in add[:broad] if text(i).startswith("mov r12d, ")]
    check(len(all_mode)==1 and any(text(i)=="cmp edx, "+str(all_mode[0]) for i in queue_body),
          "broadcast mode")
    check(any(text(i)=="test edx, edx" for i in queue_body[:16]) and text(add[one-2])=="xor edx, edx", "zero mode")
    fields["CombatTargets_pool_count"] = num[0]
    fields["CombatTargets_mode_one"] = 0
    fields["CombatTargets_mode_all"] = all_mode[0]
    # Before installing any of the hot hooks, require a live, matching worker group.
    # Use both readers: Build uses the capacity to partition work, Add to select its path.
    scheduler = im.rip_target(run[post-1])
    build = lines("Build")
    limits = [i.disp for k,x in enumerate(build) if im.rip_target(x) == scheduler and
              text(x).startswith("mov rax, qword ptr [rip") for i in build[k+1:k+14]
              if text(i).startswith("mov ecx, dword ptr [rax + ")]
    choices = [int(x.op_str.split(", ")[1],0) for k,x in enumerate(add[:broad-2])
               if text(x).startswith("mov eax, 0x") and text(add[k+1]) == "cmp ecx, "+str(pool)
               and add[k+2].mnemonic == "je"]
    check(scheduler and len(limits)==1 and len(choices)==2 and choices[0]==limits[0] and
          choices[0]>choices[1]>0, "scheduler, worker group and capacity")
    fields["CombatTargets_scheduler"] = scheduler
    fields["CombatTargets_workers"] = choices[0]
    fields["CombatTargets_group"] = choices[1]
    for label in ("CombatTargets_Build", "CombatTargets_Run", "CombatTargets_AddTasks",
                  "CPdxSignalQueue_Notify", "CPdxTask_Wait"):
        start = fn(label)
        end = im.fend[start]
        while end in im.fend and im.primary(end) == start:
            end = im.fend[end]
        size = end-start
        check(16 <= size < 0x6000, "body length "+label)
        h = 2166136261
        for v in im.img[start:start+size]:
            h = ((h ^ v)*16777619) & 0xffffffff
        fields[label + "_bytes"] = size
        fields[label + "_fingerprint"] = h
    return fields, {}, {}


def fleet_source_layout(im, fn):
    """Weekly AI source sharing. Require both producer and consumer evidence."""
    prefix = "FleetSource_"
    fields = {}

    def check(ok, what):
        if not ok:
            raise Fail("fleet source: " + what)

    def record(name, *values):
        check(len(values) > 0 and all(v == values[0] and v is not None for v in values), name)
        fields[prefix + name] = values[0]
        return values[0]

    def rkey(name):
        return fn(name if name.startswith(("FleetBypass_", "AuraFleet_")) else prefix + name)

    def code(name):
        start = rkey(name)
        check(start in im.fend, name + " missing function entry")
        end = im.fend[start]
        while end in im.fend and im.primary(end) == start:
            end = im.fend[end]
        check(16 <= end - start < 0x6000, name + " function extent")
        return start, end

    def body(name):
        start, end = code(name)
        return list(im.md.disasm(im.img[start:end], im.ib + start))

    def fmt(i):
        return i.mnemonic + " " + i.op_str

    def where(items, predicate, label):
        ix = [n for n, x in enumerate(items) if predicate(x)]
        check(len(ix) == 1, label + " not unique")
        return ix[0]

    def loc(items, rx):
        return where(items, lambda x: re.fullmatch(rx, fmt(x)), rx)

    def field(items, rx):
        return items[loc(items, rx)].disp

    def target(x):
        return int(x.op_str,16) - im.ib if x.op_str.startswith("0x") else None

    for label, name in (("Minister","Minister"), ("Assign","Assign"), ("Calc","Calc"),
                        ("Lookup","Lookup"), ("Slow","Slow"), ("Hostile","Hostile"),
                        ("AuraHostile","AuraFleet_Hostile"), ("Kernel","FleetBypass_Search"),
                        ("Finish","FleetBypass_Finish"), ("CachedRelation","CachedRelation"),
                        ("AccessRaw","AccessRaw")):
        start, end = code(name)
        h = 2166136261
        for v in im.img[start:end]:
            h = ((h ^ v) * 16777619) & 0xffffffff
        record(label + "_bytes", end - start)
        record(label + "_fingerprint", h)

    shapes = set()
    for site, caller, callee in (
        ("assign","Try","Assign"), ("calc","Assign","Calc"),
        ("lookup","Select","Lookup"), ("kernel","FleetBypass_Hyperlane","FleetBypass_Search"),
        ("relation","CanUseLane","CachedRelation"), ("access","CheckSystem","AccessCached")):
        items = body(caller)
        i = items[where(items, lambda x: rva(im,x) == rkey(site), site)]
        check(i.mnemonic == "call" and target(i) == rkey(callee) and i.bytes[0] == 0xe8 and
              i.imm_size == 4, site + " destination")
        shapes.add((i.size, i.imm_offset, i.bytes[0]))
        record(site + "Ret", rva(im,i) + i.size)
    check(len(shapes)==1, "call form")
    size, disp, op = shapes.pop()
    record("callSize", size)
    record("callDisp", disp)
    record("callOpcode", op)

    # At the AI lookup call, the live fleet is still in the stack slot
    # whose bytes were hashed. The descriptor itself points to NullFleet.
    sel = body("Select")
    j = where(sel, lambda x: rva(im,x) == rkey("lookup"), "lookup")
    ix = where(sel[:j], lambda x: fmt(x) == "movzx eax, bl", "candidate pointer hash")
    h = sel[ix-1]
    check(re.fullmatch(r"mov qword ptr \[rsp \+ \w+\], rbx", fmt(h)) and
          fmt(sel[ix]) == "movzx eax, bl" and fmt(sel[ix+1]) == "xor eax, 0x811c9dc5" and
          any(re.fullmatch(r"cmp dword ptr \[rbx \+ \w+\], r8d", fmt(x)) for x in sel[max(0,ix-9):ix]),
          "full fleet reference and spill")
    check(all(not (fmt(x).split(",")[0].endswith(f"[rsp + {hex(h.disp)}]") and
                   x.mnemonic.startswith("mov")) and
              not re.match(r"^(push|pop|sub rsp|add rsp|lea rsp)",fmt(x)) for x in sel[ix:j]),
          "candidate slot overwritten")
    check(j>24 and fmt(sel[j-3])=="mov r8, rsi" and sel[j-4].disp == 4*8 and
          sel[j-5].disp == 5*8 and h.disp == 6*8,"Win64 six-argument AI call")
    record("stackFleet", h.disp + 8)
    record("lookupMode", int(sel[j-5].op_str.split(", ")[-1],0))
    check(fields[prefix+"lookupMode"]==2, "AI no-heuristic path mode")
    constructors = [x for x in sel[j-24:j] if fmt(x).startswith("mov rax, qword ptr [rip")]
    check(len(constructors)==2, "two null objects")
    dummies = [im.rip_target(x) for x in constructors]
    find = body("FleetBypass_FindPath")
    hyper = body("FleetBypass_Hyperlane")
    check(all(x is not None and not im.text0<=x<im.text1 and x<len(im.img) for x in dummies)
          and dummies[0] != dummies[1], "null globals")
    check(any(im.rip_target(i)==dummies[0] and fmt(i).startswith("mov rdx,") for i in find)
          and sum(im.rip_target(i)==dummies[1] for i in hyper)==2, "independent null references")
    record("dummyFleet", dummies[0])
    record("dummyCountry", dummies[1])

    cost = body("Cost")
    offset = field(cost,r"mov eax, dword ptr \[rcx \+ \w+\]")
    record("dataFlags", offset, field(body("FleetBypass_ValidateEdge"),r"mov eax, dword ptr \[r9 \+ \w+\]"))
    record("dataCountry",field(cost,r"mov rcx, qword ptr \[rcx \+ \w+\]"))
    record("dataCloak",field(cost,r"mov r8d, dword ptr \[rcx \+ \w+\]"))
    k = where(hyper,lambda x:rva(im,x)==rkey("kernel"), "kernel caller")
    expect = [fmt(i) for i in hyper[k-5:k]]
    check(k>5 and expect[0]=="mov r9, rdi" and expect[1].startswith("mov qword ptr [rsp + ") and
          expect[2].startswith("lea rax, [rsp + ") and expect[3].startswith("mov qword ptr [rsp + ") and
          expect[4].startswith("mov qword ptr [rsp + "), "access object ABI")
    levels = [x.disp for x in hyper[:k] if re.fullmatch(r"mov dword ptr \[rsp \+ \w+\], r8d",fmt(x))]
    check(len(levels)==2 and levels[0]==levels[1] and hyper[k-4].disp==hyper[k-3].disp, "access field")
    record("ownerFlags", levels[1]-hyper[k-3].disp)
    kernel = body("FleetBypass_Search")
    i = loc(kernel[:32],"inc r15d")
    check(i>0 and fmt(kernel[i-1]).startswith("mov r15d, dword ptr [rax + "), "system upper bound")
    record("maxSystem", kernel[i-1].disp)
    closing = [i for i,x in enumerate(kernel) if fmt(x)=="mov byte ptr [r14 + r8*4], 2"]
    check(len(closing)==1 and fmt(kernel[closing[0]+3])=="mov rcx, qword ptr [r13]" and
          fmt(kernel[closing[0]+4]).startswith("cmp rcx, qword ptr [rbp + ") and
          kernel[closing[0]+5].mnemonic=="je", "close before goal test")
    check(any(fmt(x)=="mov byte ptr [r15], 2" for x in kernel), "denied nodes also close")
    negative = [x.op_str.split(", ")[1] for x in kernel if re.fullmatch(r"mov qword ptr \[(?:r8|rbx)\], (?:0x\w+|-\w+)",fmt(x))]
    check(len(negative)==2 and negative[0]==negative[1],"failure sentinel")
    raw = int(negative[0],0)
    raw = raw - (1<<64) if raw >= (1<<63) else raw
    check(raw<0 and f"cmp rbx, -{hex(-raw)}" in [fmt(x) for x in hyper], "negative return")
    record("failureMagnitude",-raw)

    lookup = body("Lookup")
    cache = body("CacheFind")
    record("cacheEntries",field(cache,r"mov edi, dword ptr \[rcx \+ \w+\]"),
           field(lookup,r"movsxd rdi, dword ptr \[rsi \+ \w+\]"))
    record("cacheQueries",field(cache,r"inc dword ptr \[rcx \+ \w+\]"))
    record("cacheHits",field(cache,r"inc dword ptr \[r11 \+ \w+\]"))
    record("cacheData",field(cache,r"mov rsi, qword ptr \[rcx \+ \w+\]"),
           field(lookup,r"add rdi, qword ptr \[rsi \+ \w+\]"))
    a = loc(cache,r"imul rbx, rax, \w+")
    stride=record("itemSize",int(cache[a].op_str.split(", ")[-1],0),
                  int(lookup[loc(lookup,r"imul rdi, rdi, \w+")].op_str.split(", ")[-1],0))
    keys=[x.disp for x in cache[a:] if "[rbx + rsi + " in x.op_str]
    key=field(cache,r"movzx ebp, byte ptr \[rdx \+ \w+\]")
    check(keys==[key,key+4,key+8,key+12] and keys[-1]+4==stride,"AI cache key tuple")
    for label,value in zip(("itemKey","itemFrom","itemTo","itemMode"),keys):
        record(label,value)
    finish = body("FleetBypass_Finish")
    record("pathHead",field(finish,r"mov rsi, qword ptr \[rdi \+ \w+\]"),
           field(hyper,r"mov rcx, qword ptr \[rdi \+ \w+\]"))
    tail=record("pathTail",field(hyper,r"mov qword ptr \[rdi \+ \w+\], 0"))
    check(sum(x.disp==tail and fmt(x).startswith("mov qword ptr [rdi + ") for x in finish)==1, "path tail")
    record("pathCount",field(finish,r"mov edx, dword ptr \[rdi \+ \w+\]"),
           field(hyper,r"dec dword ptr \[rdi \+ \w+\]"))
    record("pathKeep",field(hyper,r"cmp byte ptr \[rdi \+ \w+\], 0"))
    check("mov qword ptr [rax], rcx" in [fmt(x) for x in finish] and
          "mov eax, dword ptr [rax + 8]" in [fmt(x) for x in finish], "packed system and method")
    record("stepID",0)
    record("stepMethod",4)
    record("stepPrev",field(finish,r"mov qword ptr \[rax \+ \w+\], r14"),
           field(hyper,r"mov qword ptr \[rax \+ \w+\], 0"))
    record("stepNext",field(finish,r"mov qword ptr \[rax \+ \w+\], rsi"),
           field(hyper,r"mov rax, qword ptr \[rcx \+ \w+\]"))
    record("stepFlag",field(finish,r"mov byte ptr \[rax \+ \w+\], r14b"),
           field(hyper,r"mov byte ptr \[rcx \+ \w+\], 1"))
    relation = body("CachedRelation")
    friendly = body("Friendly")
    rel = field(relation,r"cmp eax, dword ptr \[rbx \+ \w+\]")
    record("relationCount",rel,field(friendly,r"cmp eax, dword ptr \[rbx \+ \w+\]"))
    record("relationData",field(relation,r"mov rax, qword ptr \[rbx \+ \w+\]"),
           field(friendly,r"mov rax, qword ptr \[rbx \+ \w+\]"))
    record("systemCount",field(body("HostileCached"),r"cmp eax, dword ptr \[rdi \+ \w+\]"),
           field(body("AccessCached"),r"cmp eax, dword ptr \[rdi \+ \w+\]"))
    record("bypassCount",field(body("BypassAccess"),r"cmp eax, dword ptr \[rdi \+ \w+\]"))
    hostile=body("AuraFleet_Hostile")
    ov = where(hostile,lambda x: re.fullmatch(r"cmp byte ptr \[rip [+-] \w+\], 0",fmt(x)) is not None
               and hostile.index(x)+5<len(hostile) and fmt(hostile[hostile.index(x)+5]).startswith("mov byte ptr [rip"),
               "hostility override")
    check(hostile[ov+1].mnemonic=="je" and target(hostile[ov+1])>rva(im,hostile[ov+5]) and
          im.rip_target(hostile[ov+5])==im.rip_target(hostile[ov+3]), "override bypass")
    record("hostilityOverride",im.rip_target(hostile[ov]))

    # This is the *post-loop fall-through*, not the source ID rejection.
    # The old goal is never in this path; on success the core goes directly
    # to the native materializer, even if that pop emptied the heap.
    chain=[fmt(x) for x in kernel]
    j=where(kernel,lambda x: re.fullmatch(r"cmp dword ptr \[rbp \+ \w+\], 0",fmt(x)) is not None and
            kernel.index(x)+4<len(kernel) and kernel[kernel.index(x)+3].mnemonic=="jg", "empty heap check")
    check(j>6 and j+6<len(kernel) and
          re.fullmatch(r"mov r15d, dword ptr \[rbp \+ \w+\]",chain[j+1]) and
          re.fullmatch(r"mov r12, qword ptr \[rbp \+ \w+\]",chain[j+2]) and
          re.fullmatch(r"mov rbx, qword ptr \[rbp \+ \w+\]",chain[j+4]) and
          chain[j+5].startswith("mov qword ptr [rbx], ") and
          (int(kernel[j+5].op_str.split(", ")[1],0) & ((1<<64)-1))==(raw & ((1<<64)-1)) and
          all(kernel[k].address+kernel[k].size==kernel[k+1].address for k in range(j,j+5)),
          "exhaustion return protocol")
    back = where(kernel,lambda x: rva(im,x)==target(kernel[j+3]), "next heap pop")
    check(back < closing[0] and re.fullmatch(r"mov eax, dword ptr \[rbp \+ \w+\]",chain[back]) and
          kernel[back].disp==kernel[j].disp and chain[back+1]=="dec eax",
          "heap test / next pop")
    countSave=field(kernel[:32],r"mov dword ptr \[rbp \+ \w+\], r15d")
    nodeSave=field(kernel[:80],r"mov qword ptr \[rbp \+ \w+\], r12")
    slots=loc(kernel[:80],r"lea r14, \[rsp \+ \w+\]")
    nodes=loc(kernel[:80],r"lea r12, \[rsp \+ \w+\]")
    check(slots<nodes<back and countSave==kernel[j+1].disp and nodeSave==kernel[j+2].disp and
          kernel[slots].disp==kernel[nodes].disp and chain[nodes-1]=="sub rsp, rcx" and
          "shl rax, 5" in chain[slots:nodes] and
          all(not (x.mnemonic in ("mov","movzx","lea","pop","xor","add","sub","and","or") and
              x.op_str.split(", ")[0] in ("r14","r14d","r14w","r14b")) for x in kernel[slots+1:j+4]),
          "R12 node array / R14 states / R15D slot count")
    record("exhaustDelta",rva(im,kernel[j+4])-rkey("FleetBypass_Search"))
    record("exhaustCheckDelta",rva(im,kernel[j])-rkey("FleetBypass_Search"))
    record("exhaustResult",kernel[j+4].disp)
    record("exhaustCount",countSave)
    record("exhaustNodes",nodeSave)
    record("heapCount",kernel[j].disp)
    return fields, {}, {}


def fleet_source_ai_layout(im, fn):
    # The module's runtime PRNG cursor is NOT the synced_random_count in a save.
    # Two independent compiler schedules of the per-AI draw must give the same pair.
    def take(values, why):
        values = set(values)
        if len(values) != 1:
            raise Fail("AI path context: " + why)
        return values.pop()

    def text(i):
        return i.mnemonic + " " + i.op_str

    def parse(label):
        return im.disasm_fn(fn("FleetSource_" + label), 0x1800)

    c = parse("Calc")
    ai_id = take((x.disp for j,x in enumerate(c[:-3]) if
                  j>=4 and text(c[j-4])=="call qword ptr [rax + 0x30]" and
                  text(x).startswith("mov r8d, dword ptr [rax + ") and
                  text(c[j+1]) == "mov eax, r8d" and text(c[j+2]) == "and eax, 0xffffff" and
                  text(c[j+3]).startswith("cmp eax, dword ptr [rdx + ")), "country id")
    q = parse("Command")
    queue = take((x.disp+q[j+2].disp for j,x in enumerate(q[:-3]) if
                  text(x).startswith("lea rcx, [rdi + ") and text(q[j+1]).startswith("lea r8, [rsp + ") and
                  text(q[j+2]).startswith("mov edx, dword ptr [rcx + ") and q[j+3].mnemonic == "call"), "queue")
    # Anchor on the AI word loaded via the module and the round constants,
    # never on the serialized AI's layout or a guessed displacement.
    streams = []
    import re
    for m in re.finditer(re.escape(b"\xb3\x85\xd6\x4a"), im.img):
        pos = m.start()
        if not im.text0 < pos < im.text1:
            continue
        begin = im.fn_of(pos)
        if not begin:
            continue
        if b"\xa4\x1d\xe3\x68" not in im.img[pos:pos+48]:
            continue
        lo = max(begin, pos-30)
        for k in range(lo, pos):
            if im.img[k:k+3] not in (b"\x4c\x8b\x50",b"\x4c\x8b\x53",b"\x4c\x8b\x49"):
                continue
            x = list(im.md.disasm(im.img[k:k+120], im.ib+k))
            if len(x)<20 or x[0].disp != 8 or x[1].mnemonic != "mov":
                continue
            reg = x[0].op_str.split(",")[0]
            if reg not in ("r9","r10") or f"dword ptr [{reg} + " not in x[1].op_str:
                continue
            idx = next((i for i in (2,3) if x[i].mnemonic=="imul" and x[i].op_str.endswith(", 0x4ad685b3")),None)
            if idx is None or x[idx].address-im.ib+x[idx].size!=pos+4:
                continue
            second = x[5-idx]
            if second.mnemonic!="mov" or f"dword ptr [{reg} + "not in second.op_str or second.disp!=x[1].disp+4:
                continue
            if not any(text(a).startswith("mov dword ptr ["+reg+" + ") and a.disp==x[1].disp and
                       x[j-1].mnemonic=="lea" and x[j-1].op_str.endswith("+ 1]")for j,a in enumerate(x[:24])):
                continue
            streams.append((x[1].disp,second.disp,reg,idx,begin))
            break
    if len({x[4] for x in streams})<2 or len({x[2:4] for x in streams})<2:
        raise Fail("per-AI random draw sites")
    cursor,seed = take(((a,b) for a,b,*_ in streams),"per-AI cursor and seed")
    s = parse("HostileCached")
    nsys = take((x.disp for j,x in enumerate(s[:-3]) if
                 text(x).startswith("cmp eax, dword ptr [rdi + ") and s[j+1].mnemonic=="jae" and
                 text(s[j+2])=="test esi, esi"), "cached system count")
    lookup = parse("Lookup")
    probe = take((x.disp for x in lookup[:24] if text(x).startswith("movzx eax, byte ptr [rdx + ")), "key byte")
    lane = parse("CanUseLane")
    origin = take((x.disp for x in lane[:20] if text(x).startswith("cmp rdx, qword ptr [r8 + ")), "last jump")
    edge = im.disasm_fn(fn("FleetBypass_ValidateEdge"),0x300)
    hyper = take((1<<int(x.op_str.split(", ")[1],0) for x in edge[:20] if text(x).startswith("shr eax, ")), "lane flag")
    bit = take((1<<int(x.op_str.split(", ")[1],0) for x in parse("Cost")[:18] if text(x).startswith("shr eax, ")), "hostile cost flag")
    if bit!=4 or hyper!=8:raise Fail("fleet query flags")
    return {"FleetSource_aiID":ai_id,"FleetSource_aiRng":cursor,"FleetSource_aiSeed":seed,
            "FleetSource_aiQueue":queue,"FleetSource_systemCount":nsys,"FleetSource_origin":origin,
            "FleetSource_probe":probe,"FleetSource_lane":hyper,"FleetSource_skipHostile":bit}, {}, {}


def decision_prefix_layout(im, fn):
    """Validate the pure ownerless planet rejection in the AI's decision pass."""
    def check(ok,why):
        if not ok:
            raise Fail("decision prefix: "+why)
    def extent(start):
        end=im.fend[start]
        while end in im.fend and im.primary(end)==start:
            end=im.fend[end]
        return end-start
    def body(label):
        start=fn("Decision_"+label)
        return list(im.md.disasm(im.img[start:start+extent(start)],im.ib+start))
    def text(i):
        return i.mnemonic+" "+i.op_str
    def one(items,why):
        check(len(items)==1,why)
        return items[0]
    def first(ins,prefix):
        return one([x for x in ins if text(x).startswith(prefix)],prefix)
    def digest(start,size):
        h=2166136261
        for v in im.img[start:start+size]:
            h=((h^v)*16777619)&0xffffffff
        return h
    fields={}
    calls={}
    for lab,source,target in (("Planet","Outer","Target"),("CarrierTarget","Outer","Target"),
            ("Ask","Target","Allowed"),("Check","Allowed","Potential"),("Resolve","Potential","Effective"),
            ("Get","Potential","Carrier")):
        caller=body(source)
        pc=fn("Decision_"+lab)
        idx=one([k for k,x in enumerate(caller) if rva(im,x)==pc],"call site "+lab)
        op=caller[idx]
        check(op.mnemonic=="call" and op.size==5 and op.bytes[0]==0xe8 and
              int(op.op_str,16)-im.ib==fn("Decision_"+target),"rel32 "+lab)
        calls[lab]=idx
        fields["Decision_call_size"]=op.size
        fields["Decision_call_disp"]=op.imm_offset
        fields["Decision_call_opcode"]=op.bytes[0]
    a=body("Outer");b=body("Target");c=body("Allowed");d=body("Potential");e=body("Effective");g=body("Carrier")
    k=calls["Ask"]
    check(text(b[k-3])=="xor r9d, r9d" and text(b[k-2]).startswith('lea rdx, [rbp - ') and
          text(b[k-1])=="mov rcx, r15" and text(b[k+1])=="test al, al" and b[k+2].mnemonic=="je",
          "target decision and null reason")
    check(text(c[calls["Check"]+1])=="test al, al" and c[calls["Check"]+2].mnemonic=='je' and
          text(d[calls["Get"]+1])=="mov r14, rax" and text(d[calls["Resolve"]-2])=="mov r8, r14",
          "potential and carrier calls")
    # Reject if the release has grown a new early function call, changed either receiver
    # or moved command/technology/script work ahead of the owner requirement.
    jump=one([j for j,x in enumerate(d) if text(x).startswith("cmp byte ptr [rdi + ") and x.op_str.endswith("], 0")],
             "require owner guard")
    reject=one([rva(im,x)for x in d if text(x)=="xor al, al"],"false epilogue")
    match=next(k for k in range(jump+1,len(d)) if text(d[k])=="mov rcx, rbx" and d[k+1].mnemonic=="call")
    chk=[x for x in d[:match]if x.mnemonic=="call"]
    check(len(chk)==6 and [i for i,x in enumerate(chk) if x.op_str.startswith("0x")]==[0,2] and
          [int(x.op_str,16)-im.ib for x in d[:match]if x.mnemonic=="je"].count(reject)==4 and
          int(d[match-1].op_str,16)-im.ib==reject and d[match-1].mnemonic=="je" and
          text(d[match-2])=="test al, al","ownerless rejection before IsUnderColonization")
    check(len([x for x in c[:calls["Check"]] if x.mnemonic=="call"])==0,"allowed prelude")
    vc=[x.disp for x in e if x.mnemonic=="call"]
    check(len(vc)==4 and vc[0]==vc[2]==chk[4].disp and vc[1]==chk[3].disp==chk[5].disp,
          "owner getter, IsValid and system slots")
    fields["Decision_require"]=d[jump].disp
    fields["Decision_disabled"]=first(d[:calls["Get"]],"cmp byte ptr [rcx + ").disp
    fields["Decision_country_valid"]=first(e,"add rcx, 0x").operands[1].imm
    fields["Decision_country_slot"]=vc[1]
    fields["Decision_system_owner"]=first(e,"mov ecx, dword ptr [rax + ").disp
    fields["Decision_member"]=first(g[:27],"lea rax, [rcx + ").disp
    fields["Decision_type"]=first(g[:6],"cmp rax, ").operands[1].imm
    fields["Decision_owner_ai"]=one(
        [b[j-1].disp for j,x in enumerate(b[:k])if text(x).startswith("mov ecx, dword ptr [rax + ")and
          text(b[j-1]).startswith("mov rax, qword ptr [r13 + ")],"country lookup")
    fields["Decision_ai"]=first(b[:18],"mov r10, qword ptr [rax + ").disp
    fields["Decision_cursor"]=first(b[:25],"mov r9d, dword ptr [r10 + ").disp
    check(first(b,"mov dword ptr [r10 + ").disp==fields["Decision_cursor"],"RNG cursor")
    scope=b[k-2].disp
    scope_seed=first(b[:k],"mov dword ptr [rbp - 8], 0x").disp
    fields["Decision_scope_rng"]=scope_seed-scope
    outputs=[x.disp for x in b[k:]if text(x).startswith(("mov rax, qword ptr [r13 + ","mov rcx, qword ptr [r13 + "))]
    check(len(outputs)==3 and len(set(outputs))==3,"closure output layout")
    fields.update(zip(("Decision_pick","Decision_score","Decision_targetRef"),outputs))
    # Resolve the planet carrier vtable using the receiver adjustment in its valid
    # slot and independently check that the other two virtuals are simple getters.
    cands=[]
    for vt in im.lea_index():
        if not im.rdata0<=vt<im.rdata1-vc[3]-8:
            continue
        getter=im.q(vt+vc[0])-im.ib
        if not im.text0<=getter<im.text1-12 or im.img[getter:getter+2]!=b"\x8b\x81":
            continue
        code=im.img[getter:getter+12]
        if code[6:]!=bytes.fromhex("89 02 48 8b c2 c3"):
            continue
        valid=im.q(vt+chk[1].disp)-im.ib
        if not im.text0<=valid<im.text1-9:
            continue
        pair=list(im.md.disasm(im.img[valid:valid+9],im.ib+valid))
        if len(pair)!=2 or text(pair[0])!="sub rcx, "+hex(fields["Decision_member"]) or pair[1].mnemonic!="jmp":
            continue
        yes=int(pair[1].op_str,16)-im.ib
        if im.img[yes:yes+3]!=bytes.fromhex("b0 01 c3"):
            continue
        sys=im.q(vt+vc[3])-im.ib
        if not im.text0<=sys<im.text1-64:
            continue
        seq=im.disasm_fn(sys,0x80)
        if not seq or seq[-1].mnemonic!="ret" or any(x.mnemonic=="call"for x in seq):
            continue
        cands.append((vt,valid,yes,getter,sys,seq))
    vt,valid,yes,getter,sys,seq=one(cands,"planet carrier vtable")
    fields["Decision_vtable"]=vt
    fields["Decision_valid_slot"]=chk[1].disp
    fields["Decision_owner_slot"]=vc[0]
    fields["Decision_system_slot"]=vc[3]
    fields["Decision_true_leaf"]=int.from_bytes(im.img[yes:yes+3],"little")
    fields["Decision_false_leaf"]=int.from_bytes(bytes.fromhex("32 c0 c3"),"little")
    fields["Decision_owner"]=fields["Decision_member"]+struct.unpack_from("<I",im.img,getter+2)[0]
    fields["Decision_system"]=fields["Decision_member"]+first(seq,"mov r8d, dword ptr [rcx + ").disp
    fields["Decision_systemdb"]=im.rip_target(seq[0])
    fields["Decision_planetdb"]=im.rip_target(first(g[:22],"mov r8, qword ptr [rip + "))
    fields["Decision_countrydb"]=im.rip_target(first(e,"mov r8, qword ptr [rip + "))
    fields["Decision_null"]=im.rip_target(first(e,"mov rcx, qword ptr [rip + "))
    check(all(x for x in fields.values()),"missing global or field")
    checks={key:(fn("Decision_"+key),extent(fn("Decision_"+key))) for key in
            ["Target","Allowed","Carrier","Effective","Potential","Outer"]}
    checks.update(OwnerGetter=(getter,12),PlanetValid=(valid,9),SystemGetter=(sys,rva(im,seq[-1])+seq[-1].size-sys))
    for key,(start,size) in checks.items():
        fields["Decision_"+key+"_bytes"]=size
        fields["Decision_"+key+"_fnv"]=digest(start,size)
    return fields,{},{}


def bypass_once_layout(im,fn):
    """Permission cache: only audited Boolean trigger classes and simple tech prerequisites."""
    import struct
    out={}
    def ensure(ok,msg):
        if not ok: raise Fail("bypass_once: "+msg)
    def one(xs,name):
        items=list(xs)
        ensure(len(items)==1,name)
        return items[0]
    def at(name):return fn("BypassOnce_"+name)
    def field(name,*v):
        ensure(len(v) and v[0] is not None and all(k==v[0] for k in v),name)
        out["BypassOnce_"+name]=v[0]
        return v[0]
    def body(start):
        end=im.fend[start]
        while end in im.fend and im.primary(end)==start:end=im.fend[end]
        ensure(0<end-start<0x6000,"function extent")
        return im.img[start:end]
    def lines(start):
        return list(im.md.disasm(body(start),im.ib+start))
    def fmt(i):return i.mnemonic+' '+i.op_str
    def op(z,b):
        return one((i for i in z if fmt(i).startswith(b)),b)
    def off(z,b):
        return one(set(i.disp for i in z if fmt(i).startswith(b)),b)
    def mark(label,b):
        h=2166136261
        for value in b:h=((h^value)*16777619)&0xffffffff
        field(label+"_bytes",len(b));field(label+"_fingerprint",h)
    def target(i):return int(i.op_str,16)-im.ib if i.op_str.startswith('0x') else None
    def call(z,key):
        return one((j for j,x in enumerate(z) if x.mnemonic=="call" and target(x)==key),"call "+hex(key))
    for name in ("Tech","Explore","Country","Potential","Lock","Locked"):
        mark(name,body(at(name)))
    slow=lines(fn("FleetSource_Slow"))
    edge=lines(fn("FleetBypass_ValidateEdge"))
    access=[i for i in edge if i.mnemonic=="call" and target(i)==fn("FleetSource_BypassAccess")]
    ensure(len(access)==2 and all(i.size==5 for i in access),"source / target endpoint calls")
    for name,ins in zip(("sourceReturn","targetReturn"),access):
        field(name,ins.address-im.ib+ins.size)
    source=lines(fn("FleetSource_BypassAccess"))
    ensure(sum(i.mnemonic=="jmp" and target(i)==fn("FleetSource_Slow") for i in source)==1,
           "uncached endpoint tail dispatch")
    mark("Cached",body(fn("FleetSource_BypassAccess")))
    allcalls=[call(slow,at(k))for k in ("Tech","Explore","Potential","Country","Lock")]
    ensure(allcalls==sorted(allcalls),"permission order")
    for k in ("Country","Potential"):
        z=lines(at(k))
        owner="rsi" if k=="Country" else "rdi"
        test="rsi" if k=="Country" else "rcx"
        count=off(z,"cmp dword ptr ["+test+" + ")
        root=off(z,"lea rcx, ["+owner+" + ")
        field(k+"_root",root)
        field("sizeDelta"+k,count-root)
        ensure(any(i.mnemonic=="call" and i.op_str.startswith("qword ptr [rax + ") and
               z[j-1].mnemonic=="lea" and z[j-1].disp==root and i.disp==16
               for j,i in enumerate(z)), k+" trigger Evaluate")
    for label,where,callee in (("system","Country","FleetSource_AccessCached"),
                                ("hostile","Country","FleetSource_CachedRelation"),
                                ("other","Locked","FleetSource_CachedRelation")):
        z=lines(at(where));i=z[call(z,fn(callee))]
        ensure(rva(im,i)==at(label) and i.size==5 and i.bytes[0]==0xe8,label+" caller")
        field(label+"Ret",at(label)+i.size)
    field("system",off(slow,"mov r8d, dword ptr [rbx + "))
    field("sourceKind",off(slow,"mov ecx, dword ptr [rbx + "))
    field("sourceID",off(slow,"mov edx, dword ptr [rbx + "))
    ty=op(slow,"cmp eax, 0x") if any(fmt(i).startswith("cmp eax, 0x")for i in slow) else op(slow,"cmp eax, 6")
    ensure(slow[slow.index(ty)-1].mnemonic=="call" and slow[slow.index(ty)-1].op_str.startswith("qword ptr [rdx + "),"scope type")
    field("scopeKindSlot",slow[slow.index(ty)-1].disp)
    field("mega",int(ty.op_str.split(', ')[1],0))
    field("megaView",-op(slow,"lea rcx, [rax - ").disp)
    field("requireExplore",off(lines(at("Explore")),"cmp byte ptr [rax + "))
    z=lines(at("Tech"))
    field("technology",off(z,"mov rcx, qword ptr [rdx + "),off(z,"mov rcx, qword ptr [rbx + "))
    field("active",off(z,"call qword ptr [rax + "))
    field("test",off(z,"jmp qword ptr [rax + "))
    field("prereqs",off(z,"lea rdx, [rsi + "))
    # Standard tech module: pass the owner on to the embedded AND, reason=null, flags=0.
    # This tiny leaf has no .pdata entry. Pin both its complete body and unique virtual slot.
    motif=bytes.fromhex("48 8b 02 4c 8b d2 48 8b 51 10 45 33 c9 49 8b ca 48 ff 60 08")
    thunk=im.img.find(motif,im.text0,im.text1)
    ensure(thunk>=im.text0 and im.img.find(motif,thunk+1,im.text1)<0,"technology dispatch")
    z=list(im.md.disasm(motif,im.ib+thunk))
    field("techOwner",off(z,"mov rdx, qword ptr [rcx + "))
    field("techDispatch",thunk)
    mark("techDispatch",motif)
    def refs(addr):
        needle=struct.pack("<Q",im.ib+addr)
        p=im.img.find(needle,im.rdata0,im.rdata1)
        while p>=0:
            if p%8==0:yield p
            p=im.img.find(needle,p+1,im.rdata1)
    module=one(refs(thunk),"technology vtable")-out["BypassOnce_test"]
    field("techTable",module)
    yes=im.q(module+out["BypassOnce_active"])-im.ib
    ensure(im.img[yes:yes+3]==bytes.fromhex("b0 01 c3"),"technology enabled")
    field("standardEnabled",yes)
    mark("standardEnabled",im.img[yes:yes+3])
    def trigger_vts(body):
        for at0 in refs(fn(body+"_ActualEvaluate")):
            vt=at0-3*8
            if im.q(vt+16)==im.ib+fn("CTrigger_Evaluate") and im.q(vt+23*8)==im.ib+fn("CTrigger_IsScopeOk"):
                yield vt
    leaf=one(trigger_vts("CIsCountryTypeTrigger"),"country leaf")
    mask=im.q(leaf+14*8)-im.ib
    ensure(im.img[mask:mask+6]==bytes.fromhex('b8 04 00 00 00 c3'),"country mask")
    field("countryMask",mask)
    no=im.q(leaf+19*8)-im.ib
    ensure(im.img[no:no+3]==bytes.fromhex("32 c0 c3"),"ordinary AnyScope")
    field("no",no)
    for name,number in (("CNorTrigger",2),("COrTrigger",1),("CNandTrigger",1)):
        variants=list(trigger_vts(name))
        ensure(len(variants)==number,name+" vtables")
        for num,vt in enumerate(variants):
            ensure(im.q(vt+14*8)==im.ib+fn("Market_ZeroMask") and im.q(vt+19*8)==im.ib+no,name+" mask")
            field(name+str(num),vt)
    return out,{},{}


def worm_lock_layout(im,fn,glob):
    """Native lock readers, valid only on the paired natural-wormhole branch."""
    import struct
    out={}
    def check(ok,msg):
        if not ok:raise Fail("worm lock: "+msg)
    def one(seq,msg):
        z=list(seq)
        check(len(z)==1,msg)
        return z[0]
    def field(k,v):
        out["WormLock_"+k]=v
        return v
    def at(k):return fn("WormLock_"+k)
    def body(start):
        end=im.fend[start]
        while end in im.fend and im.primary(end)==start:end=im.fend[end]
        check(0<end-start<0x6000,"extent")
        return im.img[start:end]
    def mark(k,b):
        h=2166136261
        for x in b:h=((h^x)*16777619)&0xffffffff
        field(k+"_bytes",len(b));field(k+"_fingerprint",h)
    def lines(p):return list(im.md.disasm(body(p),im.ib+p))
    def fmt(i):return i.mnemonic+" "+i.op_str
    def op(z,s):return one((i for i in z if fmt(i).startswith(s)),s)
    def off(z,s):return one(set(i.disp for i in z if fmt(i).startswith(s)),s)
    def addr(i):return i.address+i.size-im.ib+i.disp
    def calls(z,k):
        return [i for i in z if i.mnemonic=="call" and i.op_str==hex(im.ib+k)]
    slow=lines(fn("FleetSource_Slow"))
    for z,k,n in ((slow,"Controller",1),(slow,"Source",2),(slow,"Discovered",1),
                  (lines(fn("BypassOnce_Explore")),"Explored",1),
                  (lines(fn("BypassOnce_Locked")),"Diplomacy",1)):
        check(len(calls(z,at(k)))==n,k+" call count")
    # Three leaf readers have no unwind entries. Bound every branch including
    # early returns; the final RET is followed by INT3 alignment padding.
    for k in ("Discovered","Explored","Controller"):
        start=at(k)
        p=im.img.find(b"\xc3\xcc",start,start+256)
        check(p>=start,k+" extent")
        b=im.img[start:p+1]
        z=list(im.md.disasm(b,im.ib+start))
        check(z and fmt(z[-1])=="ret " and z[-1].address==im.ib+p,k+" ret")
        for i in z:
            check(i.mnemonic!="call" and "r11" not in i.op_str,k+" private convention")
            if i.mnemonic.startswith("j"):
                check(i.op_str.startswith("0x") and start<=int(i.op_str,16)-im.ib<=p,k+" branch")
        if k=="Controller":
            check(addr(op(z,"mov rdx, qword ptr [rip"))==glob("TPdxRef<CCountry>::_pDatabase"),"controller database")
            field("systemOwner",off(z,"mov r8d, dword ptr [rcx + "))
        else:
            check(any(i.mnemonic=="setne" and i.op_str=="al" for i in z),k+" membership")
            op(z,"cmp qword ptr [rax], r9" if k=="Discovered" else "cmp dword ptr [rax], r8d")
        mark(k,b)
    source=at("Source")
    z=list(im.md.disasm(im.img[source:source+32],im.ib+source))
    count=1+int(op(z,"cmp ecx, ").op_str.split(", ")[1],0)
    table=op(z,"mov ecx, dword ptr [r8 + rax*4 + ").disp
    check(1<count<64 and addr(op(z,"lea r8, [rip"))==0 and
          source<table<source+4096 and fmt(z[-1])=="jmp rcx","scope type switch")
    arms=struct.unpack_from("<"+"I"*count,im.img,table)
    def arm(t):
        check(source<t<table,"scope case")
        return list(im.md.disasm(im.img[t:table],im.ib+t))
    def db(t):
        z=arm(t)
        return addr(z[0]) if z and fmt(z[0]).startswith("mov rax, qword ptr [rip") else None
    worm=glob("TPdxRef<CNaturalWormhole>::_pDatabase")
    tag=field("kind",one((i for i,t in enumerate(arms) if db(t)==worm),"wormhole tag"))
    mega=one((i for i in slow if fmt(i).startswith("cmp eax, ") and i.op_str.split(", ")[1][0].isdigit()),"mega tag")
    check(tag!=int(mega.op_str.split(", ")[1],0),"not mega")
    z=arm(arms[tag])
    field("view",off(z[:next(j for j,i in enumerate(z) if i.mnemonic=="ret")],"lea rax, [r8 + "))
    mark("Source",im.img[source:table+4*count])
    # The interface returns the discriminator in EAX. Bind its entire leaf
    # and check both the live function slot and the discriminator at runtime.
    b=bytes.fromhex("8b 41 08 c3")
    def thunks():
        p=im.img.find(b,im.text0,im.text1)
        while p>=0:
            if p%16==0:yield p
            p=im.img.find(b,p+1,im.text1)
    p=field("kindReader",one(thunks(),"tag getter"))
    field("kindOffset",next(im.md.disasm(b,im.ib+p)).disp)
    field("kindSlot",off(slow,"call qword ptr [rdx + "))
    mark("kindReader",b)
    # BypassOnce_no was already checked against this body by bypass_once_layout.
    mark("no",bytes.fromhex("32 c0 c3"))
    z=lines(fn("BypassOnce_Country"))
    field("borders",one((i.disp for i in z if fmt(i).startswith("cmp byte ptr [rsi + ") and i.op_str.endswith(", r15b")),"borders"))
    field("hostile",one((i.disp for i in z if fmt(i).startswith("cmp byte ptr [rsi + ") and i.op_str.endswith(", 0")),"hostile"))
    z=lines(fn("BypassOnce_Locked"))
    field("validView",off(z,"mov rax, qword ptr [rcx + "))
    field("validSlot",off(z,"call qword ptr [rax + "))
    field("flags",off(z,"mov edx, dword ptr [rax + "))
    for k in ("Diplomacy","Find"):mark(k,body(at(k)))
    z=lines(at("Diplomacy"))
    field("module",off(z,"mov rcx, qword ptr [rbx + "))
    field("enabled",off(z,"call qword ptr [rax + "))
    field("dummyModule",addr(op(z,"mov rcx, qword ptr [rip")))
    field("owner",one((i.disp for i in z if fmt(i).startswith("mov rcx, qword ptr [rcx + ") and
                       i.disp!=out["WormLock_module"]),"diplomatic owner"))
    field("manager",int(op(z,"add rcx, ").op_str.split(", ")[1],0))
    check(fmt(z[-1])=="jmp "+hex(im.ib+at("Find")),"relation tail")
    z=lines(at("Find"))
    field("self",off(z,"cmp rdx, qword ptr [rcx + "))
    field("ids",off(z,"mov r11, qword ptr [rcx + "))
    field("count",off(z,"movsxd r9, dword ptr [rcx + "))
    field("relations",off(z,"mov rax, qword ptr [r10 + "))
    field("dummyRelation",addr(op(z,"mov rax, qword ptr [rip")))
    check(not any(i.mnemonic=="call" for i in z),"relation find calls")
    return out,{},{}


def worm_tree_layout(im,fn):
    """Wormhole gate: only actual AND wrappers with no tooltip output;
    identify the two direct event-target jumps, not their translated names."""
    import struct, re
    out={}
    def ensure(ok,why):
        if not ok: raise Fail("worm_tree: "+why)
    def one(xs,why):
        a=list(xs)
        ensure(len(a)==1,why)
        return a[0]
    def field(label,v):
        out["WormTree_"+label]=v
        return v
    def code(at):
        if at not in im.fend:
            seq=im.disasm_fn(at,0x100)
            end=one([i for i in seq if i.mnemonic=="ret"],"leaf extent")
            return im.img[at:end.address-im.ib+end.size]
        end=im.fend[at]
        while end in im.fend and im.primary(end)==at:end=im.fend[end]
        return im.img[at:end]
    def mark(label,at):
        blob=code(at);h=2166136261
        for b in blob:h=((h^b)*16777619)&0xffffffff
        field(label+"_bytes",len(blob));field(label+"_fingerprint",h)
    def lines(at):return list(im.md.disasm(code(at),im.ib+at))
    def fmt(i):return i.mnemonic+" "+i.op_str
    def ix(z,start):return one((j for j,x in enumerate(z) if fmt(x).startswith(start)),start)
    def off(z,start):return one({x.disp for x in z if fmt(x).startswith(start)},start)
    def at(label):return fn("WormTree_"+label)
    def v(p,i):return im.q(p+i*8)-im.ib
    def vts(body,ev="CTrigger_Evaluate"):
        ptr=struct.pack("<Q",im.ib+body)
        for m in re.compile(re.escape(ptr)).finditer(im.img,im.rdata0,im.rdata1):
            p=m.start()-3*8
            if p%8==0 and v(p,2)==fn(ev) and v(p,23)==fn("CTrigger_IsScopeOk"):yield p
    for name in ("Closed","War","Exists"):
        field(name+"VT",one(vts(at(name)),name))
    ands=list(vts(fn("CAndTrigger_ActualEvaluate")))
    empty=v(out["WormTree_WarVT"],10)
    hidden=field("HiddenVT",one((x for x in ands if v(x,9)==v(x,10)==empty),"hidden"))
    field("InnerVT",one((x for x in ands if v(x,0)==v(hidden,0) and v(x,10)!=empty),"scripted AND"))
    # Tooltip form has its own text helper, called by all three other wrappers.
    callers=set()
    for vt in ands:
        method=v(vt,10)
        if method in (empty,) or method not in im.fend:continue
        for x in lines(method):
            if x.mnemonic=="call" and x.op_str.startswith("0x"):
                callers.add((method,int(x.op_str,16)-im.ib))
    field("CustomVT",one((x for x in ands if sum(dest==v(x,10) for src,dest in callers)==3),"custom tooltip"))
    # The only ActualEvaluate with a single byte load and ret occurs twice;
    # take the concrete class that also implements its own description.
    always=one(((p,m.start()) for m in re.compile(rb"\x0f\xb6\x81....\xc3",re.S).finditer(im.img,im.text0,im.text1)
                for p in vts(m.start()) if v(p,9)!=empty),"always")
    field("AlwaysVT",always[0])
    field("Always",always[1])
    field("truth",off(lines(always[1]),"movzx eax, byte ptr [rcx + "))
    context=field("ContextVT",one(vts(fn("CAndTrigger_ActualEvaluate"),"CContextTrigger_Evaluate"),"context"))
    cm=field("ContextMask",v(context,14))
    z=lines(fn("CContextTrigger_Evaluate"))
    target=off(z,"mov rcx, qword ptr [rcx + ")
    ensure(target==off(lines(cm),"mov rcx, qword ptr [rcx + ") and
           any(fmt(x)=="jne "+hex(im.ib+at("Mask"))for x in lines(cm)),"context mask")
    field("context",target)
    field("exists",int(fmt(lines(at("Exists"))[ix(lines(at("Exists")),"add rcx, ")]).split(', ')[1],0))
    for label in ("Closed","War"):
        field(label+"Arg",off(lines(at(label)),"lea rcx, [r9 + "))
    z=lines(at("Closed"))
    read=ix(z,"mov ecx, dword ptr [rax + ")
    ensure(fmt(z[read-1])=="call "+hex(im.ib+fn("WormLock_Diplomacy")) and
           fmt(z[read+1]).startswith("shr ecx, ") and fmt(z[read+2])=="test cl, 1" and
           z[read+3].mnemonic=="je" and fmt(z[read+4])=="xor r8d, r8d","closed relation guard")
    field("flags",z[read].disp)
    field("closedBit",1<<int(z[read+1].op_str.split(", ")[1],0))
    # Dispatch for FROM and ROOT. Establish FROM by its input scope slot, also
    # set by the country-gate caller; ROOT is carried through on every return.
    w=lines(fn("BypassOnce_Country"))
    i=one(
        (j for j,x in enumerate(w) if fmt(x).startswith("mov qword ptr [rbp + ") and
         fmt(x).endswith(", rax") and fmt(w[j-1]).startswith("lea rax, [rbp + ") and
         w[j+1].mnemonic=="mov"),"from assignment")
    ctor=next(j for j in range(i-1,0,-1) if w[j].mnemonic=="call" and w[j].op_str.startswith("0x"))
    first=next(j for j in range(ctor-1,0,-1) if fmt(w[j])==fmt(w[ctor]))
    ensure(w[ctor-1].disp==w[i-1].disp and w[first-1].disp>0,"scope pair")
    scope_from=w[i].disp-w[first-1].disp
    z=lines(fn("CEventTarget_GetScope"))
    ret=one(
        (j for j,x in enumerate(z) if fmt(x).startswith("mov qword ptr [rsi + ") and
         fmt(x).endswith(", r14") and fmt(z[j+1]).startswith("lea rcx, [r13 + ")),"scope return")
    root=z[ret-2].disp
    ensure(root==z[ret-1].disp and root+8==scope_from,"root and from")
    chain=field("next",z[ret+1].disp)
    ensure(chain==off(lines(at("Validate")),"mov rdi, qword ptr [rbx + "),"suffix check")
    tag=field("tag",off(lines(at("Mask")),"mov edx, dword ptr [rcx + "))
    ensure(tag==off(z[:40],"mov ecx, dword ptr [r13 + "),"dispatch tag")
    arg_from=z[ix(z,"mov rdx, qword ptr [r14 + "+hex(scope_from)+"]")].address-im.ib
    arg_root=z[ix(z,"mov rdx, qword ptr [r14 + "+hex(root)+"]")].address-im.ib
    def switch(seq,reg,match):
        for j,x in enumerate(seq):
            if not fmt(x).startswith("sub "+reg+", ") or not fmt(seq[j+1]).startswith("cmp "+reg+", "):continue
            idx,pc=seq[j+5:j+7]
            if not fmt(idx).startswith("movzx eax, byte ptr [rdx + rax + ") or not fmt(pc).startswith("mov ecx, dword ptr [rdx + rax*4 + "):continue
            base=int(x.op_str.split(", ")[1],0)
            size=int(seq[j+1].op_str.split(", ")[1],0)+1
            ensure(size<=4096,"jump index")
            yield from ((base+k,where) for k in range(size)
                        if match(base+k,where:=struct.unpack_from("<I",im.img,pc.disp+4*im.img[idx.disp+k])[0]))
    for label,key in (("From",arg_from),("Root",arg_root)):
        field(label,one((k for k,t in switch(z,"ecx",lambda k,t:t==key)),label))
    mask=one((t for k,t in switch(lines(at("Mask")),"edx",lambda k,t:k==out["WormTree_From"])),"FROM support")
    ensure(im.img[mask:mask+2]==bytes.fromhex("33 c0"),"zero FROM mask")
    for k in ("Exists","Validate","Mask","Closed","War","Country"):mark(k,at(k))
    for k in ("Always","ContextMask"):mark(k,out["WormTree_"+k])
    for label,name in (("Eval","CTrigger_Evaluate"),("Scope","CTrigger_IsScopeOk"),("And","CAndTrigger_ActualEvaluate"),
                        ("Or","COrTrigger_ActualEvaluate"),("Not","CNorTrigger_ActualEvaluate"),("Scripted","CScriptedTrigger_ActualEvaluate"),
                        ("Type","CIsCountryTypeTrigger_ActualEvaluate"),("Context","CContextTrigger_Evaluate"),("Target","CEventTarget_GetScope")):
        mark(label,fn(name))
    return out,{},{}


def worm_closed_layout(im,fn):
    """Fingerprint the HasBorders gate, its read-only selector and the two no-reason relation checks."""
    import struct
    out={}
    def one(xs,msg):
        a=list(xs)
        if len(a)!=1:raise Fail("worm_closed: "+msg)
        return a[0]
    def field(key,v):
        out["WormClosed_"+key]=v
        return v
    def check(ok,msg):
        if not ok:raise Fail("worm_closed: "+msg)
    def at(label):return fn("WormClosed_"+label)
    def code(p):
        if p not in im.fend:
            # The rule selector has early returns. Its direct-array fallback is last.
            seq=list(im.md.disasm(im.img[p:p+48],im.ib+p))
            check(p==fn("CGameRules_Lookup") and seq[3].mnemonic=="je","lookup")
            plain=im.disasm_fn(int(seq[3].op_str,16)-im.ib,48)[:3]
            check([x.mnemonic for x in plain]==["imul","add","ret"],"fallback")
            end=plain[2].address-im.ib+plain[2].size
        else:
            end=im.fend[p]
            while end in im.fend and im.primary(end)==p:end=im.fend[end]
        check(0<end-p<0x4000,"function extent")
        return im.img[p:end]
    def lines(p):return list(im.md.disasm(code(p),im.ib+p))
    def text(x):return x.mnemonic+" "+x.op_str
    def pos(z,what):return one((j for j,i in enumerate(z) if text(i).startswith(what)),what)
    def off(z,what):return one({x.disp for x in z if text(x).startswith(what)},what)
    def call(target):return "call "+hex(im.ib+target)
    def mark(key,p):
        h=2166136261;blob=code(p)
        for b in blob:h=((h^b)*16777619)&0xffffffff
        field(key+"_bytes",len(blob));field(key+"_fingerprint",h)
    z=lines(at("HasBorders"))
    i=pos(z,call(fn("CGameRules_Lookup")))
    j=pos(z,call(fn("CScriptedRule_Evaluate")))
    check(text(z[i-1]).startswith("mov edx, ") and i<j and any(text(x)=="xor r8d, r8d" for x in z[i:j]),"rule arguments")
    field("index",int(z[i-1].op_str.split(", ")[1],0))
    z=lines(at("MayClose"))
    j=pos(z,call(at("HasBorders")))
    i=pos(z[:j],"shr eax, ")
    check(text(z[i-1]).startswith("mov eax, dword ptr [rcx + ") and text(z[i+2])=="test r14b, al" and
          z[i+3].mnemonic=="jne" and text(z[j-2])=="mov rdx, rcx","owner flag")
    field("ownerFlags",z[i-1].disp);field("noBordersBit",1<<int(z[i].op_str.split(", ")[1],0))
    check(sum(text(x)==call(at("Pact")) for x in z)==2 and
          sum(text(x)==call(at("Federation")) for x in z)==2,"pact/federation readers")
    check(off(z,"call qword ptr [rdx + ")==off(z,"call qword ptr [rax + "),"validity slots")
    p=at("Nomad")
    import re
    def tables():
        ptr=struct.pack("<Q",im.ib+p)
        for m in re.compile(re.escape(ptr)).finditer(im.img,im.rdata0,im.rdata1):
            vt=m.start()-3*8
            if vt%8==0 and im.q(vt+16)==im.ib+fn("CTrigger_Evaluate") and im.q(vt+23*8)==im.ib+fn("CTrigger_IsScopeOk"):
                yield vt
    field("NomadVT",one(tables(),"is_nomadic vtable"))
    field("expected",off(lines(p),"cmp dl, byte ptr [r8 + "))
    for key in ("MayClose","HasBorders","Pact","Federation","Nomad"):mark(key,at(key))
    mark("Lookup",fn("CGameRules_Lookup"))
    mark("Rule",fn("CScriptedRule_Evaluate"))
    return out,{},{}


def star_route_layout(im,fn):
    """Weekly interior, unit-cost variant. Reuses the audited country writer ABI."""
    out={}
    def check(ok,why):
        if not ok:raise Fail("star route: "+why)
    def one(seq,label):
        items=list(seq)
        check(len(items)==1,label)
        return items[0]
    def value(k,v):
        out["StarRoute_"+k]=v
        return v
    def code(k):
        at=fn("StarRoute_"+k)
        end=im.fend[at]
        while end in im.fend and im.primary(end)==at:end=im.fend[end]
        check(0<end-at<0x6000,k+" range")
        data=im.img[at:end]
        h=2166136261
        for x in data:h=((h^x)*16777619)&0xffffffff
        value(k+"_bytes",len(data));value(k+"_hash",h)
        return list(im.md.disasm(data,im.ib+at))
    def fmt(i):return i.mnemonic+" "+i.op_str
    def find(seq,prefix):
        return one((x for x in seq if fmt(x).startswith(prefix)),prefix)
    def direct(seq,target):
        return find(seq,"call "+hex(im.ib+fn(target)))
    loop=code("Loop")
    dispatch=one((i for j,i in enumerate(loop)if fmt(i)=="call qword ptr [rax + 0x38]" and
                  fmt(loop[j-1])=="mov rax, qword ptr [rcx]"and fmt(loop[j+1])=="test al, al"),"virtual update")
    value("weeklyReturn",dispatch.address+dispatch.size-im.ib)
    direct(code("Weekly"),"Decision_Outer")
    q=code("Query");s=code("Search");e=code("Edge")
    value("table",find(q,"lea r15, [rcx + ").disp)
    value("lock",find(q,"lea rbx, [rcx + ").disp)
    value("usableCount",find(q,"cmp dword ptr [rcx + ").disp)
    value("usable",one(set(x.disp for x in e if fmt(x).startswith("lea rcx, [rbx + ") and
                          x.disp+0x14==out["StarRoute_usableCount"]),"usable key array"))
    for seq,dest,site in [(q,"StarRoute_Search","Miss"),(q,"CountryBypass_Emplace","Failure"),
                          (s,"CountryBypass_Finish","Materialize")]:
        i=direct(seq,dest)
        check(i.size==5 and i.address==im.ib+fn("StarRoute_"+site),site)
    direct(s,"StarRoute_Edge");direct(s,"Gate_Collect")
    # R12 = one 32-byte node per slot, R14 = four-byte state array.
    # R15 is restored to the original count on each pass through the heap.
    for op in ("lea r14, [rsp + 0x40]","lea r12, [rsp + 0x40]",
               "mov byte ptr [r14 + r8*4], 2","shl r13, 5","add r13, r12",
               "cmp rcx, qword ptr [rbp + 0xc0]","mov rdx, r13"):
        find(s,op)
    check(sum("[rbp + 0xc0]"in i.op_str for i in s)==1,"goal only used at pop")
    check(sum(fmt(i)=="add rax, 0x186a0"for i in s)==2,"fixed cost")
    check(sum(fmt(i)=="mov r15d, dword ptr [rbp]"for i in s)>=2,"capacity restore")
    check(sum(fmt(i)=="call "+hex(im.ib+fn("BypassIds_Contains"))for i in e)==3,"three memberships")
    return out,{},{}


def perf_layouts(im, funcs, globs, result, failures, tokens):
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
      * particle batches: the gate that compares an emitter's two scales with the batch's (Particle_DrawList), the
        last instruction before a staged layer's draw call (Particle_Flush), records / staging / matrix table as the
        four batch functions address them, and the attachment loops that compute an emitter's scale twice.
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
                {"g_nTicksPerTurn": ticks, "CRandom_counter": counter, "CRandom_seed": seed, "CSystem_RandomCount": shadow, "CRandom_LogEnabled": log_on,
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

    def auto_build():
        # CanBeBuiltBy -> IsValidForCountry: the empty-predicate test and
        # the embedded AND's child count must name the very same field.
        f, slots = result["fields"], result["slots"]
        if ("CTrigger_children" not in f or "AutoAnd_n" not in f or "has_technology" not in tokens):
            raise Fail("missing trigger/technology layout or has_technology token")
        before, _ = around(fn("Auto_CheckTech"), 4, 1)
        prereq = first("component prerequisites", r"^lea rcx, \[r15 \+ " + D + r"\]$", before)
        a, available = ops(fn("Auto_Available"), 200)
        if (sum(target(i) == fn("Auto_Potential") for i in a) != 2 or
                f"cmp dword ptr [r15 + {prereq + f['AutoAnd_n']:#x}], 0" not in available):
            raise Fail("country/member eligibility or member prerequisite count changed")
        b, valid = ops(fn("Auto_Potential"), 400)
        count = first("country condition count", r"^cmp dword ptr \[rcx \+ " + D + r"\], r15d$", valid)
        root = first("country condition root", r"^lea rcx, \[rsi \+ " + D + r"\]$", valid)
        prof = one("component profiler", [im.rip_target(i) for i in b if i.mnemonic == "cmp" and
                                         i.op_str.endswith(", r15b")])
        if (count != root + f["CTrigger_children"] + f["CPdxArray_count"] or
                prof != result["globals"]["AutoWeight_profiler"] or prof != result["globals"]["g_ScriptProfiler"] or
                f"call qword ptr [rax + {8 * slots['CTrigger_Evaluate']:#x}]" not in valid):
            raise Fail("country predicate disagrees with trigger layout or profiler")
        leaf = fn("AutoBuild_actual")
        _, tech = ops(leaf, 40)
        ptr = first("has_technology definition", r"^mov rcx, qword ptr \[r9 \+ " + D + r"\]$", tech)
        level = first("has_technology level", r"^mov r10d, dword ptr \[r9 \+ " + D + r"\]$", tech)
        if (ptr != level + 8 or f"mov eax, dword ptr [rax + {f['AutoLevel_count']:#x}]" not in tech or
                f"mov rax, qword ptr [r8 + {f['AutoLevel_index']:#x}]" not in tech or
                f"mov rax, qword ptr [r8 + {f['AutoLevel_table']:#x}]" not in tech):
            raise Fail("technology lookup layout changed")

        def agrees(v, actual, mask):
            return (v is not None and im.rdata0 <= v <= im.rdata1 - 8 * (slots["CTrigger_IsScopeOk"] + 1) and
                    all(slot_fn(im, v, slots["CTrigger_" + k]) == fn(name) for k, name in
                        (("Evaluate", "CTrigger_Evaluate"), ("ActualEvaluate", actual),
                         ("GetSupportedScopes", mask), ("IsScopeOk", "CTrigger_IsScopeOk"))))

        # Not every vtable sharing CAndTrigger::ActualEvaluate is this AND.
        # In both template ctors follow the vptr written at the predicate displacement.
        text = im.img[im.text0:im.text1]
        roots = {}
        for m in re.finditer(rb"\x48\x89[\xae\xaf]" + re.escape(struct.pack("<I", root)), text):
            at = im.text0 + m.start()
            ctor = im.fn_of(at)
            if not ctor or not (at < im.fend[ctor] and at - ctor <= 0x4000):
                continue
            ins = list(im.md.disasm(im.img[ctor:at+7], im.ib + ctor))
            if not ins or rva(im, ins[-1]) != at or ins[-1].mnemonic != "mov":
                continue
            v = next((im.rip_target(i) for i in reversed(ins) if i.op_str.startswith("rbp, ")), None)
            if agrees(v, "CAndTrigger_ActualEvaluate", "AutoBuild_maskAny"):
                roots[ctor] = v
        if len(roots) < 2:
            raise Fail("missing independent component constructors")
        and_table = one("component country AND", roots.values())

        # RegisterTrigger(has_technology, factory): the newly allocated factory
        # receives its final vptr; slot 1 constructs the leaf, not its base class.
        leaves = []
        for m in re.finditer(re.escape(b"\xba" + struct.pack("<I", tokens["has_technology"])), text):
            at = im.text0 + m.start()
            seq = list(im.md.disasm(im.img[at:at+32], im.ib + at))
            if (len(seq) < 4 or seq[2].mnemonic != "lea" or not seq[2].op_str.startswith("rcx, [rip") or
                    seq[3].mnemonic != "mov" or seq[3].op_str != "qword ptr [rax], rcx"):
                continue
            factory = im.rip_target(seq[2])
            if not factory or not im.rdata0 <= factory <= im.rdata1 - 16:
                continue
            ctor = slot_fn(im, factory, 1)
            if ctor not in im.fend:
                continue
            ins, stores = ops(ctor, 160)
            if (f"mov dword ptr [rbx + {level:#x}], 1" not in stores or
                    f"mov qword ptr [rbx + {ptr:#x}], rax" not in stores):
                continue
            for i, j in zip(ins, stores[1:]):
                if i.mnemonic == "lea" and i.op_str.startswith("rax, [rip") and j == "mov qword ptr [rbx], rax":
                    v = im.rip_target(i)
                    if agrees(v, "AutoBuild_actual", "AutoBuild_maskCountry"):
                        leaves.append(v)
        tech_table = one("registered has_technology vtable", leaves)
        result["vtables"].update(AutoBuild_andTable=and_table, AutoBuild_techTable=tech_table)
        return dict(AutoBuild_prerequisite=prereq, AutoBuild_countryConditions=count,
                    AutoBuild_predicate=root, AutoBuild_technology=ptr), {}, {}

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

    def research_slots():
        # Validate the two modes separately and the third edge which carries
        # the section in RDX, scope in R8 and original stage in R9.
        fields = {}
        def check(ok, msg):
            if not ok:
                raise Fail("research: " + msg)
        modes = {"Research_Dry": ["xor r9d, r9d", "mov r8b, 1", "mov rdx, rbx", "mov rcx, r14"],
                 "Research_Apply": ["xor r9d, r9d", "xor r8d, r8d", "mov rcx, r14"]}
        sizes = []
        for key in (*modes, "Research_Scan"):
            site = fn(key)
            edge = im.disasm_fn(site, 16)[0]
            check(edge.mnemonic == "call" and target(edge) == fn("Research_Upgrade" if key in modes else "Auto_Candidates"),
                  key + " direct target")
            before, after = around(site, 18, 2)
            if key in modes:
                q = modes[key]
                check(before[-len(q):] == q, key + " arguments")
                if key == "Research_Dry":
                    check(after[0] == "test al, al", "check result")
                else:
                    check("mov rdx, rbx" in before[-6:], "copy stage")
            else:
                check(before[-4] == "mov r9, r15" and before[-3].startswith("lea r8, [rbp - ") and
                      before[-2] == "mov rdx, r10" and before[-1].startswith("mov rcx, qword ptr [rbp - "), "slot arguments")
            sizes.append(edge.size)
        check(fn("Research_Completed") and fn("Research_Dry") < fn("Research_Apply"), "callers")
        fields["Research_call_size"] = one("upgrade call length", sizes)
        for name in ("Research_Upgrade", "Research_Nation"):
            start = fn(name)
            end = im.fend[start]
            while end in im.fend and im.primary(end) == start:
                end = im.fend[end]
            check(0 < end - start < 0x8000, "body extent")
            v = 2166136261
            for byte in im.img[start:end]:
                v = ((v ^ byte) * 16777619) & 0xffffffff
            fields[name + "_bytes"] = end-start
            fields[name + "_fingerprint"] = v
        ins, body = ops(fn("Research_Upgrade"), 2500, 0x4000)
        check("mov byte ptr [rsp + 0x18], r8b" in body[:3] and "mov r15, rdx" in body[:24], "entry")
        sections = [num(m[1]) for x in body if (m := re.fullmatch(r"mov r13, qword ptr \[r15 \+ "+D+r"\]", x))]
        counts = [num(m[1]) for j,x in enumerate(body) if (m := re.fullmatch(r"mov(?:sxd)? (?:rax|rcx|ecx), dword ptr \[r15 \+ "+D+r"\]", x))
                  and any(re.fullmatch(r"mov r13, qword ptr \[r15 \+ "+D+r"\]", y)
                          for y in body[max(0,j-2):j])]
        check(len(sections) == 3 and len(counts) == 3, "section walks")
        fields["Research_sections"] = one("section vector", sections)
        fields["Research_section_count"] = one("section count", counts)
        checks = [num(m[1]) for j,x in enumerate(body) if j+1 < len(body) and
                  (m := re.fullmatch(r"movsxd (?:r12|rcx), dword ptr \[(?:rax|r10) \+ "+D+r"\]", x))
                  and body[j+1] in ("shl r12, 5", "shl rcx, 5")]
        check(len(checks) == 3, "component loops")
        fields["Research_component_count"] = one("installed entries", checks)
        scan = next(j for j,i in enumerate(ins) if rva(im, i) == fn("Research_Scan"))
        prefix, suffix = body[:scan],body[scan:]
        dry = [v for x in body if (v := re.fullmatch(r"cmp byte ptr \[rbp \+ "+D+r"\], 0", x))]
        check(len(dry)==4 and len({m[1] for m in dry})==1 and suffix.count(dry[0][0])==1, "dry guards")
        check(all(body[j+1].startswith("jne ") for j,x in enumerate(body) if x==dry[0][0]), "dry branches")
        check("mov qword ptr [rax + 0x18], rcx" in suffix and "mov qword ptr [rax + 0x10], rdi" in suffix,
              "append component")
        self_types = [num(m[1]) for j,x in enumerate(prefix) if
                      (m := re.fullmatch(r"mov qword ptr \[rbp - 0x[0-9a-f]+\], "+D, x)) and
                      j and prefix[j-1].startswith("mov eax, dword ptr [r10 + ") and
                      prefix[j+1].startswith("mov dword ptr [rbp - ")]
        local_types = [num(m[1]) for j,x in enumerate(prefix) if (m := re.fullmatch(r"movabs rax, "+D, x))
                       and any(y.startswith("mov qword ptr [rbp + ") and y.endswith(", r15") for y in prefix[j+1:j+8])]
        fields["Research_self"] = one("self type",self_types)
        fields["Research_from"] = one("from type",local_types)
        return fields, {}, {}

    def guard_bodies():
        fields={}
        for key in sorted(k for k in funcs if k.startswith("Auto_") and k!="Auto_CheckTech" or k in ("Gate_Collect","Gate_Append","AutoBuild_actual")):
            start=fn(key)
            end=im.fend[start]
            while end in im.fend and im.primary(end)==start:
                end=im.fend[end]
            if not 0 < end-start < 0x8000: raise Fail("unexpected extent "+key)
            value=2166136261
            for byte in im.img[start:end]:
                value=((value^byte)*16777619)&0xffffffff
            if key == "AutoBuild_actual":
                fields["AutoBuild_actualLength"], fields["AutoBuild_actualHash"] = end-start, value
            else:
                fields[key+"_bytes"]=end-start
                fields[key+"_fingerprint"]=value
        return fields,{},{}

    def micro_layout():
        # A miss on any of these must break generation, not silently export the
        # last release's constants. Keep the two no-.pdata leaves byte-guarded too.
        craft, a = ops(fn("Micro_Craft"), 400)
        _, cap = ops(fn("Micro_CraftLimit"), 200)
        _, sweep = ops(fn("Micro_CraftSweep"), 300)
        move, m = ops(fn("Micro_Move"), 180)
        insert, z = ops(fn("Micro_Insert"), 300)
        _, lookup = ops(fn("Micro_Find"), 80)
        def field(text, rx):
            return first("micro " + rx, rx.replace("#", D), text)
        f = {
            "Craft_section": field(a, r"mov rax, qword ptr \[rcx \+ #\]"),
            "Craft_shipID": field(a, r"mov edx, dword ptr \[rax \+ #\]"),
            "Craft_component": field(a, r"mov r15, qword ptr \[rdi \+ #\]"),
            "Craft_amount": field(a, r"mov qword ptr \[rdi \+ #\], rdx"),
            "Craft_timer": field(a, r"mov qword ptr \[rdi \+ #\], rax"),
            "Craft_combat": field(a, r"cmp byte ptr \[r14 \+ #\], 0"),
            "Craft_fleet": field(a, r"mov rcx, qword ptr \[r14 \+ #\]"),
            "Craft_list": field(sweep, r"mov rax, qword ptr \[rbp \+ #\]"),
            "Craft_listCount": field(sweep, r"mov r8d, dword ptr \[rcx \+ #\]"),
            "Craft_dbCount": field(sweep, r"dec dword ptr \[rdi \+ #\]"),
            "Craft_dbFree": field(sweep, r"mov dword ptr \[rdi \+ #\], esi"),
            "Craft_dbHi": field(sweep, r"mov dword ptr \[rdi \+ #\], eax"),
            "Craft_recycle": field(sweep, r"movzx eax, byte ptr \[rbx \+ #\]"),
            "Craft_recall": field(sweep, r"cmp byte ptr \[rbx \+ #\], al"),
            "Craft_base": field(a, r"mov ecx, dword ptr \[rax \+ #\]"),
            "Craft_regen": field(a, r"mov rcx, qword ptr \[r15 \+ #\]"),
            "Craft_cooldown": field(a, r"mov rax, qword ptr \[r15 \+ #\]"),
            "Craft_unit": field(a, r"mov r11d, #$"),
            "Craft_step": field(a, r"add rax, #$"),
            "Craft_mulBound": field(a, r"mov r12d, #$"),
            "Craft_minimum": field(cap, r"mov rdi, qword ptr \[rsi \+ #\]"),
            "Craft_keys": field(a, r"mov rdx, qword ptr \[rbp \+ #\]"),
            "Craft_keyCount": field(a, r"movsxd rax, dword ptr \[rax \+ #\]"),
            "Craft_regenKey": field(a, r"cmp dword ptr \[rdx\], #$"),
            "Craft_shipUnit": field(a, r"add rcx, #$"),
            "Participant_stride": field(lookup, r"add rax, #$"),
            "Participant_probe": field(lookup, r"cmp byte ptr \[rax \+ #\], cl"),
            "Participant_key": field(lookup, r"cmp edx, dword ptr \[rax \+ #\]"),
            "Participant_value": field(z, r"lea rcx, \[rdi \+ #\]"),
            "Participant_hashBasis": field(lookup, r"xor eax, #$"),
            "Participant_hashPrime": field(lookup, r"imul r9d, eax, #$"),
            "Participant_result": field(z, r"mov byte ptr \[rsi \+ #\], 0"),
            "Participant_tail": field(m, r"movzx eax, word ptr \[rbx \+ #\]"),
            "Participant_array": field(m, r"lea rcx, \[rbx \+ #\]"),
        }
        # The first add is the ship subobject; the add just before AddCraft uses the fleet.
        f["Craft_manager"] = field(a[a.index("mov r8, rdi"):], r"add rcx, #$")
        keys = [num(x.split(", ")[1]) for x in cap if x.startswith("cmp dword ptr [r9 + rdx*4], ")]
        if len(keys) != 2 or keys != [f["Craft_regenKey"]+2, f["Craft_regenKey"]+1]:
            raise Fail("unexpected strike craft modifier IDs")
        f["Craft_mulKey"], f["Craft_addKey"] = keys
        if f["Craft_unit"] != 10*f["Craft_step"] or f["Craft_cooldown"] != f["Craft_regen"]+8:
            raise Fail("strike craft fixed point/fields")
        vts = [im.rip_target(i) for i in move if i.mnemonic=="lea" and i.op_str.startswith(("rsi, [rip", "rax, [rip"))]
        if len(vts)!=3 or f["Participant_tail"] != f["Participant_array"]*7 or f["Participant_stride"] != f["Participant_value"]+f["Participant_tail"]+8:
            raise Fail("unexpected participant layout")
        table = result["globals"]["CombatParticipantsPerFleet"]
        def member(op):
            return one(op, [im.rip_target(i)-table for i,x in zip(insert,z) if x.startswith(op)])
        f.update(Participant_slots=member("add rdi, qword ptr [rip"), Participant_mask=member("movsxd rdx, dword ptr [rip"),
                 Participant_count=member("inc dword ptr [rip"), Participant_limit=member("comiss xmm1, dword ptr [rip"),
                 Participant_maxProbe=member("cmp bl, byte ptr [rip"))
        g = dict(Participant_ids=vts[0], Participant_targets=vts[1], Participant_others=vts[2])
        g["Craft_defs"] = one("craft defines", [im.rip_target(i) for i in im.disasm_fn(fn("Micro_CraftLimit"),0x300)
                              if i.mnemonic=="mov" and i.op_str.startswith("rsi, qword ptr [rip")])
        slot = field(a, r"call qword ptr \[rax \+ #\]")
        # Only admit the pure address-returning virtual; no cache refresh.
        getter = fn("Micro_GetModifier")
        if im.img[getter:getter+3] != b"\x48\x8d\x81" or im.img[getter+7]!=0xc3:
            raise Fail("ship modifier virtual is no longer a pure getter")
        f["Craft_modifier"] = int.from_bytes(im.img[getter+3:getter+7],"little")
        swap = fn("Micro_SwapArray")
        leaf = list(im.md.disasm(im.img[swap:swap+64], im.ib+swap))
        extent = next((i.address - im.ib - swap + i.size for i in leaf if i.mnemonic=="ret"), None)
        if not extent or extent != 45 or any(i.mnemonic not in ("mov","ret") for i in leaf if i.address<im.ib+swap+extent):
            raise Fail("array transfer must remain a simple swap")
        for key in ("CraftCall","InsertCall","FindCall","ClearCall"):
            ip = fn("Micro_"+key)
            if im.img[ip]!=0xe8: raise Fail("not a direct CALL: "+key)
        f["Micro_callLength"] = 5
        leaves={"Micro_GetModifier":8, "Micro_SwapArray":extent}
        for key in ("Micro_Craft","Micro_CraftLimit","Micro_Move","Micro_Insert","Micro_Find","Micro_Destroy",
                    "Micro_SwapArray","Micro_GetModifier","CGameState_MicroUpdate","CShipUpdateParallelFunc_operator"):
            start=fn(key)
            end=start+leaves[key] if key in leaves else im.fend[start]
            while key not in leaves and end in im.fend and im.primary(end)==start:
                end=im.fend[end]
            if not 0 < end-start < 0x8000: raise Fail("micro extent: "+key)
            value=2166136261
            for byte in im.img[start:end]:
                value=((value^byte)*16777619)&0xffffffff
            f[key+"_bytes"]=end-start
            f[key+"_fingerprint"]=value
        return f, {"Craft_getModifier":slot//8}, g


    def galaxy():
        """Read-only galaxy capture: validate call paths and extract all data
        displacements independently from the code that actually uses them."""
        by = {k[7:]: v for k, v in funcs.items() if k.startswith("Galaxy_")}
        fields = {}

        def addr(k):
            return fn("Galaxy_" + k)

        def body(a):
            end = im.fend.get(a)
            if end is None:
                raise Fail(f"galaxy: no .pdata entry at {a:#x}")
            while end in im.fend and im.primary(end) == a:
                end = im.fend[end]
            return [i for i in im.disasm_fn(a, end-a) if rva(im, i) < end]

        def words(ins):
            return [i.mnemonic + " " + i.op_str for i in ins]

        def only(label, ins, rx):
            return one(label, [i.disp for i in ins if re.fullmatch(rx, i.mnemonic + " " + i.op_str)])

        def member(key, ins, rx):
            fields[key] = only(key, ins, rx)
            return fields[key]

        def verify(cond, what):
            if not cond:
                raise Fail("galaxy: " + what)

        def after(ins, start, pattern):
            hits = [j for j, s in enumerate(words(ins)) if j >= start and re.fullmatch(pattern, s)]
            if not hits:
                raise Fail("galaxy: missing " + pattern)
            return hits[0]

        def callee(ins, pos):
            return body(one("direct callee", [target(i) for i in ins[pos:pos+1]]))

        # D3D11 API slots are defined by the system ABI. Link all three
        # wrappers to the same context getter and the Present command-list loop.
        calls = []
        for key, dst, tail in (("draw", "vertexCount", "jmp qword ptr [r9 + 0x68]"),
                               ("drawIndexed", "indexCount", "jmp qword ptr [r10 + 0x60]"),
                               ("drawInstanced", "indexCount", "call qword ptr [r10 + 0xa0]")):
            ins = body(addr(key))
            count = only(dst, ins, r"mov ebx, dword ptr \[rcx \+ \w+\]")
            verify(tail in words(ins) and fields.setdefault(dst, count) == count, key + " dispatch")
            calls.append(one(key, [target(i) for i in ins if i.mnemonic == "call"]))
        getter = body(one("immediate context getter", calls))
        off = member("contextAt", getter[-6:], r"mov rax, qword ptr \[rcx \+ \w+\]")
        ins = body(addr("present"))
        dispatch = after(ins, 0, r"call qword ptr \[rax \+ 0x40\]")
        member("contexts", ins, r"mov rdi, qword ptr \[rbx \+ \w+\]")
        member("contextCount", ins, r"cmp dword ptr \[rcx \+ \w+\], ebp")
        member("immediate", ins, r"mov rcx, qword ptr \[rbx\]")
        member("swapChain", ins[dispatch-6:dispatch], r"mov rcx, qword ptr \[rbx \+ \w+\]")
        verify(only("present contexts", ins, r"mov rax, qword ptr \[rcx \+ \w+\]") == fields["contexts"]
               and only("drain", ins, r"cmp ebp, dword ptr \[rbx \+ \w+\]") == fields["contextCount"]
               and only("active context", ins[:24], r"mov rcx, qword ptr \[rdi \+ \w+\]") == off
               and {"mov ebp, 1", "call qword ptr [rax + 0x390]", "call qword ptr [rax + 0x1d0]",
                    "setne r15b", "setns dil"} <= set(words(ins)), "renderer drain or Present changed")

        # The non-instance pass dispatches via a common tail jump. Instanced
        # submissions use one more frame; recover its caller from its prologue.
        def indirect(k):
            pc = addr(k)
            verify(im.img[pc-6:pc-4] == b"\xff\x15", k + " is not FF15")
            p = pc + struct.unpack_from("<i", im.img, pc-4)[0]
            verify(im.rdata0 <= p <= len(im.img)-8, "dispatch slot")
            return im.q(p) - im.ib

        common = one("Draw dispatch", [indirect(k) for k in
                     ("skySite", "restoreSite", "lowRestoreSite", "regionSite", "pinSite", "waySite", "textSite")])
        inst = one("instanced dispatch", [indirect(k) for k in ("nebulaSite", "dustSite", "stormSite")])
        verify(inst == addr("instancedDispatch") and im.text0 <= common < im.text1, "draw pass target")
        ins = body(inst)
        ix = after(ins, 0, r"call qword ptr \[r10 \+ \w+\]")
        verify(rva(im, ins[ix]) + ins[ix].size == addr("instancedReturn"), "instanced return")
        other = only("Draw vcall", im.disasm_fn(common, 0x100), r"jmp qword ptr \[r10 \+ \w+\]")
        verify(other + 8 == ins[ix].disp, "dispatch vtables")
        stack = [i for i in ins[:ix] if i.mnemonic in ("push", "pop") or i.op_str.startswith("rsp,")]
        verify([i.mnemonic for i in stack] == ["push", "push", "sub"] and
               ins[ix+1].mnemonic == "add" and stack[-1].op_str == ins[ix+1].op_str, "instance dispatch stack")
        fields["instancedOwnerOffset"] = 8 * len(stack) + stack[-1].operands[1].imm

        # CMapIconManager::PostCameraUpdate iterates pointers, calls the
        # visible icon's projector, then submits its final integer position.
        post = body(addr("postCameraIp"))
        member("iconsArray", post, r"mov rax, qword ptr \[rdi \+ \w+\]")
        member("iconsN", post, r"movsxd rsi, dword ptr \[rdi \+ \w+\]")
        verify(fields["iconsN"] - fields["iconsArray"] == 12, "icon array count")
        ix = after(post, 0, r"cmp byte ptr \[rcx \+ \w+\], 0")
        fields["iconVisible"] = post[ix].disp
        projector = callee(post, ix+2)
        world = member("iconWorld", projector, r"lea r8, \[rdi \+ \w+\]")
        verify(only("world X", projector, r"movss xmm2, dword ptr \[rdi \+ \w+\]") == world, "world position")
        fields["eyeOffset"] = only("eye X", projector, r"subss xmm2, dword ptr \[rbx \+ \w+\]")
        ix = after(projector, 0, r"lea r8, \[rdi \+ \w+\]")
        screen = callee(projector, ix+1)
        # Interpolate from the stack position to this projection by 1 - weight^2.
        j = after(projector, ix+2, r"mulss xmm0, xmm0")
        weight = member("stackWeight", projector[j-1:j], r"movss xmm0, dword ptr \[rdi \+ \w+\]")
        verify("subss xmm6, xmm0" in words(projector[j:j+5]) and
               any(i.disp == weight and i.mnemonic == "movss" and i.op_str.startswith("dword ptr [rdi +")
                   for i in projector[:ix]) and weight + 4 == fields["iconVisible"], "stack blend")
        # Final per-stack placement call: the array only exists inside
        # UpdateIconStacks. Match it by the direct call after the world pass,
        # its in-place sorted entry layout and its scalar X/Y writes.
        update = after(post, 0, r"call qword ptr \[rax \+ \w+\]")
        stack_pass = callee(post, after(post, update+1, r"call 0x[0-9a-f]+"))
        place = body(addr("stackPlace"))
        k = one("stack placement call", [i for i, op in enumerate(stack_pass) if target(op) == addr("stackPlace")])
        verify(stack_pass[k-1].op_str == "rcx, r13" and stack_pass[k-1].mnemonic == "add" and
               stack_pass[k-2].mnemonic == "imul" and stack_pass[k-2].op_str.startswith("rcx, rax, ") and
               stack_pass[k+1].mnemonic == "cmp" and stack_pass[k+1].op_str.startswith("byte ptr [rip"),
               "stack call site")
        stack_size = stack_pass[k-2].operands[2].imm
        count = member("stackCount", place, r"movsxd rax, dword ptr \[rcx\]")
        first = member("stackIcons", place, r"lea r14, \[rcx \+ \w+\]")
        bounds = member("stackBounds", place, r"addss xmm2, dword ptr \[rdi \+ \w+\]")
        fields["stackStride"] = stride = one("stack record size", [i.operands[1].imm for i in place
                                            if i.mnemonic == "add" and i.op_str.startswith("r8, 0x")])
        fields["stackLimit"] = limit = one("stack capacity", [i.operands[1].imm for n, i in enumerate(stack_pass)
                                            if n and i.mnemonic == "cmp" and i.op_str.startswith("eax, 0x")
                                            and stack_pass[n-1].mnemonic == "movsxd"
                                            and stack_pass[n-1].op_str.startswith("rax, dword ptr [")])
        # The same bounds helper runs on insertion, creation and merging.
        calls_here = [target(i) for i in stack_pass if i.mnemonic == "call" and target(i) is not None]
        extent = body(one("stack bounds helper", [v for v in calls_here if calls_here.count(v) == 3]))
        rect = member("stackRect", extent, r"movups xmm0, xmmword ptr \[rcx \+ \w+\]")
        verify(count == 0 and 1 < limit <= 256 and first+8 == rect and stride == 8+16
               and first + stride*limit == bounds and bounds+16 == stack_size
               and only("single rect", extent, r"movups xmmword ptr \[rcx \+ \w+\], xmm0") == bounds
               and only("stack width", place, r"movss xmm2, dword ptr \[rdi \+ \w+\]") == bounds+8
               and only("stack top", place, r"movss xmm3, dword ptr \[rdi \+ \w+\]") == bounds+4
               and only("member height", place, r"lea r8, \[rdi \+ \w+\]") +
                   only("member icon", place, r"mov rdx, qword ptr \[r8 - \w+\]") == first,
               "sorted stack layout")
        position_store = r"movss dword ptr \[rdx \+ \w+\], xmm0"
        x = after(place, 0, position_store)
        pos = member("stackPos", place[x:x+1], position_store)
        active = member("stackActive", place, r"mov byte ptr \[rdx \+ \w+\], 1")
        verify(only("stack Y", place[x+1:], position_store) == pos+4
               and active == pos+8 and weight == active+4
               and only("single icon", place, r"mov byte ptr \[rax \+ \w+\], 0") == active
               and only("stack flag", projector, r"movzx ecx, byte ptr \[rcx \+ \w+\]") == active
               and only("stack X", projector, r"mulss xmm1, dword ptr \[rdi \+ \w+\]") == pos
               and only("stack Y", projector, r"mulss xmm4, dword ptr \[rdi \+ \w+\]") == pos+4,
               "stack output position")
        matrix = callee(screen, after(screen, 0, r"call 0x[0-9a-f]+"))
        member("vpOffset", matrix, r"lea rbx, \[rcx \+ \w+\]")
        verify([i.disp for i in matrix if i.mnemonic == "movups" and "ptr [rbx" in i.op_str][:4] ==
               [16, 0, 32, 48], "projector matrix rows")
        ix = after(post, 0, r"movss xmm1, dword ptr \[rcx \+ \w+\]")
        position = callee(post, ix+1)
        member("iconRoot", position, r"mov rcx, qword ptr \[rcx \+ \w+\]")
        member("iconTarget", position, r"cvttss2si eax, dword ptr \[r9 \+ \w+\]")
        member("iconLocal", position, r"add eax, dword ptr \[r9 \+ \w+\]")
        member("GuiSlot", position, r"mov r8, qword ptr \[rax \+ \w+\]")
        verify(only("target Y", position, r"cvttss2si edx, dword ptr \[r9 \+ \w+\]") == fields["iconTarget"]+4
               and only("local Y", position, r"add edx, dword ptr \[r9 \+ \w+\]") == fields["iconLocal"]+4
               and "call r8" in words(position), "GUI translation")
        member("GuiObject", body(addr("GuiGet")), r"mov rcx, qword ptr \[rsi \+ \w+\]")

        # Derive icon update slots from the constructor-installed vtables.
        # Only take LEA of a primary vtable written at this+0, not a base subobject.
        def slots(k):
            value = struct.pack("<Q", im.ib+addr(k))
            return [m.start() for m in re.compile(re.escape(value)).finditer(im.img, im.rdata0, im.rdata1)
                    if not m.start() % 8]

        def stored_vptr(p):
            return any(im.img[q+7:q+10] in (b"\x48\x89\x03", b"\x48\x89\x01", b"\x48\x89\x07")
                       for q in im.lea_index().get(p, ()))

        offsets = set()
        for k, dst, typ in (("rootUpdate", "starID", "CGalacticObject"), ("fleetUpdate", "fleetID", "CFleet"),
                            ("stormUpdate", "stormID", "CCosmicStorm"),
                            ("planetUpdate", "planetID", "CPlanet"), ("megaUpdate", "megaID", "CMegaStructure"),
                            ("wormholeUpdate", "wormholeID", "CNaturalWormhole"),
                            ("ambientUpdate", "ambientID", "CAmbientObject"), ("debrisUpdate", "debrisID", "CDebris"),
                            ("riftUpdate", "riftID", "CAstralRift")):
            ins = body(addr(k))[:32]
            member(dst, ins, r"mov r8d, dword ptr \[rcx \+ \w+\]")
            db = one(k, [rip_target(im, i) for i in ins if i.op_str.startswith("rdx, qword ptr [rip")])
            sym = "TPdxRef<"+typ+">::_pDatabase"
            verify(db == result["globals"].get(sym, globs.get(sym, {}).get("rva")) and
                   "and eax, 0xffffff" in words(ins), k + " typed database")
            v = one(k+" virtual entry", slots(k))
            offsets.add(one(k+" slot", [d for d in range(0, 0x80, 8) if stored_vptr(v-d)]))
        fields["iconSlot"] = one("icon dispatch", offsets)
        verify(any(v-fields["GuiSlot"] in im.lea_index() for v in slots("GuiGet")), "position setter slot")

        tree = body(fn("CGuiGraphics_Render2dTree"))
        ix = after(tree, 0, r"call qword ptr \[rax \+ \w+\]")
        verify(rva(im, tree[ix]) == fn("CGuiGraphics_Render2dTree_Visible"), "first visibility call")
        fields["showSlot"] = tree[ix].disp
        fields["branchSlot"] = tree[after(tree, ix+1, r"call qword ptr \[rdx \+ \w+\]")].disp
        for tag in ("show", "branch"):
            leaf = addr(tag+"Fn")
            verify(im.img[leaf:leaf+3] == b"\x0f\xb6\x81" and im.img[leaf+7] == 0xc3, "visibility getter")
            fields[tag+"Byte"] = struct.unpack_from("<i", im.img, leaf+3)[0]
        # The GUI list passes the same graphical object to these two renderers
        # as to the state queries. Both must be on the known visibility tree.
        render_list = body(fn("CGuiGraphics_RenderGfx2dList"))
        dispatch = [j for j, i in enumerate(render_list)
                    if i.mnemonic == "call" and i.op_str.startswith("qword ptr [rdi + ")]
        verify(len(dispatch) == 2 and words(render_list)[dispatch[-1]-1] == "mov rcx, rsi",
               "graphical object dispatch")
        draw_slot = render_list[dispatch[-1]].disp
        for key in ("progressIp", "frameIp"):
            v = one(key+" vtable", slots(key)) - draw_slot
            verify(im.q(v+fields["showSlot"]) == im.ib+addr("showFn") and
                   im.q(v+fields["branchSlot"]) == im.ib+addr("branchFn"), key+" visibility gates")
        # The progress sprite hands a state word, colours and matrix to the
        # type's synchronous renderer, which submits the ordinary GfxDraw.
        bar = body(addr("progressIp"))
        bi = after(bar, 0, r"movzx r8d, word ptr \[rdi \+ \w+\]")
        renderer = callee(bar, after(bar, bi, r"call 0x[0-9a-f]+"))
        verify("mov rdi, rcx" in words(bar[:bi]) and "mov r8, rbx" in words(bar[bi:]) and
               any(i.mnemonic == "call" and i.op_str.startswith("qword ptr [rip") and
                   im.q(rip_target(im, i)) == im.ib+common for i in renderer), "progress draw")
        frame = words(body(addr("frameIp")))
        verify("mov rdi, rcx" in frame and "call qword ptr [rax + 0xb8]" in frame and
               "call qword ptr [r10 + 0xb0]" in frame, "frame animation submission")
        recurse = one("recursive UI call", [j for j, i in enumerate(tree) if target(i) == fn("CGuiGraphics_Render2dTree")])
        member("sibling", tree[recurse+1:recurse+2], r"mov rsi, qword ptr \[rbx \+ \w+\]")
        pc = addr("updateSite")
        verify(im.img[pc-5] == 0xe8 and pc+struct.unpack_from("<i", im.img, pc-4)[0] == addr("updateRva"),
               "camera update CALL")
        fields["deltaCapRva"] = one("camera delta cap", [rip_target(im, i) for i in body(addr("updateRva"))
                                     if i.mnemonic == "minss" and i.op_str.startswith("xmm6, dword ptr [rip")])

        # Fingerprints use the surrounding bytes of the actual return sites;
        # all offsets, slot displacements and fingerprints are generated together.
        for k, item in by.items():
            site = item.get("kind") == "site"
            length = 12 if site else (8 if k in ("showFn", "branchFn") else 32)
            start = item["rva"] - (length if site else 0)
            value = 2166136261
            for b in im.img[start:start+length]:
                value = ((value ^ b)*16777619) & 0xffffffff
            fields[k+"_bytes"] = length
            fields[k+"_fingerprint"] = value
        return {"Galaxy_"+k: v for k, v in fields.items()}, {}, {}

    def particles():
        """Particle batches. Every displacement is read from the function that uses it, and wherever two functions
        address the same member the two have to agree."""
        def body(a):
            end = im.fend[a]
            while end in im.fend and im.primary(end) == a:
                end = im.fend[end]
            ins = [i for i in im.disasm_fn(a, end - a) if rva(im, i) < end]
            return ins, [f"{i.mnemonic} {i.op_str}" for i in ins], end

        def run(o, label, *want):
            """Index of the one place where these consecutive instructions stand."""
            hits = [k for k in range(len(o) - len(want) + 1)
                    if all(re.fullmatch(w.replace("#", D), x) for w, x in zip(want, o[k:]))]
            if len(hits) != 1:
                raise Fail(f"{label}: {len(hits)} places")
            return hits[0]

        def get(o, k, rx):
            m = re.fullmatch(rx.replace("#", D), o[k])
            if not m:
                raise Fail(f"`{o[k]}` is not `{rx}`")
            return num(m.group(1))

        def same(label, *values):
            return one(label, values)

        d, do, dend = body(fn("Particle_DrawList"))
        f, fo, fend = body(fn("Particle_Flush"))
        c, co, _ = body(fn("Particle_Check"))
        a, ao, _ = body(fn("Particle_Append"))
        v, vo, _ = body(fn("Particle_Collect"))
        F, G = {}, {}

        # the loop over a bucket's emitters: `mov rbx, [rdi]; test byte [rbx + FLAGS], 1`
        k = run(do, "emitter loop", r"mov rbx, qword ptr \[rdi\]", r"test byte ptr \[rbx \+ #\], 1", r"je .*",
                r"mov rcx, qword ptr \[rbx \+ #\]", r"test rcx, rcx")
        G["Particle_EmitterLoop"] = rva(im, d[k])
        F["ParticleEmitter_flags"] = get(do, k + 1, r"test byte ptr \[rbx \+ #\], 1")
        F["ParticleEmitter_instance"] = get(do, k + 3, r"mov rcx, qword ptr \[rbx \+ #\]")
        if f"jne {hex(im.ib + rva(im, d[k]))}" not in do or do[run(do, "bucket end", r"add rdi, 8", r"cmp rdi, r12")] != "add rdi, 8":
            raise Fail("particle emitter loop changed")
        # xmm6 / xmm7 are the emitter's scales, xmm0 a copy of xmm6 on both paths into the comparison
        k = run(do, "scale gate", r"mulss xmm6, dword ptr \[rbx \+ #\]", r"movaps xmm0, xmm6", r"movaps xmm7, xmm6",
                r"ucomiss xmm0, dword ptr \[rbp \+ #\]", r"mov byte ptr \[rbp \+ #\], 0", r"jp .*", r"jne .*")
        if d[k + 3].size + d[k + 4].size != 11:
            raise Fail("particle gate bytes")
        gate = rva(im, d[k + 3])
        if (do[k - 1] != f"je {hex(im.ib + gate)}" or do[k - 4] != "movaps xmm0, xmm6" or do[k - 6] != "movaps xmm7, xmm8"
                or sum(x.endswith(" " + hex(im.ib + gate)) for x in do) != 1):
            raise Fail("another way into the particle gate")
        G["Particle_Gate"] = gate
        F["ParticleEmitter_scale"] = get(do, k, r"mulss xmm6, dword ptr \[rbx \+ #\]")
        F["ParticleFrame_scale"] = get(do, k + 3, r"ucomiss xmm0, dword ptr \[rbp \+ #\]")
        F["ParticleFrame_flush"] = get(do, k + 4, r"mov byte ptr \[rbp \+ #\], 0")
        same("second scale", F["ParticleFrame_scale"] + 4, first("second scale", r"ucomiss xmm7, dword ptr \[rbp \+ " + D + r"\]$", do))
        # `mov [rbp], 0` record count, `mov [rbp + B], 0` backup count, right after the collected instance is known
        k = run(do, "record counts", r"mov dword ptr \[rbp\], eax", r"mov r9, r13", r"mov dword ptr \[rbp \+ #\], eax", r"mov rdx, r14")
        F["ParticleFrame_backup"] = get(do, k + 2, r"mov dword ptr \[rbp \+ #\], eax")
        k = run(do, "tail flush", r"mov r8, rsi", r"lea rcx, \[rbp \+ #\]", r"mov rdx, r15", r"call .*", r"mov rcx, qword ptr \[rbp \+ #\]")
        F["ParticleFrame_batch"] = get(do, k + 1, r"lea rcx, \[rbp \+ #\]")
        G["Particle_TailFlushReturn"] = rva(im, d[k + 4])
        k = run(do, "instancing flag", r"cmp byte ptr \[rip \+ #\], 0", r"je .*", r"mov edx, dword ptr \[rbp\]")
        G["Particle_Instancing"] = im.rip_target(d[k])

        # the flush: the layer id, the state entry, and the draw call with everything bound
        k = run(fo, "layer draw", r"mov r8d, dword ptr \[r14 \+ rbp \+ #\]", r"xor edx, edx", r"mov rcx, rdi", r"call qword ptr \[rip \+ #\]")
        if f[k].size != 5:
            raise Fail("layer draw bytes")
        G["Particle_LayerDraw"] = rva(im, f[k])
        G["Particle_DrawDispatch"] = im.rip_target(f[k + 3])
        F["ParticleStaging_n"] = get(fo, k, r"mov r8d, dword ptr \[r14 \+ rbp \+ #\]")
        # choosing DX11 stores the renderer's own function there: `lea rax, [drawInstanced]; mov [dispatch], rax`
        installed = [list(im.md.disasm(im.img[x:x + 16], im.ib + x))[:2] for x in im.lea_index().get(fn("Galaxy_drawInstanced"), ())]
        if G["Particle_DrawDispatch"] not in [im.rip_target(p[1]) for p in installed if len(p) == 2 and p[1].mnemonic == "mov" and p[1].op_str.startswith("qword ptr [rip")]:
            raise Fail("particle layers are no longer drawn by the DX11 renderer's DrawIndexedInstanced")
        k = run(fo, "layer table", r"mov rbp, qword ptr \[rip \+ #\]", r"mov r9d, dword ptr \[r14 \+ rbp \+ #\]", r"test r9d, r9d")
        G["Particle_Staging"] = im.rip_target(f[k])
        F["ParticleStaging_bytes"] = get(fo, k + 1, r"mov r9d, dword ptr \[r14 \+ rbp \+ #\]")
        F["ParticleStaging_size"] = first("staging entry", r"add r14, " + D + "$", fo)
        G["Particle_StagingCount"] = one("staging count", [im.rip_target(i) for i, x in zip(f[:40], fo) if x.startswith("movsxd rax, dword ptr [rip")])
        k = run(fo, "layer ids", r"mov rax, qword ptr \[rsi \+ #\]", r"movsxd rdx, dword ptr \[rax \+ rcx\*4\]", r"test edx, edx")
        F["ParticleType_layers"] = get(fo, k, r"mov rax, qword ptr \[rsi \+ #\]")
        k = run(fo, "layer parameters", r"mov rax, qword ptr \[rsi \+ #\]", r"mov qword ptr \[rsp \+ #\], rax", r"mov rax, qword ptr \[rsi \+ #\]")
        F["ParticleType_params"] = get(fo, k, r"mov rax, qword ptr \[rsi \+ #\]")
        # the flush keeps its third argument in its caller's home space: the definition at the draw
        pushes = [i for i in im.disasm_fn(fn("Particle_Flush"), 0x40)][:16]
        depth = 8 * sum(i.mnemonic == "push" for i in pushes) + one("flush frame", [num(m.group(1)) for x in fo for m in [re.fullmatch("add rsp, " + D, x)] if m])
        reload = one("definition reload", [num(m.group(1)) for x in fo for m in [re.fullmatch(r"mov rsi, qword ptr \[rsp \+ " + D + r"\]", x)] if m and num(m.group(1)) > depth])
        saved = [x for x in fo if re.fullmatch(r"mov qword ptr \[(rax|rsp) \+ " + D + r"\], r8", x)]
        if reload != depth + 0x18 or len(saved) != 1:
            raise Fail(f"flush keeps its definition elsewhere ({reload:#x}, depth {depth:#x}, {saved})")
        F["ParticleFlush_definition"] = reload

        # records, as the test walks them (r9 = record + key) and as the append does (r14 = record + n)
        key = first("record cursor", r"lea r9, \[rcx \+ " + D + r"\]$", co)
        F["ParticleRecord_n"] = key - first("record n", r"mov edx, dword ptr \[r9 - " + D + r"\]$", co)
        F["ParticleRecord_stride"] = key - first("record stride", r"imul edx, dword ptr \[r9 - " + D + r"\]$", co)
        F["ParticleRecord_layer"] = key
        F["ParticleRecord_size"] = first("record size", r"add r9, " + D + "$", co)
        F["Particle_matrices"] = first("matrices", r"mov r10d, " + D + "$", co)
        F["Particle_layerBytes"] = first("layer bytes", r"cmp edx, " + D + "$", co)
        same("staged count", G["Particle_StagingCount"], *[im.rip_target(i) for i, x in zip(c, co) if x.startswith("cmp eax, dword ptr [rip")])
        G["Particle_MatrixCount"] = one("matrix count", [im.rip_target(i) for i, x in zip(c, co) if x.startswith("sub r10d, dword ptr [rip")])
        cur = first("append cursor", r"lea r14, \[rcx \+ " + D + r"\]$", ao)
        same("append n", cur, F["ParticleRecord_n"])
        same("append layer", cur + first("append layer", r"mov eax, dword ptr \[r14 \+ " + D + r"\]$", ao), key)
        k = run(ao, "copy", r"mov ebx, dword ptr \[r14\]", r"imul ebx, dword ptr \[r14 \+ #\]", r"mov edi, dword ptr \[r15 \+ rbp\*8 \+ #\]",
                r"add rdi, qword ptr \[r15 \+ rbp\*8\]", r"mov rdx, qword ptr \[r14 \+ #\]")
        same("append stride", cur + get(ao, k + 1, r"imul ebx, dword ptr \[r14 \+ #\]"), F["ParticleRecord_stride"])
        same("append bytes", get(ao, k + 2, r"mov edi, dword ptr \[r15 \+ rbp\*8 \+ #\]"), F["ParticleStaging_bytes"])
        F["ParticleRecord_data"] = cur + get(ao, k + 4, r"mov rdx, qword ptr \[r14 \+ #\]")
        F["ParticleStaging_stride"] = first("staging stride", r"mov dword ptr \[r15 \+ rbp\*8 \+ " + D + r"\], eax$", ao)
        F["ParticleInstance_index"] = first("matrix index", r"mov byte ptr \[rax \+ rdi \+ " + D + r"\], dl$", ao)
        same("append staging", G["Particle_Staging"], *[im.rip_target(i) for i, x in zip(a, ao) if x.startswith("mov r15, qword ptr [rip")])
        G["Particle_Matrices"] = one("matrix table", [im.rip_target(i) for i, x in zip(a, ao) if x.startswith("add rcx, qword ptr [rip")])
        same("append matrices", G["Particle_MatrixCount"], *[im.rip_target(i) for i, x in zip(a, ao) if x.startswith("movzx edx, byte ptr [rip")])
        k = run(ao, "matrix copy", r"movups xmmword ptr \[r9 \+ rax \+ 0x30\], xmm1", r"mov eax, dword ptr \[rip \+ #\]")
        F["Particle_matrixSize"] = 0x40
        if "shl r9, 6" not in ao[:k]:
            raise Fail("matrix size")

        # what the collector follows from an instance: definition, matrix, the sub-systems' states
        k = run(vo, "instance matrix", r"mov rax, qword ptr \[rcx \+ #\]", r"lea rdx, \[rsp \+ #\]", r"lea rcx, \[rsp \+ #\]")
        F["ParticleInstance_matrix"] = get(vo, k, r"mov rax, qword ptr \[rcx \+ #\]")
        k = run(vo, "sub-systems", r"mov rax, qword ptr \[rdi\]", r"lea rcx, \[rsp \+ #\]", r"mov r8, qword ptr \[rdi \+ #\]")
        F["ParticleInstance_states"] = get(vo, k + 2, r"mov r8, qword ptr \[rdi \+ #\]")
        k = run(vo, "sub-system step", r"add rsi, #", r"add rbx, #")
        F["ParticleState_size"] = get(vo, k, r"add rsi, #")
        same("sub-system calls", 1, vo.count("call " + hex(im.ib + target(v[run(vo, "sub-system call", r"mov qword ptr \[rsp \+ #\], rax", r"call .*", r"add rsi, #") + 1]))))

        k = run(vo, "state count", r"mov eax, dword ptr \[rcx \+ #\]", r"mov dword ptr \[r8\], eax")
        F["ParticleInstance_count"] = get(vo, k, r"mov eax, dword ptr \[rcx \+ #\]")
        # one sub-system's record: `n` and `data` go from the state (r15) to the record (rbx)
        leaf = target(v[run(vo, "sub-system call", r"mov qword ptr \[rsp \+ #\], rax", r"call .*", r"add rsi, #") + 1])
        _, lo, lend = body(leaf)
        k = run(lo, "state instances", r"mov eax, dword ptr \[r15 \+ #\]", rf"mov dword ptr \[rbx \+ {F['ParticleRecord_n']:#x}\], eax")
        F["ParticleState_n"] = get(lo, k, r"mov eax, dword ptr \[r15 \+ #\]")
        k = run(lo, "state data", r"mov rax, qword ptr \[r15 \+ #\]", rf"mov qword ptr \[rbx \+ {F['ParticleRecord_data']:#x}\], rax")
        F["ParticleState_data"] = get(lo, k, r"mov rax, qword ptr \[r15 \+ #\]")
        F["ParticleState_stride"] = first("instance size", rf"mov dword ptr \[rbx \+ {F['ParticleRecord_stride']:#x}\], " + D + "$", lo)

        # An attachment's emitter gets its scale from its previous matrix, then from its new one. First pair:
        # `lea rdi, [rax + M]; mov rbx, [r12]; mov rcx, rdi; call scale; movaps xmm1, xmm0; mov rcx, rbx; call set`,
        # second pair after `mov rbx, [r12]; test rbx, rbx; je`.
        scale, setters, ends = fn("Particle_MatrixScale"), [], []
        for name in ("EntityUpdate", "SubEntityUpdate"):
            e, eo, eend = body(fn("Particle_" + name))
            ends.append((name, eend))
            pair = [r"mov rcx, rdi", "call " + hex(im.ib + scale), r"movaps xmm1, xmm0", r"mov rcx, rbx", r"call 0x[0-9a-f]+"]
            k1 = run(eo, "first scale", r"lea rdi, \[rax \+ #\]", r"mov rbx, qword ptr \[r12\]", *pair)
            k2 = run(eo, "second scale", r"mov rbx, qword ptr \[r12\]", r"test rbx, rbx", r"je .*", *pair)
            setters += [target(e[k1 + 6]), target(e[k2 + 7])]
            F["ParticleEmitter_matrix"] = same("emitter matrix", get(eo, k1, r"lea rdi, \[rax \+ #\]"), F.get("ParticleEmitter_matrix"))
            if e[k1 + 1].size + e[k1 + 2].size != 7 or e[k2].size + e[k2 + 1].size != 7 or k2 <= k1:
                raise Fail("scale sites")
            G[f"Particle_{name}_First"], G[f"Particle_{name}_FirstEnd"] = rva(im, e[k1 + 1]), rva(im, e[k1 + 7])
            G[f"Particle_{name}_Second"] = rva(im, e[k2])
            # the only way to the first pair is falling through; nobody jumps between its instructions
            inside = {hex(im.ib + rva(im, i)) for i in e[k1 + 1:k1 + 7]} | {hex(im.ib + rva(im, i)) for i in e[k2 + 1:k2 + 2]}
            if any(i.mnemonic.startswith("j") and i.op_str in inside for i in e):
                raise Fail("a jump into the scale pair")
            # between the two: nothing stores r12 / rdi, and the parent whose matrix is used is [r12 + P]
            between = eo[k1 + 7:k2]
            if any(re.match(r"(mov|lea|pop|xor|add|sub|movsxd) (r12|rdi|r12d|edi),", x) for x in between):
                raise Fail("the attachment changes between the two scale computations")
            F["ParticleAttachment_parent"] = same("attachment parent", F.get("ParticleAttachment_parent"),
                                                  first("attachment parent", r"mov rbx, qword ptr \[r12 \+ " + D + r"\]$", between[:4]))
        setter = one("scale setter", setters)
        s = list(im.md.disasm(im.img[setter:setter + 0x60], im.ib + setter))
        n = next(j for j, i in enumerate(s) if i.mnemonic == "ret" and im.img[rva(im, i) + 1] == 0xCC)
        so = [f"{i.mnemonic} {i.op_str}" for i in s[:n + 1]]
        same("setter scale", F["ParticleEmitter_scale"], first("setter scale", r"movss dword ptr \[rcx \+ " + D + r"\], xmm1$", so))
        same("setter instance", F["ParticleEmitter_instance"], first("setter instance", r"mov r9, qword ptr \[rcx \+ " + D + r"\]$", so))
        F["ParticleInstance_scale"] = first("instance scale", r"movss dword ptr \[r9 \+ " + D + r"\], xmm1$", so)
        if [x for x in so if re.match(r"mov\w* \w+ ptr \[", x)] != [f"movss dword ptr [rcx + {hex(F['ParticleEmitter_scale'])}], xmm1",
                                                                  f"movss dword ptr [r9 + {hex(F['ParticleInstance_scale'])}], xmm1"]:
            raise Fail("the scale setter stores something else")

        def fingerprint(name, start, end):
            value = 2166136261
            for byte in im.img[start:end]:
                value = ((value ^ byte) * 16777619) & 0xffffffff
            F[f"Particle_{name}_bytes"], F[f"Particle_{name}_fingerprint"] = end - start, value
        for name in ("DrawList", "Flush", "Check", "Append", "Collect", "MatrixScale"):
            fingerprint(name, fn("Particle_" + name), body(fn("Particle_" + name))[2])
        for name, end in ends:
            fingerprint(name, fn("Particle_" + name), end)
        fingerprint("CollectOne", leaf, lend)
        G["Particle_CollectOne"] = leaf
        G["Particle_SetScale"] = setter
        fingerprint("SetScale", setter, rva(im, s[n]) + 1)
        return F, {}, G


    def view_switch():
        """Leaving / entering a system. The three order-preserving removals, the regions they are gathered in, and the
        strike crafts' trail buffers. Every displacement is read from the function that uses it."""
        F, G = {}, {}

        def body(name, a=None):
            a = fn("View_" + name) if a is None else a
            end = im.fend[a]
            while end in im.fend and im.primary(end) == a:
                end = im.fend[end]
            ins = [i for i in im.disasm_fn(a, end - a) if rva(im, i) < end]
            value = 2166136261
            for byte in im.img[a:end]:
                value = ((value ^ byte) * 16777619) & 0xffffffff
            F[f"View_{name}_bytes"], F[f"View_{name}_fingerprint"] = end - a, value
            return ins, [f"{i.mnemonic} {i.op_str}" for i in ins]

        def every(label, o, rx):
            """The one displacement every matching instruction carries."""
            return one(label, [num(m.group(1)) for x in o for m in [re.fullmatch(rx.replace("#", D), x)] if m])

        def get_(x, rx):
            m = re.fullmatch(rx.replace("#", D), x)
            if not m:
                raise Fail(f"`{x}` is not `{rx}`")
            return num(m.group(1))

        def rip(label, ins, start):
            return one(label, [im.rip_target(i) for i in ins if f"{i.mnemonic} {i.op_str}".startswith(start)])

        # the instance array: searched, closed and shortened through one pointer
        k, ko = body("InstanceKill")
        G["View_Instances"] = rip("instances", k, "mov r8, qword ptr [rip")
        F["ViewInstances_count"] = every("instance count", ko, r"mov (?:eax, )?dword ptr \[r8 \+ #\](?:, r10d)?")
        F["ViewInstances_data"] = every("instance data", ko, r"mov r\w\w, qword ptr \[r8 \+ #\]")

        # any pointer array
        _, ao = body("ArrayRemove")
        if every("array count", ao, r"mov (?:eax, )?dword ptr \[r(?:cx|10) \+ #\](?:, r9d)?") != result["fields"]["CPdxArray_count"] or \
                every("array data", ao, r"mov r\w\w?, qword ptr \[r10 \+ #\]") != result["fields"]["CPdxArray_data"]:
            raise Fail("pointer array")

        # the mesh asset's callback list: { key, std::function }
        m, mo = body("MeshDrop")
        F["ViewCallback_size"] = every("callback size", mo, r"add (?:rax|r14|rdi|rbx), #")
        F["ViewCallback_function"] = every("callback function", mo, r"lea rdx, \[rcx \+ #\]")
        F["ViewCallback_pointer"] = F["ViewCallback_function"] + every("callback pointer", mo, r"mov rcx, qword ptr \[rsi \+ #\]")
        F["ViewCallback_destroy"] = every("callback destroy", mo, r"call qword ptr \[rax \+ #\]")
        if every("list count", mo, r"mov r8d, dword ptr \[r(?:cx|bp) \+ #\]") != result["fields"]["CPdxArray_count"] or \
                f"add rsi, {F['ViewCallback_function']}" not in mo:
            raise Fail("callback list")
        G["View_CallbackMove"] = move = one("callback move", [target(i) for i in m if i.mnemonic == "call" and i.op_str.startswith("0x")])
        body("CallbackMove", move)

        # that list's place in the asset: what the mesh object's destructor adds is what the asset's own destructor empties
        _, so = body("MeshAssetDtor")
        adds = set()
        at = im.text0
        while (at := im.img.find(b"\xe8", at, im.text1 - 5)) >= 0:
            if at + 5 + struct.unpack_from("<i", im.img, at + 1)[0] == fn("View_MeshDrop"):
                m1 = re.search(rb"\x48\x81\xc1(....)", im.img[at - 16:at], re.S)
                if m1:
                    adds.add(struct.unpack("<i", m1.group(1))[0])
            at += 1
        F["ViewMeshAsset_callbacks"] = one("callback list in the asset", [v for v in adds if f"lea rcx, [rbx + {v:#x}]" in so])

        # a craft: its buffer is made and released through the renderer's dispatch, and it is in the device-lost registry
        c, co = body("CraftCtor")
        d, do = body("CraftDtor")
        G["View_DeviceRegistryRoot"] = rip("registry root", d, "mov rax, qword ptr [rip")
        j = next(n for n, i in enumerate(d) if i.mnemonic == "call" and i.op_str.startswith("0x") and target(i) == fn("View_ArrayRemove"))
        F["ViewRegistry_owner"] = first("registry owner", r"mov rcx, qword ptr \[rax \+ " + D + r"\]$", do[:j])
        F["ViewRegistry_array"] = [num(x.split(", ")[1]) for x in do[:j] if re.fullmatch(r"add rcx, 0x[0-9a-f]+", x)][-1]
        r = next(n for n in range(j, len(d)) if do[n].startswith("call qword ptr [rip"))
        G["View_FreeSlot"] = im.rip_target(d[r])
        G["View_CraftFreeReturn"] = rva(im, d[r + 1])
        n = one("make call", [n for n, x in enumerate(co) if x == "call rax"])
        G["View_MakeSlot"] = one("make slot", [im.rip_target(i) for i in c[n - 8:n] if i.op_str.startswith("rax, qword ptr [rip")])
        G["View_CraftMakeReturn"] = rva(im, c[n + 1])
        F["ViewCraft_vertexStride"] = stride = get_(co[n - 3], r"lea r9d, \[rdx \+ #\]")
        F["ViewCraft_vertexCount"] = stride + get_(co[n - 2], r"lea r8d, \[r9 \+ #\]")
        if co[n - 4] != "xor edx, edx" or co[n - 5] != "mov byte ptr [rsp + 0x20], 1":
            raise Fail("craft buffer arguments")

        # the buffer object
        v, vo = body("MakeVertexBuffer")
        f, fo = body("FreeVertexBuffer")
        F["ViewBuffer_size"] = first("buffer size", r"mov ecx, " + D + "$", vo)
        F["ViewBuffer_frame"] = every("buffer frame", vo, r"mov qword ptr \[rdi \+ #\], rax")
        F["ViewContext_frame"] = first("context frame", r"mov rax, qword ptr \[rbx \+ " + D + r"\]$", vo)
        F["ViewBuffer_cursor"] = every("buffer cursor", vo, r"mov dword ptr \[rdi \+ #\], ecx")
        F["ViewBuffer_stride"] = every("buffer stride", vo, r"mov dword ptr \[rdi \+ #\], r13d")
        F["ViewBuffer_count"] = every("buffer count", vo, r"mov dword ptr \[rdi \+ #\], eax")
        F["ViewBuffer_dynamic"] = every("buffer dynamic", vo, r"mov byte ptr \[rdi \+ #\], r15b")
        cleared = {num(x[1]) for x in (re.fullmatch(r"mov qword ptr \[rdi \+ " + D + r"\], rcx", y) for y in vo) if x}
        F["ViewBuffer_current"] = one("buffer current", cleared - {F["ViewBuffer_stride"], F["ViewBuffer_frame"]})
        G["View_Device"] = rip("device", v, "mov rax, qword ptr [rip")
        F["ViewDevice_device"] = first("d3d device", r"mov rcx, qword ptr \[rax \+ " + D + r"\]$", vo)
        body("ShipsSync", fn("CShipGraphicsManager_Update"))
        for name in ("ShipsClear", "CraftUpdate", "MapTeardown", "BufferUpload", "ParticleDtor"):
            body(name)

        # an empty buffer object: three pointer arrays, built by the array constructor the maker names
        x = next(n for n, i in enumerate(vo) if i == "mov edx, 0x18")
        F["ViewBuffer_arrays"] = 3
        F["ViewBuffer_arraySize"] = 0x18
        if vo[x + 1] != "lea r8d, [rdx - 0x15]" or "cmp rsi, 3" not in vo or "add rbx, 0x18" not in vo or \
                "lea rbx, [rdi + 0x14]" not in vo or result["fields"]["CPdxArray_count"] != 0x14:
            raise Fail("buffer arrays")
        ctor = one("array constructor", [im.rip_target(v[n]) for n in (x - 1,) if vo[n].startswith("lea r9, [rip")])
        G["View_BufferArrayVtable"] = one("array vtable", [im.rip_target(i) for i in im.disasm_fn(ctor, 32) if f"{i.mnemonic} {i.op_str}".startswith("lea rax, [rip")][:1])

        # the trails: every craft's strip, count and buffer, as the draw reads them and as the update writes them
        t, to = body("TrailDraw")
        F["ViewCrafts_list"] = every("craft list", to, r"mov rax, qword ptr \[rbp \+ #\]")
        F["ViewCrafts_count"] = every("craft count", to, r"movsxd r14, dword ptr \[rbp \+ #\]")
        count = every("trail count", to, r"cmp dword ptr \[rsi \+ #\], r15d")
        buffer = every("trail buffer", to, r"lea r8, \[rsi \+ #\]")
        G["View_TrailsEnabled"] = one("trails enabled", [im.rip_target(i) for i in t[:6] if i.mnemonic == "cmp"])
        loop = next(n for n, i in enumerate(to) if re.fullmatch(r"cmp dword ptr \[rsi \+ 0x[0-9a-f]+\], r15d", i))
        calls = [im.rip_target(i) for i in t[loop:] if i.mnemonic == "call" and i.op_str.startswith("qword ptr [rip")]
        if len(calls) != 3 or [n for n, i in enumerate(to[loop:]) if i == "mov edx, 4"] == []:
            raise Fail("trail draw loop")
        G["View_SetVertexBuffersSlot"], G["View_SetTopologySlot"], G["View_DrawSlot"] = calls
        c1 = next(n for n in range(loop, len(to)) if to[n] == "call rax")
        G["View_ContextSlot"] = one("context slot", [im.rip_target(i) for i in t[c1 - 3:c1] if f"{i.mnemonic} {i.op_str}".startswith("mov rax, qword ptr [rip")])
        F["ViewRenderer_context"] = get_(to[c1 - 1], r"mov rcx, qword ptr \[rcx \+ #\]")
        F["ViewTrail_topology"] = 4
        u, uo = body("TrailUpdate")
        F["ViewTrail_count"] = every("trail count", uo, r"mov dword ptr \[rsi \+ #\], 0")
        F["ViewTrail_buffer"] = every("trail buffer", uo, r"mov rdi, qword ptr \[rsi \+ #\]")
        F["ViewTrail_vertices"] = every("trail vertices", uo, r"lea r8, \[rsi \+ #\]")
        F["ViewCraft_trail"] = count - F["ViewTrail_count"]
        if buffer - F["ViewTrail_buffer"] != F["ViewCraft_trail"]:
            raise Fail("trail in the craft")
        _, wo = body("CraftFrame")
        if f"lea rcx, [rbx + {F['ViewCraft_trail']:#x}]" not in wo:
            raise Fail("trail update argument")
        up = one("trail upload", [n for n, i in enumerate(uo) if i.startswith("call qword ptr [rip")])
        G["View_UploadSlot"] = im.rip_target(u[up])
        G["View_TrailUploadDone"] = rva(im, u[up + 1])
        site = max(n for n in range(up) if uo[n].startswith("mov rax, qword ptr [rip") and im.rip_target(u[n]) == G["View_DeviceRegistryRoot"])
        # nothing but the upload between the two, the first is where a changed strip arrives from both sides, and the
        # stub's jump fits into the first instruction
        if [i for i in uo[site:up] if i.startswith("j")] or u[site].size < 5 or uo[up + 1] != "mov rdi, qword ptr [rsp + 0x60]" or \
                not any(i.mnemonic == "je" and int(i.op_str, 16) - im.ib == rva(im, u[site]) for i in u):
            raise Fail("trail upload site")
        G["View_TrailUploadSite"] = rva(im, u[site])
        _, bo = body("SetVertexBuffers")
        F["ViewContext_d3d"] = every("d3d context", bo, r"mov rcx, qword ptr \[rsi \+ #\]")
        if get_(next(i for i in bo if i.startswith("mov rax, qword ptr [r8 + ")), r"mov rax, qword ptr \[r8 \+ #\]") != F["ViewBuffer_current"] or \
                {get_(i, r"mov eax, dword ptr \[r8 \+ #\]") for i in bo if i.startswith("mov eax, dword ptr [r8 + ")} != {F["ViewBuffer_stride"], F["ViewBuffer_count"]}:
            raise Fail("what binding a buffer reads")
        body("SetTopology")
        body("DrawVertices", fn("Galaxy_draw"))

        # the graphic of a craft: first in the list whose id resolves to it
        q, qo = body("CraftFind")
        F["ViewCraft_id"] = every("craft id", qo, r"mov r9d, dword ptr \[rcx \+ #\]")
        if every("list", qo, r"mov rax, qword ptr \[rdi \+ #\]") != F["ViewCrafts_list"] or \
                every("list count", qo, r"mov r11d, dword ptr \[rdi \+ #\]") != F["ViewCrafts_count"] or \
                rip("craft database", q, "mov r10, qword ptr [rip") != result["globals"]["TPdxRef<CStrikeCraft>::_pDatabase"] or \
                every("craft's own id", qo, r"cmp dword ptr \[rax \+ #\], r9d") != result["fields"]["CStrikeCraft_id"]:
            raise Fail("craft search")
        G["View_CraftNull"] = rip("null craft", q, "mov rdx, qword ptr [rip")
        F["ViewRefDatabase_count"] = every("database count", qo, r"cmp eax, dword ptr \[r10 \+ #\]")
        F["ViewRefDatabase_entries"] = every("database entries", qo, r"mov rax, qword ptr \[r10 \+ #\]")
        F["ViewRefDatabase_object"] = every("database entry", qo, r"mov rax, qword ptr \[rax \+ rcx\*8 \+ #\]")
        if "add rcx, rcx" not in qo or "and eax, 0xffffff" not in qo or "call qword ptr [rax + 8]" not in qo:
            raise Fail("craft database entry")
        F["ViewRefDatabase_entrySize"] = 0x10
        _, ro = body("CraftReturned")
        if every("removed craft", ro, r"cmp dword ptr \[rdi \+ #\], r8d") != F["ViewCraft_id"] or \
                every("list", ro, r"mov r(?:ax|dx), qword ptr \[rsi \+ #\]") != F["ViewCrafts_list"] or \
                every("list count", ro, r"mov(?:sxd)? (?:rax, |eax, )?dword ptr \[rsi \+ #\](?:, eax)?") != F["ViewCrafts_count"]:
            raise Fail("craft removal")
        body("CraftAdd")
        # what shortens that list is preceded by dropping the craft's graphics: three functions do it, one of them is hooked
        r, _ = body("CraftReturned")
        n = next(n for n, i in enumerate(ro) if i == "lea rdx, [rsi + 0x38]")
        drop = one("craft graphics drop", [target(i) for i in r[n:n + 4] if i.mnemonic == "call" and target(i)])
        owners, at = set(), im.text0
        while (at := im.img.find(b"\xe8", at, im.text1 - 5)) >= 0:
            if at + 5 + struct.unpack_from("<i", im.img, at + 1)[0] == drop:
                owners.add(im.primary(im.fn_of(at)))
            at += 1
        if owners != {fn("View_CraftUpdate"), fn("View_MapTeardown"), fn("View_CraftReturned")}:
            raise Fail(f"who drops crafts: {[hex(i) for i in owners]}")
        return F, {}, G

    def mesh_pass():
        """The mesh pass and the renderer functions it calls. Every displacement is read from the pass itself; the dispatch
        slots are the ones it calls, and each must be the slot the DX11 renderer stores that very function in."""
        F, G = {}, {}

        def body(name, a=None):
            a = fn("Mesh_" + name) if a is None else a
            end = im.fend[a]
            while end in im.fend and im.primary(end) == a:
                end = im.fend[end]
            ins = [i for i in im.disasm_fn(a, end - a) if rva(im, i) < end]
            value = 2166136261
            for byte in im.img[a:end]:
                value = ((value ^ byte) * 16777619) & 0xffffffff
            F[f"Mesh_{name}_bytes"], F[f"Mesh_{name}_fingerprint"] = end - a, value
            return ins, [f"{i.mnemonic} {i.op_str}" for i in ins]

        def run(o, label, *want):
            hits = [k for k in range(len(o) - len(want) + 1)
                    if all(re.fullmatch(w.replace("#", D), x) for w, x in zip(want, o[k:]))]
            if len(hits) != 1:
                raise Fail(f"mesh pass, {label}: {len(hits)} places")
            return hits[0]

        def get(x, rx):
            m = re.fullmatch(rx.replace("#", D), x)
            if not m:
                raise Fail(f"mesh pass: `{x}` is not `{rx}`")
            return num(m.group(1))

        def installed(name):
            """The dispatch slot the renderer's setup writes this function to: `lea rax, [f]; mov [slot], rax`."""
            a = fn(name)
            pairs = [list(im.md.disasm(im.img[x:x + 16], im.ib + x))[:2] for x in im.lea_index().get(a, ())]
            return one("slot of " + name, {im.rip_target(p[1]) for p in pairs if len(p) == 2 and p[1].mnemonic == "mov" and p[1].op_str.startswith("qword ptr [rip")})

        p, o = body("Pass")
        stride = get(one("item step", [x for x in o if re.fullmatch(r"add rsi, " + D, x)]), r"add rsi, #")
        F["MeshItem_size"] = stride
        # the list of this pass: { ?, items, ?, count }, 24 bytes each, one array for opaque and one for alpha
        k = run(o, "lists", r"lea rcx, \[rsi \+ rsi\*2\]", r"shl rcx, 3", r"lea rdx, \[rip \+ #\]", r"lea rax, \[rip \+ #\]", r"test r15b, r15b", r"cmove rax, rdx")
        j = run(o, "items", r"lea rdx, \[rip \+ #\]", r"lea rax, \[rip \+ #\]", r"test r15b, r15b", r"cmove rax, rdx", r"add rax, rcx")
        items, count = result["fields"]["CPdxArray_data"], result["fields"]["CPdxArray_count"]
        G["Mesh_Lists"] = im.rip_target(p[j]) - items
        G["Mesh_AlphaLists"] = im.rip_target(p[j + 1]) - items
        if im.rip_target(p[k + 2]) != G["Mesh_Lists"] + count or im.rip_target(p[k + 3]) != G["Mesh_AlphaLists"] + count:
            raise Fail("mesh lists")
        F["MeshList_size"] = 24
        k = run(o, "item", r"mov rdi, qword ptr \[rax\]", r"mov r13, qword ptr \[rsi \+ rdi \+ #\]", r"mov rcx, qword ptr \[r13 \+ #\]", r"test rcx, rcx")
        F["MeshItem_mesh"] = get(o[k + 1], r"mov r13, qword ptr \[rsi \+ rdi \+ #\]")
        F["MeshObject_bones"] = get(o[k + 2], r"mov rcx, qword ptr \[r13 \+ #\]")
        # the constants: the item's matrix, four floats of the object, its own extra values
        k = run(o, "constants", r"mov r8d, #", r"lea rcx, \[rbp \+ #\]", r"call 0x.*", r"movups xmm0, xmmword ptr \[rsi \+ rdi \+ #\]", r"movups xmmword ptr \[rbp \+ #\], xmm0")
        F["MeshConstants_size"] = get(o[k], r"mov r8d, #")
        base = get(o[k + 1], r"lea rcx, \[rbp \+ #\]")
        F["MeshItem_world"] = w = get(o[k + 3], r"movups xmm0, xmmword ptr \[rsi \+ rdi \+ #\]")
        rows = o[k + 3:k + 11]
        for n in range(4):
            r = n % 2
            if rows[2 * n] != f"movups xmm{r}, xmmword ptr [rsi + rdi + {w + 16 * n:#x}]" or rows[2 * n + 1] != f"movups xmmword ptr [rbp + {base + 16 * n:#x}], xmm{r}":
                raise Fail("mesh constants: matrix")
        F["MeshObject_values"] = get(o[k + 11], r"movups xmm0, xmmword ptr \[r13 \+ #\]")
        if o[k + 12] != f"movups xmmword ptr [rbp + {base + 64:#x}], xmm0":
            raise Fail("mesh constants: values")
        stage = get(o[k + 13], r"mov dword ptr \[rbp \+ #\], 2")
        F["MeshObject_constants"] = get(o[k + 14], r"mov rdx, qword ptr \[r13 \+ #\]")
        k = run(o, "extra constants", r"movsxd r8, dword ptr \[r13 \+ #\]", r"lea rcx, \[rbp \+ #\]", r"call 0x.*", r"mov dword ptr \[rbp \+ #\], 3")
        F["MeshObject_constantBytes"] = get(o[k], r"movsxd r8, dword ptr \[r13 \+ #\]")
        if get(o[k + 1], r"lea rcx, \[rbp \+ #\]") != base + 80 or get(o[k + 3], r"mov dword ptr \[rbp \+ #\], 3") != stage:
            raise Fail("mesh constants: extra")
        # the detail level: the asset's levels, and this object's settings for each
        k = run(o, "level", r"movsxd rcx, dword ptr \[rsi \+ rdi\]", r"lea r8, \[rcx \+ rcx\*2\]", r"mov qword ptr \[rsp \+ #\], r8", r"mov rax, qword ptr \[r13 \+ #\]",
                r"mov rax, qword ptr \[rax \+ #\]", r"mov qword ptr \[rbp - #\], rax", r"cmp ecx, dword ptr \[r13 \+ #\]", r"jge .*",
                r"mov r10, qword ptr \[r13 \+ #\]", r"mov qword ptr \[rbp - #\], r10", r"movsxd rdx, dword ptr \[rax \+ r8\*8 \+ #\]")
        F["MeshItem_level"] = 0
        F["MeshObject_asset"] = get(o[k + 3], r"mov rax, qword ptr \[r13 \+ #\]")
        F["MeshAsset_levels"] = get(o[k + 4], r"mov rax, qword ptr \[rax \+ #\]")
        F["MeshObject_levelCount"] = get(o[k + 6], r"cmp ecx, dword ptr \[r13 \+ #\]")
        F["MeshObject_levels"] = get(o[k + 8], r"mov r10, qword ptr \[r13 \+ #\]")
        F["MeshLevel_size"] = 24
        F["MeshLevel_count"] = get(o[k + 10], r"movsxd rdx, dword ptr \[rax \+ r8\*8 \+ #\]")
        k = run(o, "part", r"mov r15, qword ptr \[rax \+ r8\*8 \+ #\]", r"add r15, rcx", r"mov rdi, qword ptr \[r10 \+ r8\*8 \+ #\]", r"add rdi, r14", r"movzx ecx, byte ptr \[r13 \+ #\]")
        F["MeshLevel_parts"] = get(o[k + 2], r"mov rdi, qword ptr \[r10 \+ r8\*8 \+ #\]")
        F["MeshObject_alpha"] = get(o[k + 4], r"movzx ecx, byte ptr \[r13 \+ #\]")
        F["MeshPart_size"] = get(one("part step", [x for x in o if re.fullmatch(r"add r14, " + D, x)]), r"add r14, #")
        # the object's own textures
        k = run(o, "object textures", r"movsxd r14, dword ptr \[r13 \+ #\]", r"xor edi, edi", r"lea rbx, \[rbp \+ #\]", r"lea rax, \[rbp \+ #\]", r"mov rsi, r13", r"sub rsi, rax", r"nop .*",
                r"mov rax, qword ptr \[rbx \+ rsi \+ #\]")
        F["MeshObject_textureSlot"] = get(o[k], r"movsxd r14, dword ptr \[r13 \+ #\]")
        F["MeshObject_textures"] = get(o[k + 7], r"mov rax, qword ptr \[rbx \+ rsi \+ #\]")
        n = run(o, "object texture count", r"inc edi", r"add rbx, 8", r"cmp edi, #")
        F["MeshObject_textureCount"] = get(o[n + 2], r"cmp edi, #")
        # everything the pass reads of an object is one of the members above (a new one would break "alike neighbours")
        known = {F["MeshObject_" + x] for x in ("bones", "values", "constants", "constantBytes", "asset", "levelCount", "levels", "alpha", "textureSlot")}
        read = {num(m.group(1)) for x in o for m in [re.search(r"\[r13 \+ " + D + r"\]", x)] if m}
        if read != known:
            raise Fail(f"the mesh pass reads other members of an object: {sorted(hex(x) for x in read ^ known)}")

        # an object handed to a helper: that one only looks whether any texture of its own is set
        helpers = {target(q) for q, i, x in zip(p[1:], p, o) if x == "mov rcx, r13" and q.mnemonic == "call"}
        helper = one("object helper", helpers)
        _, h = ops(helper, 16, 0x40)
        if f"lea rax, [rcx + {F['MeshObject_textures']:#x}]" not in h or "cmp qword ptr [rax], 0" not in h or f"cmp rdx, {F['MeshObject_textureCount']}" not in h or \
                [x for x in h[:h.index("ret ") + 1] if "[rcx" in x and not x.startswith("lea rax")]:
            raise Fail("the object helper reads something else")

        # upload, bind, draw of the object's constants: the last three calls of the loop
        k = run(o, "object draw", r"mov r9d, 0xffffffff", r"lea r8, \[rbp \+ " + re.escape(hex(base)) + r"\]", r"mov rdx, qword ptr \[rip \+ #\]", r"mov rcx, r12", r"call qword ptr \[rip \+ #\]",
                r"mov dword ptr \[rsp \+ 0x28\], 0xffffffff", r"mov dword ptr \[rsp \+ 0x20\], 0x1c", r"mov r9d, 1", r"mov r8d, dword ptr \[rbp \+ #\]", r"mov rdx, qword ptr \[rip \+ #\]",
                r"mov rcx, r12", r"call qword ptr \[rip \+ #\]", r"xor r9d, r9d", r"xor r8d, r8d", r"xor edx, edx", r"mov rcx, r12", r"call qword ptr \[rip \+ #\]")
        G["Mesh_ObjectBuffer"] = im.rip_target(p[k + 2])
        if im.rip_target(p[k + 9]) != G["Mesh_ObjectBuffer"] or get(o[k + 8], r"mov r8d, dword ptr \[rbp \+ #\]") != stage:
            raise Fail("object constant buffer")
        F["MeshConstants_slot"] = 1
        G["Mesh_BindReturn"] = rva(im, p[k + 12])
        # the item's offset in the list lies in the pass's frame: [rsp + X], written with the step above
        n = next(n for n, x in enumerate(o) if re.fullmatch(r"add rsi, " + D, x))
        F["MeshPass_itemOffset"] = get(o[n + 1], r"mov qword ptr \[rsp \+ #\], rsi")
        G["Mesh_UploadSlot"], G["Mesh_BindSlot"], G["Mesh_DrawSlot"] = (im.rip_target(p[k + n]) for n in (4, 11, 16))
        calls = {im.rip_target(i) for i in p if i.mnemonic in ("call", "jmp") and i.op_str.startswith("qword ptr [rip")}
        for name, f in (("Upload", "Mesh_Upload"), ("Bind", "Mesh_BindConstants"), ("Draw", "Galaxy_drawIndexed"), ("Blend", "Mesh_SetBlend"), ("Depth", "Mesh_SetDepth"),
                        ("Raster", "Mesh_SetRaster"), ("Program", "Mesh_SetProgram"), ("Index", "Mesh_SetIndexBuffer"), ("Texture", "Mesh_SetTextures"), ("Vertex", "View_SetVertexBuffers")):
            slot = installed(f)
            if G.setdefault(f"Mesh_{name}Slot", slot) != slot or slot not in calls:
                raise Fail(f"mesh pass does not draw through the slot of {f}")
        known = {G[f"Mesh_{x}Slot"] for x in ("Upload", "Bind", "Draw", "Blend", "Depth", "Raster", "Program", "Index", "Texture", "Vertex")}
        # the others are called outside the loop over the objects, before it or after it
        first_item = next(n for n, x in enumerate(o) if re.fullmatch(r"mov r13, qword ptr \[rsi \+ rdi \+ " + D + r"\]", x))
        last_item = next(n for n, x in enumerate(o) if re.fullmatch(r"add rsi, " + D, x))
        extra = {im.rip_target(i) for i in p[first_item:last_item] if i.mnemonic == "call" and i.op_str.startswith("qword ptr [rip")} - known
        if extra:
            raise Fail(f"the object loop calls other renderer functions: {[hex(x) for x in extra]}")

        for name in ("Upload", "BindConstants", "SetBlend", "SetDepth", "SetRaster", "SetProgram", "SetIndexBuffer", "SetTextures", "Context"):
            body(name)
        body("DrawIndexed", fn("Galaxy_drawIndexed"))
        body("SetVertexBuffers", fn("View_SetVertexBuffers"))
        _, u = body("Upload")
        F["MeshBuffer_count"] = first("constant count", r"mov r9d, dword ptr \[rdx \+ " + D + r"\]$", u)
        _, s = body("SetProgram")
        k = run(s, "shaders", r"mov rdx, qword ptr \[rdi \+ #\]", r"xor r9d, r9d", r"xor r8d, r8d", r"mov rcx, rax", r"mov rbx, rax", r"mov r10, qword ptr \[rax\]", r"call qword ptr \[r10 \+ 0x58\]")
        F["MeshProgram_vertex"] = get(s[k], r"mov rdx, qword ptr \[rdi \+ #\]")
        k = run(s, "pixel shader", r"mov rdx, qword ptr \[rdi \+ #\]", r"xor r8d, r8d", r"mov rcx, rbx", r"call qword ptr \[r10 \+ 0x48\]")
        F["MeshProgram_pixel"] = get(s[k], r"mov rdx, qword ptr \[rdi \+ #\]")
        v, vo = body("MakeVertexShader")
        q, qo = body("MakePixelShader")
        G["Mesh_CompileFlags"] = one("compile flags", {im.rip_target(i) for b, t in ((v, vo), (q, qo)) for i, x in zip(b, t) if x.startswith("mov r8d, dword ptr [rip")})
        if f"add rbx, {F['MeshProgram_pixel']:#x}" not in qo and f"lea rbx, [rbx + {F['MeshProgram_pixel']:#x}]" not in qo:
            raise Fail("where the pixel shader goes")
        if "mov r10, r8" not in vo[:14] or "mov r10, r8" not in qo[:14] or "mov rcx, r10" not in vo or "mov rcx, r10" not in qo:
            raise Fail("the shader's text is not the third argument")
        # the console's reload of every effect: the handler and the graphics device are the application context's
        r, ro = body("ReloadCommand")
        _, e = body("ReloadEffects")
        k = run(ro, "effects", r"mov rax, qword ptr \[rip \+ 0x[0-9a-f]+\]", r"mov rbx, qword ptr \[rax\]", r"mov r14, qword ptr \[rbx \+ #\]")
        G["Mesh_Application"] = im.rip_target(r[k])
        F["MeshApplication_effects"] = get(ro[k + 2], r"mov r14, qword ptr \[rbx \+ #\]")
        k = run(ro, "effects, all", r"cmp rdx, 4", r"jne .*", r"mov rdx, qword ptr \[rbx \+ #\]", r"mov rcx, r14", r"call 0x.*")
        F["MeshApplication_device"] = get(ro[k + 2], r"mov rdx, qword ptr \[rbx \+ #\]")
        F["MeshEffects_count"] = get(one("effect count", [x for x in e[:18] if re.fullmatch(r"cmp dword ptr \[rcx \+ " + D + r"\], eax", x)]), r"cmp dword ptr \[rcx \+ #\], eax")
        return F, {}, G

    def code_reader(prefix):
        """Reads layouts out of instruction sequences and fingerprints the bodies; what is missing is collected in `bad`."""
        F, G, code, text, insns, bad = {}, {}, {}, {}, {}, []

        def body(name, a):
            if a in im.fend:
                end = im.fend[a]
                while end in im.fend and im.primary(end) == a:
                    end = im.fend[end]
            else:   # a leaf without unwind data: up to the padding behind it
                end = a
                for i in im.disasm_fn(a, 0x400):
                    if i.mnemonic == "int3":
                        break
                    end = rva(im, i) + i.size
            ins = [i for i in im.disasm_fn(a, end - a) if rva(im, i) < end]
            code[name], insns[name] = a, ins
            text[name] = [f"{i.mnemonic} {i.op_str}" for i in ins]
            value = 2166136261
            for byte in im.img[a:end]:
                value = ((value ^ byte) * 16777619) & 0xffffffff
            F[f"{prefix}_{name}_bytes"], F[f"{prefix}_{name}_fingerprint"] = end - a, value
            return ins

        def places(name, *want):
            o = text[name]
            rx = [re.compile(w.replace("#", D)) for w in want]
            hits = [(k, m) for k in range(len(o) - len(rx) + 1) for m in [[r.fullmatch(x) for r, x in zip(rx, o[k:])]] if all(m)]
            if not hits:
                bad.append(f"{name}: no `{' | '.join(want)}`")
            return hits

        def read(name, *want):
            """The displacements of a sequence; every place it occurs must agree."""
            values = {tuple(num(g) for x in m for g in x.groups()) for _, m in places(name, *want)}
            if len(values) != 1:
                bad.append(f"{name}: `{' | '.join(want)}` gives {[tuple(map(hex, v)) for v in sorted(values)]}")
                return (0,) * n if (n := sum(w.count("#") + w.count("(") for w in want)) > 1 else 0
            v = next(iter(values))
            return v[0] if len(v) == 1 else v

        def data(name, *want):
            """The global the last instruction of a sequence addresses."""
            values = {im.rip_target(insns[name][k + len(want) - 1]) for k, _ in places(name, *want)}
            if len(values) != 1:
                bad.append(f"{name}: `{' | '.join(want)}` addresses {values}")
            return next(iter(values), 0)

        def called(name, *want):
            """The function the last instruction of a sequence calls."""
            values = {target(insns[name][k + len(want)]) for k, _ in places(name, *want, r"call 0x.*")}
            if len(values) != 1:
                bad.append(f"{name}: `{' | '.join(want)}` calls {[hex(v) for v in values]}")
                raise Fail("; ".join(bad))
            return next(iter(values))

        def named(name, a):
            G[prefix + "_" + name] = a
            body(name, a)

        voted = json.loads((OUT / "globals.json").read_text(encoding="utf-8"))
        verified = OUT / "globals_verified.json"
        if verified.exists():
            voted.update(json.loads(verified.read_text(encoding="utf-8")))

        def known(name, address):
            """A global the header already names: it stays under that name, and must be where this code finds it."""
            a = voted.get(name) or result["globals"].get(name)
            a = a["rva"] if isinstance(a, dict) else a
            if a != address:
                bad.append(f"{name}: {a} is not {address}")
            return address

        return F, G, code, text, insns, bad, body, places, read, data, called, named, known

    def craft_display():
        """The graphics of strike craft (perf plugin craft_display): the craft's shell, its entity, mesh object and flames, the
        entity trees and the draw lists. Every displacement is read from an instruction sequence of the function that uses it,
        every function is found from one already located, and the bodies are fingerprinted."""
        F, G, code, text, insns, bad, body, places, read, data, called, named, known = code_reader("Flight")

        Q, S = r"qword ptr ", r"dword ptr "
        array, count = result["fields"]["CPdxArray_data"], result["fields"]["CPdxArray_count"]

        # ---- the manager and its crafts
        body("Update", fn("View_CraftUpdate"))
        body("Frame", fn("View_CraftFrame"))
        body("Trail", fn("View_TrailUpdate"))
        body("Entities", fn("Particle_EntityUpdate"))
        body("LongestAxis", fn("Particle_MatrixScale"))
        idler = known("g_CurrentInGameIdler", data("Update", r"mov rax, qword ptr \[rip .*"))
        F["Flight_idlerPaused"] = read("Update", r"cmp byte ptr \[rax \+ #\], 0", r"je 0x.*", r"xorps xmm6, xmm6")
        known("TPdxRef<CGalacticObject>::_pDatabase", data("Update", r"xorps xmm6, xmm6", r"mov rdx, qword ptr \[rip .*"))
        F["Flight_idlerSystem"] = read("Update", r"mov r8d, dword ptr \[rax \+ #\]", r"mov eax, r8d")
        F["Flight_idMask"] = read("Update", r"mov r8d, dword ptr \[rax \+ 0x.*", r"mov eax, r8d", r"and eax, #")
        F["Flight_systemId"] = read("Update", r"cmp dword ptr \[r15 \+ #\], r8d")
        known("TPdxNullObject<CGalacticObject>::_pInstance", data("Update", r"cmp dword ptr \[r15 \+ .*\], r8d", r"je 0x.*", r"mov r15, qword ptr \[rip .*"))
        F["FlightManager_crafts"] = read("Update", r"lea rcx, \[rdi \+ #\]", r"call 0x.*", r"lea rcx, \[rdi \+ 0x.*", r"call 0x.*")
        F["FlightManager_garbage"] = garbage = read("Update", r"lea r8, \[rdi \+ #\]", r"movaps xmm1, xmm6")
        F["FlightManager_strays"] = strays = read("Update", r"lea rcx, \[rdi \+ #\]", r"mov r8d, ebp", r"mov edx, ebx")
        if read("Update", r"mov rax, qword ptr \[rdi \+ #\]", r"lea r8, \[rdi \+ .*") != F["FlightManager_crafts"] + array or \
                read("Update", r"mov ebp, dword ptr \[rdi \+ #\]") != strays + count or \
                f"cmp dword ptr [rdi], eax" not in text["Update"]:
            bad.append("craft manager")
        F["FlightStray_size"] = read("Update", r"imul r14, rax, #")
        F["FlightStray_craft"] = read("Update", r"mov r8d, dword ptr \[rax \+ r14 \+ #\]")
        known("View_CraftNull", data("Update", r"cmp dword ptr \[rdx \+ .*\], r8d", r"je 0x.*", r"mov rdx, qword ptr \[rip .*"))
        known("TPdxRef<CStrikeCraft>::_pDatabase", data("Frame", r"mov rdx, qword ptr \[rip .*"))
        named("Drop", called("Update", r"mov rcx, qword ptr \[rbx\]", r"lea rdx, \[rdi \+ .*"))
        named("Shot", called("Frame", r"mov r8, r14", r"movaps xmm1, xmm8"))
        named("ShotEnd", called("Frame", r"mov rdx, r14", r"add rcx, rsi"))
        named("ShotErase", called("Frame", r"mov edx, edi", r"lea rcx, \[rbx \+ .*"))
        named("StrayErase", called("Update", r"mov r8d, ebp", r"mov edx, ebx"))
        if called("Update", r"mov r9, rax", r"movaps xmm1, xmm6") != code["Shot"] or called("Update", r"lea rdx, \[rdi \+ .*", r"add rcx, rsi") != code["ShotEnd"]:
            bad.append("stray shots")

        # ---- a craft
        F["FlightCraft_shots"] = shots = read("Frame", r"lea rcx, \[rbx \+ #\]", r"call 0x.*", r"sub rsi, .*")
        F["FlightShot_size"] = read("Frame", r"sub rsi, #", r"sub edi, 1")
        if read("Frame", r"mov edi, dword ptr \[rcx \+ #\]") != shots + count or read("Frame", r"mov rcx, qword ptr \[rbx \+ #\]", r"mov r9, rbx") != shots + array:
            bad.append("craft shots")
        F["FlightCraft_id"] = read("Frame", r"mov r8d, dword ptr \[rbx \+ #\]", r"mov eax, r8d")
        F["FlightCraft_entity"] = read("Frame", r"mov rcx, qword ptr \[rbx \+ #\]", r"test rcx, rcx")
        F["FlightCraft_gone"] = read("Frame", r"mov byte ptr \[rbx \+ #\], 1")
        F["FlightCraft_last"] = read("Frame", r"lea rcx, \[rbx \+ #\]", r"lea rdx, \[rbp .*", r"call 0x.*")
        F["FlightCraft_offset"], F["FlightCraft_target"] = read("Frame", r"addss xmm0, dword ptr \[rbx \+ #\]", r"mov dword ptr \[rbp .*\], 0", r"movss dword ptr \[rbx \+ #\], xmm0")
        F["FlightCraft_velocity"] = read("Frame", r"lea rsi, \[rbx \+ #\]")
        F["FlightCraft_position"] = one("position", {read("Frame", r"addss xmm0, dword ptr \[rbx \+ #\]", r"movss dword ptr \[rbx \+ 0x.*\], xmm0", r"mulss xmm1, .*")})
        F["FlightCraft_yaw"] = read("Frame", r"movss xmm7, dword ptr \[rbx \+ #\]", r"call 0x.*")
        F["FlightCraft_age"] = read("Frame", r"addss xmm0, dword ptr \[rbx \+ #\]", r"movaps xmm2, xmm8")
        F["FlightCraft_trail"] = read("Frame", r"lea rcx, \[rbx \+ #\]", r"addss xmm0, .*")
        named("Place", called("Frame", r"lea rdx, \[rbp .*", r"mov rcx, rbx"))
        F["FlightCraft_launched"] = read("Place", r"cmp byte ptr \[rcx \+ #\], 0")
        F["FlightCraft_launchPosition"] = read("Place", r"movss xmm3, dword ptr \[rax\]", r"addss xmm3, dword ptr \[rdi \+ #\]")
        F["FlightCraft_launchDirection"] = read("Place", r"mulss xmm2, dword ptr \[rdi \+ #\]", r"mulss xmm3, .*")
        F["FlightCraft_constants"] = read("Place", r"lea rdx, \[rdi \+ #\]", r"mov rcx, qword ptr \[rdi \+ .*\]", r"call 0x.*")
        F["Flight_constantBytes"] = read("Place", r"mov r8d, #", r"lea rdx, \[rdi \+ .*")
        if read("Place", r"cmp qword ptr \[rcx \+ #\], 0") != F["FlightCraft_entity"] or read("Place", r"comiss xmm0, dword ptr \[rcx \+ #\]") != F["FlightCraft_age"] or \
                F["FlightCraft_id"] != result["fields"]["ViewCraft_id"] or F["FlightCraft_trail"] != result["fields"]["ViewCraft_trail"]:
            bad.append("craft shell")
        F["FlightTrail_last"] = read("Trail", r"lea rax, \[rsi \+ #\]", r"xor ecx, ecx")
        F["FlightTrail_time"] = read("Trail", r"addss xmm1, dword ptr \[rcx \+ #\]")
        G["Flight_TrailFading"] = data("Trail", r"movaps xmm0, xmm2", r"mulss xmm0, dword ptr \[rip .*")
        named("TrailSegment", called("Trail", r"lea r9, \[rsi \+ 8\]"))

        # ---- the simulation's craft
        F["FlightSim_coordinate"] = read("Frame", r"lea rcx, \[rdi \+ #\]", r"call qword ptr \[rax \+ 8\]")
        F["Flight_vtValid"] = read("Frame", r"mov rcx, rdi", r"call qword ptr \[rax \+ #\]", r"test al, al") // 8
        F["Flight_vtCoordinate"] = read("Frame", r"call qword ptr \[rax \+ #\]", r"mov rcx, rax") // 8
        F["Flight_vtSpeed"] = read("Frame", r"call qword ptr \[rax \+ #\]", r"xorps xmm1, xmm1") // 8
        F["FlightSim_turn"] = read("Frame", r"cvtsi2ss xmm6, qword ptr \[rdi \+ #\]")
        F["FlightSim_ship"] = read("Place", r"mov eax, dword ptr \[rbx \+ #\]", r"mov r8, .*")
        known("TPdxRef<CShip>::_pDatabase", data("Place", r"mov r8, qword ptr \[rip .*"))
        F["FlightShip_id"] = read("Place", r"cmp dword ptr \[rbx \+ #\], eax")
        F["Flight_vtShipValid"] = read("Place", r"mov rcx, rbx", r"call qword ptr \[rax \+ (0x20)\]") // 8
        F["Flight_idlerView"] = read("Place", r"mov rcx, qword ptr \[rax \+ #\]", r"mov rdx, qword ptr \[rcx \+ .*")
        F["FlightView_places"] = read("Place", r"mov rdx, qword ptr \[rcx \+ #\]", r"movsxd rax, .*")
        F["FlightShip_place"] = read("Place", r"movsxd rax, dword ptr \[rbx \+ #\]", r"test eax, eax")
        F["FlightPlace_count"] = read("Place", r"cmp eax, dword ptr \[rdx \+ #\]", r"jge 0x.*")
        F["FlightPlace_size"], F["FlightPlace_data"] = read("Place", r"imul rcx, rax, #", r"add rcx, qword ptr \[rdx \+ #\]")
        named("ShipPlace", called("Place", r"add rcx, qword ptr \[rdx \+ 8\]", r"lea rdx, .*"))
        F["FlightShip_coordinate"] = read("ShipPlace", r"lea rcx, \[rdi \+ #\]", r"call qword ptr \[rax \+ 8\]")
        named("ToPicture", called("Frame", r"xor r8d, r8d", r"lea rdx, .*", r"mov rcx, rax"))
        F["FlightCoordinate_system"] = read("ToPicture", r"mov ecx, dword ptr \[rcx \+ #\]", r"xorps xmm2, xmm2")
        F["FlightCoordinate_x"] = read("ToPicture", r"cvtsi2ss xmm2, qword ptr \[r9 \+ #\]")
        F["FlightCoordinate_y"] = read("ToPicture", r"cvtsi2ss xmm0, qword ptr \[r9 \+ #\]")
        G["Flight_SystemScale"] = data("ToPicture", r"je 0x.*", r"mulss xmm2, dword ptr \[rip .*")
        G["Flight_GalaxyScale"] = data("ToPicture", r"ret ", r"mulss xmm2, dword ptr \[rip .*")
        if not places("ToPicture", r"cmp ecx, -1"):
            bad.append("coordinate without a system")
        named("SpeedStep", called("Frame", r"divss xmm1, dword ptr \[rip .*"))
        named("TurnStep", called("Frame", r"movaps xmm1, xmm0", r"movaps xmm0, xmm7"))
        F["Flight_idlerDay"] = read("SpeedStep", r"movss xmm8, dword ptr \[rax \+ #\]")
        if read("TurnStep", r"divss xmm5, dword ptr \[rax \+ #\]") != F["Flight_idlerDay"] or data("TurnStep", r"mov rax, qword ptr \[rip .*") != idler:
            bad.append("turn step")
        G["Flight_Atan2"] = called("Frame", r"movss xmm7, .*")

        # ---- its entity
        named("SetTransform", called("Place", r"lea rdx, \[rbp .*", r"mov rcx, rbx"))
        named("Shade", called("Place", r"movss xmm1, dword ptr \[rdi \+ .*", r"mov rcx, qword ptr \[rdi \+ .*"))
        named("SetConstants", called("Place", r"lea rdx, \[rdi \+ .*", r"mov rcx, qword ptr \[rdi \+ .*"))
        rotate = called("Place", r"movaps xmm1, xmm6", r"lea rcx, \[rbp .*")
        body("Rotate", rotate)
        G["Flight_Cos"] = called("Rotate", r"mulss xmm6, .*", r"movaps xmm0, xmm6")
        G["Flight_Sin"] = called("Rotate", r"movss dword ptr \[rsp \+ .*", r"movaps xmm0, xmm6")
        F["FlightEntity_local"] = read("SetTransform", r"mov r14, rcx", r"lea rdi, \[rcx \+ #\]")
        F["FlightEntity_mesh"], F["FlightMesh_type"], F["FlightType_kind"], F["FlightType_animated"] = read(
            "SetConstants", r"mov rcx, qword ptr \[rcx \+ #\]", r"mov r14, rdx", r"mov rax, qword ptr \[rcx \+ #\]", r"cmp dword ptr \[rax \+ #\], #")
        F["FlightEntity_attached"] = read("SetConstants", r"movsxd rsi, dword ptr \[rdi \+ #\]")
        body("Constants", called("SetConstants", r"jne 0x.*"))
        F["FlightMesh_constantBytes"] = read("Constants", r"cmp dword ptr \[rcx \+ #\], ebx")
        F["FlightMesh_constants"] = read("Constants", r"mov rcx, qword ptr \[rcx \+ #\]", r"call 0x.*")
        F["FlightAsset_shading"] = read("Shade", r"mov rdi, qword ptr \[rdi \+ #\]")
        base = read("Shade", r"movups xmm0, xmmword ptr \[rdi \+ #\]", r"movaps xmmword ptr \[rbp .*")
        v = read("Shade", r"mov rax, qword ptr \[rdi \+ #\]", r"mov qword ptr \[rbp - (0x19)\], rax")
        F["FlightShading_first"] = v[0]          # copied to rbp-0x19, where the first two values are read from
        if read("Shade", r"movss xmm0, dword ptr \[rbp - (0x19)\]", r"movss dword ptr \[rbx\], xmm0", r"movss xmm1, dword ptr \[rbp - (0x15)\]", r"movss dword ptr \[rbx \+ 4\], xmm1") != (0x19, 0x15):
            bad.append("shading values")
        F["FlightShading_perAge"] = read("Shade", r"movss xmm2, dword ptr \[rdi \+ #\]", r"movss dword ptr \[rbp - .*")
        F["FlightShading_fourth"] = read("Shade", r"movups xmm0, xmmword ptr \[rdi \+ #\]", r"movups xmmword ptr \[rbp - 5\], xmm0")
        if not places("Shade", r"movss xmm0, dword ptr \[rbp - 5\]", r"movss dword ptr \[rbx \+ 0xc\], xmm0") or not places("Shade", r"mulss xmm2, xmm6", r"movss dword ptr \[rbx \+ 8\], xmm2"):
            bad.append("shading values")

        e = "Entities"
        F["FlightEntity_state"], F["FlightState_loops"] = read(e, r"mov rbx, qword ptr \[r15 \+ #\]", r"test rbx, rbx", r"je 0x.*", r"cmp byte ptr \[rbx \+ #\], 0")
        F["FlightEntity_views"], F["FlightScene_views"] = read(e, r"mov eax, dword ptr \[r15 \+ #\]", r"test dword ptr \[r12 \+ #\], eax")
        F["FlightEntity_dying"] = read(e, r"mov byte ptr \[r15 \+ #\], al")
        F["FlightEntity_time"] = read(e, r"movsd xmm6, qword ptr \[r15 \+ #\]")
        F["FlightEntity_rate"], F["FlightEntity_total"] = read(e, r"mulsd xmm0, qword ptr \[r15 \+ #\]", r"addsd xmm0, qword ptr \[r15 \+ #\]")
        F["FlightEntity_children"] = read(e, r"mov edi, dword ptr \[r15 \+ #\]", r"sub edi, 1")
        F["FlightEntity_particles"] = read(e, r"mov rax, qword ptr \[r15 \+ #\]", r"mov r12, qword ptr \[r14 \+ rax\]")
        F["FlightEntity_particleCount"] = read(e, r"cmp ebx, dword ptr \[r15 \+ #\]")
        F["FlightEntity_parent"] = read(e, r"mov rax, qword ptr \[r15 \+ #\]", r"test rax, rax", r"je 0x.*", r"cmp byte ptr \[r15 \+ .*", r"je 0x.*", r"mov rax, qword ptr \[rax \+ .*")
        F["FlightEntity_visible"] = read(e, r"cmp byte ptr \[r15 \+ #\], 0", r"je 0x.*", r"movaps xmm0, xmm11")
        F["FlightEntity_ends"] = read(e, r"cmp byte ptr \[r15 \+ #\], 0", r"jne 0x.*", r"movaps xmm0, xmm11")
        F["FlightEntity_hidden"] = read(e, r"cmp byte ptr \[r15 \+ #\], sil", r"jne 0x.*")
        F["FlightEntity_sounds"] = read(e, r"cmp dword ptr \[r15 \+ #\], 0", r"je 0x.*", r"mov rax, qword ptr \[rip .*")
        F["FlightAsset_scale"] = read(e, r"mov rax, qword ptr \[r15\]", r"movss xmm1, dword ptr \[rax \+ #\]")
        F["FlightAsset_reach"] = read(e, r"mov rax, qword ptr \[r15\]", r"movss xmm0, dword ptr \[rax \+ #\]", r"ucomiss xmm0, xmm7")
        F["FlightMesh_flags"], F["Flight_moved"] = read(e, r"or byte ptr \[rsi \+ #\], #")
        F["FlightMesh_matrix"] = read(e, r"or byte ptr \[rsi \+ .*", r"add rsi, #")
        F["FlightState_events"] = read(e, r"mov rdx, qword ptr \[r14 \+ #\]", r"add rdx, rbx")
        F["FlightState_eventCount"] = read(e, r"movsxd rdi, dword ptr \[r14 \+ #\]", r"test rdi, rdi")
        F["FlightEvent_size"] = read(e, r"add rbx, #", r"sub rdi, 1")
        F["FlightEvent_once"] = read(e, r"cmp byte ptr \[rdx \+ #\], 0", r"je 0x.*", r"cvtps2pd .*")
        F["FlightFlame_active"] = read(e, r"cmp byte ptr \[r12 \+ #\], 0", r"je 0x.*", r"mov rdi, .*")
        F["FlightFlame_from"] = read(e, r"mov rbx, qword ptr \[r12 \+ #\]", r"test rbx, rbx", r"je 0x.*", r"mov eax, .*")
        F["FlightFlame_how"] = read(e, r"mov eax, dword ptr \[r12 \+ #\]", r"cmp eax, 2")
        F["FlightFlame_node"] = read(e, r"mov r8, rdi", r"mov edx, dword ptr \[r12 \+ #\]")
        F["FlightFlame_flags"], F["FlightFlame_matrix"] = read(e, r"or byte ptr \[rax \+ #\], 6", r"lea rdi, \[rax \+ #\]")
        body("FlameDtor", called(e, r"call 0x.*", r"test al, al", r"je 0x.*", r"mov rcx, rsi"))
        F["FlightFlame_second"] = read("FlameDtor", r"mov rcx, qword ptr \[rbx \+ #\]", r"call 0x.*")
        F["FlightFrame_counter"] = read(e, r"cmp dword ptr \[rcx \+ #\], eax", r"je 0x.*", r"mov dword ptr \[rcx \+ .*\], eax")
        G["Flight_Frame"] = data(e, r"mov eax, dword ptr \[rip .*")
        F["FlightScene_flames"] = read(e, r"cmp byte ptr \[r12 \+ #\], 0", r"je 0x.*", r"mov edi, r13d")
        named("NodeMatrix", called(e, r"cmp eax, 2", r"jne 0x.*", r"mov r8, rdi", r"mov edx, dword ptr \[r12 \+ .*", r"mov rcx, rbx"))
        F["FlightType_nodeCount"] = read("NodeMatrix", r"cmp edx, dword ptr \[r8 \+ #\]")
        F["FlightType_nodeSize"], F["FlightType_nodes"] = read("NodeMatrix", r"imul rcx, rax, #", r"add rcx, qword ptr \[r8 \+ #\]")
        F["FlightType_nodeMatrix"] = read("NodeMatrix", r"add rcx, #")
        named("Multiply", called("NodeMatrix", r"movups xmmword ptr \[rsp \+ 0x50\], xmm1"))
        named("Fade", called(e, r"cvtsd2ss xmm9, xmm11", r"movaps xmm1, xmm9", r"mov rcx, r15"))
        F["FlightEntity_fadeIn"] = read("Fade", r"movss xmm3, dword ptr \[rcx \+ #\]")
        F["FlightEntity_age"] = read("Fade", r"addss xmm2, dword ptr \[rcx \+ #\]")
        F["FlightEntity_fadeOut"] = read("Fade", r"movss xmm0, dword ptr \[rcx \+ #\]")
        named("PullFlame", called(e, r"movaps xmm1, xmm0", r"mov rcx, rbx"))
        F["FlightFlame_scale"] = read("PullFlame", r"movss dword ptr \[rcx \+ #\], xmm1")
        F["FlightFlame_instance"] = read("PullFlame", r"mov r9, qword ptr \[rcx \+ #\]")
        F["FlightEffect_layerCount"] = read("PullFlame", r"movsxd rdx, dword ptr \[rax \+ #\]")
        F["FlightEffect_layers"] = read("PullFlame", r"mov rax, qword ptr \[rax \+ #\]", r"mov r8, rdx")
        F["FlightLayer_pulls"], F["FlightLayer_size"] = read("PullFlame", r"add rax, (0x8..)"), read("PullFlame", r"add rax, (0x900)")
        F["FlightFlame_type"] = read("PullFlame", r"mov rax, qword ptr \[rcx \+ #\]", r"mulss .*")
        F["FlightFlameType_scale"] = read("PullFlame", r"mulss xmm1, dword ptr \[rax \+ #\]")
        F["FlightInstance_pull"] = read("PullFlame", r"movss dword ptr \[r9 \+ #\], xmm1")
        named("Finished", called(e, r"mov rcx, qword ptr \[rcx \+ 0x70\]"))
        F["FlightInstance_stateCount"], F["FlightInstance_states"] = read("Finished", r"movsxd rax, dword ptr \[rcx \+ #\]"), read("Finished", r"mov rax, qword ptr \[rcx \+ #\]")
        F["FlightInstance_stateSize"] = read("Finished", r"add rax, #", r"cmp rdx, r8")
        k = read("Finished", r"xorps xmm2, xmm2", r"add rax, #")
        F["FlightInstance_stateLife"] = k + read("Finished", r"movss xmm1, dword ptr \[rax \+ #\]", r"comiss xmm1, xmm2")

        # ---- seen, and drawn
        named("Seen", called(e, r"jne 0x.*", r"mov rdx, rbx"))
        F["FlightMesh_frame"] = read("Seen", r"mov dword ptr \[rbx \+ #\], eax")
        if data("Seen", r"mov eax, dword ptr \[rip .*") != G["Flight_Frame"] or F["FlightMesh_frame"] != F["FlightFrame_counter"]:
            bad.append("seen this frame")
        F["FlightCamera_position"] = read("Seen", r"subss xmm0, dword ptr \[rdi \+ #\]")
        plane = read("Seen", r"lea rax, \[rdi \+ #\]")
        F["FlightCamera_planes"] = plane - read("Seen", r"mulss xmm0, dword ptr \[rax - #\]")
        F["FlightType_reach"] = read("Seen", r"movss xmm1, dword ptr \[rax \+ #\]")
        if read("Seen", r"mov rax, qword ptr \[rbx \+ #\]", r"movaps xmm0, xmm6") != F["FlightMesh_type"]:
            bad.append("mesh type")
        sphere_slot = read("Seen", r"call qword ptr \[rax \+ #\]", r"test al, al") // 8
        draw_slot = read(e, r"mov edx, r14d", r"call qword ptr \[rax \+ #\]") // 8

        def table(name):
            """The class whose draw slot holds this function, and that some code installs."""
            want = struct.pack("<Q", fn("Flight_" + name) + im.ib)
            hits, at = set(), im.text1
            while (at := im.img.find(want, at)) >= 0:
                t = at - draw_slot * 8
                if not at % 8 and im.lea_index().get(t):
                    hits.add(t)
                at += 1
            return one("table of " + name, hits)

        G["Flight_MeshTable"], G["Flight_FlameTable"] = table("DrawMesh"), table("DrawFlame")
        body("DrawMesh", fn("Flight_DrawMesh"))
        body("DrawFlame", fn("Flight_DrawFlame"))
        named("Sphere", struct.unpack_from("<Q", im.img, G["Flight_MeshTable"] + (sphere_slot - 1) * 8)[0] - im.ib)
        F["FlightType_sphere"] = read("Sphere", r"mov eax, dword ptr \[rcx \+ #\]", r"mov dword ptr \[rdx\], eax")
        if read("Sphere", r"mov rcx, qword ptr \[rcx \+ #\]", r"test rcx, rcx") != result["fields"]["MeshObject_bones"]:
            bad.append("bones")
        d = "DrawMesh"
        F["FlightMesh_shown"] = read(d, r"test byte ptr \[rcx \+ #\], 1")
        F["FlightType_levels"] = read(d, r"cmp dword ptr \[rsi \+ #\], 0", r"je 0x.*", r"mov qword ptr .*")
        F["FlightType_distanceCount"] = read(d, r"mov edx, dword ptr \[rsi \+ #\]")
        F["FlightType_distances"] = read(d, r"mov rax, qword ptr \[rsi \+ #\]")
        F["FlightType_always"] = read(d, r"cmp byte ptr \[rsi \+ #\], 0", r"lea r14, .*")
        F["FlightMesh_transparent"] = read(d, r"cmp byte ptr \[rdi \+ #\], 0", r"je 0x.*")
        F["FlightType_solid"] = read(d, r"cmp byte ptr \[rsi \+ #\], 0", r"je 0x.*", r"cmp byte ptr \[rdi \+ .*")
        late = [v for v in (read(d, r"cmp byte ptr \[rdi \+ .*", r"jne 0x.*", r"lea rax, \[rbx \+ rbx\*2\]", r"lea rcx, \[r14 \+ #\]"),
                            read(d, r"call 0x.*", r"lea rax, \[rbx \+ rbx\*2\]", r"lea rcx, \[r14 \+ #\]"))]
        early, G["Flight_SolidLists"] = late
        if early != result["globals"]["Mesh_Lists"] or F["FlightMesh_shown"] != F["FlightMesh_flags"] or F["FlightMesh_transparent"] != result["fields"]["MeshObject_alpha"]:
            bad.append("mesh lists")
        d = "DrawFlame"
        F["FlightFlameType_bucket"] = read(d, r"movsx r12, word ptr \[rax \+ #\]")
        F["FlightBucket_shift"] = read(d, r"shl rdx, #")
        G["Flight_Buckets"] = read(d, r"mov r14, qword ptr \[r8 \+ rcx\*8 \+ #\]")
        G["Flight_UsedBuckets"] = read(d, r"lea r15, \[r8 \+ #\]")
        n = read(d, r"cmp dword ptr \[r14 \+ #\], 0")
        F["FlightBucket_list"] = n - count
        F["FlightInstance_shown"] = read(d, r"mov byte ptr \[rax \+ #\], 1")
        G["Flight_Growth"] = data(d, r"cvtdq2ps xmm0, xmm0", r"mulss xmm0, dword ptr \[rip .*")
        G["Flight_New"] = called(d, r"cmovo rax, r9", r"mov rcx, rax")
        F["Flight_vtArrayFree"] = read(d, r"call qword ptr \[rax \+ #\]") // 8

        # ---- the trees
        dead = one("entity destructor", {target(insns[e][k + 1]) for k, _ in places(e, r"mov rcx, r15", r"call 0x.*", r"mov edx, 0x180")})
        body("EntityDtor", dead)
        body("TreeAdd", fn("Flight_TreeAdd"))
        if not places("EntityDtor", f"call {im.ib + fn('Flight_TreeAdd'):#x}"):
            bad.append("tree append")
        F["FlightEntity_treeNode"] = read("TreeAdd", r"mov r15d, dword ptr \[rdx \+ #\]")
        F["FlightTree_nodes"] = read("TreeAdd", r"add rbp, qword ptr \[rcx \+ #\]")
        F["FlightNode_size"] = 3 << read("TreeAdd", r"lea rbp, \[r15 \+ r15\*2\]", r"mov qword ptr .*", r"shl rbp, #")
        F["FlightNode_list"] = read("TreeAdd", r"movsxd rbx, dword ptr \[rbp \+ #\]") - count
        body("Join", fn("Flight_Join"))
        F["FlightEntity_trees"] = read("Join", r"mov esi, dword ptr \[rbx \+ #\]", r"test esi, esi")
        F["FlightScene_treeCount"] = read("Join", r"mov eax, dword ptr \[r14 \+ #\]", r"test sil, 1")
        F["FlightScene_trees"] = read("Join", r"mov rax, qword ptr \[r14 \+ #\]", r"lea rcx, \[rax \+ rcx\*8\]")
        F["FlightTree_size"] = 5 * 8
        if not places("Join", r"lea rcx, \[rax \+ rax\*4\]", r"mov rax, qword ptr \[r14 \+ .*", r"lea rcx, \[rax \+ rcx\*8\]"):
            bad.append("tree size")
        # the clock of the flames
        body("SetRate", fn("Flight_SetRate"))
        F["FlightInstance_rate"] = read("SetRate", r"mov rax, qword ptr \[rax \+ .*", r"movss dword ptr \[rax \+ #\], xmm0")
        if read("SetRate", r"movsd qword ptr \[rcx \+ #\], xmm1") != F["FlightEntity_rate"]:
            bad.append("entity rate")
        body("PictureRate", fn("Flight_PictureRate"))
        if read("PictureRate", r"cmp byte ptr \[rcx \+ #\], 0") != F["Flight_idlerPaused"]:
            bad.append("picture rate")
        bad += [k + " is no address" for k, v in G.items() if v is None]
        if bad:
            raise Fail("; ".join(bad))
        return F, {}, G

    def turret_store():
        """The turrets of a ship's section (perf plugin turret_store): section, turret, weapon component, and what the engine
        does for one turret in a frame. Read out of the engine's own turret function and of the entity functions."""
        F, G, code, text, insns, bad, body, places, read, data, called, named, known = code_reader("Turret")
        have, array, count = result["fields"], result["fields"]["CPdxArray_data"], result["fields"]["CPdxArray_count"]

        def same(what, value, *names):
            for n in names:
                if value != have.get(n, result["globals"].get(n)):
                    bad.append(f"{what}: {value:#x} is not {n}")

        for name in ("Aim", "MakeEntity", "SetActive", "SetTextureSlot", "SetTextures", "Pick", "SetState"):
            body(name, fn("Turret_" + name))
        body("SubEntityUpdate", fn("Particle_SubEntityUpdate"))
        body("SetConstants", result["globals"]["Flight_SetConstants"])

        # ---- a section and its turrets
        F["TurretSection_entityCount"] = read("MakeEntity", r"cmp dword ptr \[rcx \+ #\], r14d")
        F["TurretSection_entities"] = read("MakeEntity", r"mov rax, qword ptr \[rdi \+ #\]", r"lea rbx, .*")
        F["TurretSection_partCount"] = read("MakeEntity", r"mov ecx, dword ptr \[rdi \+ #\]", r"test ecx, ecx")
        F["TurretSection_parts"] = read("MakeEntity", r"mov rcx, qword ptr \[rdi \+ #\]", r"mov edx, r14d")
        F["TurretPart_size"] = size = read("MakeEntity", r"add rsi, #", r"sub rbp, 1")
        if read("Aim", r"movsxd rsi, dword ptr \[r14 \+ #\]") != F["TurretSection_partCount"] or read("Aim", r"mov r8, qword ptr \[r14 \+ #\]") != F["TurretSection_parts"] or \
                read("Aim", r"imul rcx, rax, #") != size or read("Aim", r"movsxd r15, dword ptr \[rcx \+ #\]") != F["TurretSection_entityCount"]:
            bad.append("section")
        F["TurretPart_entityIndex"] = read("Aim", r"movsxd rax, dword ptr \[rbx \+ r8 \+ #\]")
        named("One", called("Aim", r"movss xmm2, dword ptr \[r12 \+ rdx\*4\]", r"add rcx, r8"))
        F["TurretPart_ship"] = read("One", r"mov r8d, dword ptr \[rcx \+ #\]", r"mov eax, r8d")
        known("TPdxRef<CShip>::_pDatabase", data("One", r"mov rdx, qword ptr \[rip .*", r"test rdx, rdx") or data("One", r"mov rdi, rcx", r"mov rdx, qword ptr \[rip .*"))
        same("ship", read("One", r"cmp dword ptr \[rbx \+ #\], r8d"), "FlightShip_id")
        same("ship graphics", read("One", r"mov rcx, qword ptr \[rcx \+ #\]", r"call 0x.*", r"nop "), "FlightView_places")
        same("idler view", read("One", r"mov rcx, qword ptr \[rax \+ #\]", r"mov r8, rbx"), "Flight_idlerView")
        named("Graphics", called("One", r"lea rdx, \[rbp - .*", r"mov rcx, qword ptr \[rcx \+ .*"))
        same("graphics index", read("Graphics", r"movsxd rax, dword ptr \[r8 \+ #\]"), "FlightShip_place")
        same("graphics size", read("Graphics", r"imul r8, rax, #"), "FlightPlace_size")
        named("States", called("One", r"je 0x.*", r"mov rcx, qword ptr \[rbp - .*"))
        F["TurretPart_section"], F["TurretState_sectionCount"] = read("One", r"movsxd rcx, dword ptr \[rdi \+ #\]", r"cmp dword ptr \[rax \+ #\], ecx")
        F["TurretSection_size"], F["TurretState_sections"] = read("One", r"imul r15, rcx, #", r"add r15, qword ptr \[rax \+ #\]")
        named("Components", called("One", r"add r15, .*", r"mov rcx, r15"))
        F["TurretPart_weapon"] = read("One", r"mov edx, dword ptr \[rdi \+ #\]", r"mov rcx, rax")
        body("FindWeapon", called("One", r"mov edx, dword ptr \[rdi \+ .*", r"mov rcx, rax"))
        F["TurretComponents_count"] = read("FindWeapon", r"mov r9d, dword ptr \[rcx \+ #\]", r"xor eax, eax")
        F["TurretComponents_list"] = read("FindWeapon", r"mov r10, qword ptr \[rcx \+ #\]")
        F["TurretWeapon_id"] = read("FindWeapon", r"cmp dword ptr \[r8 \+ #\], edx")
        F["TurretPart_side"], F["TurretPart_entity"] = read("One", r"movsxd rcx, dword ptr \[rdi \+ #\]", r"mov r12, qword ptr \[rdi \+ rcx\*8 \+ #\]")
        F["TurretPart_second"] = read("One", r"xor r13d, r13d", r"cmp qword ptr \[rdi \+ #\], r13")
        F["TurretPart_angle"] = read("One", r"movss xmm14, dword ptr \[rdi \+ #\]")
        k = [r"xorps xmm10, xmm10", r"movss xmm7, dword ptr \[rip .*", r"movss xmm8, dword ptr \[rip .*", r"movss xmm6, dword ptr \[rip .*", r"movss xmm9, dword ptr \[rip .*"]
        G["Turret_HalfTurn"], G["Turret_TurnBack"], G["Turret_HalfTurnBack"], G["Turret_TurnOn"] = (data("One", *k[:n]) for n in (2, 3, 4, 5))
        F["TurretWeapon_fixed"] = read("One", r"cmp byte ptr \[rax \+ #\], 0", r"jne 0x.*", r"test r12, r12")
        F["TurretWeapon_target"] = read("One", r"lea rcx, \[rax \+ #\]", r"call 0x.*", r"mov rsi, rax")
        named("Target", called("One", r"test r12, r12", r"je 0x.*", r"lea rcx, \[rax \+ .*"))
        F["TurretReference_type"] = read("Target", r"mov ecx, dword ptr \[rcx \+ #\]")
        F["TurretReference_id"] = read("Target", r"mov edx, dword ptr \[rbx \+ #\]")
        F["Turret_vtTargetValid"] = read("One", r"mov rcx, rax", r"call qword ptr \[rdx \+ #\]", r"test al, al", r"je 0x.*", r"mov rdx, qword ptr \[rsi\]") // 8
        F["Turret_vtTargetThere"] = read("One", r"mov rcx, rsi", r"call qword ptr \[rdx \+ #\]", r"test al, al") // 8
        named("Spot", called("One", r"mov r8, rsi", r"lea rdx, .*", r"mov rcx, rdi"))
        named("SpotPosition", called("One", r"mov r8, rax", r"mov rdx, rsi", r"lea rcx, .*"))
        F["TurretTarget_kind"] = read("Spot", r"cmp dword ptr \[r8 \+ #\], 0")
        F["TurretTarget_graphics"] = read("Spot", r"movsxd rax, dword ptr \[rbx \+ #\]")
        if F["TurretTarget_graphics"] + have["FlightShip_coordinate"] != have["FlightShip_place"]:
            bad.append("graphics of a target")
        F["Turret_vtSpotKey"] = read("Spot", r"mov rax, qword ptr \[rbx\]", r"call qword ptr \[rax \+ #\]", r"cmp qword ptr .*") // 8
        same("arctangent", called("One", r"subss xmm1, dword ptr \[rsp \+ .*"), "Flight_Atan2")
        G["Turret_QuarterTurn"] = data("One", r"call 0x.*", r"subss xmm0, dword ptr \[rip .*")
        G["Turret_Speed"] = data("One", r"mulss xmm11, dword ptr \[rip .*")
        F["TurretWeapon_slot"], F["TurretSlot_angle"] = read("One", r"mov rax, qword ptr \[rax \+ #\]", r"xorps xmm0, xmm0", r"cvtsi2ss xmm0, qword ptr \[rax \+ #\]")
        G["Turret_FixedPoint"] = data("One", r"cvtsi2ss xmm0, .*", r"divss xmm0, dword ptr \[rip .*")
        named("Rotate", called("One", r"movaps xmm1, xmm11", r"lea rcx, .*"))
        same("transform", called("One", r"lea rdx, \[rbp - .*", r"mov rcx, r12"), "Flight_SetTransform")
        G["Turret_ShowMuzzles"] = data("One", r"mov dword ptr \[rdi \+ .*\], eax", r"cmp byte ptr \[rip .*")
        named("Muzzle", called("One", r"lea r8, \[rsp .*", r"lea rdx, \[rsp .*", r"mov rcx, rdi"))
        named("Culture", called("One", r"call 0x.*", r"mov rcx, rbx"))
        F["TurretWeapon_template"] = read("One", r"mov rcx, qword ptr \[r14 \+ #\]", r"call 0x.*", r"mov rsi, rax")
        named("Effects", called("One", r"mov rdx, rax", r"mov rcx, qword ptr \[r14 \+ .*"))
        F["Turret_vtEffectsValid"] = read("One", r"mov rdx, qword ptr \[rax\]", r"mov rcx, rax", r"call qword ptr \[rdx \+ #\]", r"test al, al", r"je 0x.*", r"mov rcx, qword ptr \[r14 \+ .*") // 8
        slot, F["TurretSlot_type"] = read("One", r"mov rcx, qword ptr \[r14 \+ #\]", r"mov rax, qword ptr \[rcx \+ #\]")
        F["TurretPart_shots"], F["TurretWeapon_shots"] = read("One", r"mov ecx, dword ptr \[rdi \+ #\]", r"mov eax, dword ptr \[r14 \+ #\]", r"cmp ecx, -1")
        F["TurretEffects_charging"] = read("One", r"mov r13, qword ptr \[rbp \+ .*", r"lea rcx, \[rsi \+ #\]")
        named("EffectOf", called("One", r"lea rcx, \[rsi \+ .*", r"mov r8, .*", r"mov rdx, .*"))
        F["TurretPart_effect"], F["TurretWeapon_charge"] = read("One", r"cmp qword ptr \[rdi \+ #\], 0", r"jne 0x.*", r"cmp qword ptr \[r14 \+ #\], 0")
        states = [read("One", r"cmp dword ptr \[rsi \+ #\], 0", r"je 0x.*", r"mov rax, qword ptr \[" + r + r"\]", r"mov rcx, " + r, r"call qword ptr \[rax \+ 8\]", r"test al, al") for r in ("rdi", "r15")]
        states.append(read("One", r"cmp dword ptr \[rsi \+ #\], 0", r"je 0x.*", r"lea rcx, .*", r"call 0x.*", r"mov rcx, qword ptr \[rax\]"))
        F["TurretEffects_stateA"], F["TurretEffects_stateB"], F["TurretEffects_stateC"] = states
        if slot != F["TurretWeapon_slot"] or F["TurretPart_entity"] + 8 != F["TurretPart_second"]:
            bad.append("turret")

        # ---- an entity and what is attached to it
        body("SetTransform", result["globals"]["Flight_SetTransform"])
        body("Entities", fn("Particle_EntityUpdate"))
        named("Tree", called("SetTransform", r"movups xmmword ptr \[r.*\], xmm0", r"lea rdx, .*", r"mov rcx, rdi"))
        F["TurretEntity_list"] = read("Tree", r"mov rax, qword ptr \[r14 \+ #\]", r"mov rdi, qword ptr \[rax \+ r15\*8\]")
        same("attached", read("Tree", r"movsxd r13, dword ptr \[r14 \+ #\]"), "FlightEntity_attached")
        same("second list", read("Tree", r"movsxd r15, dword ptr \[r14 \+ #\]"), "FlightEntity_children")
        if have["FlightEntity_attached"] - count + array != F["TurretEntity_list"]:
            bad.append("list of an entity")
        F["TurretEntity_how"] = one("how attached", {read("Tree", r"mov eax, dword ptr \[rdi \+ #\]", r"cmp eax, 1")})
        F["TurretEntity_node"] = read("Tree", r"lea r8, \[rbp - 0x69\]", r"mov edx, dword ptr \[rdi \+ #\]")
        F["TurretAsset_nodes"] = read("Tree", r"mov rax, qword ptr \[r14\]", r"add rsi, qword ptr \[rax \+ #\]")
        same("node", read("Tree", r"imul rsi, rax, #"), "FlightType_nodeSize")
        F["TurretNode_bone"] = read("Tree", r"mov edx, dword ptr \[rsi \+ #\]", r"cmp edx, -1")
        same("node matrix", read("Tree", r"lea rcx, \[rsi \+ #\]", r"lea rdx, .*"), "FlightType_nodeMatrix")
        same("scale", read("Tree", r"mov rax, qword ptr \[r14\]", r"movss xmm1, dword ptr \[rax \+ #\]"), "FlightAsset_scale")
        named("Joint", called("Tree", r"cmp eax, 1", r"jne 0x.*", r"mov rcx, .*", r"mov rax, .*", r"cmp dword ptr .*", r"jne 0x.*", r"lea r8, .*", r"mov edx, .*"))
        same("animation", read("Joint", r"mov r9, qword ptr \[rcx \+ #\]"), "MeshObject_bones")
        F["TurretBones_clip"] = read("Joint", r"cmp qword ptr \[r9 \+ #\], rax")
        F["TurretBones_mixed"] = read("Joint", r"cmp dword ptr \[r9 \+ #\], eax")
        F["TurretBones_skeleton"] = read("Joint", r"mov rax, qword ptr \[r9 \+ #\]", r"mov r10d, dword ptr \[rax\]")
        F["TurretBones_pose"] = read("Joint", r"mov r10d, .*", r"mov rax, qword ptr \[r9 \+ #\]")
        u = "SubEntityUpdate"
        F["TurretEntity_follows"] = read(u, r"test rax, rax", r"je 0x.*", r"cmp byte ptr \[rdx \+ #\], 0", r"je 0x.*", r"mov rax, qword ptr \[rax \+ .*")
        F["TurretEntity_with"] = read(u, r"cmp byte ptr \[rdx \+ #\], 0", r"je 0x.*", r"mov rax, qword ptr \[rdx \+ .*", r"test rax, rax")
        F["TurretEntity_left"] = read(u, r"movss xmm1, dword ptr \[rbx \+ #\]", r"comiss xmm1, xmm8")
        F["TurretEntity_fading"] = read(u, r"movss xmm0, dword ptr \[rdx \+ #\]", r"comiss xmm0, .*")
        same("fading", read(u, r"comiss xmm0, dword ptr \[rdx \+ #\]"), "FlightEntity_fadeOut")
        same("dying", read(u, r"mov byte ptr \[rdx \+ #\], al"), "FlightEntity_dying")
        same("parent", read(u, r"mov rax, qword ptr \[rdx \+ #\]", r"test rax, rax", r"je 0x.*", r"cmp byte ptr \[rax .*"), "FlightEntity_parent")
        F["TurretState_next"] = read(u, r"mov rdx, qword ptr \[rax \+ #\]", r"test rdx, rdx", r"je 0x.*", r"(?!movsd).*")
        named("EntityDtor", one("entity destructor", {target(insns["Entities"][k + 1]) for k, _ in places("Entities", r"mov rcx, r15", r"call 0x.*", r"mov edx, 0x180")}))
        named("Lists", called("Entities", r"mov r9, r13", r"mov r8d, r14d", r"mov rdx, .*", r"mov rcx, r12"))
        same("hidden", read("Lists", r"cmp byte ptr \[rdx \+ #\], 0"), "FlightEntity_hidden")
        if bad:
            raise Fail("; ".join(bad))
        return F, {}, G

    def craft_exhaust():
        """The particle flames of strike craft (perf plugin craft_exhaust): how an entity's event attaches one, the particle
        object, its layers and their particles. Read out of the event, of the maker of particle objects and of the step of one
        layer, with what the craft display and the particle batches already know."""
        F, G, code, text, insns, bad, body, places, read, data, called, named, known = code_reader("Flame")
        have, array, count = result["fields"], result["fields"]["CPdxArray_data"], result["fields"]["CPdxArray_count"]

        def same(what, value, *names):
            for n in names:
                if value != have.get(n, result["globals"].get(n)):
                    bad.append(f"{what}: {value:#x} is not {n}")

        for name in ("Event", "New", "Step", "StepSome", "StepAll"):
            body(name, fn("Flame_" + name))

        # ---- the event, and what it attaches
        e = "Event"
        F["FlameInfo_size"] = read(e, r"mov ecx, #", r"call 0x.*", r"mov qword ptr \[rbp .*", r"lea rcx, \[rbx \+ .*")
        G["Flame_Alloc"] = called(e, r"mov ecx, 0x38")
        F["FlameEntity_list"] = read(e, r"lea rcx, \[rbx \+ #\]", r"lea r8, \[rbp .*", r"mov qword ptr \[rbp .*")
        same("flames of an entity", F["FlameEntity_list"] + array, "FlightEntity_particles")
        same("flames of an entity", F["FlameEntity_list"] + count, "FlightEntity_particleCount")
        named("Insert", called(e, r"mov dword ptr \[rax \+ .*", r"mov dword ptr \[rax \+ .*", r"mov edx, dword ptr \[rcx \+ .*"))
        F["FlameEvent_kind"] = read(e, r"mov rcx, qword ptr \[r14 \+ #\]", r"test rcx, rcx", r"je 0x.*", r"mov rax, qword ptr \[rcx\]")
        F["FlameEvent_beam"] = read(e, r"mov r15, qword ptr \[r14 \+ #\]", r"test r15, r15")
        F["FlameEvent_sound"] = read(e, r"mov rcx, qword ptr \[r14 \+ #\]", r"test rcx, rcx", r"je 0x.*", r"movzx eax, .*")
        F["FlameEvent_entity"] = read(e, r"mov rcx, qword ptr \[r14 \+ #\]", r"test rcx, rcx", r"je 0x.*", r"cmp byte ptr \[r13\], r12b")
        F["FlameEvent_call"] = read(e, r"mov rdx, qword ptr \[r14 \+ #\]", r"test rdx, rdx")
        F["FlameInfo_entity"] = read(e, r"mov byte ptr \[rsi \+ 0x.*\], al", r"mov qword ptr \[rsi \+ #\], r15")
        same("where a flame hangs", read(e, r"mov dword ptr \[rax \+ #\], 0xffffffff"), "FlightFlame_node")
        same("how a flame hangs", read(e, r"mov dword ptr \[rax \+ #\], r12d", r"mov edx, .*"), "FlightFlame_how")
        same("from what a flame hangs", read(e, r"mov rax, qword ptr \[rsp \+ 0x48\]", r"mov qword ptr \[rsi \+ #\], rax"), "FlightFlame_from")
        same("a burning flame", read(e, r"mov byte ptr \[rsi \+ #\], 1"), "FlightFlame_active")
        same("rate of a flame", read(e, r"cvtpd2ps xmm0, xmm0", r"mov rax, qword ptr \[rax \+ .*", r"movss dword ptr \[rax \+ #\], xmm0"), "FlightInstance_rate")
        same("rate of an entity", read(e, r"movsd xmm0, qword ptr \[rbx \+ #\]", r"cvtpd2ps .*"), "FlightEntity_rate")
        if f"mov qword ptr [rsi + {have['FlightFlame_second']}], r12" not in text[e]:
            bad.append("the second object of a flame")
        # the entity update gives an entity's memory back through the same allocator
        body("Entities", fn("Particle_EntityUpdate"))
        G["Flame_Free"] = called("Entities", r"mov edx, 0x180", r"mov rcx, r15")

        # ---- a particle object of a kind
        n = "New"
        if data(n, r"call 0x.*", r"lea rax, \[rip .*", ) != result["globals"]["Flight_FlameTable"]:
            bad.append("table of a particle object")
        F["FlameKind_effect"] = read(n, r"mov rbp, qword ptr \[rsi \+ #\]")
        G["Flame_Manager"] = data(n, r"mov r14, qword ptr \[rip .*")
        F["FlameInstance_random"] = read(n, r"mov dword ptr \[rdi \+ #\], 0xe5f10afa")
        same("instance", read(n, r"mov rax, qword ptr \[rbx \+ #\]"), "FlightFlame_instance", "ParticleEmitter_instance")
        same("scale of an object", read(n, r"mov dword ptr \[rbx \+ #\], 0x3f800000"), "FlightFlame_scale", "ParticleEmitter_scale")
        same("matrix of an object", read(n, r"lea rax, \[rbx \+ #\]", r"mov qword ptr \[rdi \+ .*"), "FlightFlame_matrix", "ParticleEmitter_matrix")
        same("scale of a kind", read(n, r"movss xmm0, dword ptr \[rsi \+ #\]"), "FlightFlameType_scale")
        same("scale of an instance", read(n, r"movss dword ptr \[rax \+ #\], xmm0"), "FlightInstance_pull")
        F["FlameManager_room"] = read("StepAll", r"mov eax, dword ptr \[r15 \+ #\]", r"movss dword ptr \[rbp .*", r"mov qword ptr \[rbp .*\], r15")
        same("size of a state", read("StepSome", r"add r15, #"), "FlightInstance_stateSize", "ParticleState_size")
        same("size of a layer", read("StepSome", r"add r14, #"), "FlightLayer_size")
        same("layers", read("StepSome", r"mov rax, qword ptr \[rax \+ #\]", r"mov rdx, .*"), "FlightEffect_layers")
        same("states", read("StepSome", r"mov r9d, r13d", r"mov rdx, qword ptr \[rsi \+ #\]"), "FlightInstance_states")
        same("states", read("StepSome", r"mov eax, dword ptr \[rsi \+ #\]", r"movss xmm6, .*"), "FlightInstance_stateCount")

        # ---- a layer: what is given, and what lives
        s = "Step"
        same("local space", read(s, r"cmp byte ptr \[r13 \+ #\], 0", r"cmove rbx, rdi"), "FlightLayer_pulls")
        F["FlameLayer_emission"] = read(s, r"lea rcx, \[r13 \+ #\]", r"mov rax, qword ptr \[rcx\]")
        F["FlameLayer_most"] = read(s, r"mov ecx, dword ptr \[r13 \+ #\]", r"lea eax, \[r8 \+ rdx\]")
        F["FlameLayer_ordered"] = read(s, r"cmp byte ptr \[r13 \+ #\], 0", r"je 0x.*", r"mov r15d, .*")
        F["FlameLayer_animated"] = read(s, r"cmp byte ptr \[r13 \+ #\], 0", r"je 0x.*", r"divss xmm1, .*")
        F["FlameLayer_slaves"] = read(s, r"movsxd r8, dword ptr \[r13 \+ #\]", r"test r8d, r8d")
        random = read(s, r"mov r14, qword ptr \[rsi \+ .*", r"add rax, #")
        F["FlameInstance_forces"] = read(s, r"mov eax, dword ptr \[r15 \+ #\]", r"test eax, eax")
        if random != F["FlameInstance_random"]:
            bad.append("random numbers")
        F["FlameState_ages"] = read(s, r"mov rax, qword ptr \[rsi \+ #\]", r"mov qword ptr \[rsp \+ 0x60\], rax")
        F["FlameAge_size"] = read(s, r"imul rdx, rax, #")
        F["FlameAge_life"] = read(s, r"movss xmm1, dword ptr \[rdi \+ #\]", r"comiss xmm0, xmm1")
        same("particles", read(s, r"mov r14, qword ptr \[rsi \+ #\]", r"add rax, .*"), "ParticleState_data")
        same("their number", read(s, r"mov r12d, dword ptr \[rsi \+ #\]", r"test r12d, r12d"), "ParticleState_n")
        same("their size", read(s, r"add rdi, #", r"inc eax"), "ParticleState_stride")
        F["FlameState_living"] = read(s, r"mov edx, dword ptr \[rsi \+ #\]", r"cmp r12d, edx", r"jge 0x.*")
        F["FlameState_time"] = read(s, r"movss xmm2, dword ptr \[rsi \+ #\]", r"movss xmm7, .*")
        same("how long it lasts", read(s, r"movss xmm1, dword ptr \[rsi \+ #\]", r"comiss xmm8, xmm1", r"jbe 0x.*", r"movss xmm3, .*"), "FlightInstance_stateLife")
        F["FlameState_pulse"] = read(s, r"movss xmm3, dword ptr \[rsi \+ #\]")
        F["FlameState_pause"] = read(s, r"movss xmm2, dword ptr \[rsi \+ #\]", r"comiss xmm2, xmm8", r"jbe 0x.*")
        F["FlameState_burning"] = read(s, r"cmp dword ptr \[rsi \+ #\], 1")
        F["FlameState_owed"] = read(s, r"mulss xmm0, xmm9", r"addss xmm0, dword ptr \[rsi \+ #\]")
        F["FlameParticle_size"] = read(s, r"lea rdx, \[r14 \+ #\]", r"mov r8, qword ptr \[rcx \+ 8\]", r"mov r15, .*")
        F["FlameParticle_turn"] = read(s, r"lea rdi, \[r14 \+ #\]")
        F["FlameParticle_colour"] = read(s, r"mov byte ptr \[rax \+ r14 \+ #\], cl")
        # The order of the colours in a particle: this global is a POINTER to four numbers. The step writes blue, green, red
        # and alpha, in this sequence, to colour + order[0], [1], [2] and [3]: number 0 is the place of BLUE.
        G["Flame_ColourOrder"] = data(s, r"mov r10, qword ptr \[rip .*")
        if not places(s, r"movsxd rax, dword ptr \[r15 \+ r10\]", r"add rax, r8", r"mov byte ptr \[rax \+ r14 \+ .*\], cl") or not places(s, r"add r15, 4", r"sub rcx, 1"):
            bad.append("order of the colours")
        named("Spawn", called(s, r"mov r9, r13", r"mov r8, r12", r"mov rcx, rbx"))
        named("Forces", called(s, r"mov r8, r13", r"mov rdx, rcx", r"mov rcx, rbx"))
        # the layer's number, as the particle batch hands it on
        c = "Collect"
        body(c, result["globals"]["Particle_CollectOne"])
        F["FlameLayer_number"] = read(c, r"mov eax, dword ptr \[r14 \+ #\]", r"mov dword ptr \[rbx \+ " + f"{have['ParticleRecord_layer']:#x}" + r"\], eax")
        if read(c, r"mov eax, dword ptr \[r14 \+ #\]", r"mov dword ptr \[rbx \+ 0x54\], eax") != F["FlameLayer_most"]:
            bad.append("most particles")
        bad += [k + " is no address" for k, v in G.items() if not v]
        if bad:
            raise Fail("; ".join(bad))
        return F, {}, G

    def species_scratch():
        # Only the audited TLS lease shape is supported. In particular the
        # original reserve is mandatory and the first observer follows the
        # count comparison, zero loop, shrink arm and common join.
        f = {}
        def body(name):
            key = "SpeciesScratch_" + name
            a = fn(key)
            end = im.fend.get(a)
            if end is None:
                raise Fail("no scope for " + key)
            while end in im.fend and im.primary(end) == a:
                end = im.fend[end]
            if not 0 < end - a < 0x1000:
                raise Fail("unexpected extent " + key)
            h = 2166136261
            for b in im.img[a:end]:
                h = ((h ^ b) * 16777619) & 0xffffffff
            f[key + "_bytes"], f[key + "_fingerprint"] = end - a, h
            return im.img[a:end]

        def expect(blob, pattern):
            if blob.count(bytes.fromhex(pattern)) != 1:
                raise Fail("species scratch ABI changed at " + pattern)

        eval_ = body("Eval")
        take = body("Borrow")
        grow = body("Reserve")
        collect = body("Enumerate")
        put = body("Return")
        expect(take, "65488b042558000000")                # TLS
        expect(take, "41be58030000")                      # TLS free-list offset
        expect(take, "48634814488b4008488b7cc8f8")        # last available
        expect(take, "8b411485c07405ffc889411448893b")    # pop, then hand out
        expect(take, "48890733c04889470848894710")        # fresh object
        expect(put, "498b00488904d141ff4614")             # insert pointer
        expect(grow, "8b41108bf2488bf93bd0")              # capacity
        expect(grow, "b8040000008bce48f7e1")              # 4-byte allocation
        expect(grow, "4c634714488bc8488b5708488bd849c1e002")
        expect(grow, "48895f08488b5c2430897710")          # commit storage, capacity
        expect(collect, "488b42084c8bc2488bd94883f802")   # data and scope
        expect(eval_, "b958030000488b0c394c8d85c80000008b5114e8")
        expect(eval_, "44896314410fb6c6")                 # release count reset / result
        expect(eval_, "4532f6488d4d90")                   # exhausted
        if not eval_.startswith(bytes.fromhex("48895c2408")):
            raise Fail("unexpected evaluation prologue")

        a, b = fn("SpeciesScratch_GrowCall"), fn("SpeciesScratch_FillCall")
        def call(site, callee):
            if im.img[site:site+5] != b"\xe8" + (fn("SpeciesScratch_" + callee)-site-5).to_bytes(4, "little", signed=True):
                raise Fail("bad species scratch call to " + callee)
        call(a, "Reserve")
        call(b, "Enumerate")
        if im.img[a-10:a] != bytes.fromhex("3b7b147e2a8bd7488bcb") or \
           im.img[a+5:b] != bytes.fromhex("397b147d1e0f1f4000 48634b14488b430833d2891488ff4314397b147ceb eb03897b14 498bd7488b4b08"):
            raise Fail("unexpected reserve ABI, length guard or loop observer")
        c = fn("SpeciesScratch_ChildCall")
        if im.img[c:c+10] != bytes.fromhex("ff90f800000084c00f85"):
            raise Fail("expected child AL test / near jne")
        success = c + 14 + int.from_bytes(im.img[c+10:c+14], "little", signed=True)
        if im.img[success:success+4] != bytes.fromhex("41b601e9"):
            raise Fail("expected short circuit true")

        borrow, bo = ops(fn("SpeciesScratch_Borrow"), 80)
        _, go = ops(fn("SpeciesScratch_Reserve"), 80)
        vptr = one("species scratch vptr", [im.rip_target(i) for i, j in zip(borrow, bo[1:])
                   if i.mnemonic == "lea" and i.op_str.startswith("rax, [rip")
                   and j == "mov qword ptr [rdi], rax"])
        f["SpeciesScratch_header"] = first("allocation", r"mov ecx, " + D + r"$", bo)
        f["SpeciesScratch_capacity"] = first("capacity", r"mov eax, dword ptr \[rcx \+ " + D + r"\]$", go)
        f["SpeciesScratch_count"] = first("count", r"movsxd r8, dword ptr \[rdi \+ " + D + r"\]$", go)
        f["SpeciesScratch_data"] = first("data", r"mov rdx, qword ptr \[rdi \+ " + D + r"\]$", go)
        f["SpeciesScratch_callBytes"] = next((i.size for i in im.disasm_fn(a, 16)), 0)
        join = next((int(i.op_str, 16) - im.ib for i in im.disasm_fn(a, b-a) if i.mnemonic == "jge"), None)
        if join is None or im.img[join:b] != bytes.fromhex("498bd7488b4b08"):
            raise Fail("bad zero loop join / enumeration setup")
        f["SpeciesScratch_joinBytes"] = b - join
        f["SpeciesScratch_childBytes"] = next((i.size for i in im.disasm_fn(c, 16)), 0)
        if f["SpeciesScratch_callBytes"] != 5 or f["SpeciesScratch_childBytes"] != 6:
            raise Fail("bad call size")
        return f, {}, {"SpeciesScratch_vptr": vptr}

    group("TLS species scratch", species_scratch)

    def paired_value():
        """Two in-loop continuations. Do not bless a new register allocation,
        external edge, clobber or flag consumer without reviewing the ASM."""
        a = fn("ModifierIdLookup_PairedValue")
        end = im.fend.get(a, a)
        code = bytearray(im.img[a:end])
        ins = im.disasm_fn(a, len(code))

        def fnv(data):
            h = 2166136261
            for byte in data:
                h = ((h ^ byte) * 16777619) & 0xffffffff
            return h

        fields = {"ModifierIdLookup_PairedValue_bytes": len(code), "ModifierIdLookup_PairedValue_fingerprint": fnv(code)}
        calls = [target(i) for i in ins if i.mnemonic == "call"]
        if len(calls) != 3 or not all(calls) or len(set(calls)) != 1:
            raise Fail("inconsistent remap helper")
        # Review pin for the complete instruction stream, allowing only
        # relocation of the definitions table and the one helper. Runtime
        # fingerprint above includes even those four displacements.
        for i in ins:
            if i.mnemonic == "call" or "rip" in i.op_str:
                k = rva(im, i) + i.size - a
                code[k - 4:k] = bytes(4)
        if fnv(code) != 0x2a9adf86:
            raise Fail("paired modifier reader changed; re-audit both live register sets")

        globals_ = {}
        values, strides = [], []
        place = {i.address: n for n, i in enumerate(ins)}
        for side, operand in enumerate(("dword ptr [rdx + rcx*4], r9d", "dword ptr [r8 + rcx*4], edx")):
            j = one("modifier ID comparison", [k for k, i in enumerate(ins) if i.mnemonic == "cmp" and i.op_str == operand])
            if ([i.mnemonic for i in ins[j-1:j+5]] != ["movsxd", "cmp", "je", "inc", "cmp", "jl"] or
                    int(ins[j+4].op_str, 16) != ins[j-1].address or
                    bytes(ins[j+2].bytes + ins[j+3].bytes + ins[j+4].bytes) != bytes.fromhex("ff c0 3b c6 7c f1")):
                raise Fail("not a six-byte scalar back edge")
            hit = place.get(int(ins[j+1].op_str, 16))
            if hit is None or ins[hit+1].op_str != "rcx, rcx":
                raise Fail("paired value load")
            values.append(ins[hit].disp)
            read = ins[hit + (2 if side else 3)]
            strides.append(2 * read.operands[1].mem.scale)
            for key, at in (("First", j-1), ("Next", j+2), ("Miss", j+5), ("Hit", hit)):
                globals_["ModifierIdLookup_" + ("Remapped" if side else "Primary") + key] = rva(im, ins[at])
        fields["ModifierIdLookup_values"] = one("paired value list", values)
        fields["ModifierIdLookup_stride"] = one("paired value stride", strides)
        return fields, {}, globals_

    group("paired modifier first matches", paired_value)

    def aux_slot_gate():
        a=fn("SlotAux_Pick")
        end=im.fend[a]
        ins,o=ops(a,2000,end-a)
        def fnv(raw):
            value=2166136261
            for byte in raw:
                value=((value^byte)*16777619)&0xffffffff
            return value
        code=im.img[a:end]
        pin=bytearray(code)
        for i in ins:
            if (i.mnemonic=="call" and i.op_str.startswith("0x")) or "rip" in i.op_str:
                j=rva(im,i)-a+i.size
                pin[j-4:j]=bytes(4)
        # Reviewed: eight args, no private inputs, no indexed side effects.
        # In this body only the two list loads use the saved database after
        # the head. Do not transfer that claim to a different compiler shape.
        if fnv(pin)!=0xb9f19a43:
            raise Fail("auxiliary loop ABI changed; review live registers and DB reads")
        h=o.index("test r13d, r13d",next(k for k,i in enumerate(ins) if rva(im,i)==fn("SlotAux_Head")))-1
        k=next(k for k,i in enumerate(ins) if rva(im,i)==fn("SlotAux_Keep"))
        if ins[k-5].op_str!=ins[k-1].op_str or int(ins[k-3].op_str,16)-im.ib!=fn("SlotAux_Keep"):
            raise Fail("auxiliary gate targets changed")
        def off(n,pat):
            return first("slot selector: "+pat,pat.replace("#",D)+"$",[o[n]])
        db=off(h-4,r"mov rax, qword ptr \[rsp \+ #\]")
        home=off(0,r"mov qword ptr \[rsp \+ #\], r9")
        rows=off(h+4,r"mov rax, qword ptr \[rax \+ #\]")
        count=off(h-1,r"mov r13d, dword ptr \[rax \+ #\]")
        if db!=off(12,r"sub rsp, #")+8*len([s for s in o[:12] if s.startswith("push ")])+8 or home!=32:
            raise Fail("unrecognized argument saves")
        if o[h-5]!="mov byte ptr [rsp + 0x30], al" or o[h+6]!="mov rsi, qword ptr [rax + rcx*8]":
            raise Fail("branch or indexing changed")
        # Both the initial winner and the empty result are loaded from
        # the same engine singleton. It need not be nullptr.
        empty=first("fallback",r"mov rax, qword ptr \[rsp \+ "+D+r"\]$",o[-14:])
        if f"mov qword ptr [rsp + {hex(empty)}], rcx" not in o[:25]:raise Fail("fallback local")
        return dict(SlotAux_initial=empty,SlotAux_bytes=len(code),SlotAux_fingerprint=fnv(code),SlotAux_db_home=db,
                    SlotAux_rows=rows,SlotAux_count=count,
                    SlotAux_family=off(k-7,r"mov rax, qword ptr \[rsi \+ #\]"),
                    SlotAux_kind=off(k-6,r"cmp byte ptr \[rax \+ #\], bpl"),
                    SlotAux_size=off(k-4,r"cmp dl, byte ptr \[rsi \+ #\]"),
                    SlotAux_any=off(k-2,"cmp dl, #")),{},{}
    group("auxiliary slot static gate",aux_slot_gate)

    def fleet_aura_layout():
        fields = {}
        def need(ok, what):
            if not ok:
                raise Fail("SFleetAuraUpdater " + what)
        def code(key):
            start = fn("AuraFleet_" + key)
            need(key == "Controller" or start in im.fend, key + " entry")
            # The actual function span, not the first .pdata fragment.
            end = im.fend.get(start)
            if not end:
                ins = im.disasm_fn(start, 0x200)
                need(ins and ins[-1].mnemonic == "ret", key + " leaf")
                end = rva(im, ins[-1]) + ins[-1].size
            while end in im.fend and im.primary(end) == start:
                end = im.fend[end]
            ins = list(im.md.disasm(im.img[start:end], im.ib+start))
            h = 2166136261
            for b in im.img[start:end]:
                h = ((h ^ b) * 16777619) & 0xffffffff
            fields[key + "_bytes"], fields[key + "_fingerprint"] = end - start, h
            return ins, [i.mnemonic + " " + i.op_str for i in ins]
        def idx(ins, site):
            return one(site, [n for n, i in enumerate(ins) if rva(im, i) == fn("AuraFleet_" + site)])
        update, u = code("Update")
        run, r = code("Run")
        work, w = code("Worker")
        body, b = code("Body")
        hostile, h = code("Hostile")
        code("Controller")
        code("Allied")
        ix = idx(update, "RunCall")
        need(u.count("idiv ecx") == 2 and u.index("idiv ecx") < ix < u.index("mov eax, 0x55555556")
             and u[ix-3].endswith(", r12d") and "xor r12d, r12d" in u[:ix], "not first loop")
        calls = [update[ix]] + [body[idx(body, k + "Call")] for k in ("Controller", "Hostile", "Allied")]
        fields["callSize"] = one("direct calls", [i.size for i in calls])
        need(all(i.bytes[0] == 0xe8 for i in calls), "call type")
        need(target(calls[0]) == fn("AuraFleet_Run") and [target(i) for i in run].count(fn("CPdxTask_Wait")) == 1,
             "synchronous wait")
        # Check the two full-vector descriptor copies and the job layout
        # against the actual worker. The scheduler is the first qword.
        k = one("descriptor copy", [n for n,x in enumerate(r) if x == "movups xmm0, xmmword ptr [rsi]"])
        need(r[k+1].endswith(", xmm0") and r[k+3].endswith(", xmm1") and r[k+4].endswith(", r14")
             and run[k+2].disp == 16 and run[k+3].disp == run[k+1].disp + 16
             and run[k-1].disp + 8 == run[k+1].disp and run[k+4].disp == run[k+1].disp + 32,
             "cursor + descriptor + closure")
        fields.update(descBytes=run[k+4].disp-run[k+1].disp,
            pool=first("pool",r"mov eax, dword ptr \[rsi \+ "+D+r"\]$",r[k:]),
            start=first("start",r"mov ebx, dword ptr \[rcx \+ "+D+r"\]$",r),
            stop=first("stop",r"mov edi, dword ptr \[rcx \+ "+D+r"\]$",r),
            job=first("job",r"cmp dword ptr \[rcx \+ "+D+r"\], 4$",r),
            workers=first("workers",r"mov ecx, dword ptr \[r8 \+ "+D+r"\]$",u[:ix]),
            priority=first("priority",r"mov qword ptr \[rbp - \w+\], "+D+r"$",u[:ix]))
        d = update[ix-1].disp
        need(update[ix-4].disp == d + first("chunk",r"idiv dword ptr \[rcx \+ "+D+r"\]$",r)
             and update[ix-3].disp == d + fields["job"]
             and any(i.disp == d and x.endswith(", r8") for i,x in zip(update[:ix],u))
             and any(i.disp == d + fields["pool"] and x.endswith(", 1") for i,x in zip(update[:ix],u))
             and any(i.disp == d + fields["stop"] and x.endswith(", r15d") for i,x in zip(update[:ix],u))
             and "inc ecx" in u[:ix], "inline descriptor stores")
        need(first("worker stop",r"mov ebp, dword ptr \[rcx \+ "+D+r"\]$",w) == fields["stop"] + 8,
             "worker stop")
        need(first("worker step",r"mov r12d, dword ptr \[rcx \+ "+D+r"\]$",w) ==
             first("step",r"idiv dword ptr \[rcx \+ "+D+r"\]$",r) + 8 and
             first("worker closure",r"mov r15, qword ptr \[r14 \+ "+D+r"\]$",w) == 8 + fields["descBytes"]
             and sum(x.startswith("lock xadd ") for x in w) == 2, "worker claims")
        for text, seq in ((r, run),(w, work)):
            j = one("fleet update", [n for n,i in enumerate(seq) if target(i) == fn("AuraFleet_Body")])
            need(text[j-5].startswith("mov eax, dword ptr [rcx + ") and text[j-4] == "and eax, 0xffffff"
                 and text[j-3].startswith("imul rdx, rax, ") and text[j-1] == "add rdx, qword ptr [rax + 8]"
                 and "mov dword ptr [rax + 0x10], ebx" in text[j-14:j] and text[j+1] == "inc ebx",
                 "per-item random-log index and destination")
            size = seq[j-3].operands[-1].imm
            need(fields.setdefault("stride", size) == size, "stride mismatch")
        fields.update(closureOutput=first("output",r"mov rax, qword ptr \[r15 \+ "+D+r"\]$",w),
            ships=first("ship list",r"mov rsi, qword ptr \[r13 \+ "+D+r"\]$",b),
            shipCount=first("ship count",r"movsxd r8, dword ptr \[rcx \+ "+D+r"\]$",b),
            auraOwn=first("fleet",r"cmp dword ptr \[rdi \+ "+D+r"\], 0$",b),
            auraAllied=first("allied",r"mov ecx, dword ptr \[r12 \+ "+D+r"\]$",b[idx(body,"AlliedCall"):]),
            auraHostile=first("hostile",r"mov ecx, dword ptr \[r12 \+ "+D+r"\]$",b),
            total=first("total",r"mov dword ptr \[r13 \+ "+D+r"\], 0$",b),
            listBytes=first("allied list",r"lea rcx, \[r13 \+ "+D+r"\]$",b))
        need(fields["listBytes"] * 3 == fields["total"] and fields["total"] + 4 <= fields["stride"]
             and b.count("add dword ptr [r13 + "+hex(fields["total"])+"], ecx") == 3 and
             "lea rdi, [r13 + "+hex(2*fields["listBytes"])+"]" in b, "three lists and sum")
        # A cheat branch in IsHostile temporarily writes g_AllowGetPlayer.
        c = one("hostility override", [n for n,x in enumerate(h)
                if x.startswith("cmp byte ptr [rip") and x.endswith(", 0")
                and h[n+1].startswith("je ") and h[n+5].startswith("mov byte ptr [rip")
                and h[n+5].endswith(", 1")])
        need(int(h[c+1].split()[-1], 16) > hostile[c+5].address, "override bypass")
        return {"AuraFleet_"+k:v for k,v in fields.items()}, {}, {"AuraFleet_HostilityOverride":rip_target(im, hostile[c])}

    group("fleet aura dispatch", fleet_aura_layout)

    def sim_prefetch_ship():
        # The source ID list and the potentially filtered pointer list are
        # different objects. Resolve both from MicroUpdate; verify the
        # section data against the serial callee, not the parallel functor.
        def digest(start, stop):
            h = 2166136261
            for b in im.img[start:stop]:
                h = ((h ^ b) * 16777619) & 0xffffffff
            return h

        outer = fn("CGameState_MicroUpdate")
        run = fn("CGameState_UpdateShipParallel")
        db = globs.get("TPdxRef<CShip>::_pDatabase", {}).get("rva")
        walk, w = ops(outer, 4096, 0x4000)
        if not db or not walk or digest(outer, rva(im, walk[-1]) + walk[-1].size) != 0xfccf8796:
            raise Fail("MicroUpdate changed; recheck source list, register liveness and bounds")
        start = one("serial walk after parallel", [n + 1 for n, i in enumerate(walk)
                    if target(i) == run and w[n+1:n+4] == ["mov r15d, esi", "mov rdi, rsi", "test r12, r12"]])
        addr = {i.address: n for n, i in enumerate(walk)}
        end = addr.get(int(walk[start + 3].op_str, 16))
        if not end or w[end-3:end-1] != ["inc rdi", "cmp rdi, r12"] or walk[end-1].mnemonic != "jl":
            raise Fail("serial ship loop bounds")
        hint = addr.get(int(walk[end-1].op_str, 16))
        if not hint or w[hint+1] != "mov rbx, qword ptr [rax + rdi*8]":
            raise Fail("serial ship pointer walk")
        a, b, c = [rva(im, walk[n]) for n in (start, hint, end)]
        z = rva(im, walk[end+2])
        if z - c != 5 or walk[hint].size != 7 or rva(im, walk[start+2]) - a != 6:
            raise Fail("serial ship hook extents")
        for n, i in enumerate(walk):
            if i.mnemonic.startswith("j") and i.op_str.startswith("0x"):
                dest = int(i.op_str, 16) - im.ib
                if a < dest < a+6 or b < dest < b+7 or c < dest < z or (start <= n < end) != (a < dest <= c):
                    raise Fail("unexpected serial ship control flow")
        h = digest(a, z)
        if h != 0x0e21bb6d:
            raise Fail("serial ship loop changed")

        collect = one("ship ID walk", [n for n in range(6, start)
                      if im.rip_target(walk[n]) == db and w[n-1] == "mov eax, dword ptr [rdi]"
                      and w[n-4] == "lea r15, [rdi + rax*4]"])
        ids = first("source ship IDs", r"^mov rdi, qword ptr \[r13 \+ " + D + r"\]$", [w[collect-6]])
        count = first("source ID count", r"^movsxd rax, dword ptr \[r13 \+ " + D + r"\]$", [w[collect-5]])
        if count != ids + 12 or f"movsxd r12, dword ptr [r13 + {hex(count)}]" not in w[:collect]:
            raise Fail("serial ship count does not match the source")
        serial = one("serial ship update", [target(walk[n]) for n in range(hint+1, end)
                     if w[n-1] == "mov rcx, rbx" and w[n+1].startswith("mov eax, dword ptr [rbx + ")])
        body, s = ops(serial, 1024, 0x1000)
        if not body or digest(serial, rva(im, body[-1]) + body[-1].size) != 0xeae0affb:
            raise Fail("ship section ownership or layout changed")
        k = one("serial craft dispatch", [n for n, i in enumerate(body) if target(i) == fn("Micro_Craft")])
        section = one("section pointer", [n for n, text in enumerate(s[:k]) if text == "mov r14, qword ptr [rax + r12*8]"])
        sections = first("ship sections", r"^mov rax, qword ptr \[r13 \+ " + D + r"\]$", [s[section-1]])
        length = first("section count", r"^movsxd rsi, dword ptr \[r13 \+ " + D + r"\]$", s[:section])
        craft = first("section craft count", r"^movsxd rdi, dword ptr \[r14 \+ " + D + r"\]$", s[section:k])
        if length != sections + 12 or "cmp r12, rsi" not in s[k:]:
            raise Fail("unexpected section array")
        return (dict(SimPF_Ship_bytes=z-a, SimPF_Ship_fingerprint=h, SimPF_Ship_ids=ids,
                     SimPF_Ship_idCount=count, SimPF_Ship_sections=sections, SimPF_Ship_sectionCount=length,
                     SimPF_Ship_craftCount=craft), {}, dict(SimPF_Ship_Begin=a, SimPF_Ship_Hint=b, SimPF_Ship_End=c))

    group("serial ship prefetch", sim_prefetch_ship)

    def sim_pf_fleets(which):
        """Only known x64 register allocations, list producers and straight-line hook spans."""
        prefix = "SimPF_" + which + "_"
        fields, sites = {}, {}

        def need(ok, why):
            if not ok:
                raise Fail(prefix + why)

        def fnv(buf):
            h = 2166136261
            for b in buf:
                h = ((h ^ b) * 16777619) & 0xffffffff
            return h

        def body(start, shape):
            # Do not transfer the dead-register proof to another compiler layout.
            # Normalize RIP-relative addresses and direct callees, not data offsets
            # or branch displacements; also verify the actual input globals below.
            need(start in im.fend, "function entry")
            end = im.fend[start]
            while end in im.fend and im.primary(end) == start:
                end = im.fend[end]
            ins = list(im.md.disasm(im.img[start:end], im.ib + start))
            pin = bytearray()
            for i in ins:
                raw = bytearray(i.bytes)
                if "rip" in i.op_str:
                    raw[i.disp_offset:i.disp_offset+i.disp_size] = bytes(i.disp_size)
                if i.mnemonic == "call" and i.op_str.startswith("0x"):
                    raw[-4:] = bytes(4)
                pin.extend(raw)
            need(len(pin) == end-start and fnv(pin) == shape, "review changed loop or callee ABI")
            return ins

        def edge(seq, head):
            return one(prefix + "back edge", [k+1 for k,i in enumerate(seq)
                       if i.mnemonic in ("jl","jne") and i.op_str == hex(seq[head].address)])

        def window(seq, start, hint, stop, lens):
            need(start < hint < stop, "window")
            for name,k,size in zip(("Begin","Hint","End"),(start,hint,stop),lens):
                a, n = rva(im,seq[k]), 0
                for i in seq[k:k+5]:
                    need(i.mnemonic in ("mov","lea","test"), name + " relocated instruction")
                    n += i.size
                    if n >= 5:
                        break
                need(n == size and not any(i.mnemonic.startswith("j") and i.op_str.startswith("0x")
                     and a < int(i.op_str,16)-im.ib < a+n for i in seq), name + " jump inside site")
                sites[prefix+name] = a
            code = im.img[sites[prefix+"Begin"]:sites[prefix+"End"]+lens[2]]
            fields[prefix+"bytes"] = len(code)
            fields[prefix+"fingerprint"] = fnv(code)

        db = globs.get("TPdxRef<CFleet>::_pDatabase",{}).get("rva")
        need(db, "CFleet DB")
        if which == "Aura":
            s = body(fn("AuraFleet_Update"),0x0fb76b39)
            h = one("aura ID cursor",[k for k,i in enumerate(s) if i.op_str == "eax, dword ptr [r15]"])
            e = edge(s,h)
            need(rip_target(im,s[h+1]) == db and s[h-7].op_str == "r12, [r15 + rax*4]"
                 and s[e-3].op_str == "r15, 4" and s[e-2].op_str == "r15, r12"
                 and s[e+2].address == int(s[h-4].op_str,16), "cursor, limit or empty branch")
            window(s,h-3,h,e,(7,10,11))
            return fields, {}, sites

        m = body(fn("CGameState_MicroUpdate"),0xa772ad4f)
        # The second walk reloads the saved actual length of the copied 32-bit ID array.
        h = one("participant ID cursor",[k for k,i in enumerate(m)
                if i.op_str == "r8d, dword ptr [rax + rdi*4]" and m[k-7].op_str == "r15, r15"])
        e = edge(m,h-4)
        d = one("serial fleet",[k for k in range(h,e) if m[k].mnemonic == "call"
                and m[k-1].op_str == "rcx, rbx" and m[k+1].op_str.startswith("r8d, dword ptr [rbx + ")])
        ids = one("fleet reference vector",[rip_target(im,i) for k,i in enumerate(m)
                  if i.op_str == "r9d, r15d" for i in [m[k-1]] if i.mnemonic == "lea"])
        need(rip_target(im,m[h-4]) == db and rip_target(im,m[h-1]) == ids + 8
             and m[e-2].op_str == "rdi, r15" and int(m[h-6].op_str,16) == m[e+1].address
             and m[d].address < im.ib + fn("Micro_InsertCall") < m[e].address, "ID source or bounds")
        serial = body(target(m[d]),0x3cbe9144)
        combat = one("combat component",[k for k,i in enumerate(serial)
                     if i.op_str == "rdx, rdi" and serial[k-1].mnemonic == "lea"])
        if which == "Fleet":
            inner = body(target(serial[combat+1]),0xa17045ba)
            need(inner[-1].mnemonic == "jmp", "combat tail call")
            tail = body(target(inner[-1]),0xfb82db10)
            span = one("combat read",[i.disp for i in tail[:12] if i.mnemonic == "movups"
                       and i.op_str.startswith("xmm0, xmmword ptr [rcx + ")])
            order = serial[combat+4]
            need(order.mnemonic == "cmp" and order.op_str.startswith("dword ptr [rbx + ")
                 and any(rip_target(im,i) == ids+20 for i in m[:h]), "order count or reference count")
            sites[prefix+"Ids"] = ids
            fields[prefix+"CombatSpan"] = serial[combat-1].disp + span
            fields[prefix+"OrderCount"] = order.disp
            window(m,h-5,h,e,(7,7,7))
        return fields, {}, sites

    for which in ("Fleet", "Aura"):
        group("serial prefetch " + which, lambda: sim_pf_fleets(which))

    def sim_prefetch_collect():
        # The ID collection precedes movement, aura dispatch and parallel ships.
        # Do not infer the ID array's extent from the filtered pointer array.
        def digest(a, z):
            h = 2166136261
            for v in im.img[a:z]:
                h = ((h ^ v) * 16777619) & 0xffffffff
            return h

        root = fn("CGameState_MicroUpdate")
        ins, o = ops(root, 4096, 0x4000)
        if not ins or digest(root, rva(im, ins[-1]) + ins[-1].size) != 0xfccf8796:
            raise Fail("recheck MicroUpdate collector registers and ID span")
        db = globs.get("TPdxRef<CShip>::_pDatabase", {}).get("rva")
        if not db:
            raise Fail("missing ship reference database")
        k = one("ship input", [j for j in range(6, len(ins)-3)
                 if im.rip_target(ins[j]) == db and o[j-1] == "mov eax, dword ptr [rdi]"
                 and o[j-4:j-2] == ["lea r15, [rdi + rax*4]", "cmp rdi, r15"]
                 and o[j+1] == "test r8, r8" and ins[j+2].mnemonic == "je"])
        ids = first("ship ID data", r"mov rdi, qword ptr \[r13 \+ " + D + r"\]$", [o[k-6]])
        count = first("ship ID count", r"movsxd rax, dword ptr \[r13 \+ " + D + r"\]$", [o[k-5]])
        if count != ids + 12 or o[k+3:k+6] != ["mov ecx, eax", "and ecx, 0xffffff", "cmp ecx, dword ptr [r8 + 0x20]"]:
            raise Fail("ship collector ABI")
        end = one("movement after collector", [j-2 for j in range(k+6, len(ins))
                  if target(ins[j]) == fn("CGameState_UpdateShipParallel")
                  and o[j-5:j-3] == ["add rdi, 4", "cmp rdi, r15"] and ins[j-3].mnemonic == "jne"])
        a, b, c, z = (rva(im, ins[j]) for j in (k-6, k+3, end, end+1))
        move = target(ins[end])
        # A diagnostic trampoline displaces this direct call. Re-audit before
        # accepting changes to the callee (no return-address consumer).
        if not move or move not in im.fend or digest(move, im.fend[move]) != 0xa14c2091:
            raise Fail("movement call identity or return-slot use changed")
        if (ins[k-6].size, rva(im, ins[k+5])-b, z-c) != (7, 8, 5) or digest(a, z) != 0xe6b7c08f:
            raise Fail("collector hook extents")
        return (dict(SimPF_Collect_bytes=z-a, SimPF_Collect_fingerprint=digest(a, z),
                     SimPF_Collect_data=ids, SimPF_Collect_count=count), {},
                dict(SimPF_Collect_Begin=a, SimPF_Collect_Hint=b, SimPF_Collect_End=c))

    group("ship ID collector prefetch", sim_prefetch_collect)

    def sim_prefetch_post():
        # The post-ship sweep reads a main-thread fleet ID copy. Hash that
        # stream, not a future fleet pointer and not the ship pointer vector.
        def digest(a, z):
            h = 2166136261
            for v in im.img[a:z]:
                h = ((h ^ v) * 16777619) & 0xffffffff
            return h

        root, find = fn("CGameState_MicroUpdate"), fn("Micro_Find")
        ins, o = ops(root, 4096, 0x4000)
        if not ins or digest(root, rva(im, ins[-1]) + ins[-1].size) != 0xfccf8796:
            raise Fail("recheck MicroUpdate post-ship register and list lifetimes")
        if find not in im.fend or digest(find, im.fend[find]) != 0xcc137c6d:
            raise Fail("recheck participant home-bucket calculation")
        k = one("participant lookup", [j for j, i in enumerate(ins)
                 if target(i) == find and rva(im, i) == fn("Micro_FindCall")])
        begin = one("post-ship loop", [j for j in range(k)
                    if o[j:j+3] == ["mov r15, rsi", "mov r12, qword ptr [rsp + 0x40]", "test r12, r12"]])
        hint = one("post-ship ID load", [j for j in range(begin, k)
                   if o[j:j+3] == ["mov r8d, dword ptr [rax + r15*4]", "mov eax, r8d", "and eax, 0xffffff"]])
        refs = im.rip_target(ins[hint-1])
        if not refs or not o[hint-1].startswith("mov rax, qword ptr [rip"):
            raise Fail("post-ship live ID data")
        # Validate the CPdxArray header through the earlier copy and dispatch.
        origin = one("fleet ID array", [im.rip_target(i) for i, x in zip(ins[:begin], o[:begin])
                     if x.startswith("lea rdi, [rip") and im.rip_target(i) == refs-8])
        if not any(x.startswith("mov r8d, dword ptr [rip") and im.rip_target(i) == origin+0x14
                   for i, x in zip(ins[:begin], o[:begin])):
            raise Fail("fleet ID count is not from the same array")
        end = one("post-ship exit", [j for j in range(k+4, len(o))
                  if o[j-4:j-2] == ["inc r15", "cmp r15, r12"] and ins[j-2].mnemonic == "jl"
                  and o[j:j+2] == ["xor edx, edx", "mov rcx, r13"]])
        a, b, c, z = (rva(im, ins[j]) for j in (begin, hint, end, end+2))
        if (rva(im, ins[begin+2])-a, rva(im, ins[hint+2])-b, z-c) != (8, 7, 5) or digest(a, z) != 0x0ab4c188:
            raise Fail("post-ship hook extents")
        return (dict(SimPF_Post_bytes=z-a, SimPF_Post_fingerprint=digest(a, z)), {},
                dict(SimPF_Post_Begin=a, SimPF_Post_Hint=b, SimPF_Post_End=c, SimPF_Post_FleetRefs=origin))

    group("fleet participant read prefetch", sim_prefetch_post)

    def sim_prefetch_planet():
        # DailyUpdate -> manager -> first serial list -> embedded queues.
        # The second list re-enters the same daily body through a wrapper;
        # never infer which array we are traversing from that callee alone.
        def digest(a, z):
            h = 2166136261
            for v in im.img[a:z]:
                h = ((h ^ v) * 16777619) & 0xffffffff
            return h

        def verified(f, expected):
            if f not in im.fend:
                raise Fail("missing planet or queue body")
            end = im.fend[f]
            while end in im.fend and im.primary(end) == f:
                end = im.fend[end]
            if digest(f, end) != expected:
                raise Fail("recheck serial planet / embedded queue path")
            return ops(f, 4096, end-f)

        daily, d = ops(fn("CGameState_DailyUpdate"), 4096, 0x4000)
        manager = one("planet manager", [target(daily[j]) for j in range(5, len(d)-1)
                      if d[j-3].startswith("lea r13, [r14 + ") and d[j-2] == "mov r9, r13"
                      and d[j-1].startswith("lea rdx, [rbp + ") and d[j+1] == "mov eax, dword ptr [r13]"])
        ins, o = verified(manager, 0xa3dd9ea5)
        start = one("first serial list", [j for j in range(len(o))
                    if o[j:j+2] == ["mov r14d, r13d", "mov rsi, r13"] and o[j+4] == "test r12, r12"])
        hint = one("planet pointer loop", [j-1 for j in range(start+6, len(o))
                   if o[j] == "mov rdi, qword ptr [rax + rsi*8]" and o[j+1].startswith("lea rcx, [rdi + ")])
        count = first("planet count", r"movsxd r12, dword ptr \[r15 \+ " + D + r"\]$", [o[start+3]])
        data = first("planet pointers", r"mov rax, qword ptr \[r15 \+ " + D + r"\]$", [o[hint]])
        end = one("first serial exit", [j for j in range(hint+6, len(o))
                  if o[j-6:j-3] == ["inc r14d", "inc rsi", "cmp rsi, r12"] and ins[j-3].mnemonic == "jl"
                  and o[j] == "mov rdi, r13"])
        a, b, c, z = (rva(im, ins[j]) for j in (start, hint, end, end+2))
        if count != data+12 or (rva(im, ins[start+2])-a, rva(im, ins[hint+2])-b, z-c) != (6, 8, 7) or digest(a, z) != 0x26238bc2:
            raise Fail("planet prefetch register or hook extents")

        body = one("planet serial body", [target(ins[j]) for j in range(hint+2, end)
                   if o[j-2].startswith("lea rdx, [rbp + ") and o[j-1] == "mov rcx, rdi"])
        pi, p = verified(body, 0x9ab2178d)
        k = one("planet event queue", [j for j in range(1, len(p)-1)
                if p[j-1].startswith("lea rcx, [rbx + ") and p[j+1].startswith("test byte ptr [rbx + ")])
        queue = first("embedded queue", r"lea rcx, \[rbx \+ " + D + r"\]$", [p[k-1]])
        qi, q = verified(target(pi[k]), 0x5ac5792b)
        v = one("two checks", [j for j in range(1, len(q)-4)
                if q[j-1] == "mov rdx, rcx" and target(qi[j]) and target(qi[j]) == target(qi[j+4])
                and q[j+2:j+4] == ["mov rdx, r13", "mov rcx, rsi"]])
        extra = first("second queue", r"lea r13, \[rsi \+ " + D + r"\]$", [q[v+1]])
        _, check = verified(target(qi[v]), 0x0b4a51cc)
        length = first("event count", r"mov ebx, dword ptr \[rdx \+ " + D + r"\]$", check[:8])
        return (dict(SimPF_Planet_bytes=z-a, SimPF_Planet_fingerprint=digest(a, z),
                     SimPF_Planet_data=data, SimPF_Planet_count=count,
                     SimPF_Planet_firstQueueCount=queue+length,
                     SimPF_Planet_secondQueueCount=queue+extra+length), {},
                dict(SimPF_Planet_Begin=a, SimPF_Planet_Hint=b, SimPF_Planet_End=c))

    group("first serial planet list prefetch", sim_prefetch_planet)

    def imgui():
        """Follow the gameplay ImGui DX11 startup, submission and teardown.
        The renderer's cached immediate pointer is not its recording slot."""
        fields = {}

        def check(condition, detail):
            if not condition:
                raise Fail("ImGui: " + detail)

        def at(name):
            return fn("ImGui_" + name)

        def body(name):
            a = at(name)
            end = im.fend.get(a)
            check(end is not None, name + " primary")
            while end in im.fend and im.primary(end) == a:
                end = im.fend[end]
            return list(im.md.disasm(im.img[a:end], im.ib+a))

        def text(i):
            return i.mnemonic + " " + i.op_str

        def field(name, ins, rule):
            value = one(name, [i.disp for i in ins if re.fullmatch(rule, text(i))])
            check(fields.setdefault(name, value) == value, name + " consistency")
            return value

        init, shutdown, render, draw = map(body, ("init", "shutdown", "render", "draw"))
        current, io = at("current"), at("io")
        check(im.img[current:current+3] == im.img[io:io+3] == b"\x48\x8b\x05" and
              im.img[current+7] == 0xc3 and im.img[io+7:io+12] == b"\x48\x83\xc0\x08\xc3" and
              current+struct.unpack_from("<i", im.img, current+3)[0] ==
              io+struct.unpack_from("<i", im.img, io+3)[0], "GetIO/current context leaves")
        check(any(target(i) == current for i in render[:6]) and
              any(target(i) == at("draw") and i.mnemonic == "jmp" and
                  text(render[j-1]) == "pop rsi" and text(render[j-3]) == "mov rcx, rax"
                  for j, i in enumerate(render) if j >= 3), "render DX11 tail")
        # Locate the specific GetIO call preceded by the two backend inputs.
        j = one("DX11 inputs", [j for j, i in enumerate(init) if j >= 4 and target(i) == io and
                                 init[j-4].op_str.startswith("rax, qword ptr [rip") and
                                 init[j-1].op_str.startswith("rsi, qword ptr [rcx")])
        fields["graphics"] = rip_target(im, init[j-4])
        check(fields["graphics"] is not None, "graphics global")
        field("renderer", init[j-3:j-2], r"mov rcx, qword ptr \[rax \+ \w+\]")
        field("cached", init[j-2:j-1], r"mov r14, qword ptr \[rcx\]")
        field("rendererDevice", init[j-1:j], r"mov rsi, qword ptr \[rcx \+ \w+\]")
        n = one("DX11 backend name", [k for k, i in enumerate(init) if k > j and
                i.mnemonic == "lea" and i.op_str.startswith("rax, [rip + ") and
                im.img[rip_target(im, i):rip_target(im, i)+16] == b"imgui_impl_dx11\0"])
        fields["dx11Name"] = rip_target(im, init[n])
        field("name", init[n+1:n+2], r"mov qword ptr \[rdi \+ \w+\], rax")
        field("backend", init[n+2:n+4], r"mov qword ptr \[rdi \+ \w+\], rbx")
        field("device", init[n:], r"mov qword ptr \[rbx\], rsi")
        field("context", init[n:], r"mov qword ptr \[rbx \+ \w+\], r14")
        check(fields["context"] == fields["device"]+8 and any(
              text(i) == "call qword ptr [rax + 8]" and text(init[k-2]) == "mov rcx, qword ptr [rbx]"
              for k, i in enumerate(init) if k > n), "device ownership")
        field("context", init[n:], r"mov rcx, qword ptr \[rbx \+ 8\]")
        k = one("draw backend getter", [k for k,i in enumerate(draw) if target(i) == io])
        check(any(target(i) == current for i in draw[:k]), "draw current context check")
        field("backend", draw[k+1:k+2], r"mov r14, qword ptr \[rax \+ \w+\]")
        field("context", draw[k:k+10], r"mov rdi, qword ptr \[r14 \+ \w+\]")
        sx = next((i for i, ins in enumerate(shutdown) if target(ins) == io), None)
        check(sx is not None, "shutdown backend getter")
        field("backend", shutdown[sx+1:sx+2], r"mov rbx, qword ptr \[rax \+ \w+\]")
        check(any(i.disp == fields["context"] and text(i).startswith("mov rcx, qword ptr [rbx + ") and
              text(shutdown[k+4]) == "call qword ptr [rax + 0x10]" for k, i in enumerate(shutdown[:-4])),
              "shutdown releases its cached reference")
        for name in ("init", "shutdown", "render", "draw", "current", "io"):
            a = at(name)
            length = {"current": 8, "io": 12}.get(name, 32)
            value = 2166136261
            for byte in im.img[a:a+length]:
                value = ((value ^ byte)*16777619) & 0xffffffff
            fields[name+"_bytes"] = length
            fields[name+"_fingerprint"] = value
        return {"ImGui_"+k: v for k, v in fields.items()}, {}, {}

    group("ImGui DX11 backend", imgui)

    group("galaxy rendering", galaxy)
    group("design generation technology leaves",auto_design)
    group("research upgrade window",research_slots)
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
    group("component build checks", auto_build)
    group("fleet daily update (the unused leader lookup)", fleet_daily)
    group("per-ship micro update (random counter, ship array, functor closure)", ship_update)
    group("micro-tick ship and fleet participants", micro_layout)
    group("frame pacing and presentation", frame_pacing)
    group("display object walks", frame_walks)
    group("parallel task wait", task_wait)
    group("nested frame permissions", frame_guards)
    group("system view (exit, strike craft buffers)", view_switch)
    group("particle batches", particles)
    group("instanced meshes", mesh_pass)

    def star_pin_batch():
        """The add/sub at the pin Draw return PC is also the counted loop's latch.
        Prove the private ABI, stack staging copy, dispatch slots and bank update
        from their actual users. No absolute addresses or offsets from a PC."""
        F, G = {}, {}
        old, glob = result["fields"], result["globals"]

        def check(ok, why):
            if not ok:
                raise Fail("star pins: " + why)

        def text(i):
            return (i.mnemonic + " " + i.op_str).strip()

        def match(seq, label, pattern):
            # Literal instructions; # is the only wildcard, for a numeric operand.
            want = [re.compile(re.escape(x.strip()).replace(r"\#", D)) for x in pattern.split(";")]
            hits = [j for j in range(len(seq) - len(want) + 1)
                    if all(rx.fullmatch(text(seq[j + k])) for k, rx in enumerate(want))]
            check(len(hits) == 1, f"{label}: {len(hits)} matches")
            return seq[hits[0]:hits[0] + len(want)]

        def pc(i):
            return rva(im, i)

        def dest(i):
            check(i.op_str.startswith("0x"), "not direct control flow")
            return int(i.op_str, 16) - im.ib

        def callslot(i, name):
            check(bytes(i.bytes[:2]) == b"\xff\x15" and im.rip_target(i) == glob.get(name),
                  "not the registered " + name)

        site = fn("Galaxy_pinSite")
        start = im.primary(im.fn_of(site))
        check(start and im.text0 <= start < site < im.text1, "no containing function")
        ins = im.disasm_fn(start)
        # Pointer provenance, frame base and stack alignment at the latch.
        pro = match(ins, "pass prologue",
            "mov rax, rsp; mov qword ptr [rax + 0x18], r8; mov qword ptr [rax + 0x10], rdx;"
            "push rbp; push rbx; push rsi; push r12; push r13; lea rbp, [rsp - #]; sub rsp, #;"
            "cmp byte ptr [rip + #], 0; mov ebx, r9d; movaps xmmword ptr [rax - #], xmm8;"
            "mov r12, r8; mov r13, rdx; mov rsi, rcx")
        check(pc(pro[0]) == start, "pass entry")
        stack = pro[9].operands[1].imm
        frame = stack + pro[8].disp
        ctx = match(ins, "pin context",
            "mov r8, qword ptr [rsi + #]; mov rdx, qword ptr [rip + #]; mov qword ptr [rsp + #], rax;"
            "mov rcx, qword ptr [r8 + #]; call rdx; mov r14, rax; test ebx, ebx; jne #")
        check(im.rip_target(ctx[1]) == glob.get("View_ContextSlot") and
              ctx[3].disp == old.get("ViewRenderer_context"), "render context source")
        vp = match(ins, "pin view",
            "cmp ebx, 1; jne #; cmp dword ptr [rsi + #], 0; je #;"
            "movups xmm0, xmmword ptr [r13 + #]; movsxd rax, dword ptr [rsi + #];"
            "movups xmmword ptr [rsp + #], xmm0; movups xmm1, xmmword ptr [r13 + #];"
            "movups xmmword ptr [rsp + #], xmm1; movups xmm0, xmmword ptr [r13 + #];"
            "movups xmmword ptr [rbp - #], xmm0; movups xmm1, xmmword ptr [r13 + #];"
            "movups xmmword ptr [rbp - #], xmm1")
        check(dest(ctx[-1]) == pc(vp[0]), "not the nonzero pass")
        stack_vp = vp[6].disp
        for n, j in enumerate((4, 7, 9, 11)):
            check(vp[j].disp == old.get("Galaxy_vpOffset", -1) + n * 16 and
                  vp[6 + 2*n].disp + (frame if n >= 2 else 0) == stack_vp + n * 16, "VP copy")
        setup = match(ins, "zero register and pin geometry",
            "xor r15d, r15d; lea r8, [rsi + #]; mov qword ptr [rsp + 0x28], r15; xor r9d, r9d;"
            "mov rcx, r14; mov qword ptr [rsp + 0x20], r15; lea edx, [r15 + 1]; call qword ptr [rip + #]")
        callslot(setup[-1], "View_SetVertexBuffersSlot")
        loop = match(ins, "pin loop",
            "mov eax, dword ptr [rsi + #]; test eax, eax; jle #; mov ebx, r15d; mov edi, eax;"
            "nop dword ptr [rax]; mov rdx, qword ptr [rsi + #]; lea rcx, [rbp - #]; add rdx, rbx; call #;"
            "mov rdx, qword ptr [rsi + #]; lea r8, [rsp + #]; mov r9d, 0xffffffff; mov rcx, r14; call qword ptr [rip + #];"
            "mov rdx, qword ptr [rsi + #]; xor r9d, r9d; mov dword ptr [rsp + 0x28], 0xffffffff; mov rcx, r14;"
            "mov dword ptr [rsp + 0x20], r15d; lea r8d, [r9 + 3]; call qword ptr [rip + #];"
            "xor r8d, r8d; xor edx, edx; mov rcx, r14; call qword ptr [rip + #];"
            "add rbx, #; sub rdi, 1; jne #")
        check(pc(loop[26]) == site and dest(loop[28]) == pc(loop[6]) and
              dest(loop[2]) == dest(vp[1]) == dest(vp[3]) == pc(loop[28]) + loop[28].size,
              "loop entry/exit")
        check(bytes(loop[26].bytes)+bytes(loop[27].bytes) == bytes.fromhex("4883c3304883ef01") and
              loop[28].size == 2 and loop[28].bytes[0] == 0x75, "latch ABI")
        check(not any(site <= dest(i) < pc(loop[28]) for i in ins
                      if i.mnemonic.startswith("j") and i.op_str.startswith("0x")), "other entry to latch")
        check(loop[0].disp == vp[2].disp and loop[0].disp - loop[6].disp ==
              old["CPdxArray_count"] - old["CPdxArray_data"] and loop[10].disp == loop[15].disp,
              "pin array/count or buffer")
        check(stack % 16 == 0 and stack_vp == loop[11].disp and frame + loop[7].disp == stack_vp + 64 and
              0x30 <= stack_vp and stack_vp + 112 <= stack, "stack constants")
        callslot(loop[14], "Mesh_UploadSlot")
        callslot(loop[21], "Mesh_BindSlot")
        callslot(loop[25], "View_DrawSlot")
        check(pc(pro[-1]) < pc(ctx[0]) < pc(vp[0]) < pc(setup[0]) < pc(loop[0]), "pass order")
        for i in ins:
            if pc(vp[-1]) <= pc(i) < pc(loop[0]):
                check(not re.match(r"(push|pop|leave)\b|\w+ (rsp|rbp|r14|rsi|r15)[dwb]?,", text(i))
                      or i == setup[0], "live register overwritten before loop")
        helper = dest(loop[9])
        check(site < helper < im.text1 and helper - site <= 0x200, "copy helper location")
        cp = list(im.md.disasm(im.img[helper:helper+64], im.ib+helper, count=8))
        match(cp, "pure 48-byte copy",
              "movups xmm0, xmmword ptr [rdx]; mov rax, rcx; movups xmmword ptr [rcx], xmm0;"
              "movups xmm1, xmmword ptr [rdx + 0x10]; movups xmmword ptr [rcx + 0x10], xmm1;"
              "movups xmm0, xmmword ptr [rdx + 0x20]; movups xmmword ptr [rcx + 0x20], xmm0; ret")
        end = pc(cp[-1]) + cp[-1].size
        h = 2166136261
        for byte in im.img[start:end]:
            h = ((h ^ byte) * 16777619) & 0xffffffff
        G["Pin_pass"] = start
        F.update(Pin_pass_bytes=end-start, Pin_pass_fingerprint=h, Pin_array=loop[6].disp, Pin_count=loop[0].disp,
                 Pin_cb=loop[10].disp, Pin_stride=loop[26].operands[1].imm, Pin_stackVP=stack_vp,
                 Pin_patchBytes=pc(loop[28])-site)

        # The first native upload has touched the current bank. No shortcuts
        # across a cursor rollover or allocation. Cross-check the consumer.
        upload = im.disasm_fn(fn("Mesh_Upload"), old["Mesh_Upload_bytes"])
        bind = im.disasm_fn(fn("Mesh_BindConstants"), old["Mesh_BindConstants_bytes"])
        context = im.disasm_fn(fn("Mesh_Context"), old["Mesh_Context_bytes"])
        draw = im.disasm_fn(fn("Galaxy_draw"), old["View_DrawVertices_bytes"])
        gate = match(upload, "upload stop",
            "movzx eax, byte ptr [rip + #]; mov rbp, r8; mov rdi, rdx; mov r15, rcx; nop;"
            "test al, al; jne #; test rdx, rdx; je #")
        head = match(upload, "upload frame and bank",
            "cmp r9d, -1; jne #; mov r9d, dword ptr [rdx + #]; mov rcx, qword ptr [rip + #]; lea r14d, [r9*4];"
            "mov rax, qword ptr [rcx + #]; cmp qword ptr [rdx + #], rax; je #;"
            "mov qword ptr [rdx + #], rax; mov dword ptr [rdx + #], 0; xor edx, edx; jmp #;"
            "mov edx, dword ptr [rdx + #]; movsxd rax, dword ptr [rcx + #]; mov qword ptr [rsp + #], rbx;"
            "lea rcx, [rax + rax*2]; mov eax, dword ptr [rdi + rcx*8 + #]; lea rsi, [rdi + rcx*8];"
            "cmp edx, eax; jl #; mov ebx, dword ptr [rdi + #]")
        hot = match(upload, "advance cursor",
            "mov edx, dword ptr [rdi + #]; lea eax, [rdx + 1]; movsxd rcx, edx; mov dword ptr [rdi + #], eax;"
            "mov rax, qword ptr [rsi + #]; mov rsi, qword ptr [rsp + #]; mov rdx, qword ptr [rax + rcx*8];"
            "mov qword ptr [rdi + #], rdx; test rdx, rdx; je #; mov rcx, r15; call #; mov rdx, qword ptr [rdi + #]")
        check(dest(gate[6]) == dest(gate[8]) and dest(head[1]) == pc(head[3]) and
              dest(head[7]) == pc(head[12]) and dest(head[11]) == pc(head[13]) and
              dest(head[19]) == pc(hot[1]) and dest(hot[11]) == fn("Mesh_Context"), "bank control flow")
        check(head[2].disp == head[20].disp == old.get("MeshBuffer_count") and
              head[6].disp == head[8].disp and head[9].disp == head[12].disp == hot[0].disp == hot[3].disp and
              hot[7].disp == hot[12].disp, "buffer fields disagree")
        check(hot[4].disp == old["CPdxArray_data"] and head[16].disp == old["CPdxArray_count"],
              "buffer array shape")
        stride = (1+head[15].operands[1].mem.scale)*head[17].operands[1].mem.scale
        check(stride == 24 and hot[7].disp == 3 * stride and
              head[2].disp == hot[7].disp + 8 and head[6].disp == head[2].disp + 8 and
              head[9].disp == head[6].disp + 8 and head[13].disp == head[5].disp + 8, "three CB banks")
        match(upload, "discard stage",
            "mov r9d, 4; xor r8d, r8d; mov rcx, qword ptr [rax]; lea rax, [rsp + #];"
            "mov qword ptr [rsp + 0x28], rax; mov dword ptr [rsp + 0x20], 0; mov r10, qword ptr [rcx + 0x70];"
            "mov rcx, rbx; call r10; mov r8d, r14d; test eax, eax")
        unmap = match(upload, "unmap stage",
            "mov rdx, rbp; call #; mov rax, qword ptr [rbx]; xor r8d, r8d; mov rdx, qword ptr [rdi + #];"
            "mov rcx, rbx; call qword ptr [rax + 0x78]")
        consume = match(bind, "bind PS and VS",
            "lea rdi, [rdx + #]; mov esi, r9d; mov rbp, rcx; test bl, 1; je #; call #;"
            "mov r9, rdi; mov r8d, 1; mov edx, esi; mov rcx, rax; mov r10, qword ptr [rax]; call qword ptr [r10 + 0x80];"
            "test bl, 2; je #; mov rcx, rbp; call #; mov r9, rdi; mov r8d, 1; mov edx, esi; mov rcx, rax;"
            "mov r10, qword ptr [rax]; call qword ptr [r10 + 0x38]")
        check(unmap[4].disp == consume[0].disp == hot[7].disp and
              dest(consume[5]) == dest(consume[15]) == fn("Mesh_Context"), "physical binding")
        ready = match(context, "ready gate",
            "cmp byte ptr [rcx + #], 0; mov rdi, rcx; jne #; mov byte ptr [rcx + #], 1")
        fast = match(context, "ready context",
            "mov rax, qword ptr [rcx + #]; add rsp, 0x20; pop rdi; ret")
        draw_call = match(draw, "draw default",
            "test edx, edx; jg #; mov ebx, dword ptr [rcx + #]; call #; mov r8d, edi; mov edx, ebx")
        check(ready[0].disp == ready[3].disp and dest(ready[2]) == pc(fast[0]) and
              fast[0].disp == old.get("Galaxy_contextAt") and draw_call[2].disp == old.get("Galaxy_vertexCount") and
              dest(draw_call[3]) == fn("Mesh_Context") and text(draw[-1]) == "jmp qword ptr [r9 + 0x68]",
              "ready context / Draw")
        stop, renderer = im.rip_target(gate[0]), im.rip_target(head[3])
        check(im.rdata0 <= stop < len(im.img) and im.rdata0 <= renderer <= len(im.img)-8 and
              renderer % 8 == 0, "renderer globals")
        G.update(Pin_stop=stop, Pin_renderer=renderer)
        F.update(Pin_ready=ready[0].disp, Pin_frame=head[5].disp, Pin_bucket=head[13].disp,
                 Pin_bankStride=stride, Pin_bankData=hot[4].disp, Pin_bankCount=head[16].disp,
                 Pin_current=hot[7].disp, Pin_stamp=head[6].disp, Pin_cursor=head[9].disp)
        return F, {}, G

    group("galaxy star pin upload", star_pin_batch)
    group("craft display", craft_display)
    # Insert after group("craft display", craft_display), inside perf_layouts().
    def ship_override_span():
        F, G, code, text, insns, bad, body, places, read, data, called, named, known = code_reader("ShipOverride")
        fields = result["fields"]
        for key, label in (("Ship", "CShip_HasScriptedOverride"),
                           ("Fleet", "CFleet_HasScriptedOverride"),
                           ("Leader", "CFleet_CalcLeaderClassAbilityRequired"),
                           ("Getter", "ShipOverride_GetDesign")):
            body(key, fn(label))

        impl, displacement = read("Ship", r"lea rdi, \[rcx \+ #\]", r"mov ebx, edx",
                                  r"mov rax, qword ptr \[rdi\]", r"mov rcx, rdi",
                                  r"call qword ptr \[rax \+ #\]")
        vt = result["vtables"].get("CShipDesignImplementation")
        if not vt or displacement % 8 or im.q(vt + displacement) != code["Getter"] + im.ib:
            raise Fail("unexpected virtual design getter")
        if read("Getter", r"mov r8d, dword ptr \[rcx \+ #\]") != fields.get("CShipDesignImplementation_design"):
            raise Fail("getter does not read the design reference")
        # No writes, calls, indirect transfers, or private input registers in this leaf.
        if [i.mnemonic for i in insns["Getter"]] != [
                "mov", "test", "je", "mov", "mov", "and", "cmp", "jae", "mov", "mov",
                "add", "mov", "test", "je", "cmp", "je", "mov", "ret"]:
            raise Fail("re-audit design getter before using it twice")
        if any(re.match(r"mov \w+ ptr \[", s) for s in text["Getter"]):
            raise Fail("unexpected write in design getter")

        F["ShipOverride_stageIndex"] = read("Ship", r"movsxd rax, dword ptr \[rdi \+ #\]", r"test eax, eax")
        count, stride, stages = read("Ship", r"cmp eax, dword ptr \[rdx \+ #\]", r"jge .*",
                                      r"imul rax, rax, #", r"add rax, qword ptr \[rdx \+ #\]")
        size, hull, hull_count = read("Ship", r"mov rax, qword ptr \[rax \+ #\]",
                                      r"mov rcx, qword ptr \[rax \+ #\]", r"movsxd rax, dword ptr \[rax \+ #\]")
        nc, components = read("Ship", r"mov r9d, dword ptr \[rdi \+ #\]", r"lea rcx, \[rsp .*",
                              r"mov r8, qword ptr \[rdi \+ #\]", r"xor edx, edx")
        acts, act_count = read("Ship", r"mov rcx, qword ptr \[r8\]", r"mov rax, qword ptr \[rcx \+ #\]",
                                r"movsxd rcx, dword ptr \[rcx \+ #\]")
        a = read("Ship", r"test rax, rax", r"je .*", r"cmp dword ptr \[rax \+ #\], ebx")
        b = read("Ship", r"test rcx, rcx", r"je .*", r"cmp dword ptr \[rcx \+ #\], ebx")
        token = read("Leader", r"mov edx, #", r"mov rcx, rsi", r"call 0x.*", r"test al, al")
        if bad:
            raise Fail("; ".join(bad))
        if stages != fields.get("CShipDesign_stages") or size != fields.get("CShipGrowthStage_ship_size") or a != b:
            raise Fail("override growth stage / action ID mismatch")
        delta = fields["CPdxArray_count"] - fields["CPdxArray_data"]
        if {count-stages, hull_count-hull, nc-components, act_count-acts} != {delta} or stride < size + 8:
            raise Fail("inconsistent override arrays")
        F.update(ShipOverride_stageStride=stride, ShipOverride_sizeActions=hull,
                 ShipOverride_components=components, ShipOverride_templateActions=acts,
                 ShipOverride_actionID=a, ShipOverride_leaderAction=token)
        return F, {"ShipOverride_getDesign": displacement // 8}, G

    group("read-only ship overrides", ship_override_span)
    group("turret store", turret_store)
    group("craft exhaust", craft_exhaust)
    group("fleet source layout", lambda: fleet_source_layout(im, fn))
    group("fleet source ai layout", lambda: fleet_source_ai_layout(im, fn))
    group("decision prefix layout", lambda: decision_prefix_layout(im, fn))
    group("bypass once layout", lambda: bypass_once_layout(im, fn))
    group("worm lock layout", lambda: worm_lock_layout(im, fn, lambda key: result["globals"].get(key, globs.get(key, {}).get("rva"))))
    group("worm tree layout", lambda: worm_tree_layout(im, fn))
    group("worm closed layout", lambda: worm_closed_layout(im, fn))
    group("star route layout", lambda: star_route_layout(im, fn))
    group("combat target dispatch", lambda: combat_targets_layout(im, fn))

    def scene_thread():
        """The inside of a system drawn on a thread of its own (perf plugin scene_thread): the camera and the renderer the game's
        idler holds, the picture update of one ship, and the search for a named place on an entity. Everything is found from
        functions already located."""
        F, G, code, text, insns, bad, body, places, read, data, called, named, known = code_reader("Scene")
        have = result["fields"]

        def same(what, value, name):
            if value != have.get(name):
                bad.append(f"{what}: {value:#x} is not {name}")

        def quiet(name, a):   # read from, but not the plugin's business: no fingerprint
            body(name, a)
            for k in ("bytes", "fingerprint"):
                del F[f"Scene_{name}_{k}"]

        # ---- the renderer, and the camera with its four matrices
        quiet("Draw", fn("CGameIdler_DrawStep"))
        graphics, F["CGraphics_renderer"] = read("Draw", r"mov rcx, qword ptr \[rcx \+ #\]", r"movzx edx, byte ptr \[rip .*", r"mov byte ptr \[rcx \+ 0x.*\], dl", r"mov rcx, qword ptr \[rcx \+ #\]")
        same("graphics", graphics, "CGameIdler_graphics")
        quiet("Idle", fn("CGameIdler_Idle"))
        if read("Idle", r"mov rax, qword ptr \[r14 \+ 0x.*", r"mov rcx, qword ptr \[rax \+ #\]", r"call qword ptr \[rip .*") != F["CGraphics_renderer"]:
            bad.append("renderer")
        quiet("Update", fn("CInGameIdler_Update"))
        F["CInGameIdler_camera"] = camera = read("Update", r"lea rcx, \[rsi \+ #\]", rf"call {im.ib + fn('Galaxy_updateRva'):#x}")
        quiet("Camera", fn("Galaxy_updateRva"))
        F["SceneCamera_system"] = have["Flight_idlerSystem"] - camera
        if F["SceneCamera_system"] not in {i.disp for i in insns["Camera"] if i.mnemonic == "cmp" and re.fullmatch(r"r9d, dword ptr \[rbx \+ 0x.*", i.op_str)}:
            bad.append("system of the camera")
        quiet("Move", called("Camera", r"movaps xmm2, xmm6", r"mov rdx, r14", r"mov rcx, rbx"))
        quiet("Matrices", one("camera matrices", {target(i) for k, i in enumerate(insns["Move"]) if i.mnemonic == "call" and target(i)
                              and re.fullmatch(r"movss dword ptr \[rbx \+ " + D + r"\], xmm1", text["Move"][k - 1]) and text["Move"][k - 3].startswith("movss dword ptr [rbx + ")}))
        F["SceneCamera_projection"] = read("Matrices", r"lea rbx, \[rcx \+ #\]", r"movss xmm0, dword ptr \[rcx \+ .*")
        # the view matrix is the camera's own beginning: built from the position, multiplied by the projection
        places("Matrices", r"lea rdx, \[r13 \+ 0x.*", r"mov rcx, r13", r"call 0x.*", r"mov qword ptr \[rbp - 0x.*\], rbx", r"mov qword ptr \[rbp - 0x.*\], r13")
        same("position", read("Matrices", r"lea rdx, \[r13 \+ #\]", r"mov rcx, r13"), "FlightCamera_position")
        same("position", read("Matrices", r"lea rdx, \[r13 \+ #\]", r"mov rcx, rbx"), "Galaxy_eyeOffset")
        same("view * projection", read("Matrices", r"movups xmmword ptr \[r13 \+ #\], xmm0", r"movups xmm1, xmmword ptr \[rbp - 0x30\]", r".*", r"movups xmm0, .*", r".*", r".*", r".*", r"lea rdi, .*"), "Galaxy_vpOffset")
        F["SceneCamera_inverseView"] = read("Matrices", r"lea rbx, \[r13 \+ #\]", r"lea r9, \[r13 .*", r"lea r8, \[r13 .*", r"lea rdx, \[r13 .*", r"mov rcx, rbx")

        # ---- one ship's picture: its ship, and the entity of its present state
        quiet("Ships", fn("CShipGraphicsManager_Update"))
        named("ShipUpdate", called("Ships", r"lea r9, \[rbp \+ .*", r"movaps xmm2, xmm6", r"movaps xmm1, xmm7", r"mov rcx, rbx"))
        same("size of a ship's picture", read("Ships", r"imul rbx, r15, #", r"add rbx, qword ptr \[rbp \+ .*"), "FlightPlace_size")
        F["ScenePicture_ship"] = read("ShipUpdate", r"mov r8d, dword ptr \[rdi \+ #\]", r"mov eax, r8d", r"and eax, 0x.*")
        states = result["globals"]["Turret_States"]
        quiet("States", states)
        F["ScenePicture_stateCount"] = read("States", r"mov edx, dword ptr \[rcx \+ #\]")
        quiet("Animate", called("ShipUpdate", r"movaps xmm1, xmm8", r"mov rcx, rdi"))
        F["TurretState_entity"] = read("Animate", rf"call {im.ib + states:#x}", r"mov rcx, rbx", r"mov rsi, qword ptr \[rax \+ #\]")

        # ---- a named place on an entity or on what hangs on it: (entity, name, out) and (asset, name, out)
        quiet("Spots", called("ShipUpdate", r"test r12, r12", r"je 0x.*", r"mov r8, r14", r"mov rdx, rsi", r"mov rcx, rdi"))
        named("PlaceFind", called("Spots", r"cmovae rdx, qword ptr .*", r"lea r8, \[rbp \+ .*", r"mov rcx, rax"))
        named("PlaceOf", called("PlaceFind", r"pop r14", r"ret "))
        if G["Scene_PlaceOf"] not in {target(i) for i in im.disasm_fn(result["globals"]["Turret_Muzzle"], 0x400) if i.mnemonic == "call"}:
            bad.append("the muzzles are not looked up with this function")
        list_, count = read("PlaceFind", r"mov rax, qword ptr \[rsi \+ #\]", r"mov r8, r14"), read("PlaceFind", r"mov edi, dword ptr \[rsi \+ #\]", r"test edi, edi")
        if (list_, count) != (have["TurretEntity_list"], have["TurretEntity_list"] + have["CPdxArray_count"] - have["CPdxArray_data"]):
            bad.append("what hangs on an entity")

        # ---- the four bytes between an item's level and its mesh: nothing in the engine writes or reads them
        F["MeshItem_spare"] = have["MeshItem_level"] + 4
        if have["MeshItem_mesh"] != have["MeshItem_level"] + 8:
            bad.append("no room in a mesh item")
        if bad:
            raise Fail("; ".join(bad))
        return F, {}, G

    group("scene thread", scene_thread)

    def movement_ship_prefetch():
        """The ship loop of movement, not fleet commit or the scalar fallback."""
        def digest(a, z):
            h = 2166136261
            for b in im.img[a:z]:
                h = ((h ^ b) * 16777619) & 0xffffffff
            return h

        def checked(f, expected):
            # Do not carry the x64 liveness and list proof across a changed body.
            if f not in im.fend:
                raise Fail("ship movement function start")
            z = im.fend[f]
            while z in im.fend and im.primary(z) == f:
                z = im.fend[z]
            if digest(f, z) != expected:
                raise Fail("recheck ship movement ABI")
            return list(im.md.disasm(im.img[f:z], im.ib + f))

        micro, _ = ops(fn("CGameState_MicroUpdate"), 4096, 0x4000)
        move = one("movement before aura", [target(micro[k-1]) for k, x in enumerate(micro)
                   if k and target(x) == fn("AuraFleet_Update")])
        seq = checked(move, 0xa14c2091)
        q = one("parallel ship dispatch", [k for k in range(4, len(seq)-2) if target(seq[k]) and
                seq[k+2].op_str.startswith("byte ptr [rbp + ") and seq[k-2].op_str == "r8d, esi" and
                seq[k-1].op_str.startswith("rcx, [rbp + ")])
        if im.rip_target(seq[q-4]) != result["globals"].get("CGameState_ShipArray"):
            raise Fail("ship movement source")
        launch = target(seq[q])
        dispatch = checked(launch, 0xe860e014)
        if (len(find_calls_to(im, move)) != 1 or len(find_calls_to(im, launch)) != 1 or
                sum(target(x) == fn("CPdxTask_Wait") for x in dispatch) != 1):
            raise Fail("ship dispatch no longer uniquely reached and joined in MicroUpdate")
        serial = one("movement fallback", [target(x) for k, x in enumerate(dispatch)
                     if k and x.mnemonic == "call" and dispatch[k-1].op_str == "rcx, r15"])
        ss = checked(serial, 0x3ac15adb)
        mover = one("per ship movement", [target(x) for k, x in enumerate(ss) if k and target(x)
                    and ss[k-1].op_str == "rcx, qword ptr [rcx + rsi]"])
        work = one("shared movement job", [im.primary(im.fn_of(p)) for p in find_calls_to(im, mover)
                   if im.primary(im.fn_of(p)) != serial])
        route = checked(work, 0xa109acbf)
        n = one("shared ship loop", [k for k, x in enumerate(route) if target(x) == mover])
        h = one("ship pointer walk", [k for k, x in enumerate(route[:n]) if x.op_str == "rax, qword ptr [r14]"
                and route[k+2].op_str == "rcx, qword ptr [rdi + rcx]"])
        e = one("ship loop tail", [k for k in range(n+1, len(route)-1)
                if route[k].mnemonic == "jne" and route[k-1].op_str == "ebx, esi"])
        a, b, c, z = (rva(im, route[k]) for k in (0, h, e-2, e+1))
        if (digest(b, z) != 0x65f6f5c9 or route[h+1].disp != result["fields"].get("CPdxArray_data")
                or rva(im, route[h+2])-b != 7 or z-c < 5):
            raise Fail("ship movement hot path")
        ship = checked(mover, 0xf64210db)
        timer = one("ship movement time field", [x.disp for x in route[n:e]
                    if x.op_str.startswith("qword ptr [rax + ") and x.mnemonic == "sub"])
        return (dict(SimPF_Sail_bytes=z-a, SimPF_Sail_fingerprint=digest(a, z),
                     SimPF_Sail_iface=ship[2].disp, SimPF_Sail_pos=ship[8].disp,
                     SimPF_Sail_state=route[n+4].disp, SimPF_Sail_timer=timer), {},
                dict(SimPF_Sail_Begin=a, SimPF_Sail_Hint=b, SimPF_Sail_End=c))

    group("parallel ship movement hints", movement_ship_prefetch)

    def failed_path_layout():
        """Movement scope, fleet path templates, and their read-only cache gates.
        Export a separate signature for each dependency: a call instruction in
        its parent does not identify the body or even detect an updated callee.
        """
        fields, globals_ = result["fields"], result["globals"]
        out = {}

        def need(cond, why):
            if not cond:
                raise Fail("failed path: " + why)

        def put(key, *values):
            need(bool(values) and all(x is not None and x == values[0] for x in values), key)
            out["Proof_" + key] = values[0]
            return values[0]

        def code(addr, key=None, expected=None, expose=True, leaf=False):
            if leaf:
                # No .pdata for these leaves. Follow forward branches past
                # earlier returns (the lookup has a separate zero exit).
                need(addr not in im.fend and im.text0 <= addr < im.text1, key + " leaf")
                seq = im.disasm_fn(addr, 0x200)
                need(seq and seq[-1].mnemonic == "ret", key + " return")
                end = rva(im, seq[-1]) + seq[-1].size
                labels = {hex(i.address) for i in seq}
                need(im.img[end] == 0xcc and all(i.mnemonic != "call" and
                     (not i.mnemonic.startswith("j") or i.op_str in labels) for i in seq),
                     key + " leaf extent")
            else:
                need(addr in im.fend and im.primary(addr) == addr, str(key) + " entry")
                end = im.fend[addr]
                while end in im.fend and im.primary(end) == addr:
                    end = im.fend[end]
            need(0 < end - addr < 0x8000, str(key) + " body")
            if expected is not None:
                h = 2166136261
                for b in im.img[addr:end]:
                    h = ((h ^ b) * 16777619) & 0xffffffff
                need(h == expected, str(key) + " changed; recheck the proof and all skipped writes")
                if key:
                    if expose:
                        put(key, addr)
                    put(key + "_bytes", end - addr)
                    put(key + "_fingerprint", h)
            return list(im.md.disasm(im.img[addr:end], im.ib + addr))

        def txt(i):
            return i.mnemonic + " " + i.op_str

        def pos(seq, pattern):
            return one(pattern, [j for j, i in enumerate(seq) if re.fullmatch(pattern, txt(i))])

        def off(seq, pattern):
            return one(pattern, [i.disp for i in seq if re.fullmatch(pattern, txt(i))])

        def calls(seq):
            return [target(i) for i in seq if i.mnemonic == "call" and target(i) is not None]

        def site(seq, label, callee):
            j = one(label, [k for k, i in enumerate(seq) if target(i) == fn(callee)])
            need(seq[j].bytes[0] == 0xe8 and seq[j].size == 5 and rva(im, seq[j]) == fn("Proof_" + label),
                 label + " call site")
            return j

        # Only prove the enclosing movement scope. No changes to item ordering.
        outer = code(fn("Proof_Outer"), expected=0xa14c2091)
        dispatch = code(fn("Proof_Dispatch"), "Dispatch", 0x6331268b, False)
        worker = code(fn("Proof_Worker"), "Worker", 0xc46b4745, False)
        j = site(outer, "dispatch", "Proof_Dispatch")
        need(calls(dispatch).count(fn("CPdxTask_Wait")) == 1 and
             all(calls(seq).count(fn("Proof_Manager")) == 1 for seq in (worker, dispatch)), "joined worker")
        safety = globals_.get("g_nThreadSafetyState")
        gate = one("safety", [k for k, i in enumerate(outer[:j]) if im.rip_target(i) == safety
                    and txt(i).endswith("], 0x800")])
        put("safetyValue", outer[gate].operands[-1].imm)
        need(safety and im.rip_target(outer[j+11]) == safety and
             im.rip_target(outer[gate+4]) == globals_.get("CRandom_Forbidden") == im.rip_target(outer[j+12]),
             "movement permissions")

        # Parameter flags are not the flags in the kernel's temporary fleet data.
        find = code(fn("FleetBypass_FindPath"), "Find", 0x6a35c996, False)
        hyper = code(fn("FleetBypass_Hyperlane"), "Hyper", 0xc2349ee4)
        need(fields.get("FleetSource_Kernel_fingerprint") and fields.get("BypassOnce_Cached_fingerprint"),
             "missing fleet kernel or bypass cache guard")
        search = code(fn("FleetBypass_Search"), expected=fields["FleetSource_Kernel_fingerprint"])
        edge = code(fn("FleetBypass_ValidateEdge"), "Edge", 0xcf4da9db, False)
        system = code(fn("FleetSource_CheckSystem"), "System", 0xf2015380, False)
        site(code(fn("CFleetPath_Create")), "find", "FleetBypass_FindPath")
        j = site(search, "edge", "FleetBypass_ValidateEdge")
        need([txt(i) for i in search[j-3:j]] == ["mov r8d, r12d", "mov rdx, rsi", "mov rcx, r13"]
             and txt(search[j+1]) == "sub eax, 1" and txt(search[j+3]) == "cmp eax, 1", "edge ABI")
        need(calls(find).count(fn("FleetBypass_Hyperlane")) == 1 and
             calls(hyper).count(fn("FleetBypass_Search")) == 1, "search template selection")
        put("findFlags", off(find, r"mov eax, dword ptr \[rdi \+ \w+\]"))
        refs = [i.disp for i in hyper if txt(i).startswith("mov r9d, dword ptr [rdx + ")]
        need(len(refs) == 3 and refs[0] == out["Proof_findFlags"], "country arguments")
        put("findCountry", refs[1], refs[2], refs[0] - 4)

        # Edge ordinal and lane reference, including invalid bypass fallback.
        n = pos(search, r"mov ebx, dword ptr \[rcx \+ rax \+ \w+\]")
        need(txt(search[n-1]).startswith("mov rax, qword ptr [rax + ") and
             txt(search[n-3]) == "cmp r12d, ebx", "lane selection")
        put("laneData", search[n-1].disp)
        put("laneTo", search[n].disp)
        put("laneCount", search[n-4].disp, off(edge, r"mov esi, dword ptr \[rbx \+ \w+\]"),
            off(search, r"mov edi, dword ptr \[rcx \+ \w+\]"))
        k = pos(search[j:], r"add rcx, 0x\w+") + j
        need(txt(search[k-2]) == "inc r12d" and txt(search[k+1]).endswith("], rcx"), "lane stride")
        put("laneStride", search[k].operands[1].imm)
        put("sysBypassCount", off(edge, r"movsxd rax, dword ptr \[rbx \+ \w+\]"),
            off(search, r"cmp dword ptr \[rcx \+ \w+\], 0"))
        nulls = [im.rip_target(i) for i in edge if txt(i).startswith("mov rdi, qword ptr [rip")]
        need(len(nulls) == 3 and nulls[0] > im.text1, "null bypass")
        put("nullBypass", *nulls, one("null reference", [im.rip_target(i) for i in search[n:j]
            if txt(i).startswith("mov rax, qword ptr [rip") and im.rip_target(i) == nulls[0]]))
        checks = [k for k, i in enumerate(edge) if target(i) == fn("FleetSource_CheckSystem")]
        need(len(checks) == 2 and all([txt(i) for i in edge[k-2:k]] == ["mov rdx, rbp", "mov rcx, r12"]
             and txt(edge[k-3]).startswith("mov r8, qword ptr [rsp + ") for k in checks)
             and edge[checks[0]-3].disp == edge[checks[1]-3].disp, "lane and bypass share system check")

        lane = code(fn("FleetSource_CanUseLane"), "Lane", 0x988321c0)
        friendly = code(fn("FleetSource_Friendly"), "Friendly", 0x1135b2d1)
        access = code(fn("FleetSource_AccessCached"), "Access", 0xfa7e9be5)
        hostile = code(fn("FleetSource_HostileCached"), "Hostile", 0xfce472e0)
        cost = code(fn("FleetSource_Cost"), "Cost", 0x4c35fd29)
        need(calls(system) == [fn("FleetSource_Friendly"), fn("FleetSource_AccessCached")] and
             system[-1].mnemonic == "jmp" and fn("FleetSource_CanUseLane") in calls(edge) and
             fn("FleetSource_HostileCached") in calls(cost), "system gate calls")
        tail = code(target(system[-1]), "Tail", 0xa742cf9e)
        a, b = calls(lane), calls(tail)
        need(len(a) == 6 and len(b) == 5 and a[0] == a[1] and a[2] == a[3] == b[-2]
             and a[-1] == fn("FleetSource_CachedRelation"), "shared system cache lookups")
        g1 = code(a[0], "Gate1", 0x50ce7dca)
        g2 = code(a[2], "Gate2", 0x2c748044)
        g3 = code(b[-1], "Gate3", 0xf27d8043)
        need(a[2] in calls(g1), "nested gate")
        put("blockerCount", off(lane, r"movsxd r14, dword ptr \[r15 \+ \w+\]"))
        put("blockerData", off(lane, r"mov rax, qword ptr \[r15 \+ \w+\]"))
        put("module", off(lane, r"mov rsi, qword ptr \[rbp \+ \w+\]"))
        put("moduleSlot", off(lane, r"call qword ptr \[rax \+ \w+\]"))
        put("countryValid", off(friendly, r"mov rax, qword ptr \[rdx \+ \w+\]"),
            off(friendly, r"lea rcx, \[rdx \+ \w+\]"), fields.get("Decision_country_valid"))
        need(friendly[pos(friendly, r"lea rcx, \[rdx \+ \w+\]")+2].disp == fields.get("WormLock_validSlot")
             and off(friendly, r"cmp eax, dword ptr \[rbx \+ \w+\]") == fields.get("FleetSource_relationCount")
             and off(friendly, r"mov rax, qword ptr \[rbx \+ \w+\]") == fields.get("FleetSource_relationData"),
             "country validity and relation")
        bypass = code(fn("FleetSource_BypassAccess"), expected=fields["BypassOnce_Cached_fingerprint"])
        put("bypassData", off(bypass, r"mov rax, qword ptr \[rdi \+ \w+\]"))
        data = put("systemData", off(access, r"mov rax, qword ptr \[rdi \+ \w+\]"))
        for seq in (g1, g2, g3, access, hostile):
            need(any(i.disp == data and txt(i).startswith("mov rax, qword ptr [") for i in seq) and
                 any(i.disp == fields.get("FleetSource_systemCount") and i.mnemonic == "cmp" for i in seq)
                 and any("rcx*2]" in i.op_str for i in seq), "system cache width and bounds")
        diff = fields.get("CPdxArray_count", 0) - fields.get("CPdxArray_data", 0)
        need(fields.get("FleetSource_bypassCount") - out["Proof_bypassData"] ==
             fields.get("FleetSource_systemCount") - data == out["Proof_laneCount"] - out["Proof_laneData"] ==
             out["Proof_blockerCount"] - out["Proof_blockerData"] == diff, "array layouts")

        # Hostile-data paths: two independent bits and two routes to the
        # same fleet loop. Do not infer them from the public path flags.
        enemy = code(fn("FleetSource_Hostile"), "enemy", 0x11613f64)
        need(b[:2] == [fn("FleetSource_Hostile")]*2, "hostile gates")
        shifts = [k for k, i in enumerate(tail) if txt(i).startswith("shr eax, ")]
        need(len(shifts) == 2 and all(txt(tail[k+1]) == "test al, 1" for k in shifts), "hostile flags")
        put("hostileFlag", 1 << tail[shifts[0]].operands[1].imm)
        put("extraFleet", 1 << tail[shifts[1]].operands[1].imm)
        shared = one("hostile loop", [target(i) for k, i in enumerate(enemy[:-1]) if i.mnemonic == "call"
                     and txt(enemy[k+1]).startswith("lea rcx, [rax + ")])
        own = one("own fleet check", [target(i) for k, i in enumerate(enemy[:-1]) if i.mnemonic == "call"
                  and enemy[k+1].mnemonic == "jmp"])
        fleets = code(shared, "checkFleets", 0x024e9309)
        need(calls(code(own, "own", 0xec74d3bb)) == [shared], "fleet loop target")

        # A cloaked fleet can query detection. Both the initial per-system
        # probe and the detection fast path must read the same intel table.
        detect = one("fleet detection", [target(i) for k, i in enumerate(fleets[:-1])
                     if k and i.mnemonic == "call" and txt(fleets[k-1]) == "mov rcx, rbp"
                     and txt(fleets[k+1]) == "cmp eax, r14d"])
        probe = code(detect, "Detect", 0x601b6d6d)
        chain = calls(probe)
        need(len(chain) == 2 and chain[0] == calls(fleets)[0]
             and calls(fleets).count(chain[0]) == 1, "shared intel lookup")
        lookup = code(chain[0], "IntelLookup", 0x26c9527a, leaf=True)
        need(sum(i.mnemonic == "ret" for i in lookup) == 2, "intel lookup exits")
        # The date reads are in chained unwind ranges after the first
        # .pdata fragment; require both calls on both date objects.
        intel = code(chain[1], "Intel", 0xd2c41a19)
        dates = calls(intel)
        need(len(dates) == 4 and dates[0] != dates[1] and dates[:2] == dates[2:]
             and all(rva(im, i) >= im.fend[chain[1]] for i in intel if i.mnemonic == "call"),
             "intel date comparisons")
        code(dates[0], "DateA", 0x38e0ea09, leaf=True)
        code(dates[1], "DateB", 0xabbb6030, leaf=True)
        return out, {}, {}

    group("failed fleet path guards", failed_path_layout)

    def shared_rule_tables():
        # Two independent country and system rule wrappers both obtain their rule
        # by looking it up in the same embedded table before calling Evaluate.
        def check(ok, label):
            if not ok:
                raise Fail("scripted rule " + label)

        def before(name, distance):
            pc = fn(name)
            start = im.fn_of(pc)
            check(start is not None, name + " has no function")
            seq = im.disasm_fn(im.primary(start), 0x4000)
            i = next((k for k, ins in enumerate(seq) if rva(im, ins) == pc), -1)
            check(i >= distance and seq[i].mnemonic == "call", name + " is not a call")
            return seq[i-distance:i], target(seq[i])

        getter = fn("CGameRules_Lookup")
        tables, instances = [], []
        for name in ("Sensor_Lookup", "Market_Lookup"):
            pre, callee = before(name, 2)
            check(callee == getter and pre[0].mnemonic == "lea" and
                  pre[0].op_str.startswith("rcx, [r") and pre[1].op_str.startswith("edx, "), name)
            tables.append(pre[0].disp)
        for name in ("Sensor_Rule", "Market_Query"):
            pre, _ = before(name, 1)
            check(pre[0].mnemonic == "mov" and pre[0].op_str.startswith("rcx, qword ptr [rip "), name)
            instances.append(rip_target(im, pre[0]))
        table = one("common table", tables)
        db = one("game rules singleton", instances)
        start, end = data_range(im)
        check(start <= db < end, "singleton not in data")
        ctor = fn("CScriptedRule_Ctor")
        code = im.disasm_fn(ctor, 0x100)
        slots = result["slots"]
        vt = slots["CTrigger_Evaluate"]
        # Evaluate invokes the embedded root at the same offset as the vptr
        # installed by the ctor. Cross-check the two slots; there are many
        # tables whose ActualEvaluate alone is CAndTrigger::ActualEvaluate.
        rule = im.disasm_fn(fn("CScriptedRule_Evaluate"), 0x1000)
        pos = one("rule root", [a.disp for a,b,c,d in zip(rule,rule[1:],rule[2:],rule[3:]) if
                  a.mnemonic == "mov" and a.op_str.startswith("rax, qword ptr [r14 + ") and
                  b.mnemonic == "mov" and b.op_str.startswith("rdx, ") and
                  c.mnemonic == "lea" and c.op_str.startswith("rcx, [r14 + ") and c.disp == a.disp and
                  d.mnemonic == "call" and d.op_str.startswith("qword ptr [rax + ") and d.disp == 8*vt])
        root = one("ctor root vtable", [rip_target(im,a) for a,b in zip(code,code[1:]) if
                  a.mnemonic == "lea" and a.op_str.startswith("rax, [rip ") and b.mnemonic == "mov" and
                  b.op_str.startswith("qword ptr [rdi + ") and b.op_str.endswith(", rax") and b.disp == pos])
        check(im.rdata0 <= root < im.rdata1 and im.q(root+8*vt)-im.ib == fn("CTrigger_Evaluate")
              and im.q(root+8*slots["CTrigger_ActualEvaluate"])-im.ib == fn("CAndTrigger_ActualEvaluate"),
              "unexpected AND implementation")
        # The array initializer and selector must agree on sizeof(CScriptedRule).
        first = im.disasm_fn(getter, 0x80)
        direct = im.disasm_fn(int(first[3].op_str,0)-im.ib, 0x20)
        stride = int(direct[0].op_str.rsplit(", ",1)[1],0)
        ctors = []
        for pc in im.lea_index().get(ctor,[]):
            entry = im.fn_of(pc)
            if not entry:
                continue
            seq = im.disasm_fn(im.primary(entry),0x1000)
            i = next((k for k,t in enumerate(seq) if rva(im,t)==pc),-1)
            if i<0 or i+4>=len(seq) or not seq[i].op_str.startswith("r9, [rip "):
                continue
            if seq[i+1].mnemonic == "mov" and seq[i+1].op_str == f"edx, {stride:#x}" and seq[i+4].mnemonic == "call":
                ctors += [t.disp for t in seq[max(0,i-8):i] if t.mnemonic=="lea" and t.op_str.startswith("rbx, [rdi + ")]
        check(one("table constructed at",ctors)==table, "table and ctor disagree")
        return ({"CGameRules_rule_table":table, "CScriptedRule_tree":pos, "CAndTrigger_vtable":root,
                 "CGameRules_Lookup_head":im.q(getter)}, {}, {"CGameRules_Instance": db})

    group("active game rule selection and embedded root", shared_rule_tables)

    group("daily sensor storm check", lambda: sensor_storm_layout(im, fn, result, globs))

    group("market eligibility in a candidate scan", lambda: market_rule_layout(im, fn, result))

    def auto_default_layout():
        """Follow the serial owner's Add, the untouched RNG and the synchronous task path.
        Only the worker-only calculation hands an unregistered object to the original thread.
        No dispatch table is exposed unless its ticket ABI agrees in BOTH native loops."""
        fields, slots, globals_, vt = {}, {}, {}, {}
        prefix = "AutoDefault_"

        def require(ok, msg):
            if not ok:
                raise Fail("default ship design: " + msg)

        def put(name, value):
            fields[prefix+name] = value
            return value

        def body(f):
            # Do not stop on the first return: both the lexical lookup and
            # the ticket executor have hot/cold chunks with shared unwind info.
            end = im.fend.get(f, f)
            while end in im.fend and im.primary(end) == f:
                end = im.fend[end]
            require(f < end <= f+0x8000, "extent " + hex(f))
            return list(im.md.disasm(im.img[f:end], im.ib+f))

        def field(ins, regex):
            return first("design " + regex, "^" + regex.replace("#", D) + "$",
                         [i.mnemonic+" "+i.op_str for i in ins])

        def rip(ins, starts, nth=None):
            found = [im.rip_target(i) for i in ins if (i.mnemonic+" "+i.op_str).startswith(starts)]
            if nth is not None:
                require(len(found) > nth, "missing " + starts)
                return found[nth]
            return one(starts, found)

        def callees(ins):
            return [target(i) for i in ins if i.mnemonic=="call" and target(i) is not None]

        def edge(ins, index, count):
            c = callees(ins)
            require(len(c) == count, "changed call graph")
            return body(c[index])

        def stamp(tag, a, b):
            require(0 < b-a < 0x8000, tag)
            v = 2166136261
            for byte in im.img[a:b]:
                v = (v ^ byte) * 16777619 & 0xffffffff
            put(tag+"_bytes", b-a)
            put(tag+"_hash", v)

        def bounds(name, short=0):
            a = fn(name)
            if short:
                return a, a+short
            ins = body(a)
            return a, rva(im, ins[-1])+ins[-1].size

        def window(tag, name, lo, hi):
            put(tag+"_start", lo-fn(name))
            stamp(tag,lo,hi)

        def site(tag, target_name, pre, post):
            a = fn(prefix+tag)
            i = next(im.md.disasm(im.img[a:a+15], im.ib+a), None)
            require(i and i.mnemonic=="call" and i.size==5 and target(i)==fn(target_name), tag+" target")
            left, right = around(a,len(pre),len(post))
            require(left==pre and right==post, tag+" ABI")
            return i.size

        put("imageSize", im.pe.OPTIONAL_HEADER.SizeOfImage)
        put("callBytes",site("Daily", "Auto_Defaults",
            ["xor r8d, r8d","lea edx, [r8 + 1]","mov rcx, rdi"], []))
        site("Add", "Auto_Add", ["mov byte ptr [rsp + 0x28], r14b", "mov qword ptr [rsp + 0x20], rsi",
            "mov r9d, r12d", "mov rdx, rbp", "mov rcx, r15"], [])
        site("Create", "Auto_Create", ["mov qword ptr [rsp + 0x28], rdi", "mov r9d, r13d", "mov rdx, r14",
            "mov dword ptr [rsp + 0x20], eax", "mov rcx, r15"], ["mov rsi, rax"])
        site("Populate", "Auto_Populate", ["mov rdx, rsi","mov rcx, r15"], [])
        site("Commit","Auto_Commit", ["mov rcx, r15"], [])
        for k, after in [("Seed","mov dword ptr [rsp + 0x30], ebx"), ("RoleSeed","mov r8, qword ptr [r15 + 0x38c8]"),
                         ("SectionSeed","mov r8d, eax"), ("SlotSeed","mov rdx, rsi")]:
            site(k,"Auto_Random",[],[after])

        # The last draw's return is discarded, not forwarded to Populate in R8D.
        add = body(fn("Auto_Add"))
        order = ["Auto_Random","Auto_Create","Auto_Random",prefix+"PickRole","CString_Assign",prefix+"Clear",
                 prefix+"Roll","Auto_Random",prefix+"Roll","Auto_Sections","Auto_Random","Auto_Populate"]
        require(callees(add)[:12]==[fn(n) for n in order] and callees(add)[-1]==fn("Auto_Commit"),"Add call order")
        rng = body(fn("Auto_Random"))
        for which, exp in [("mov r8d, dword ptr [rip","CRandom_counter"),("mov ecx, dword ptr [rip","CRandom_seed")]:
            require(rip(rng,which)==result["globals"][exp],exp)
        stores=[im.rip_target(i) for i in rng if i.mnemonic=="mov" and i.op_str.endswith("], r8d") and "rip" in i.op_str]
        tests=[im.rip_target(i) for i in rng if i.mnemonic=="cmp" and i.op_str.startswith("byte ptr [rip")]
        require(stores==[result["globals"][k] for k in ("CRandom_counter","CSystem_RandomCount")] and
                tests[-3:]==[result["globals"][k] for k in ("CRandom_Forbidden","CRandom_LogEnabled","CRandom_HistoryEnabled")], "RNG globals")
        start = [j for j,x in enumerate(rng) if x.mnemonic=="imul" and x.op_str.startswith("eax, r8d, ")]
        require(len(start)==1,"random mixing")
        mix=rng[start[0]:start[0]+18]
        require(" ".join(i.mnemonic for i in mix)=="imul inc mov mov sub mov shr xor add mov shl xor imul mov shr xor imul mov", "mix order")
        for j,i in enumerate((mix[0],mix[8],mix[12],mix[16])):
            put("mix"+str(j), i.operands[-1].imm & 0xffffffff)
        put("mixShift",one("shift",[field(rng,s) for s in ("shr edx, #","shl eax, #","shr eax, #","shr ebx, #")]))
        put("mixMask",(1<<field(rng,"btr ebx, #"))-1)

        create=body(fn("Auto_Create"))
        owner=body(fn(prefix+"ByOwner"))
        put("hullData",field(owner,r"mov r13, qword ptr \[rbp \+ #\]"))
        put("hullCount",field(owner,r"movsxd rdi, dword ptr \[rbp \+ #\]"))
        put("templateMask",1<<field(add,"shr rcx, #"))
        null=rip(create,"mov rsi, qword ptr [rip")
        require(null==rip(owner,"mov r14, qword ptr [rip") and null==rip(create,"mov rax, qword ptr [rip",1),
                "failure sentinel")
        globals_[prefix+"nullDesign"]=null
        put("ownerDBList",field(create,r"mov rcx, qword ptr \[rax \+ #\]"))
        put("ownerDBCount",field(create,r"movsxd rax, dword ptr \[rax \+ #\]"))
        put("designFlags",field(create,r"mov eax, dword ptr \[rsi \+ #\]"))
        put("buildKey",field(create,r"add r14, #"))
        put("stageCount",field(add,r"movsxd rax, dword ptr \[rsi \+ #\]"))
        put("stageStride",field(add,"imul rbp, rax, #"))
        put("clearSections",field(add,r"lea rcx, \[rbx \+ #\]"))
        put("role",field(add,r"lea rcx, \[rsi \+ #\]"))
        put("pref",field(add,r"mov rbx, qword ptr \[r15 \+ #\]"))
        put("personality",field(add,r"mov r8, qword ptr \[r15 \+ #\]"))
        put("strLength",field(add,r"cmp qword ptr \[rax \+ #\], rdi"))
        put("strCapacity",field(add,r"cmp qword ptr \[rax \+ #\], 0x10"))
        put("small",field(add,r"cmp qword ptr \[rax \+ 0x28\], #"))
        put("stdLength",fields[prefix+"strLength"]-result["fields"]["CString_text"])
        put("stdCapacity",fields[prefix+"strCapacity"]-result["fields"]["CString_text"])

        # Constructors install distinct primary and validity tables. Both
        # stateless validity leaves are outside .pdata.
        ctor=body(fn(prefix+"Ctor"))
        nil=body(fn(prefix+"NullCtor"))
        actual=rip(ctor,"lea rax, [rip",0)
        sub=rip(ctor,"lea rax, [rip",1)
        bad=rip(nil,"lea rax, [rip",1)
        put("secondary",field(add,r"mov rdx, qword ptr \[rax \+ #\]"))
        valid=field(add,r"call qword ptr \[rdx \+ #\]")
        require(im.q(actual)-im.ib==fn(prefix+"Delete") and im.q(sub+valid)-im.ib==fn(prefix+"True")
                and im.q(bad+valid)-im.ib==fn(prefix+"False"),"design vtables")
        vt.update(AutoDefault_design=actual, AutoDefault_validity=sub, AutoDefault_nullValidity=bad)
        slots[prefix+"Valid"]=valid//8
        slots[prefix+"DeleteSlot"]=0
        require(im.img[fn(prefix+"True"):fn(prefix+"True")+3]==bytes.fromhex("b0 01 c3") and
                im.img[fn(prefix+"False"):fn(prefix+"False")+3] in (bytes.fromhex("32 c0 c3"),bytes.fromhex("30 c0 c3")),
                "validity leaves")
        deleting=[j for j,i in enumerate(add) if i.mnemonic=="call" and i.op_str=="qword ptr [rax]"]
        require(len(deleting)==1, "rejected design cleanup")
        put("freeStorage", field(add[deleting[0]-2:deleting[0]],"mov edx, #"))
        copy=edge(create,4,21)
        loads=[x.disp for x in copy if x.mnemonic=="lea" and x.op_str.startswith("rdx, [rsi + ")]
        require(len(loads)>=4,"design copy")
        put("longName",loads[0])
        put("buildTrigger",loads[1])
        put("upgrades",loads[3])
        tgt=next((j for j,x in enumerate(ctor) if x.mnemonic=="mov" and x.op_str.startswith("rax, qword ptr [rip")),None)
        require(tgt is not None and all(x.op_str.startswith("qword ptr [rbx + ") for x in ctor[tgt+1:tgt+3]),"null target")
        globals_[prefix+"nullTarget"]=im.rip_target(ctor[tgt])
        put("target",ctor[tgt+1].disp)
        put("targetExtra",ctor[tgt+2].disp)

        # Copy constructor of CPersistentName::SVariable. Its raw text is
        # not the inferred serializer position of the nested class.
        variables=edge(edge(copy,0,14),1,4)
        put("varSize",field(variables,"add rbx, #"))
        put("varKey",field(variables,r"lea rdx, \[rbp \+ #\]"))
        put("varName",field(variables,r"cmp qword ptr \[rbp \+ #\], 0"))
        stage=edge(edge(copy,12,14),1,9)
        # Match the actual load/store pairs, not an assumed packing of the
        # fixed-point and optional fields. The variables map starts empty.
        pairs=[x.disp for x,y in zip(stage,stage[1:])
               if x.mnemonic in ("mov","movzx") and x.op_str.startswith(("rax, qword ptr [rdi + ","eax, byte ptr [rdi + "))
               and y.mnemonic=="mov" and y.op_str.startswith(("qword ptr [rbx + ","byte ptr [rbx + ")) and x.disp==y.disp]
        require(len(pairs)==4, "stage value and flags")
        for key,off in zip(("baseValue","optional","optionalValue","restricted"),pairs):
            put(key,off)
        put("variables",one("stage variable table", [x.disp for x,y in zip(stage,stage[1:]) if
            x.mnemonic=="mov" and x.op_str.startswith("qword ptr [rbx + ") and x.op_str.endswith("], r12") and
            y.mnemonic=="mov" and y.op_str.startswith("byte ptr [rbx + ") and y.op_str.endswith("], 0")]))
        put("restrictionCount",field(stage,r"mov r9d, dword ptr \[rdi \+ #\]"))
        put("restrictionTable",field(stage,r"mov r8, qword ptr \[rdi \+ #\]"))
        put("stageFlags",field(stage,r"mov dword ptr \[rbx \+ #\], r12d"))
        require(fields[prefix+"stageStride"]==fields[prefix+"stageFlags"]+8,"last stage member")

        econ=body(fn("CShipGrowthStage_UpdateResources"))
        headers=[x.disp for x in econ if x.mnemonic=="mov" and x.op_str.startswith("dword ptr [rcx + ") and x.op_str.endswith("], 0")]
        put("economy",field(econ,"add rcx, #"))
        put("economyCount",field(edge(stage,2,6),"cmp rdx, #"))
        require(len(headers)==fields[prefix+"economyCount"]==4,"resource array count")
        put("economyStride",one("economy row", [b-a for a,b in zip(headers,headers[1:])]))
        require(headers[0]==fields[prefix+"economy"]+result["fields"]["CPdxArray_count"], "resource counts")
        row=edge(econ,0,4)
        offsets=[x.disp for x in row if x.mnemonic=="lea" and re.match(r"(r8|rdx), \[(rdx|rsi) \+ ",x.op_str)]
        require(len(offsets)==4,"resource template heads")
        put("economicBase",offsets[0])
        put("economicStep",one("resource stride", [b-a for a,b in zip(offsets,offsets[1:])]))
        put("categoryIndex",field(row,r"mov r11d, dword ptr \[rax \+ #\]"))
        increments=[x.operands[-1].imm for x in row if x.mnemonic=="add" and x.op_str.startswith("rax, ")]
        require(len(increments)>=2 and 0<increments[0]<increments[1], "economic list offsets")
        put("economicEntry",increments[1])
        put("economicSource",increments[0])
        put("economicFactor",field(row,r"add qword ptr \[rax \+ rcx\*8 \+ #\], rbx"))
        # The section carries a CString and the DWORD following it after its
        # vptr. CShipDesignSection::slot in the serializer names the text.
        put("sectionTag",result["fields"]["CString_size"]+struct.calcsize("<Q"))

        # Lookup only: no call to the mutating AddDynamicToken. Both
        # fallback arms must select the very same static string.
        tokens=body(fn("Auto_Candidates"))
        for kind,src in (("pref","rcx"),("personality","rax")):
            require(field(tokens,"mov "+src+r", qword ptr \[r13 \+ #\]")==fields[prefix+kind],kind)
        pr=[i.operands[1].imm for i in tokens if i.mnemonic=="add" and i.op_str.startswith("rcx, 0x")][:4]
        require(len(pr)==4 and pr[0]==pr[2],"preference choices")
        put("prefNormal",pr[0])
        put("prefBase",pr[1])
        put("prefPlatform",pr[3])
        lengths=[i.disp for i in tokens[:70] if i.mnemonic=="cmp" and i.op_str.startswith("qword ptr [rcx + ")]
        require(set(lengths)=={k+fields[prefix+"strLength"] for k in pr}, "preference key lengths")
        put("personaKey",field(tokens,r"lea rcx, \[rax \+ #\]"))
        globals_[prefix+"fallbackKey"]=rip(tokens[:70],"lea rcx, [rip")
        lex=body(fn(prefix+"LexerCtor"))
        lexer=result["globals"]["CStaticLexer_Instance"]
        store=[im.rip_target(i) for i,x in zip(lex,lex[1:]) if i.mnemonic=="lea" and
               x.mnemonic=="mov" and im.rip_target(x)==lexer and x.op_str.endswith("], rax")]
        vt[prefix+"lexTable"]=one("lexer vtable",store)
        flags=[im.rip_target(i)-lexer for i in lex if i.mnemonic=="mov" and
               i.op_str.startswith("byte ptr [rip") and i.op_str.endswith("], 1")]
        require(len(flags)==2,"dictionary flags")
        put("caseSensitive",flags[0])
        put("lexerReady",flags[1])
        dyn=body(fn(prefix+"Dynamic"))
        put("dynamicCount",field(dyn,r"mov r14d, dword ptr \[r15 \+ #\]"))
        put("staticCount",field(dyn,r"mov ecx, dword ptr \[r15 \+ #\]"))
        for sym,expr in [("Lookup",r"call qword ptr \[rax \+ #\]"),("Insert",r"mov rsi, qword ptr \[rcx \+ #\]")]:
            a=field(dyn,expr)
            require(im.q(vt[prefix+"lexTable"]+a)-im.ib==fn(prefix+sym),sym)
            slots[prefix+sym+"Slot"]=a//8
        tree=body(fn(prefix+"Lookup"))
        put("root",field(tree,r"cmp qword ptr \[rcx \+ #\], 0"))
        put("letter",field(tree,r"movsx ecx, byte ptr \[rbx \+ #\]"))
        tail=body(fn(prefix+"Tail"))
        put("less",field(tail,"mov eax, #"))
        put("greater",field(tail,"mov esi, #"))
        put("equal",field(tail,r"lea eax, \[rcx \+ #\]"))
        globals_[prefix+"locale"]=rip(body(fn(prefix+"Lower")),"cmp dword ptr [rip")
        def mark(lst,expr):
            return one(expr, [rva(im,i) for i in lst if re.match(expr,i.mnemonic+" "+i.op_str)])
        word=body(fn("CStaticLexer_Get"))
        window("Candidates","Auto_Candidates",mark(tokens,r"movzx r10d, byte ptr \[rax \+ "),
               one("preference lookup",[rva(im,i)+i.size for i in tokens if target(i)==fn(prefix+"Dynamic")]))
        window("Lex","CStaticLexer_Get",mark(word,r"cmp dword ptr \[rip .*eax$"),bounds("CStaticLexer_Get")[1])
        window("Entry",prefix+"Dynamic",one("lex access",[rva(im,i) for i in dyn if target(i)==fn("CStaticLexer_Get")]),
               mark(dyn,r"mov dword ptr \[rsp \+ 0x20\], esi"))
        # The untyped work list has two distinct loops and a cooperative
        # handle join. The task may call a ticket only via its third slot.
        dispatch=body(fn(prefix+"Dispatch"))
        schedule=body(fn(prefix+"Schedule"))
        host=body(fn(prefix+"ListOwner"))
        work=body(fn(prefix+"Ticket"))
        require(callees(dispatch)[2:]==[fn(prefix+"Queue"),fn(prefix+"Assist"),fn(prefix+"Try"),
            fn("CPdxTask_Wait"),fn(prefix+"Release"),fn(prefix+"Release")],"task join sequence")
        require(callees(schedule)[1:3]+callees(schedule)[4:6]==[fn(prefix+"BuildTaskA"),fn(prefix+"BuildTaskB")]*2, "ticket implementations")
        ctor_pf=body(fn("CPdxParallelForDescriptor_Ctor"))
        put("priority",field(host,r"mov qword ptr \[rsp \+ 0x38\], #"))
        put("job",field(host,r"mov dword ptr \[rsp \+ 0x4c\], #"))
        put("descriptorJob",field(dispatch,r"cmp dword ptr \[rcx \+ #\], 4"))
        put("descriptorPriority",field(ctor_pf,r"mov dword ptr \[r11 \+ #\], ecx"))
        put("descriptorFirst",field(ctor_pf,r"mov dword ptr \[r11 \+ #\], edx"))
        put("descriptorEnd",field(ctor_pf,r"mov dword ptr \[r11 \+ #\], r8d"))
        put("descriptorSize",fields[prefix+"descriptorJob"]+4)
        require(fields[prefix+"descriptorEnd"]+4==result["fields"]["CPdxParallelForDescriptor_tasks"] and
                fields[prefix+"descriptorJob"]-4==result["fields"]["CPdxParallelForDescriptor_chunk"],"descriptor offsets")
        globals_[prefix+"enabled"]=rip(schedule,"cmp byte ptr [rip")
        require(rip(host,"mov r8, qword ptr [rip")==result["fields"]["CombatTargets_scheduler"] and
                field(host,r"mov ecx, dword ptr \[r8 \+ #\]")==result["fields"]["CombatTargets_workers"],"scheduler")
        put("items",field(work,r"mov rcx, qword ptr \[rax \+ #\]"))
        put("enabledField",field(work,r"cmp byte ptr \[rcx \+ #\], 0"))
        cb=field(work,r"call qword ptr \[rax \+ #\]")
        require(cb==16 and any(i.mnemonic=="call" and i.op_str==f"qword ptr [rax + {cb:#x}]" and
                prev.mnemonic=="mov" and prev.op_str=="rax, qword ptr [rcx]" for prev,i in zip(dispatch,dispatch[1:])) and
                fields[prefix+"enabledField"]==field(dispatch,r"cmp byte ptr \[rcx \+ #\], 0") and
                "lock xadd dword ptr [rsi], ebx" in [i.mnemonic+" "+i.op_str for i in work],"ticket guard")
        slots[prefix+"Execute"]=cb//8
        tables=[im.rip_target(i) for k in ("BuildTaskA","BuildTaskB") for i in body(fn(prefix+k))
                if i.mnemonic=="lea" and "[rip" in i.op_str]
        ticket=one("list ticket vptr",tables)
        require(len(tables)==5 and im.q(ticket+cb)-im.ib==fn(prefix+"Ticket"),"list ticket")
        vt[prefix+"taskTable"]=ticket

        for tag in ("ListOwner","Dispatch","Queue","Schedule","BuildTaskA","BuildTaskB",
                    "Ticket","Assist","Try","Release","Drop","Ctor","Delete","Destroy","Clear",
                    "PickRole","Roll","Lookup","Tail","Lower","True","False"):
            stamp(tag, *bounds(prefix+tag, 3 if tag in ("True","False") else 0))
        stamp("Assign", *bounds("CString_Assign"))
        for key in ("Auto_Add","Auto_Create",prefix+"Roll","Auto_Sections","Auto_Populate"):
            a,b=bounds(key)
            # MinHook overwrites exactly the five-byte jump even for split instructions.
            stamp("tail"+key.split("_")[-1],a+fields[prefix+"callBytes"],b)
        # Country creation. The module walk has an indirect call, not a
        # five-byte E8. The tech module overrides this slot with a tail thunk.
        dargs=["xor r8d, r8d","lea edx, [r8 + 1]"]
        site("BirthGive", "Auto_Defaults", dargs+["mov rcx, rdi"], [])
        site("BirthTech", "Auto_Defaults", ["mov rcx, qword ptr [rbx + 0x10]"]+dargs,
             ["mov rcx, qword ptr [rbx + 0x10]"])
        site("BirthFinal", "Auto_Defaults", dargs+["mov rcx, r13"], ["mov rcx, r13"])
        site("BirthModules", "Birth_InitModules", ["mov rcx, r13"], [])
        site("BirthTechEvent", "Birth_ResearchEvent", ["mov rdx, rdi","mov rcx, rbx"], ["test al, al"])
        require(fn(prefix+"BirthModules") < fn(prefix+"BirthFinal") and
                fn(prefix+"BirthTechEvent") < fn(prefix+"BirthTech"), "creation order")
        module = fn(prefix+"BirthTechInit")
        call = next(im.md.disasm(im.img[module:module+15], im.ib+module),None)
        require(call and call.mnemonic=="call" and call.op_str.startswith("qword ptr [rax + ") and
                call.size==6 and call.disp%8==0, "module dispatch")
        thunk = fn("Birth_TechModuleThunk")
        require(any(im.q(t+call.disp)==im.ib+thunk for t in im.lea_index()
                    if im.rdata0<=t<im.rdata1-call.disp-8) and
                target(body(thunk)[-1])==fn("Birth_TechModuleInit"), "technology vtable and tail jump")
        slots[prefix+"BirthTechInitSlot"]=call.disp//8
        put("BirthTechInitBytes",call.size)

        # The empty personality is a constructed object, not a null pointer.
        # The default constructor, failed load and singleton must all agree.
        null = body(fn("Birth_NullPersonality"))
        personality = body(fn("Birth_PersonalityCtor"))
        pointer = rip(null,"mov rbx, qword ptr [rip")
        for ref,reg in [("Birth_CountryCtor","rax"),("Birth_CountryLoad","rbx")]:
            code=body(fn(ref))
            loads=[im.rip_target(i) for i,j in zip(code,code[1:]) if i.mnemonic=="mov" and
                   i.op_str.startswith(reg+", qword ptr [rip") and j.mnemonic=="mov" and
                   j.op_str==f"qword ptr [r14 + {fields[prefix+'personality']:#x}], {reg}"]
            require(loads==[pointer],ref+" fallback")
        ready=rip(null,"mov byte ptr [rip")
        require(ready==rip(null,"cmp byte ptr [rip") and
                any(i.mnemonic=="mov" and i.op_str.endswith("], 1") and im.rip_target(i)==ready for i in null),
                "personality initialized flag")
        require(rip(null,"lea r8, [rip")==rip(null,"lea r9, [rip")==globals_[prefix+"fallbackKey"] and
                field(null,"mov edx, #")==0xffffffff, "empty personality construction")
        primary=one("personality vtable",[im.rip_target(i) for i,j in zip(null,null[1:])
                    if i.mnemonic=="lea" and i.op_str.startswith("rax, [rip") and
                    j.mnemonic=="mov" and j.op_str=="qword ptr [rbx], rax"])
        default=one("default weapon type",[im.rip_target(i) for i,j in zip(personality,personality[1:])
                    if i.mnemonic=="lea" and i.op_str.startswith("rdx, [rip") and
                    j.mnemonic=="call" and target(j)==fn("CString_Assign")])
        require(im.cstr(default)=="weapon_type_kinetic" and
                any(i.mnemonic=="lea" and i.op_str.startswith("rcx, [rdi + ") and
                    i.disp==fields[prefix+"personaKey"] and im.rip_target(personality[k+8])==default
                    for k,i in enumerate(personality[:-8])), "personality weapon preference")
        require(field(personality,r"movups xmmword ptr \[rdi \+ #\], xmm0")==result["fields"]["CGameDatabaseObject_key"],
                "personality object key")
        put("BirthPersonalityId",field(personality,r"mov dword ptr \[rdi \+ #\], ebp"))
        vt[prefix+"BirthPersonality"]=primary
        globals_.update(AutoDefault_BirthNullPersonality=pointer, AutoDefault_BirthPersonalityReady=ready,
                        AutoDefault_BirthDefaultWeapon=default)

        result["vtables"].update(vt)
        return fields,slots,globals_

    group("default-design generation and join", auto_default_layout)
    def opinion78_layout():
        F, G, code, text, bodies, bad, body, places, read, data, called, named, known = code_reader("Opinion78")
        fields, slots = result["fields"], result["slots"]
        def check(cond, why):
            if not cond:
                raise Fail("opinion: " + why)
        def at(s):
            return fn("Opinion78_" + s)
        for key in ("Scan", "Priority", "Relation", "Clause", "ScopeValid",
                    "GetCountry", "Personality", "Ethic", "Nomad"):
            body(key, at(key))
        body("Outer", fn("CCountry_CalcOurOpinionOfOther"))
        body("Loop", fn("CCountry_CalcOurOpinionOfOtherNoScopeCopy"))
        body("Type", fn("CIsCountryTypeTrigger_ActualEvaluate"))

        # Direct sites are relative calls. The two virtual calls are three bytes on 4.6.2.
        sizes = []
        for key, parent, target_name in (
                ("Cache","Priority","CCountry_CalcOurOpinionOfOther"),
                ("Direct","Priority","CCountry_CalcOurOpinionOfOther"),
                ("ClauseCall","Loop","Opinion78_Clause"),
                ("ScanCall","Relation",None), ("Run","Clause",None)):
            hit = [i for i in bodies[parent] if rva(im, i) == at(key)]
            check(len(hit)==1 and hit[0].mnemonic=="call", key+" site")
            i = hit[0]
            if target_name:
                check(target(i)==fn(target_name) and i.bytes[0]==0xe8 and
                      i.size==fields.get("Micro_callLength"), key+" direct call")
            else:
                check(i.op_str=="qword ptr [rax + 8]", key+" virtual call")
                sizes.append(i.size)
        F["Opinion78_virtualLength"] = one("virtual call bytes", sizes)
        # Confirm: R15 starts at zero, addresses definition pointers in original order,
        # advances by one pointer on both outcomes, and AL alone chooses the value path.
        F["Opinion78_definitions"] = read("Loop", r"mov rax, qword ptr \[rcx \+ #\]",
            r"mov r13, qword ptr \[r15 \+ rax\]", r"mov rdx, r12", r"mov rcx, r13",
            r"call 0x.*", r"test al, al", r"je 0x.*", r"mov r8, r12")
        F["Opinion78_count"] = read("Loop", r"mov eax, dword ptr \[rcx \+ #\]", r"test eax, eax",
            r"jle 0x.*", r"xor r15d, r15d", r"mov qword ptr \[rbp .*\], rax")
        delta = fields["CPdxArray_count"] - fields["CPdxArray_data"]
        check(F["Opinion78_count"] - F["Opinion78_definitions"] == delta, "definition array")
        places("Loop",r"add r15, 8",r"sub qword ptr \[rbp .*\], 1",r"mov rcx, qword ptr \[rsp .*\]",r"jne 0x.*")
        F["Opinion78_trigger"] = read("Clause", r"mov rcx, qword ptr \[rsi \+ #\]",
            r"mov rax, qword ptr \[rcx\]", r"mov rdx, r14", r"call qword ptr \[rax \+ 8\]")
        check(data("Clause", r"cmp byte ptr \[rip .*\], dil")==result["globals"].get("g_ScriptProfiler"),
              "script profiler")
        # Reuse the exported country ID, trigger fields and vslots. Verify every read shape.
        F["Opinion78_countryTag"] = read("GetCountry", r"cmp qword ptr \[rcx \+ 8\], #")
        check(read("GetCountry",r"mov rdx, qword ptr \[rcx \+ #\]",r"test rdx, rdx")==fields["CEventScope_local"],"local scope")
        check(read("GetCountry",r"mov eax, dword ptr \[rcx \+ #\]",r"mov dword ptr \[rsp .*\], eax")==fields["CEventScope_id"],"scope ID")
        check(read("GetCountry",r"cmp dword ptr \[rax \+ #\], edx")==fields["CCountry_id"],"full country ID")
        check(fields["CEventScope_type"]==8 and F["Opinion78_countryTag"]==4,"country scope switch")
        check(read("Type",r"cmp qword ptr \[rax \+ #\], rcx")==fields["Market_country_type"],"country type")
        check(read("Personality",r"cmp qword ptr \[rax \+ #\], rcx")==fields["AutoDefault_personality"],"personality")
        flags, shift = read("Nomad", r"mov edx, dword ptr \[rax \+ #\]", r"shr edx, #",
                            r"and dl, 1", r"cmp dl, byte ptr \[r8 .*\]")
        F["Opinion78_flags"] = flags
        F["Opinion78_nomadMask"] = 1 << shift
        count, heads = read("Ethic",r"movsxd rdx, dword ptr \[rax \+ #\]",r"test edx, edx",
                            r"jle 0x.*",r"mov rax, qword ptr \[rax \+ #\]",r"mov r8, rdx")
        check(count-heads==delta,"ethics array")
        F["Opinion78_ethics"],F["Opinion78_ethicCount"] = heads,count
        for label in ("Type","Personality","Nomad","Ethic","ScopeValid"):
            check(any(target(i)==code["GetCountry"] for i in bodies[label]),label+" country accessor")
        for label in ("Type","Personality"):
            check(read(label,r"mov rcx, qword ptr \[r8 \+ #\]")==fields["Market_predicate_definition"],label+" definition operand")
        check(read("Ethic",r"mov r9, qword ptr \[rcx \+ #\]",r"mov rcx, rdx",r"call 0x.*",
                   r"xor ecx, ecx")==fields["Market_predicate_definition"],"ethic operand")
        F["Opinion78_nomadExpected"] = read("Nomad",r"cmp dl, byte ptr \[r8 \+ #\]")
        check(not bad, "; ".join(bad))

        # Slot 7 of the constructed event scope resolves a country, then tail-calls
        # the valid/NullObject method of its secondary interface. Never admit the latter.
        F["Opinion78_scopeVtable"] = one("scope vptr",[
            im.rip_target(bodies["Outer"][k]) for k,_ in
            places("Outer",r"lea rax, \[rip .*\]",r"mov qword ptr \[rsp \+ 0x20\], rax")])
        sub = read("ScopeValid",r"lea rcx, \[rax \+ #\]",r"mov rax, qword ptr \[rax \+ 0x18\]",
                   r"add rsp, .*",r"jmp qword ptr \[rax \+ 8\]")
        check(im.q(F["Opinion78_scopeVtable"]+8*slots["CEventScope_IsValid"])==im.ib+code["ScopeValid"],"scope vtable")
        F["Opinion78_validSub"] = sub
        def refs(f):
            needle=struct.pack("<Q",im.ib+f)
            p=im.img.find(needle,im.rdata0,im.rdata1)
            while p>=0:
                if p%8==0: yield p
                p=im.img.find(needle,p+1,im.rdata1)
        true=fn("AutoDefault_True")
        check(im.img[true:true+3]==bytes.fromhex("b0 01 c3"),"live validity not pure")
        F["Opinion78_countryVtable"]=one("live country interface",[
            p-16 for p in refs(at("CountryMember")) if im.q(p-8)==im.ib+true])
        F["Opinion78_validSlotBytes"]=8
        for label in ("Type","Personality","Ethic","Nomad"):
            bodyOffset=8*slots["CTrigger_ActualEvaluate"]
            tables=[p-bodyOffset for p in refs(code[label]) if
                    im.q(p-bodyOffset+8*slots["CTrigger_Evaluate"])==im.ib+fn("CTrigger_Evaluate") and
                    im.q(p-bodyOffset+8*slots["CTrigger_IsScopeOk"])==im.ib+fn("CTrigger_IsScopeOk")]
            v=one(label+" trigger class",tables)
            if label=="Type":
                check(v==fields["Market_CIsCountryTypeTrigger_vtable"],"type trigger")
            else:
                F["Opinion78_"+label+"Vtable"]=v
        thunk=im.q(fields["CAndTrigger_vtable"]+8)-im.ib
        check(im.img[thunk:thunk+7]==bytes.fromhex("48 8b 01 48 ff 60 10"),"trigger forwarding thunk")
        F["Opinion78_runSlotBytes"]=8
        F["Opinion78_runThunk"]=thunk
        body("Thunk",thunk)
        check(F["Opinion78_Thunk_bytes"]==7 and slots["CTrigger_Evaluate"]==2 and
              im.q(fields["CAndTrigger_vtable"]+8*slots["CTrigger_Evaluate"])==im.ib+fn("CTrigger_Evaluate"),
              "opinion AND forwarding target")
        check(not bad, "; ".join(bad))
        return F,{},G

    group("per-strategy pure opinion prefixes", opinion78_layout)




    def name_id_guard():
        # The three save helpers can update an existing target without inserting.
        # Check those AND the separate read/insert and scope-copy paths.
        fields, globals_ = {}, {}
        def check(ok, reason):
            if not ok:
                raise Fail("name IDs: " + reason)

        def extract(key, rx):
            return one(key, [num(m.group(1)) for s in lines[key] if (m := re.fullmatch(rx, s))])

        lines, code = {}, {}
        for key in ("Create", "Variable", "VariableCopy", "VarGet", "VarHas", "VarClear", "VarRead",
                    "Global", "Local", "Tooltip", "Insert", "Range",
                    "TargetGet", "TargetClear", "ScopeGet", "ScopeTipGet"):
            name = "NameId_" + key
            start = fn(name)
            end = im.fend[start]
            while end in im.fend and im.primary(end) == start:
                end = im.fend[end]
            check(16 <= end - start < 0x4000, name)
            h = 2166136261
            for v in im.img[start:end]:
                h = ((h ^ v) * 16777619) & 0xffffffff
            fields[name + "_bytes"] = end - start
            fields[name + "_fingerprint"] = h
            code[key] = list(im.md.disasm(im.img[start:end], im.ib + start))
            lines[key] = [(i.mnemonic + " " + i.op_str).strip() for i in code[key]]

        def rip(rx, key="Create"):
            return one(key + ": " + rx,
                       [im.rip_target(i) for i, s in zip(code[key], lines[key]) if re.match(rx, s)])

        globals_["NameId_Used"] = rip(r"movzx eax, word ptr \[rip ")
        globals_["NameId_Strings"] = rip(r"lea rcx, \[rip ")
        count = rip(r"mov edx, dword ptr \[rip ")
        check(count - globals_["NameId_Strings"] == 0x14, "reverse array length")
        fields["NameId_length"] = extract("Create", r"mov r9, qword ptr \[rdx \+ " + D + r"\]")
        fields["NameId_capacity"] = extract("Create", r"mov r8, qword ptr \[rdx \+ " + D + r"\]")
        fields["NameId_small"] = extract("Create", r"cmp r8, " + D)
        check(fields["NameId_length"] == 0x20 and fields["NameId_capacity"] == 0x28 and
              fields["NameId_small"] == 16 and "mov ecx, 0xffff" in lines["Create"], "CString and invalid id")

        flag = r"mov byte ptr \[rdx \+ " + D + r"\], [01]"
        fields["NameId_inserted"] = extract("Variable", flag)
        check(fields["NameId_inserted"] == extract("VariableCopy", flag) == 8, "map result.second")
        for key in ("Variable", "VariableCopy"):
            check("mov qword ptr [rdx], r11" in lines[key] and "movzx eax, word ptr [r9]" in lines[key],
                  "result.first and input key")
        # CVariables::ReadMember preserves the incoming reader, parses its value
        # into a stack local, then takes a NUL-terminated key from that reader.
        # This is an observer only: the original reader must consume the record.
        reader = lines["VarRead"]
        key = extract("VarRead", r"mov rdx, qword ptr \[rbx \+ " + D + r"\]")
        access = reader.index(f"mov rdx, qword ptr [rbx + {key:#x}]")
        length = reader.index("cmp byte ptr [rdx + r8], 0")
        check(reader.index("mov rbx, rdx") < access < length and reader[access - 1].startswith("call ") and
              all(not re.match(r"(?:call |[a-z]+ [re]dx,)", op) for op in reader[access + 1:length]),
              "reader key load and NUL scan")
        check(rip(r"movzx eax, word ptr \[rip ", "VarRead") == globals_["NameId_Used"] and
              sum(target(i) == fn("NameId_Variable") for i in code["VarRead"] if i.mnemonic == "call") == 1,
              "reader uses the same name table and variable insertion")
        fields["NameId_readKey"] = key
        check("mov qword ptr [rdx], 0" in lines["VarGet"] and "mov qword ptr [rdx], rcx" in lines["VarGet"]
              and "setne al" in lines["VarHas"], "variable default and result ABI")
        fields["NameId_target"] = extract("Insert", r"movzx eax, word ptr \[r8 \+ " + D + r"\]")
        fields["NameId_stride"] = extract("Range", r"imul rsi, rbx, " + D)
        check(fields["NameId_target"] + 2 == fields["NameId_stride"] == 0x2e, "last word of target")
        check(all("cmp word ptr [rcx + 0x2c], bx" in lines[key] for key in ("Local","Tooltip")) and
              "cmp word ptr [r10 + 0x2c], r9w" in lines["Global"], "three update branches")
        # Each miss returns the pointer loaded from a common singleton slot,
        # not the slot's address (mov, not lea).
        misses = [rip(r"mov rax, qword ptr \[rip ", key)
                  for key in ("TargetGet", "ScopeGet", "ScopeTipGet")]
        globals_["NameId_NullTarget"] = one("null event target pointer", misses)
        return fields, {}, globals_

    group("name ID guard", name_id_guard)


    # For anchors.py inside perf_layouts, before main(). Independent of the guard.
    def name_startup():
        fields = {}
        edges = []
        for tag in ("InitBase", "InitGame"):
            key = "NameId_" + tag
            f = fn(key)
            site = one(key + " call", find_calls_to(im, f))
            edges.append((im.primary(im.fn_of(site)), site))
            end = im.fend[f]
            while end in im.fend and im.primary(end) == f:
                end = im.fend[end]
            if not 16 <= end - f < 0x4000:
                raise Fail(key + " span")
            h = 2166136261
            for v in im.img[f:end]:
                h = ((h ^ v) * 16777619) & 0xffffffff
            fields[key + "_bytes"] = end - f
            fields[key + "_fingerprint"] = h
        if edges[0][0] != edges[1][0] or edges[0][1] >= edges[1][1]:
            raise Fail("InitBase / InitGame order or owner")
        return fields, {}, {}

    group("name startup", name_startup)

    # anchors.py: insert inside perf_layouts, before main(). Only final
    # variable vtables qualify, never an intervening base ctor's table.
    def variable_classes():
        fields, tables, globals_ = {}, {}, {}
        names = (
            "set_variable change_variable add_variable subtract_variable multiply_variable divide_variable "
            "modulo_variable round_variable_to_closest round_variable floor_variable ceiling_variable clear_variable "
            "export_modifier_to_variable export_modifier_duration_to_variable export_resource_income_to_variable "
            "export_resource_produce_to_variable export_resource_stockpile_to_variable export_resource_maximum_to_variable "
            "export_trigger_value_to_variable get_galaxy_setup_value set_variable_to_random_value"
        ).split()
        triggers = ["check_variable", "is_variable_set"]
        overrides = {"get_galaxy_setup_value": "Galaxy", "export_modifier_to_variable": "Modifier",
                     "export_trigger_value_to_variable": "TriggerValue"}

        def check(ok, why):
            if not ok:
                raise Fail("variable classes: " + why)

        def span(label, start, size=None):
            if size is None:
                check(start in im.fend, label + " start")
                end = im.fend[start]
                while end in im.fend and im.primary(end) == start:
                    end = im.fend[end]
                size = end - start
            check(5 <= size <= 0x4000, label + " length")
            h = 2166136261
            for v in im.img[start:start+size]:
                h = ((h ^ v) * 16777619) & 0xffffffff
            fields["NameClass_" + label + "_bytes"] = size
            fields["NameClass_" + label + "_fingerprint"] = h

        parse = fn("NameClass_Parse")
        span("Parse", parse)
        span("String", fn("CString_Assign"))
        free = fn("CRT_operator_delete")
        check(im.img[free] == 0xe9, "string release thunk")
        span("Free", free, 5)
        text = im.img[im.text0:im.text1]
        data = im.img[im.rdata0:im.rdata1]
        assignments, validations = {}, {}
        for kind, assign_slot, post_slot, ass_count, post_count in (("Effect", 3, 20, 89, 82), ("Trigger", 4, 12, 36, 35)):
            assign = assignments[kind] = fn("NameClass_Assign" + kind)
            post = validations[kind] = fn("NameClass_Validate" + kind)
            for tag, address, count in (("Assign", assign, ass_count), ("Validate", post, post_count)):
                span(tag + kind, address)
                check(data.count(struct.pack("<Q", im.ib + address)) == count, tag + kind + " slots")
                check(not im.lea_index().get(address), tag + kind + " direct address")
            fields["NameClass_" + kind + "AssignOffset"] = assign_slot * 8
            fields["NameClass_" + kind + "PostOffset"] = post_slot * 8
            ins, lines = ops(assign, 210)
            calls = [target(i) for i in ins]
            check(calls.count(parse) == 1 and calls.count(fn("CString_Assign")) == 2 and calls.count(free) == 2,
                  kind + " assign calls")
            key = first(kind, r"mov word ptr \[rcx \+ " + D + r"\], ax", lines)
            base = first(kind, r"lea rdx, \[r15 \+ " + D + r"\]", lines)
            obj = first(kind, r"lea r8, \[r15 \+ " + D + r"\]", lines)
            ctx = first(kind, r"lea r14, \[rcx \+ " + D + r"\]", lines)
            token = first(kind, r"mov rdi, qword ptr \[rdx \+ " + D + r"\]", lines)
            _, tests = ops(post, 40)
            check(first(kind, r"movzx eax, word ptr \[rcx \+ " + D + r"\]", tests) == key
                  and first(kind, r"cmp qword ptr \[rcx \+ " + D + r"\], 0", tests) == base + 0x20
                  and base - key == 8 and obj - base == 0x30 and token == 0x10, kind + " layout")
            fields["NameClass_TokenText"] = token
            for field, value in (("Key", key), ("Base", base), ("Target", obj), ("Context", ctx)):
                fields["NameClass_" + kind + field] = value

        # Reject direct tail jumps, including a this-adjusting thunk. E9 rel32
        # can be unaligned; the shared bodies have no direct callers at all.
        bodies = set(assignments.values()) | set(validations.values())
        for m in re.finditer(rb"[\xe8\xe9]", text):
            p = m.start()
            if p + 5 <= len(text):
                check(im.text0+p+5+struct.unpack_from("<i", text, p+1)[0] not in bodies, "direct E8/E9")

        for name in names + triggers:
            kind = "Trigger" if name in triggers else "Effect"
            needle = b"\n" + name.encode("ascii") + b" = "
            candidates = set()
            for hit in re.finditer(re.escape(needle), data):
                doc = im.rdata0 + data.rfind(b"\0", 0, hit.start()) + 1
                for ref in im.lea_index().get(doc, []):
                    reg = im.primary(im.fn_of(ref))
                    for i in im.disasm_fn(reg, 0x150):
                        if not ref < i.address-im.ib <= ref+48 or i.mnemonic != "lea":
                            continue
                        entry = im.rip_target(i)
                        if not entry or not im.rdata0 <= entry < im.rdata1 - 16:
                            continue
                        factory = slot_fn(im, entry, 1)
                        if factory not in im.fend:
                            continue
                        body, lines = ops(factory, 64)
                        for j, load in enumerate(body):
                            if load.mnemonic != "lea" or j+1 >= len(body):
                                continue
                            table = im.rip_target(load)
                            if not table or not im.rdata0 <= table < im.rdata1 - 0xf8:
                                continue
                            if slot_fn(im, table, fields["NameClass_" + kind + "AssignOffset"] // 8) != assignments[kind]:
                                continue
                            # Primary vptr installed at [object], not the [object+8] auxiliary table.
                            if not re.fullmatch(r"mov qword ptr \[(rbx|rdi)\], rax", lines[j+1]):
                                continue
                            if not any(lines[k] == "xor edx, edx" and lines[k+1].startswith("mov r8d, 0x")
                                       and lines[k+3].startswith("call 0x") for k in range(j-3)):
                                continue
                            run = slot_fn(im, table, 3 if kind == "Trigger" else 11)
                            if run not in im.fend:
                                continue
                            key = fields["NameClass_" + kind + "Key"]
                            if any(re.match(r"movzx \w+, word ptr \[\w+ \+ " + hex(key) + r"\]$", s)
                                   for s in ops(run, 350, 0x1000)[1]):
                                candidates.add(table)
            table = one("variable class " + name, candidates)
            post = slot_fn(im, table, fields["NameClass_" + kind + "PostOffset"] // 8)
            if name in overrides:
                check(post not in bodies, name + " custom validation")
                globals_["NameClass_Post" + overrides[name]] = post
            else:
                check(post == validations[kind], name + " common validation")
            tables["NameClass_" + name] = table
        check(len(set(tables.values())) == 23 and len(set(globals_.values())) == 3, "distinct classes and overrides")
        result["vtables"].update(tables)
        return fields, {}, globals_

    group("variable classes", variable_classes)

# Inside anchors.py perf_layouts, after other groups.
    def variable_map():
        fields, code, text = {}, {}, {}

        def check(ok, reason):
            if not ok:
                raise Fail("CVariables: " + reason)

        def get(key, rx):
            return one(key + ": " + rx, [num(m.group(1)) for line in text[key]
                                          if (m := re.fullmatch(rx, line))])

        def calls(key):
            return [target(i) for i in code[key] if i.mnemonic == "call" and target(i)]

        for key in ("Read", "Write", "Get", "Has", "Set", "Clear", "Print", "EraseMatching",
                    "Copy", "Grow", "Empty", "Parse", "WriteFixed", "NewLine", "Format", "Contains",
                    "NameId_Variable"):
            name = key if key.startswith("NameId_") else "VMap_" + key
            start = fn(name)
            end = im.fend[start]
            while end in im.fend and im.primary(end) == start:
                end = im.fend[end]
            check(0 < end - start < 0x4000, name)
            code[key] = list(im.md.disasm(im.img[start:end], im.ib + start))
            text[key] = [(i.mnemonic + " " + i.op_str).strip() for i in code[key]]
            if key in ("Read", "Write", "Get", "Has", "Set", "Clear", "Print", "EraseMatching", "Copy"):
                h = 2166136261
                for b in im.img[start:end]:
                    h = ((h ^ b) * 16777619) & 0xffffffff
                fields[name + "_bytes"] = end - start
                fields[name + "_fingerprint"] = h

        # Derive each offset from a consumer of that field. Confirm that a
        # 32-bit key fits between the old key and the unmodified scalar value.
        m = get("Set", r"add rcx, " + D)
        data = get("Grow", r"mov rbp, qword ptr \[rsi \+ " + D + r"\]")
        count = get("Copy", r"mov edi, dword ptr \[rdx \+ " + D + r"\]")
        mask = get("Grow", r"mov dword ptr \[rsi \+ " + D + r"\], eax")
        limit = get("Grow", r"mov byte ptr \[rsi \+ " + D + r"\], al")
        load = get("Copy", r"divss xmm2, dword ptr \[rcx \+ " + D + r"\]")
        stride = get("Copy", r"add rbx, " + D)
        dist = get("Copy", r"cmp byte ptr \[rbx \+ " + D + r"\], 0")
        key = get("Get", r"cmp r8w, word ptr \[rax \+ " + D + r"\]")
        value = get("Get", r"mov rcx, qword ptr \[rax \+ " + D + r"\]")
        check((m, data, count, mask, limit, load) == (8, 8, 16, 20, 24, 28), "map fields")
        check(m + data == get("Get", r"mov rdi, qword ptr \[rcx \+ " + D + r"\]") and
              m + count == get("Write", r"movsxd rcx, dword ptr \[rcx \+ " + D + r"\]") and
              m + mask == get("Get", r"movsxd rbx, dword ptr \[rcx \+ " + D + r"\]") and
              m + limit == get("Get", r"movzx eax, byte ptr \[r11 \+ " + D + r"\]"), "map base")
        check((stride, dist, key, value) == (24, 4, 8, 16) and "mov r8d, dword ptr [rbx]" in text["Copy"]
              and "mov dword ptr [r11], r14d" in text["NameId_Variable"]
              and "mov word ptr [r11 + 8], ax" in text["NameId_Variable"]
              and "mov qword ptr [r11 + 0x10], rcx" in text["NameId_Variable"], "bucket layout")
        extra = get("Grow", r"add dl, " + D)
        max_power = get("Grow", r"cmp eax, " + D) + 1
        check((extra, max_power) == (2, 30) and "lea eax, [rdx - 1]" in text["Grow"]
              and "mov byte ptr [rcx + 4], 0xff" in text["Grow"], "growth")
        fields.update(VMap_map=m, VMap_data=data, VMap_count=count, VMap_mask=mask,
                      VMap_limit=limit, VMap_load=load, VMap_stride=stride, VMap_hash=0,
                      VMap_dist=dist, VMap_key=key, VMap_value=value, VMap_extra=extra,
                      VMap_maxPower=max_power)
        fields["VMap_readerName"] = get("Read", r"mov rdx, qword ptr \[rbx \+ " + D + r"\]")
        fields["VMap_readerToken"] = get("Read", r"mov rdx, qword ptr \[rdx \+ " + D + r"\]")
        fields["VMap_matchText"] = get("EraseMatching", r"lea rsi, \[rcx \+ " + D + r"\]")
        check("cmp dword ptr [rbp + 7], 1" in text["Print"] and
              "mov dword ptr [rcx], r12d" in text["Format"], "CString default allocator tag")
        fields["VMap_stringTag"] = 0
        rip = [im.rip_target(i) for i in code["Print"] if i.mnemonic == "lea" and
               i.op_str.startswith("rdx, [rip ")]
        check(len(rip) == 3 and im.img[rip[0]:rip[0] + 2] == b" \0" and
              im.img[rip[-1]:rip[-1] + 3] == b": \0", "print punctuation")
        check(calls("Read")[0] == fn("VMap_Parse") and calls("Set") == [fn("NameId_Variable")]
              and calls("Read")[-2] == fn("NameId_Variable")
              and calls("Copy")[-2:] == [fn("VMap_Grow"), fn("NameId_VariableCopy")], "map consumers")
        check(calls("Write")[-3] == fn("VMap_WriteFixed") and
              calls("WriteFixed")[0] == fn("CWriter_WriteIndent") and
              calls("Print")[1] == fn("CString_Append") and
              calls("Print")[-1] == fn("CRT_operator_delete") and
              calls("NewLine") == [fn("CString_Append")], "writer / formatter")
        check("imul r9, r11, 0x186a0" in text["Parse"] and "mov qword ptr [rsi], rax" in text["Parse"]
              and "imul rax, rbp, 0x186a0" in text["Format"] and
              "mov rdi, qword ptr [rsp + 0x60]" in text["Contains"], "fixed point and matching")
        check(calls("Grow")[1] == fn("VMap_Empty") and
              calls("Write")[2] == fn("VMap_Alloc") and calls("Write")[-1] == fn("VMap_Free") and
              calls("Format")[-2] == fn("CRT_operator_delete"), "allocator calls")
        for label, expected in (("Alloc", calls("Format")[3]), ("Free", fn("CRT_operator_delete"))):
            pc = fn("VMap_" + label)
            op = next(im.md.disasm(im.img[pc:pc + 5], im.ib + pc))
            check(op.mnemonic == "jmp" and target(op) == expected, label + " array thunk")
        return fields, {}, {}

    group("CVariables table", variable_map)

    # Inside perf_layouts, after name_id_guard and variable_classes.
    # No file outside the SDK is required. Only final variable vtables are used.
    def name_width_tables():
        fields = {}
        prefix = "NameWidth_"
        def require(ok, why):
            if not ok:
                raise Fail("variable width: " + why)

        def named(s):
            return fn(prefix + s)

        def hash_bytes(raw):
            h = 2166136261
            for byte in raw:
                h = ((h ^ byte) * 16777619) & 0xffffffff
            return h

        def pc(i):
            return i.address - im.ib

        def direct(i):
            return target(i) if i.mnemonic == "call" and i.bytes[0] == 0xe8 and i.size == 5 else None

        def body(f):
            require(f in im.fend, "missing function extent")
            end = im.fend[f]
            while end in im.fend and im.primary(end) == f:
                end = im.fend[end]
            require(16 <= end-f < 0x4000, "bad extent")
            raw = im.img[f:end]
            ins = list(im.md.disasm(raw, im.ib+f))
            require(ins and pc(ins[-1])+ins[-1].size == end, "partial disassembly")
            return ins, (f, len(raw), hash_bytes(raw))

        def indexes(ins, callee):
            return [k for k, i in enumerate(ins) if direct(i) == callee]

        def home(ins, k, base, disp):
            sp = 0
            bp = None
            for i in ins[:k]:
                if i.mnemonic == "push":
                    sp -= 8
                elif i.mnemonic == "pop":
                    sp += 8
                elif i.mnemonic in ("add", "sub") and i.op_str.startswith("rsp, "):
                    sp += (1 if i.mnemonic == "add" else -1) * i.operands[1].imm
                elif i.mnemonic == "lea" and i.op_str.startswith("rbp, [rsp"):
                    bp = sp + i.disp
                elif i.mnemonic == "mov" and i.op_str == "rbp, rsp":
                    bp = sp
            off = {"rsp": sp, "rbp": bp}.get(base)
            require(off is not None and off + disp in (8, 16, 24), "not an argument home slot")
            # Ignore the original home itself: some slots are reused earlier or
            # later, but a separate field beginning at +1..+3 is not allowed.
            require(not any(("[" + base + " + ") in j.op_str and disp < j.disp < disp+4
                            for j in ins), "adjacent stack field")

        widths, reverse, dynamic, mixed, bodies, hooks = [], [], [], [], [], []
        patches = []
        def widen(i):
            old = bytes(i.bytes)
            if i.mnemonic == "movzx":
                prefix_len = int(0x40 <= old[0] <= 0x47)
                require(old[prefix_len:prefix_len+2] == b"\x0f\xb7", "expected movzx r32,r/m16")
                new = old[:prefix_len] + b"\x8b" + old[prefix_len+2:]
            else:
                require(i.mnemonic == "mov" and old[:2] == b"\x66\x89", "expected mov r/m16,r16")
                new = old[1:]
            check = list(im.md.disasm(new + b"\x90", i.address))
            require(3 <= len(old) <= 8 and len(check) == 2 and check[0].mnemonic == "mov"
                    and check[1].mnemonic == "nop" and all(op.size == 4 for op in check[0].operands)
                    and not any(word in i.op_str for word in ("[rip", "[eip")), "unexpected wide instruction")
            # Emit the shorter MOV and a single shared pad byte. Avoid putting an
            # unsigned high bit in a generated std::ptrdiff_t on 8-byte sites.
            require(not old[-1] & 0x80 or len(old) < 8, "signed encoding overflow")
            widths.append((pc(i), len(old), int.from_bytes(old, "little"), int.from_bytes(new, "little")))
            patches.append((pc(i), pc(i) + len(old)))

        flags = result["globals"]["NameId_Strings"]
        errors = []
        def lookback(ins, k):
            block = ins[k:k+7]
            require([v.mnemonic for v in block] == ["cmp", "jge", "lea", "shl", "add", "jmp", "lea"],
                    "reverse shape")
            a, branch, scale, shift, add, jump, miss = block
            start, end = pc(a), pc(miss) + miss.size
            source = a.op_str.split(",")[0]
            dest = scale.op_str.split(",")[0]
            src = {"eax": 0, "ecx": 1, "esi": 6}
            dst = {"rcx": 1, "rdx": 2, "rbx": 3}
            require(source in src and dest in dst and src[source] != dst[dest], "reverse registers")
            x = "r" + source[1:]
            require(end-start == 32 and branch.operands[0].imm == miss.address and jump.operands[0].imm == im.ib+end
                    and a.op_str.startswith(source + ", dword ptr [rip ")
                    and scale.op_str == f"{dest}, [{x} + {x}*2]" and shift.op_str == dest + ", 4"
                    and add.op_str.startswith(dest + ", qword ptr [rip ") and im.rip_target(add) == flags+8
                    and miss.op_str.startswith(dest + ", [rip ") and im.rip_target(miss) == flags+0x18,
                    "reverse array, stride, branch or miss")
            errors.append(im.rip_target(miss))
            reverse.append((start, end-start, hash_bytes(im.img[start:end]), src[source], dst[dest]))
            patches.append((start, end))

        methods = {}
        vts = {s[len("NameClass_"):]: v for s, v in result["vtables"].items() if s.startswith("NameClass_")}
        require(len(vts) == 23, "final variable class set")
        for name, vt in vts.items():
            trigger = name in ("check_variable", "is_variable_set")
            kind = "Trigger" if trigger else "Effect"
            key = result["fields"]["NameClass_" + kind + "Key"]
            require(result["fields"]["NameClass_" + kind + "Base"] - key == 8, "static key padding")
            slots = [3 if trigger else 11]
            if name != "set_variable_to_random_value":  # shared empty description
                slots.append(9 if trigger else 7)
            if name in ("round_variable", "floor_variable", "ceiling_variable"):
                slots.append(31)
            if name == "check_variable":
                slots.append(11)
            for s in slots:
                f = slot_fn(im, vt, s)
                require(methods.setdefault(f, key) == key, "shared across incompatible key layouts")
        value = named("ValueGet")
        methods[value] = None
        require(len(methods) == 44, "variable execution/description members")
        create, get, find = named("CreateDynamic"), fn("GetDynamicFlag"), named("GetFlag")
        for f in (create, find, get):
            ins, stamp = body(f)
            hooks.append(stamp)
            if f == find:
                length = one("string view length offset", [i.operands[1].imm for i in ins if
                             i.mnemonic == "psrldq" and i.op_str.startswith("xmm0, ")])
                require(length == 8 and any(i.op_str == "rdx, xmm1" for i in ins)
                        and any(i.op_str == "r8d, xmm0" for i in ins), "string view input")
                fields[prefix+"viewLen"] = length
            else:
                mode, dest = ("Create", fn("NameId_Create")) if f == create else ("Get", find)
                idx = one(mode + " dynamic nested call", indexes(ins, dest))
                require(ins[idx+1].mnemonic == "movzx" and ins[idx+1].op_str == "ecx, word ptr [rax]",
                        mode + " dynamic nested return")
                fields[prefix + "Dyn" + mode + "Return"] = pc(ins[idx+1])
        reads = named("ContainerRead")
        writes = named("ContainerWrite")
        users = {reads: set(), writes: set()}
        counters = collections.Counter()
        branches = []
        def remember(f):
            ins, stamp = body(f)
            bodies.append(stamp)
            for i in ins:
                if i.mnemonic.startswith("j") and i.op_str.startswith("0x"):
                    branches.append((pc(i), int(i.op_str, 16) - im.ib))
            return ins

        for f, key in methods.items():
            ins = remember(f)
            if f == value:
                a = one("embedded key", [i.disp for i in ins if i.mnemonic == "lea"
                                        and i.op_str.startswith("rax, [rcx + ") and i.disp + 8 in
                                        {j.disp for j in ins if j.mnemonic == "lea" and j.op_str.startswith("r9, [rcx + ")}])
                fields[prefix + "ValueKey"] = key = a
            count = len(widths)
            for k, i in enumerate(ins):
                if direct(i) in users:
                    users[direct(i)].add(pc(i))
                if direct(i) in (create, get):
                    prev, load = ins[k-1], ins[k+1]
                    require(prev.mnemonic == "lea" and prev.op_str.startswith(("rcx, [rsp + ", "rcx, [rbp + "))
                            and load.mnemonic == "movzx" and load.operands[1].size == 2, "dynamic output")
                    home(ins, k, prev.reg_name(prev.operands[1].mem.base), prev.disp)
                    expected = "[rax]" if f == value else prev.op_str.split(", ")[1]
                    require(load.op_str.endswith("word ptr " + expected), "dynamic result reload")
                    dynamic.append((pc(load), int(direct(i) == create)))
                if im.rip_target(i) == flags+0x14:
                    lookback(ins, k)
                require(not (key < i.disp < key+8 and re.search(r"\[(?!rsp|rbp)\w+ \+ ", i.op_str)),
                        "adjacent static key field")
                if i.mnemonic == "nop" or not any(o.size == 2 for o in i.operands):
                    continue
                require(i.mnemonic == "movzx" and i.operands[1].size == 2, "additional 16-bit data use")
                operand = i.op_str.split(", ")[1]
                if operand.startswith("word ptr ["):
                    if operand == "word ptr [rax]" or operand.startswith(("word ptr [rsp", "word ptr [rbp")):
                        require(direct(ins[k-1]) in (create, get), "unclassified home load")
                        counters["home"] += 1
                    else:
                        require(i.disp == key and re.fullmatch(r"word ptr \[r(?:di|si|bx) \+ \w+\]", operand),
                                "not a variable vtable key")
                        counters["static"] += 1
                else:
                    require(operand in ("si", "bx", "r9w"), "unclassified key transfer")
                    counters["transfer"] += 1
                widen(i)
            require(len(widths) > count, "method without a variable key")
        require(counters == {"home": 26, "static": 42, "transfer": 74}
                and len(reverse) == 25 and len(dynamic) == 26 and sum(x[1] for x in dynamic) == 22,
                "variable coverage")

        # The two scope-variable selectors each use the key for a name prefix
        # test. The unrelated later movzx from the prefix literal stays narrow.
        for f, n in ((reads, 6), (writes, 18)):
            require(len(users[f]) == n and users[f] == set(find_calls_to(im, f))
                    and not im.lea_index().get(f) and not im.img[im.rdata0:im.rdata1].count(struct.pack("<Q", im.ib+f)),
                    "scope helper has non-variable use")
            ins = remember(f)
            k = one("scope key input", [j for j,i in enumerate(ins) if i.mnemonic == "movzx" and i.op_str == "eax, dx"])
            require(im.rip_target(ins[k+1]) == flags+0x14, "scope prefix test")
            widen(ins[k])
            lookback(ins, k+1)

        # The copy effect first handles *flags* using a 16-bit local. Only
        # widen the second use of the home slot, copying the variable bucket.
        ins = remember(named("Copy"))
        k = one("copy variable insert", indexes(ins, fn("NameId_Variable")))
        fields[prefix+"CopyReturn"] = pc(ins[k+1])
        j = one("copy key", [q for q,i in enumerate(ins[:k]) if i.mnemonic == "movzx"
                             and i.op_str == "edx, word ptr [rbx + 8]"])
        store = ins[j+1]
        require(store.mnemonic == "mov" and store.op_str.startswith("word ptr [rsp + ") and store.op_str.endswith("], dx")
                and ins[k-3].mnemonic == "lea" and ins[k-3].op_str == f"r9, [rsp + {store.disp:#x}]"
                and ins[j-2].op_str == "rax, qword ptr [rbx + 0x10]", "copy key/value pair")
        home(ins, j, "rsp", store.disp)
        widen(ins[j])
        widen(store)

        ins = remember(named("ValueRead"))
        k = one("embedded variable create", indexes(ins, fn("NameId_Create")))
        fields[prefix+"ReadReturn"] = pc(ins[k+1])
        j = one("embedded name check", [j for j,i in enumerate(ins) if im.rip_target(i) == flags+0x14])
        key = fields[prefix+"ValueKey"]
        require(ins[k-1].mnemonic == "lea" and ins[k-1].op_str.startswith("rcx, [rbp + ")
                and ins[k+1].op_str == "ecx, word ptr [rax]" and ins[k+2].op_str == f"word ptr [rdi + {key:#x}], cx"
                and ins[j-1].op_str == f"eax, word ptr [rdi + {key:#x}]" and j == k+6, "embedded key path")
        home(ins, k, "rbp", ins[k-1].disp)
        for v in (ins[k+1], ins[k+2], ins[j-1]):
            widen(v)
        lookback(ins, j)

        # Identify the mixed text substitutions and the independent name-based
        # variable lookups by the complete straight-line consumer sequence. None
        # of the mixed paths may widen the original flag ID used on a miss.
        lookup = []
        get_var, has_var, clear_var = (fn("NameId_Var" + t) for t in ("Get", "Has", "Clear"))
        for call in find_calls_to(im, find):
            x = list(im.md.disasm(im.img[call:call+0x48], im.ib+call))
            if len(x) < 10 or direct(x[0]) != find:
                continue
            h = 4 if (x[1].mnemonic == "mov" and x[1].op_str.startswith("rbx, qword ptr [rbx + ")) else 3
            if direct(x[h]) == has_var and direct(x[h+6]) == get_var:
                require(x[h-2].mnemonic == "movzx" and x[h-2].op_str.startswith("edx, word ptr [rsp + ")
                        and x[h-1].mnemonic == x[h+5].mnemonic == "lea"
                        and x[h-1].op_str == x[h+5].op_str and x[h-1].op_str.startswith("rcx, [rbx + ")
                        and x[h+1].mnemonic == "test" and x[h+1].op_str == "al, al"
                        and x[h+2].mnemonic == "je" and x[h+3].mnemonic == "movzx" and x[h+3].op_str == "r8d, dx"
                        and x[h+4].mnemonic == "lea" and x[h+4].disp == x[h-2].disp, "mixed variable/flag ABI")
                original = remember(im.primary(im.fn_of(call)))
                scan = [i.op_str for i in original if i.mnemonic == "cmp" and pc(i) > pc(x[h+6]) and "dx" in i.op_str]
                require(scan[:3] == ["dx, ax", "word ptr [rax], dx", "word ptr [rcx], dx"],
                        "mixed flag fallback")
                mixed.append((pc(x[1]), pc(x[h+1]), pc(x[h+7])))
                continue
            load = x[1]
            if load.mnemonic != "movzx" or not load.op_str.endswith(f"word ptr [rsp + {load.disp:#x}]"):
                continue
            if load.op_str.startswith("r8d, ") and direct(x[4]) == get_var:
                require(x[2].op_str.startswith("rdx, ") and x[3].op_str.startswith("rcx, "),
                        "variable read sequence")
            elif load.op_str.startswith("edx, ") and x[5].mnemonic == "jmp" and target(x[5]) in (has_var, clear_var):
                require([(i.mnemonic, i.op_str) for i in x[2:5]] ==
                        [("mov", "rcx, rbx"), ("add", "rsp, 0x30"), ("pop", "rbx")], "tail must retain EDX")
            else:
                continue
            original = remember(im.primary(im.fn_of(call)))
            j = one("GetFlagIndex call", [j for j,i in enumerate(original) if pc(i) == call])
            require(any(i.mnemonic == "lea" and i.op_str == f"rcx, [rsp + {load.disp:#x}]"
                        for i in original[max(0,j-12):j]), "lookup output pointer")
            home(original, j, "rsp", load.disp)
            lookup.append((pc(load),))
            widen(load)

        # No control flow into the middle of any replaced instruction/sequence.
        patches.sort()
        require(all(a[1] <= b[0] for a,b in zip(patches, patches[1:])), "overlapping instructions")
        for start, end in patches:
            require(not any(start < dst < end and not start <= src < end for src,dst in branches),
                    "interior branch target")
        require(len({v[0] for v in bodies}) == len(bodies), "duplicate owner")
        fields[prefix+"Pad"] = 0x90
        for label, rows, count, columns in (
                ("Width", widths, 154, "Rva Size Before Mov"), ("Reverse", reverse, 28, "Rva Size Hash Src Dst"),
                ("Dynamic", dynamic, 26, "Ret Create"), ("Mixed", mixed, 25, "Lookup Has Get"),
                ("Lookup", lookup, 5, "Ret"), ("Body", bodies, 78, "Rva Size Hash"),
                ("Hook", hooks, 3, "Rva Size Hash")):
            require(len(rows) == count and len({r[0] for r in rows}) == count, label + " coverage")
            fields[prefix + label + "Count"] = count
            for n,row in enumerate(rows if label == "Hook" else sorted(rows)):
                fields.update({f"{prefix}{label}{n:03d}_{k}": v for k,v in zip(columns.split(), row)})
        return fields, {}, {prefix+"ErrorString": one("error CString", errors)}

    group("variable key widths and return sites", name_width_tables)

    # Insert inside perf_layouts. Parsing and consuming IDs are separate.
    def name_value_layout():
        prefix = "NameValue_"
        fields = {prefix + "Pad": 0x90}
        bodies, widths, classes, children, xfers = [], [], [], [], []
        def check(ok, reason):
            if not ok:
                raise Fail("variable value ID: " + reason)

        def pc(i):
            return i.address - im.ib

        def convert(i, expected):
            raw = bytes(i.bytes)
            if raw.startswith(b"\x66\x89"):
                mov = raw[1:]
            else:
                check(raw.startswith(b"\x0f\xb7"), "expected movzx")
                mov = b"\x8b" + raw[2:]
            new = list(im.md.disasm(mov + b"\x90", i.address))
            check(len(new) == 2 and new[0].mnemonic == "mov" and new[0].op_str == expected
                  and new[1].mnemonic == "nop" and new[0].size + 1 == i.size
                  and all(op.size == 4 for op in new[0].operands), expected)
            widths.append((pc(i), i.size, int.from_bytes(raw, "little"), int.from_bytes(mov, "little")))

        move = fn(prefix + "Move")
        for tag in ("Init", "Copy", "Range", "Move"):
            start = fn(prefix + tag)
            check(start in im.fend, tag + " entry")
            end = im.fend[start]
            while end in im.fend and im.primary(end) == start:
                end = im.fend[end]
            check(16 < end - start < 0x400, tag + " extent")
            raw = im.img[start:end]
            h = 2166136261
            for v in raw:
                h = ((h ^ v) * 16777619) & 0xffffffff
            bodies.append((start, len(raw), h))
            ins = list(im.md.disasm(raw, im.ib + start))
            check(ins and pc(ins[-1]) + ins[-1].size == end, tag + " decoding")
            lines = [(i.mnemonic + " " + i.op_str).strip() for i in ins]
            words = [j for j,s in enumerate(lines) if re.search(r"\bword ptr \[", s) and not s.startswith("nop ")]
            calls = [i for i in ins if i.mnemonic == "call" and target(i) is not None]
            if tag == "Move":
                check(len(words) == 2 and words[1] == words[0]+1 and len(calls) == 4
                      and target(calls[0]) == target(calls[2]) and target(calls[1]) == target(calls[3]),
                      "paired 16-bit ownership transfer")
                convert(ins[words[0]], "eax, dword ptr [rdi + 0x1c0]")
                convert(ins[words[1]], "dword ptr [rbx + 0x1c0], eax")
            else:
                check(len(words) == 1 and len(calls) == (2 if tag == "Init" else 3)
                      and target(calls[0]) == target(calls[1]), tag + " two CEventTarget initializers")
                children.append(target(calls[0]))
                classes.append(one(tag + " base vtable", [im.rip_target(i) for i in ins
                                   if pc(i) < pc(calls[0]) and i.mnemonic == "lea" and "[rip " in i.op_str]))
                if tag != "Init":
                    check(target(calls[2]) == move, tag + " transfer")
                    xfers.append(pc(calls[2]))
                k = words[0]
                if tag == "Range":
                    # RBX advances over consecutive values, biased by +0x1f0.
                    # EDI is reloaded on the back edge as well as before the loop.
                    markers = [j for j,s in enumerate(lines) if s == "mov edi, 0xffff"]
                    check(len(markers) == 2 and markers[0] < k < markers[1] and
                          lines[markers[1]+1].startswith("jne ") and
                          ins[markers[1]+1].operands[0].imm == ins[markers[0]+2].address and
                          lines[markers[0]+2] == "mov qword ptr [rbx - 0x1f0], r13" and
                          not any(re.match(r"\w+ (?:rdi|edi|di|dil),", s) for s in lines[markers[0]+1:k]),
                          "full EDI sentinel on both paths")
                    check(ins[k].disp + 0x1f0 == 0x1c0 and ins[k+1].disp - ins[k].disp == 8, "range key gap")
                    convert(ins[k], "dword ptr [rbx - 0x30], edi")
                else:
                    check(lines[k-1] == "mov eax, 0xffff" and ins[k+1].disp - ins[k].disp == 8,
                          tag + " full EAX sentinel and key gap")
                    reg = "rbx" if tag == "Init" else "rdi"
                    convert(ins[k], "dword ptr [" + reg + " + 0x1c0], eax")
            for i in ins:
                if i.mnemonic.startswith("j") and i.op_str.startswith("0x"):
                    dst = i.operands[0].imm - im.ib
                    check(not any(p < dst < p+n for p,n,_,_ in widths), "branch into replacement")
        one("CEventTarget constructor", children)
        base_vft = one("CVariableValue base vtable", classes)
        refs = {im.primary(im.fn_of(p)) for p in im.lea_index().get(base_vft, [])}
        ctors = {fn(prefix+k) for k in ("Init", "Copy", "Range")}
        check(ctors <= refs and len(refs) == 4, "constructor or destructor set changed")
        other = one("base destructor", refs-ctors)
        check("lea rcx, [rbx + 0x1f8]" in ops(other, 130)[1] and
              "cmp dword ptr [rbx + 0x1c8], 1" in ops(other, 130)[1], "base cleanup")
        callers = set(find_calls_to(im, move))
        extra = callers - set(xfers)
        check(len(callers) == 4 and len(extra) == 2, "ownership transfer calls")
        swap = one("move pair owner", [im.primary(im.fn_of(p)) for p in extra])
        check(calls_of(im, swap).count(move) == 2 and fn(prefix + "Copy") in calls_of(im, swap),
              "swap uses same transfer twice")
        check(len(widths) == len(set(r[0] for r in widths)) == 5 and len(bodies) == 4, "coverage")
        for tag, rows, columns in (("Width", widths, "Rva Size Before Mov"), ("Body", bodies, "Rva Size Hash")):
            fields[prefix + tag + "Count"] = len(rows)
            for j, row in enumerate(sorted(rows)):
                fields.update({f"{prefix}{tag}{j:03d}_{col}": val for col,val in zip(columns.split(), row)})
        return fields, {}, {}

    group("variable value constructors and ownership transfer", name_value_layout)

    def wide_flag_layout():
        # Source of each number: exact parent, instruction operand or
        # checked boundary range. Ranges and hashes protect the live install.
        fields = {}
        def shape(label, entry, length):
            start = fn("WideFlag_"+entry)
            h = 2166136261
            for byte in im.img[start:start+length]:
                h = (h ^ byte) * 16777619 & 0xffffffff
            fields["WideFlag_"+label+"_size"] = length
            fields["WideFlag_"+label+"_sig"] = h

        sizes = {
            "Dlc": 477,
            "Hash": 134,
            "Insert": 914,
            "Reverse": 465,
            "Set": 226,
            "Clear": 164,
            "AppendKey": 292,
            "AppendDate": 290,
            "AppendDays": 303,
            "PopDays": 125,
            "SSet": 148,
            "SClear": 119,
            "RSet": 285,
            "RClear": 195,
            "RTimed": 366,
            "STimed": 159,
            "SDate": 296,
            "Days": 236,
            "Rel": 265,
            "RelBack": 271,
            "ReadTimed": 988,
            "ReadDate": 637,
            "ReadDays": 749,
            "ReadRelation": 970,
            "ReadRelationCond": 842,
            "Load": 969,
            "Write": 817,
            "Copy": 660,
            "Equal": 536,
            "Has": 164,
            "Text00": 379,
            "Text01": 379,
            "Text02": 379,
            "Text03": 379,
            "Text04": 379,
            "Text05": 379,
            "Text06": 379,
            "Text07": 379,
            "Text08": 379,
            "Text09": 379,
            "Text10": 379,
            "Text11": 381,
            "Text12": 379,
            "Text13": 379,
            "Text14": 379,
            "Text15": 379,
            "Text16": 379,
            "Text17": 379,
            "Text18": 379,
            "Text19": 379,
            "Text20": 379,
            "Text21": 379,
            "Text22": 379,
            "Text23": 379,
            "Text24": 379,
        }
        for key, size in sizes.items():
            shape(key, key, size)
        for region, size in (
            ("DlcRowSite", 131),
            ("LoadKeySite", 444),
            ("LoadRowSite", 56),
            ("WriteNameSite", 38),
            ("WriteValueSite", 22),
            ("CopyRowsSite", 202),
            ("EqualRowsSite", 139),
            ("DatePutSite", 98),
            ("RelTestSite", 43),
            ("BackTestSite", 43),
            ("DaysTestSite", 120),
            ("HasTestSite", 59),
            ("Text00Site", 63),
            ("Text01Site", 63),
            ("Text02Site", 63),
            ("Text03Site", 63),
            ("Text04Site", 63),
            ("Text05Site", 63),
            ("Text06Site", 63),
            ("Text07Site", 63),
            ("Text08Site", 63),
            ("Text09Site", 63),
            ("Text10Site", 63),
            ("Text11Site", 65),
            ("Text12Site", 63),
            ("Text13Site", 63),
            ("Text14Site", 63),
            ("Text15Site", 63),
            ("Text16Site", 63),
            ("Text17Site", 63),
            ("Text18Site", 63),
            ("Text19Site", 63),
            ("Text20Site", 63),
            ("Text21Site", 63),
            ("Text22Site", 63),
            ("Text23Site", 63),
            ("Text24Site", 63),
        ):
            shape(region, region, size)

        # Keep object and stack offsets tied to verified memory operands.
        def take(label, parent, pos, width):
            start = fn("WideFlag_"+parent)+pos
            fields["WideFlag_"+label] = int.from_bytes(im.img[start:start+width], "little")
            return fields["WideFlag_"+label]
        take("DlcFlags", "Dlc", 59, 1)
        take("TimedKey", "STimed", 110, 4)
        take("TimedText", "STimed", 81, 4)
        take("RelationKey", "RSet", 162, 4)
        take("RelationText", "RTimed", 199, 4)
        take("ReadRelKey", "Rel", 84, 4)
        take("ReadRelText", "Rel", 48, 4)
        take("DaysKey", "Days", 80, 4)
        take("DaysText", "Days", 44, 4)
        take("NameToken", "ReadDays", 56, 4)
        take("DateToken", "ReadDate", 40, 4)
        take("FixedOne", "Days", 152, 4)
        take("DateArray", "Load", 895, 1)
        take("DaysArray", "Load", 911, 1)
        take("IDArray", "Load", 879, 1)
        take("Dates", "Set", 146, 1)
        take("RelFlags", "RSet", 176, 1)
        take("SpeciesCount", "Equal", 317, 4)
        take("ReadNameSP", "Load", 94, 1)
        take("ReadDateBP", "Load", 899, 4)
        take("ReadDaysSP", "Load", 916, 1)
        take("WriteDaysBP", "Write", 191, 4)
        take("HasDI", "Has", 103, 1)
        take("HasSI", "Has", 110, 1)
        take("DaysDI", "Days", 96, 1)
        take("DaysSI", "Days", 167, 1)
        # Common Assign is shared with variables, targets and several
        # unrelated classes. Require the assign/execute pair and derive
        # the unique dispatch slot from all their vtables.
        for family, label in (("Effect","SSet"), ("Trigger","Has")):
            execute = struct.pack("<Q", im.ib+fn("WideFlag_"+label))
            assign = struct.pack("<Q", im.ib+fn("NameClass_Assign"+family))
            slot = result["fields"]["NameClass_"+family+"AssignOffset"]
            hits = []
            for m in re.finditer(re.escape(execute), im.img):
                if m.start() % 8: continue
                for j in range(0, 128, 8):
                    v = m.start()-j+slot
                    if im.img[v:v+8] == assign:
                        hits.append(j)
            if len(hits) != 31: raise Fail(f"shared flag dispatch {family}")
            fields["WideFlag_"+family+"Slot"] = one("flag dispatch "+family, hits)

        # In all 25 variable-then-date paths, RBX holds the root
        # and the first sign-extended load is the flag array length.
        for i in range(25):
            k = "WideFlag_Text%02d" % i
            pc = fn(k+"Site")
            ins = list(im.disasm_fn(fn(k), 0x200))
            counts = [x.disp for x in ins if x.address >= im.ib+pc and x.mnemonic == "movsxd"
                      and x.op_str.startswith("rax, dword ptr [rbx + ")]
            fields[k+"Flags"] = one(k, counts) - result["fields"]["CPdxIntegerFlags_count"]
        return fields, {}, {}

    group("script overflow flag records", wide_flag_layout)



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
    prescripted = None
    if design_db is not None:
        text = im.img[im.text0:im.text1]
        for m in re.finditer(rb"[\x48\x4C]\x8B(.)(....)", text, re.S):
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
                # A copy assignment can also take the design in RCX. The empire
                # list checks the boolean result and skips unplayable entries.
                playable = next(((tgt(i), n) for n, i in reversed(calls)
                                 if ctor and ctor[1] < n < regen[1] and n + 2 < len(ins)
                                 and (ins[n + 1].mnemonic, ins[n + 1].op_str) in
                                     (("test", "al, al"), ("cmp", "al, 0"))
                                 and ins[n + 2].mnemonic in ("je", "jne")
                                 and (re.match(r"^rcx, qword ptr \[rax \+ r\w+\*8\]$", ins[n - 1].op_str)
                                      or (design_reg and ins[n - 1].mnemonic == "mov" and ins[n - 1].op_str == f"rcx, {design_reg}"))), None)
                if ctor: got["ctor"] = ctor
                if dtor: got["dtor"] = dtor
                if playable: got["playable"] = playable
        if set(got) == {"valid", "regen", "ctor", "dtor", "playable"}:
            prescripted = prescripted_design_array(ins, got["playable"][1])
            if prescripted is not None:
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
            "signature": "void (*)(void* fake_country)  -- country id at +8 (4.6.2)"}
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
            if prescripted is None or prescripted == got["user"]:
                failures.append("empire design list: no distinct prescripted array feeding IsPlayable")
            else:
                result["fields"]["CEmpireDesignDatabase_prescripted"] = prescripted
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

    perf_layouts(im, funcs, globs, result, failures, tokens)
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
