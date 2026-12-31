"""Stage 2c: locate engine functions that the bridge calls directly and the stellaris-perf plugin
hooks, by structural fingerprint.

Some values are computed rather than stored (e.g. an agenda's cost scales with empire size), so
the bridge has to call the engine function. Each entry below describes the function the way the
Linux decompile shows it. A fingerprint must match exactly one function, otherwise the stage fails
instead of guessing. Rule kinds (one per entry):

  * pattern / prefilter / prefilter_bytes / window: an ordered list of (regex, endswith-needle) over
    the first `window` instructions of a 16-byte-aligned function containing the prefilter
    immediates / bytes; `max_len` bounds the straight-line length, `reject` drops look-alikes,
    `identical_ok` accepts byte-identical linker copies, `follow_call` returns the first (or "last")
    call instead. Needles and prefilters may use ${Name} (a located function's absolute address)
    and ${ent:Class::field} (an entity offset from sdk.json). `filters` (below) narrow the matches.
  * strings (+ require, + filters): the function referencing every given C string.
  * mnemonics + min_rdata_refs: the first mnemonics of a function referenced that often from .rdata.
  * call_near: the call next to an anchor inside the function that references the given strings.
  * free_thunk: the most called `jmp` thunk whose chain ends in the CRT's free (the function that
    starts `test rcx,rcx; je` and passes rcx to HeapFree).
  * call_in: the call next to an anchor inside a located function ("from"; "helper:<name>" names a
    helper from sdk.json; or a command's vtable slot), or its "call_index"-th direct call;
    "preceded_by" skips calls whose previous three instructions (joined by " | ") do not match
    that regex.
  * vtable_call / vtable_ref: through a command's or a serializer class's vtable.
  * caller_of: the one function calling (with via_jmp: tail-jumping to) a located one; the dict
    form takes filters.
  * callee_of: the one direct callee of a located function that passes the filters; `pick`
    (lowest / highest / largest) chooses among several.
  * common_callee: the one function called by every function listed in `of`.
  * tail_target: the function a located one tail-jumps to.
  * vtable_sibling: the function `delta` slots from a located one in every vtable holding it
    (filters and `pick` apply when the vtables disagree).
  * call_seq: the function at position `capture` of the sequence of consecutive calls (named or
    null) that follows every call to the first one within `within` instructions.
  * node_invalidator: the small InvalidateModifier-shaped function working on the node whose offset
    a located function uses before its own InvalidateChildren call.
  * site: the index-th call instruction to a located target inside a located function (emitted in
    sdk::site, not sdk::fn; a return address is the site + 5). With `indirect` instead of `target`: the
    one virtual call (`call qword ptr [...]`, at least `min_size` bytes long) whose surroundings match
    that regex, written as the `before` instructions ahead of it, " @ ", then the call and the `after`
    instructions behind it (each list joined by " | ").

Filters: exclude, min_instr / max_instr, calls ({name: exact count} or [names] each called at least
once), calls_total, calls_distinct, called_from, min_callers / max_callers, min_lea_refs,
min_rdata_refs, tail_call, require. A rule may reference the rules above it only; "emit": False
keeps a helper rule out of the header. Function bodies are chunk-aware (every .pdata entry chained to
the function).

Usage: python tools/sdk_dumper/functions.py   -> out/functions.json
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

wx = runpy.run_path(str(HERE / "win_extract.py"), run_name="sdk_functions")
Image, EXE = wx["Image"], wx["EXE"]

FUNCTIONS = {
    "CCouncilAgenda_GetCost": {
        "linux": "CCouncilAgenda::GetCost(CCountry const*, CString*) const",
        # MSVC: rcx = this, rdx = CFixedPoint* result, r8 = country, r9 = CString* reason
        "signature": "int64_t* (*)(void* agenda, int64_t* out_cost, void* country, void* reason)",
        # empire size * 100000, then modifier scan for 0x143 (size base) and 0x144 (cost mult)
        "pattern": [(r"^imul ", "0x186a0"), (r"^cmp ", "0x143"), (r"^cmp ", "0x144")],
        "prefilter": [0x186A0, 0x143, 0x144],
        "window": 60,
        # a GUI controller (a virtual, never called directly) inlines the same computation
        "filters": {"min_callers": 2},
    },
    "GetPlayerCountry": {
        "linux": "GetPlayerCountry()",
        # the country the local human plays (or observes): CGameState::GetLocalObserved on
        # g_CurrentGameState with g_AllowGetPlayer raised around the call
        "signature": "void* (*)()",
        "pattern": [(r"^movzx ebx, byte ptr \[rip \+ 0x", ""), (r"^mov byte ptr \[rip \+ 0x[0-9a-f]+\], 1$", ""),
                    (r"^mov rcx, qword ptr \[rip \+ 0x", ""), (r"^call 0x", ""),
                    (r"^mov byte ptr \[rip \+ 0x[0-9a-f]+\], bl$", "")],
        "prefilter_bytes": [b"\x0F\xB6\x1D"],  # movzx ebx, byte ptr [rip + x]
        "window": 12,
        "max_len": 14,
    },
    "CConsole_RunCommandNow": {
        "linux": "CConsole::RunCommandNow(CString const&)",
        # rcx = CConsole::_pInstance, rdx = CString const* (the whole command line)
        "signature": "void (*)(void* console, const void* command_cstring)",
        # appends the line to console_history.txt; the constructor also opens that file but
        # does not start with the history-size check `cmp dword ptr [rcx + 0x50], 1`
        "strings": ["console_history.txt"],
        "require": [r"cmp dword ptr \[rcx \+ 0x50\], 1"],
    },
    # --- perf hooks (bridge perf_tweaks): opinion and scripted game-rule memoization per tick
    "CGameState_HandleTurnTick": {
        "linux": "CGameState::HandleTurnTick(CPdxArray<unsigned long long, int> const&)",
        # rcx = game state, rdx = commands of this turn
        "signature": "void (*)(void* game_state, void* commands)",
        "strings": ["It is a new day: "],
        # 4.6.0: a four-argument logger with two callers also references the string; the tick has one
        "filters": {"max_callers": 1},
    },
    "CCountry_CalcOurOpinionOfOtherNoScopeCopy": {
        "linux": "CCountry::CalcOurOpinionOfOtherNoScopeCopy(CCountry const*, CEventScope const&, CString*) const",
        "signature": "int (*)(const void* country, const void* other, const void* scope, void* reason)",
        # builds the opinion breakdown text with these keys; only this function references them
        "strings": ["IMPERIAL_AUTHORITY_ENVOY_OPINION", "IMPROVE_RELATIONS_VALUE"],
    },
    "CCountry_CalcOurOpinionOfOther": {
        "linux": "CCountry::CalcOurOpinionOfOther(CCountry const*, CString*) const",
        # rcx = this country, rdx = other country, r8 = CString* breakdown (nullptr when none)
        "signature": "int (*)(const void* country, const void* other, void* reason)",
        # the only caller of NoScopeCopy: builds the two country scopes and forwards
        "caller_of": "CCountry_CalcOurOpinionOfOtherNoScopeCopy",
    },
    "CScriptedRule_Evaluate": {
        "linux": "CScriptedRule::Evaluate(CEventScope&, CString*, CScriptedRule::EShowTooltip, bool) const",
        # rcx = rule, rdx = scope, r8 = CString* reason (nullptr when none), r9b = EShowTooltip
        "signature": "bool (*)(const void* rule, void* scope, void* reason, uint8_t show_tooltip, bool flag)",
        # script-profiler name "CGameRules::" + rule + ".Evaluate"; CWeightedRule::Evaluate and the
        # country-as-this variant build the same name but take no enum in r9b / no trigger at +8
        "strings": ["CGameRules::", ".Evaluate"],
        "require": [r"movzx esi, r9b", r"lea rcx, \[r14 \+ 8\]"],
    },
    "CSpeciesRightBase_IsPotential": {
        "linux": "CSpeciesRightBase::IsPotential(CCountry const*, CSpecies const*) const",
        # this = species right type + 0x40
        "signature": "bool (*)(void* right_base, void* country, void* species)",
        # script-profiler scope name "species_right." + key + ".potential"
        "strings": ["species_right.", ".potential"],
    },
    "CSpeciesRightBase_IsAllowed": {
        "linux": "CSpeciesRightBase::IsAllowed(CCountry const*, CSpecies const*, CString*) const",
        "signature": "bool (*)(void* right_base, void* country, void* species, void* reason_cstring)",
        "strings": ["species_right.", ".allow"],
    },
    # --- events: CEventWindow::Setup / GetToolTip are found by their GUI strings; the engine
    # functions they call are picked by position relative to an anchor instruction.
    "CEvent_GetTitle": {
        "linux": "CEvent::GetTitle(CEventScope const&) const",
        # MSVC: rcx = event, rdx = CString* out, r8 = scope; returns out
        "signature": "void* (*)(void* event, void* out_cstring, void* scope)",
        "call_near": {"strings": ["event_option_offset", "event_window_option_entry", "description_frame"],
                      "anchor": '"Title"', "pick": "last_call_before"},
    },
    "NEventWindowUtil_GetEventWindowDesc": {
        "linux": "NEventWindowUtil::GetEventWindowDesc(CEvent const&, CEventScope const&)",
        "signature": "void* (*)(void* out_cstring, void* event, void* scope)",
        "call_near": {"strings": ["event_option_offset", "event_window_option_entry", "description_frame"],
                      "anchor": '"description_frame"', "pick": "last_call_before"},
    },
    "CEventOption_GetDescForOptionAtIndex": {
        "linux": "CEventOption::GetDescForOptionAtIndex(CEventScope const&, bool, CPdxArray<std::shared_ptr<CEventOption>, int> const&, int, CEffect const*, bool)",
        # the effect tooltip of one event option (CEvent::GetEffectDescription is inlined)
        "signature": "void* (*)(void* out_cstring, void* scope, bool, void* options_array, int index, void* effect, bool)",
        "call_near": {"strings": ["event_option_button", "coop_event_option_selected_by_other"],
                      "anchor": r"lea r9, \[rax \+ 0x620\]", "pick": "first_call_after"},
    },
    "CEventWindow_PostEventOptionSelection": {
        "linux": "CEventWindow::PostEventOptionSelection(int)",
        # rcx = event window (as listed at [idler + 0x170]); forwards to
        # COpenPlayerEvent::PostEventOptionSelection, then logs the "selected_event_option" analytics event
        "signature": "void (*)(void* event_window, int option_index)",
        "strings": ["selected_event_option"],
        # several event views post option selections; this one looks the open player event up by id
        "require": [r"cmp dword ptr \[r\w+ \+ 0x180\], eax"],
    },
    "COutlinerPlanetStatusController_ShouldShowStatusFrame": {
        "linux": "COutlinerPlanetStatusController::ShouldShowStatusFrame(EOutlinerPlanetStatusFrame, CColony const&, TPdxRef<CCountry>, EPlanetBuildingOwnerType)",
        # rcx = controller (only frame 1 touches it: a growth-data map at +0x10), edx = frame,
        # r8 = colony, r9d = country id, [rsp+0x28] = owner type. Frames: 0 construction slot,
        # 1 clearable blocker, 2 capital upgrade, 5 unemployment, 6 excess civilians,
        # 7 overcrowding, 10 low stability.
        "signature": "bool (*)(void* controller, int frame, void* colony, uint32_t country, int owner_type)",
        # a 15-way jump table whose unemployment case tests colony flag bit 1 (+0x1210)
        "pattern": [(r"^cmp edx", "0xe"), (r"^jmp", "rdx"), (r"^mov eax, dword ptr \[rdi", "0x1210]")],
        "prefilter": [0x1210, 0x1158],
        "window": 40,
    },
    "PdxLocalize_OneParam": {
        "linux": "PdxLocalize<char const(&)[N], CString const&>(key, param_name, value)",
        # rcx = CString* out, rdx = key view {const char*, int32 len, u8}, r8 = param name
        # (strlen'd at run time, so any name works), r9 = CString const& value
        "signature": "void* (*)(void* out_cstring, const void* key_view, const char* param, const void* value_cstring)",
        "call_near": {"strings": ["OUTLINER_PLANET_BLOCKADED", "OUTLINER_PLANET_OCCUPIED"],
                      "anchor": '"BLOCKADER"', "pick": "first_call_after"},
    },
    "CPersistentName_BuildString": {
        "linux": "CPersistentName::BuildString() const",
        # MSVC: rcx = CPersistentName (e.g. CFleet::name), rdx = CString* out; returns out.
        # Found through CFleet::GetLocalizedName (a CFleet vtable thunk): add rcx, <name - base>;
        # mov rbx, rdx; call BuildString.
        "signature": "void* (*)(const void* persistent_name, void* out_cstring)",
        "pattern": [(r"^add rcx", "0x3a0"), (r"^mov rbx", "rdx"), (r"^call", "")],
        "prefilter": [0x3A0],
        "window": 6,
        "follow_call": True,
    },
    "CArmy_CalcMilitaryPower": {
        "linux": "CArmy::CalcMilitaryPower() const",
        # MSVC: rcx = army, rdx = CFixedPoint* out (x100000); returns out
        "signature": "int64_t* (*)(const void* army, int64_t* out)",
        # CArmy::GetToolTip: power, then its formatting, then "ARMY_MILITARY_POWER_TIP"
        "call_near": {"strings": ["ARMY_MILITARY_POWER_TIP", "ARMY_NO_MORALE", "ARMY_NO_POP_LIMIT"],
                      "anchor": '"ARMY_MILITARY_POWER_TIP"', "pick": "last_call_before", "skip": 1},
    },
    "CArmyType_CalcMorale": {
        "linux": "CArmyType::CalcMorale(CModifier const*) const",
        # MSVC: rcx = army type, rdx = CFixedPoint* out, r8 = the army's CModifier; the army's
        # maximum morale (CArmy::CalcMaxMorale passes CArmy's modifier)
        "signature": "int64_t* (*)(const void* army_type, int64_t* out, const void* modifier)",
        # CArmy::GetToolTip: after the has_morale test, a formatting call, then CalcMorale
        "call_near": {"strings": ["ARMY_MILITARY_POWER_TIP", "ARMY_NO_MORALE", "ARMY_NO_POP_LIMIT"],
                      "anchor": r"cmp byte ptr \[rdi \+ 0x33d\], 0", "occurrence": 0,
                      "pick": "first_call_after", "skip": 1},
    },
    "CFleet_BuildOrdersString": {
        "linux": "CFleet::BuildOrdersString(bool, bool) const",
        # MSVC: rcx = fleet, rdx = CString* out, r8b, r9b (the outliner fleet entry passes 1, 0);
        # the fleet's current orders as the game describes them ("NO_ORDERS" when idle)
        "signature": "void* (*)(const void* fleet, void* out_cstring, bool, bool)",
        "strings": ["NO_ORDERS", "FLEETORDER_TOP_LEVEL_TEXT", "ORDERS_LEFT"],
    },
    "CCountry_CalcTotalCivicPoints": {
        "linux": "CCountry::CalcTotalCivicPoints() const",
        # rcx = country; GOVERNMENT_CIVIC_POINTS_BASE plus the country's civic points modifier (0x11F)
        "signature": "int (*)(const void* country)",
        "pattern": [(r"^cmp dword ptr", "0x11f"), (r"^movabs", "0x29f16b11c6d1e109"), (r"^add edx, dword ptr \[rip", "]")],
        "prefilter": [0x11F],
        "window": 30,
    },
    "CCountry_CanChangeGovernment": {
        "linux": "CCountry::CanChangeGovernment(CString*) const",
        # rcx = country, rdx = CString* reason (reform cooldown, unity for the reform cost)
        "signature": "bool (*)(const void* country, void* reason_cstring)",
        # the first thing CChangeGovernmentCommand::IsValid (vtable slot 8) calls
        "vtable_call": {"command": "change_government", "slot": 8, "call_index": 0},
    },
    "CCountry_CalcGovernmentReformCost": {
        "linux": "CCountry::CalcGovernmentReformCost() const",
        # rcx = country, rdx = CFixedPoint* out: 0 under game rule 0xD9, else
        # empire_size * GOVERNMENT_CHANGE_EMPIRE_SIZE_MULT (unity)
        "signature": "int64_t* (*)(const void* country, int64_t* out)",
        "pattern": [(r"^mov edx", "0xd9"), (r"^call", ""), (r"^mov qword ptr \[rbx\], 0", "0"),
                    (r"^movsxd rax, dword ptr \[rdi", "]"), (r"^imul rax, qword ptr \[rip", "]")],
        "prefilter": [0xD9],
        "window": 24,
    },
    "SEthicGovernmentConfiguration_ctor_country": {
        "linux": "SEthicGovernmentConfiguration::SEthicGovernmentConfiguration(CCountry const*)",
        # rcx = this (0x98-byte struct), rdx = country; forwards (country, founder species)
        "signature": "void* (*)(void* config, const void* country)",
        "pattern": [(r"^mov r9, rdx", ""), (r"^mov edx, dword ptr \[rdx", "]"), (r"^cmp dword ptr \[r8 \+ 0x10\], edx", ""),
                    (r"^mov rdx, r9", ""), (r"^mov rcx, rbx", ""), (r"^call", "")],
        "prefilter_bytes": [b"\x4C\x8B\xCA"],  # mov r9, rdx
        "window": 26,
        "max_len": 30,
    },
    "SEthicGovernmentConfiguration_dtor": {
        "linux": "SEthicGovernmentConfiguration::~SEthicGovernmentConfiguration()",
        "signature": "void (*)(void* config)",
        # frees its CPdxArrays (ship categories +0x68, traits +0x50, civics +0x28, ethics +0x8)
        "pattern": [(r"^mov qword ptr \[rcx \+ 0x68\], rax", ""), (r"^mov rbx, rcx", ""),
                    (r"^mov dword ptr \[rcx \+ 0x7c\], edi", ""), (r"^mov rcx, qword ptr \[rcx \+ 0x70\]", ""),
                    # the civics array at +0x28 tells it from look-alike destructors
                    (r"^mov rcx, qword ptr \[rbx \+ 0x30\]", ""), (r"^mov qword ptr \[rbx \+ 0x28\], rax", "")],
        "prefilter_bytes": [b"\x48\x89\x41\x68\x48\x8B\xD9\x89\x79\x7C"],
        "window": 32,
    },
    "CGovernmentCivicType_IsPossible": {
        "linux": "CGovernmentCivicType::IsPossible(SEthicGovernmentConfiguration const&, EModdableCivicCondition, CCountry const*, CString*) const",
        # rcx = civic, rdx = config, r8w = condition flags (1 = can add, 2 = can remove),
        # r9 = country, [rsp+0x28] = CString* reason (the civic's requirements, with trigger icons)
        "signature": "bool (*)(const void* civic, const void* config, uint16_t flags, const void* country, void* reason)",
        # registers vary by build (4.6.2: ebp / rsi instead of esi / rbp)
        "pattern": [(r"^movzx e(?:si|bp), r8w", ""), (r"^mov r15, rdx", ""), (r"^mov r(?:bp|si), rcx", ""),
                    (r"^lea rcx, \[r(?:bp|si) \+ 0x248\]", "")],
        "prefilter": [0x248],
        "window": 40,
    },
    "CStrategicResource_GetMaximumForCountry": {
        "linux": "CStrategicResource::GetMaximumForCountry(CCountry const&) const",
        # MSVC: rcx = resource, rdx = CFixedPoint* out, r8 = country; the storage cap
        # (only meaningful when the resource's base maximum at +0x110 is >= 0)
        "signature": "int64_t* (*)(const void* resource, int64_t* out, const void* country)",
        "call_near": {"strings": ["RESOURCES_STORED_MAX", "RESOURCES_STORED"],
                      "anchor": '"RESOURCES_STORED_MAX"', "pick": "last_call_before"},
    },
    "CSpecialProjectInstance_IsSpeciesModification": {
        "linux": "CSpecialProjectInstance::IsSpeciesModification() const",
        # rcx = project: has species/colony pairs and the first pair's species is sapient
        "signature": "bool (*)(const void* project)",
        "pattern": [(r"^cmp dword ptr \[rcx \+ 0x", "], 0"), (r"^xor al, al", ""), (r"^ret", ""),
                    (r"^mov rax, qword ptr \[rcx \+ 0x", "]"), (r"^mov r8d, dword ptr \[rax \+ 8\]", ""),
                    (r"^movzx eax, byte ptr \[rax \+ 0x", "]"), (r"^and al, 1", ""), (r"^ret", "")],
        "reject": [r"^not al"],  # IsUplift is the same function with the flag inverted
        "prefilter_bytes": [b"\x44\x8B\x40\x08\x41\x8B\xC0\x25\xFF\xFF\xFF\x00"],
        "max_len": 4,
        "window": 30,
    },
    "CSpecialProjectInstance_IsUplift": {
        "linux": "CSpecialProjectInstance::IsUplift() const",
        # rcx = project: has species/colony pairs and the first pair's species is not sapient
        "signature": "bool (*)(const void* project)",
        "pattern": [(r"^cmp dword ptr \[rcx \+ 0x", "], 0"), (r"^xor al, al", ""), (r"^ret", ""),
                    (r"^mov rax, qword ptr \[rcx \+ 0x", "]"), (r"^mov r8d, dword ptr \[rax \+ 8\]", ""),
                    (r"^movzx eax, byte ptr \[rax \+ 0x", "]"), (r"^not al", ""), (r"^and al, 1", ""), (r"^ret", "")],
        "prefilter_bytes": [b"\x44\x8B\x40\x08\x41\x8B\xC0\x25\xFF\xFF\xFF\x00"],
        "max_len": 4,
        "window": 30,
    },
    "CCountry_GetIntelLevel": {
        "linux": "CCountry::GetIntelLevel(CGalacticObject const*) const",
        # rcx = country, rdx = system: EIntelLevel 0..4 (4 under the reveal cheat or for countries
        # that always have full intel; else the per-system byte, floored at 2 without fog of war)
        "signature": "uint8_t (*)(const void* country, const void* system)",
        "pattern": [(r"^shr rcx, 0x16", ""), (r"^test cl, 1", ""), (r"^and eax, 0xffffff", ""),
                    (r"^movzx r8d, byte ptr \[rcx \+ rax\]", ""), (r"^mov r8b, 4", ""), (r"^shr rcx, 0x15", "")],
        "prefilter_bytes": [b"\x48\xC1\xE9\x16\xF6\xC1\x01"],
        "window": 45,
    },
    "CCountry_HasAutoSurveyedSystem": {
        "linux": "CCountry::HasAutoSurveyedSystem(CGalacticObject const*) const",
        # rcx = country, rdx = system: true without the survey game rule or for the system owner
        "signature": "bool (*)(const void* country, const void* system)",
        # CCountry::CanSurveyDepositHolder: holder->GetSystem(), then HasAutoSurveyedSystem,
        # then _HasSurveyedDepositHolder ("already surveyed" if either)
        "call_near": {"strings": ["CAN_SURVEY_ALREADY_SURVEYED"], "anchor": r"^call qword ptr \[rax \+ 0x80\]",
                      "occurrence": 0, "pick": "first_call_after"},
    },
    "CCountry_HasSurveyedDepositHolder": {
        "linux": "CCountry::_HasSurveyedDepositHolder(CDepositHolder const*) const",
        # rcx = country, rdx = CDepositHolder (a planet's is at planet + 0x20)
        "signature": "bool (*)(const void* country, const void* deposit_holder)",
        "call_near": {"strings": ["CAN_SURVEY_ALREADY_SURVEYED"], "anchor": r"^call qword ptr \[rax \+ 0x80\]",
                      "occurrence": 0, "pick": "first_call_after", "skip": 1},
    },
    "CColony_CalcColonizationProgressPerc": {
        "linux": "CColony::CalcColonizationProgressPerc() const",
        # rcx = colony, rdx = CFixedPoint* out: colony pops / NDefines::NPop::COLONY_POPS_REQUIRED
        # (0..1 as a fixed point; the outliner shows it x100). Only meaningful while the colony is
        # under colonization (its colonizing_species is a real species).
        "signature": "int64_t* (*)(const void* colony, int64_t* out)",
        # CPlanetView::UpdatePlanetTopBar: after the COLONIZING_PLANET / SETTLING_PLANET title
        # (localize, change string, free) comes the progress call
        "call_near": {"strings": ["SETTLING_PLANET", "COLONIZING_PLANET"], "anchor": r'; "COLONIZING_PLANET"$',
                      "occurrence": 0, "pick": "first_call_after", "skip": 3},
    },
    "NHabitability_CalcHabitability": {
        "linux": "NHabitability::CalcHabitability(CSpecies const&, CColonyCarrier const&, CCountry const&, CPlanetClass const&, CPopGroup const*, CModifier const*)",
        # rcx = CFixedPoint* out (0..1 x100000), rdx = species, r8 = colony carrier (planet + 0x20),
        # r9 = country (whose modifiers apply), then planet class (carrier + 0x128), pop group, modifier
        "signature": "int64_t* (*)(int64_t* out, const void* species, const void* carrier, const void* country, const void* planet_class, const void* pop_group, const void* modifier)",
        # the (CPopGroup, CColonyCarrier, CModifier) overload: species of the pop group, the
        # carrier's planet class at +0x128, then its only call is the core
        "pattern": [(r"^mov rax, qword ptr \[rbx \+ 0x128\]", ""), (r"^mov r8, rbx", ""),
                    (r"^mov qword ptr \[rsp \+ 0x30\], 0", ""), (r"^call", "")],
        "prefilter_bytes": [b"\x48\x8B\x83\x28\x01\x00\x00"],
        "max_len": 40,
        "window": 30,
        "follow_call": True,
    },
    "CColony_CalcMaxBuildings": {
        "linux": "CColony::CalcMaxBuildings(CZone const&, EPlanetBuildingOwnerType, CCountry const&) const",
        # rcx = colony, rdx = zone, r8d = owner type (0 = the colony owner), r9 = country;
        # the zone's building slot count as the planet view shows it
        "signature": "int (*)(const void* colony, const void* zone, int owner_type, const void* country)",
        "pattern": [(r"^mov rbp, rcx", ""), (r"^mov r14, r9", ""), (r"^mov rcx, qword ptr \[rcx \+ 0x10f8\]", ""),
                    (r"^mov ebx, r8d", ""), (r"^mov rdi, rdx", ""), (r"^call", ""), (r"^sub r11d, 1", "")],
        "prefilter": [0x10F8],
        "window": 20,
    },
    "CFleetManagerView_Update": {
        "linux": "CFleetManagerView::Update()",
        # rcx = view; the fleet manager window's per-frame update (template grid, reinforce calc)
        "signature": "void (*)(void* view)",
        # the template grid entry shares FLEET_MANAGER_NEW_TEMPLATE but not NAVY_LIMIT_VALUE
        "strings": ["FLEET_MANAGER_NEW_TEMPLATE", "NAVY_LIMIT_VALUE"],
    },
    "CHasFlagTrigger_ActualEvaluate": {
        "linux": "CHasFlagTrigger::ActualEvaluate(CEventScope&) const",
        # rcx = trigger, rdx = scope. Shared by all 30 has_*_flag trigger vtables. Static flag id
        # (u16) and the dynamic base-name size are trigger members; the container comes from the
        # virtual GetFlags(trigger, scope)
        "signature": "bool (*)(const void* trigger, void* scope)",
        # MSVC splits it: the aligned .pdata chunk is only the first 14 bytes, so the prefilter sits there
        "pattern": [(r"^cmp qword ptr \[rcx \+ 0x[0-9a-f]+\], 0$", ""), (r"^call 0x", ""),
                    (r"^movzx ebx, word ptr \[rsp", ""), (r"^movzx ebx, word ptr \[rcx \+ 0x", ""),
                    (r"^call qword ptr \[rax \+ 0x[0-9a-f]+\]$", ""), (r"^movsxd rcx, dword ptr \[rax \+ 0x[0-9a-f]+\]$", ""),
                    (r"^mov rax, qword ptr \[rax \+ 0x[0-9a-f]+\]$", ""), (r"^cmp word ptr \[rax\], bx$", "")],
        "prefilter_bytes": [b"\x40\x53\x48\x83\xEC\x30\x48\x83\xB9"],  # push rbx; sub rsp,30h; cmp qword [rcx+disp32],
        "window": 40,
    },
    "CPdxIntegerFlags_UpdateFlags": {
        "linux": "CPdxIntegerFlags::UpdateFlags()",
        # rcx = flags container; daily expiry: for i = count-1..0, if days[i] > -1 and --days[i] == 0,
        # swap-remove i. Runs in the parallel DailyUpdate flag tasks
        "signature": "void (*)(void* flags)",
        "pattern": [(r"^mov esi, dword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^sub esi, 1$", ""),
                    (r"^mov rcx, qword ptr \[rbx \+ 0x[0-9a-f]+\]$", ""), (r"^mov eax, dword ptr \[rcx \+ rdi\]$", ""),
                    (r"^cmp eax, -1$", ""), (r"^jle", ""), (r"^sub eax, 1$", ""), (r"^mov dword ptr \[rcx \+ rdi\], eax$", "")],
        "prefilter_bytes": [b"\x83\xEE\x01\x0F\x88"],  # sub esi,1; js rel32
        "window": 20,
    },
    "CModifierNodeManager_Update": {
        "linux": "NModifierNode::CModifierNodeManager<CModifier, EModifierNodeCategory>::Update()",
        # rcx = manager. The modifier graph flush: returns if batched or busy; if anything was
        # invalidated, runs the parallel graph job over every dirty node with the RNG forbidden
        "signature": "void (*)(void* mgr)",
        "pattern": [(r"^cmp byte ptr \[rcx \+ 0x[0-9a-f]+\], 0$", ""), (r"^xchg byte ptr \[rcx \+ 0x[0-9a-f]+\], al$", ""),
                    (r"^xchg byte ptr \[rcx \+ 0x[0-9a-f]+\], al$", ""), (r"^lea r14, \[rcx \+ 0x[0-9a-f]+\]$", ""),
                    (r"^mov byte ptr \[rip \+ 0x[0-9a-f]+\], 1$", ""), (r"^call", ""), (r"^mov ebx, dword ptr \[rax \+ 0x", "]"),
                    (r"^or ebx, 2$", "")],
        "prefilter_bytes": [b"\x83\xCB\x02"],  # or ebx, 2 (the flag offsets move between patches)
        "window": 36,
    },
    "CRandomLog_Get": {
        "linux": "CRandomLog::Get() (the random-number log whose config the flush ORs with 2)",
        "signature": "void* (*)()",
        # the first direct call in CModifierNodeManager::Update
        "pattern": [(r"^cmp byte ptr \[rcx \+ 0x[0-9a-f]+\], 0$", ""), (r"^xchg byte ptr \[rcx \+ 0x[0-9a-f]+\], al$", ""),
                    (r"^xchg byte ptr \[rcx \+ 0x[0-9a-f]+\], al$", ""), (r"^lea r14, \[rcx \+ 0x[0-9a-f]+\]$", ""),
                    (r"^mov byte ptr \[rip \+ 0x[0-9a-f]+\], 1$", ""), (r"^call", ""), (r"^mov ebx, dword ptr \[rax \+ 0x", "]"),
                    (r"^or ebx, 2$", "")],
        "prefilter_bytes": [b"\x83\xCB\x02"],
        "window": 36,
        "follow_call": True,
    },
    "CModifierNodeManager_AddInvalid": {
        "linux": "(inlined) CModifierNodeBase::Invalidate -> per-thread invalid-id set insert",
        # rcx = manager, edx = node id, r8d = node category. The only writer of the manager's
        # "has invalid" byte; the 209 inlined Invalidate copies all end here
        "signature": "void (*)(void* mgr, uint32_t node_id, uint32_t category)",
        "pattern": [(r"^add rcx, 0x30$", ""), (r"^call", ""), (r"^xor eax, 0x811c9dc5$", ""),
                    (r"^mov byte ptr \[rdi \+ 0x[0-9a-f]+\], 1$", "")],
        "prefilter": [0x811C9DC5],
        "window": 40,
    },
    "CModifierNodeBase_Update": {
        "linux": "NModifierNode::CModifierNodeBase<CModifier, EModifierNodeCategory>::Update()",
        # rcx = node. On-demand rebuild: under the node mutex, if the dirty byte was set, clear the
        # modifier and run the node's calc (which updates dirty parents first)
        "signature": "void (*)(void* node)",
        "pattern": [(r"^cmp dword ptr \[rcx \+ 8\], -1$", ""), (r"^movzx eax, byte ptr \[rcx \+ 0x[0-9a-f]+\]$", ""),
                    (r"^lea rdi, \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^xchg byte ptr \[rbx \+ 0x[0-9a-f]+\], al$", ""),
                    (r"^call qword ptr \[rax \+ 0x68\]$", "")],
        "prefilter": [0x108, 0x110, 0x150],
        "window": 30,
    },
    "CPdxModifier_AddModifierInternal": {
        "linux": "CPdxModifier<...>::AddModifierInternal(CModifier const&, CPdxPooledModifierAllocator<CModifier>&, CFixedPoint, ModifierCategory, ModifierCategory, CPdxModifierName const*)",
        # rcx = dst modifier, rdx = src; the merge (read here only for the CModifier layout)
        "signature": "void (*)(void* dst, const void* src, void* alloc, int64_t mult, uint32_t incl, uint32_t excl, const void* const* name)",
        "pattern": [(r"^call qword ptr \[rax \+ 0x40\]$", ""), (r"^imul rcx, rax, 0xb0$", ""), (r"^cmp rbx, 0x186a0$", ""),
                    (r"^call", ""), (r"^call", "")],
        "prefilter": [0x186A0, 0xB0],
        "window": 60,
    },
    "CGameState_UpdateShipParallel": {
        "linux": "(anonymous namespace)::UpdateShipParallel(CPdxArray const&, CPdxUnorderedMap const&), called by CGameState::MicroUpdate",
        # one random number per ship, then the parallel-for over every SHIP each micro tick (CShip::MicroUpdateParallel
        # through CShipUpdateParallelFunc); its partition (task count and chunk size) is inlined here (anchors.py:
        # UpdateShipParallel_GrainClamp). The Windows build has both arguments as statics
        "signature": "void (*)(void* game_state)",
        "strings": ["UpdateShipParallel, created %d random values, last one is %d"],
    },
    "CEventTarget_GetScope": {
        "linux": "CEventTarget::GetScope(CEventScope const&, char const*) const",
        # rcx = target, rdx = CEventScope* out (hidden return, copy-constructed from the input),
        # r8 = input scope, r9 = location string for error logs. Every scope switch (owner, from,
        # prev, event_target:x, ...) resolves here
        "signature": "void* (*)(const void* target, void* out_scope, const void* in_scope, const char* location)",
        "strings": ["Undefined event target: %s, location: %s"],
        # the string is also used by 0x1ACBC40; the 0x748-byte frame tells them apart (the flag
        # tests sit too deep in the function for the matcher's scan window)
        "require": [r"sub rsp, 0x748"],
    },
    "CEventScope_Copy": {
        "linux": "CEventScope::Copy(CEventScope const&)",
        # rcx = dst, rdx = src; deep-copies the event target container (+ local_ variables) when the
        # source has one
        "signature": "void (*)(void* dst, const void* src)",
        "pattern": [(r"^cmp r8, 0x8000000$", ""), (r"^mov rbx, qword ptr \[r15 \+ 0x[0-9a-f]+\]$", ""),
                    (r"^mov ecx, 0x58$", "")],
        "prefilter_bytes": [b"\x49\x81\xF8\x00\x00\x00\x08"],  # cmp r8, 0x8000000
        "window": 60,
    },
    "GetDynamicFlag": {
        "linux": "GetDynamicFlag(CEventScope&, CEventTarget const&, CString const&, CString const&, bool)",
        # rcx = u16* out, rdx = scope, r8 = @-target, r9 = base name, [rsp+0x28] = location, [rsp+0x30] = log.
        # Resolves `name@target` (dynamic event targets and flags): a nested GetScope for the target,
        # a CString build of base + decimal id, then a hash lookup in the flag name table
        "signature": "uint16_t* (*)(uint16_t* out, void* scope, const void* target, const void* base, const void* where, bool log)",
        "strings": ["Could not get dynamic flag '%s' with target '%s' in scope: '%s' at %s"],
    },
    "CInGameIdler_SetPaused": {
        "linux": "CInGameIdler::SetPaused(SPauseGameSettings const&)",
        # rcx = idler, rdx = SPauseGameSettings: +0x10 std::string who (MSVC: 16-byte buffer,
        # +0x20 size, +0x28 capacity), +0x30 bool paused, +0x31 source (2 = bypasses the lock
        # a named pauser holds at idler + 0x595)
        "signature": "void (*)(void* idler, const void* settings)",
        "strings": ["Paused changed to %s by %s"],
    },
    "CInGameIdler_SetGameSpeed": {
        "linux": "CInGameIdler::SetGameSpeed(int)",
        # rcx = idler, edx = speed (clamped to 0..5); restarts the tick timer unless paused
        "signature": "void (*)(void* idler, int speed)",
        "pattern": [(r"^cmp byte ptr \[rcx \+ 0x", "], 0"), (r"^mov edi, edx", ""), (r"^mov rbx, rcx", ""),
                    (r"^mov edx, dword ptr \[rcx \+ 0x", "]"), (r"^inc edx", ""), (r"^call", ""),
                    (r"^mov dword ptr \[rbx \+ 0x", "], edi"), (r"^test edi, edi", "")],
        "prefilter_bytes": [b"\x8B\xFA\x48\x8B\xD9"],  # mov edi, edx; mov rbx, rcx
        "max_len": 20,
        "window": 12,
    },
    "CFleetManagerTemplateGridController_Update": {
        "linux": "CFleetManagerTemplateGridController::Update(CPdxArray<TPdxRef<CFleetTemplate>> const&, CContainerWindow*, CStandardGridBox*)",
        # rcx = view + 0x690 (Linux + 0x5c8); returns the selected row or < 0
        "signature": "int (*)(void* controller, const void* templates, void* window, void* grid)",
        # the first call after CFleetManagerView::Update stores its throttle flag (inlined
        # ShouldUpdateExpensiveThisFrame: `(int)(clock * 100) % 8`, `and eax, 0x80000007`)
        "call_near": {"strings": ["FLEET_MANAGER_NEW_TEMPLATE", "NAVY_LIMIT_VALUE"],
                      "anchor": r"^and eax, 0x80000007$", "pick": "first_call_after"},
    },
    "CFleet_CalcMilitaryPower": {
        "linux": "CFleet::CalcMilitaryPower(int) const",
        # rcx = fleet, rdx = CFixedPoint* out (returned in rax), r8d = power type, r9b = forwarded
        # to CShip::CalcMilitaryPower. Sums every ship from scratch; Linux inlines it into
        # CFleet::BuildFleetOffensivePowerString
        "signature": "int64_t* (*)(const void* fleet, int64_t* out, int type, bool flag)",
        "pattern": [(r"^movzx r14d, r9b", ""), (r"^cmp byte ptr \[rcx \+ 0x1280\], 0xa", ""),
                    (r"^movsxd rax, dword ptr \[rcx \+ 0x32c\]", ""), (r"^mov rbx, qword ptr \[rcx \+ 0x320\]", ""),
                    (r"^call", ""), (r"^cmp byte ptr \[rcx \+ 0x1280\], 4", "")],
        "prefilter_bytes": [b"\x80\xB9\x80\x12\x00\x00\x0A"],  # cmp byte ptr [rcx + 0x1280], 0xa
        "window": 70,
    },
    # --- fleet paths: DrawMovementDebugLines ("ETA %.1f days") inlines CFleetMovementManager::
    # CalcPath: it builds a CFleetPath on the stack, computes the path-find settings, calls
    # CFleetPath::Create, then CFleetPath::CalcEstimatedDays, and frees the node array
    "CPlanet_CanColonize": {
        "linux": "CPlanet::CanColonize(CCountry const*, CString*) const",
        # rcx = planet, rdx = country, r8 = CString* reason (nullptr when none); what
        # CFleetColonizePlanetCommand::IsValid asks (with a null reason) before CanQueue
        "signature": "bool (*)(const void* planet, const void* country, void* reason)",
        "strings": ["COLONIZABLE_UNSURVEYED", "COLONIZABLE_INSIDE_OTHER_BORDERS"],
    },
    "CGalacticObject_GetClaimsBy": {
        "linux": "CGalacticObject::GetClaimsBy(CCountry const*) const",
        # rcx = system, rdx = CClaim* out (vtable, owner +8, date +0xC, claims +0x10; returned in
        # rax), r8 = country; a default CClaim (claims 0) when the country has none there
        "signature": "void* (*)(const void* system, void* out_claim, const void* country)",
        # CRemoveSystemClaimCommand::IsValid compares the claims it removes with this first
        "vtable_call": {"command": "remove_system_claim_command", "slot": 8, "call_index": 0},
    },
    # --- ship designs: the designer's own edit path (CShipDesignerBase::SetComponentOnSlot: find
    # the stage's section for the slot, CShipDesignSection::SetComponentOnSlot, then
    # CShipGrowthStage::UpdateResources)
    "CShipDesignerBase_SetComponentOnSlot": {
        "linux": "CShipDesignerBase::SetComponentOnSlot(int, CComponentTemplate const*, CComponentSlot const*, int)",
        # UI only; anchors.py reads the design layout out of it
        "signature": "void (*)(void* designer, int stage, const void* component, const void* slot, int section_slot)",
        "strings": ["designer_add_utility", "designer_add_weapon"],
    },
    "CShipDesignSection_SetComponentOnSlot": {
        "linux": "CShipDesignSection::SetComponentOnSlot(CComponentTemplate const*, CComponentSlot const*)",
        # rcx = section, rdx = component template, r8 = the section template's slot; replaces the
        # component in that slot or inserts one (only if the template's own check passes)
        "signature": "void (*)(void* section, const void* component, const void* slot)",
        # the first call once the section index is found (`cmp r8d, -1`)
        "call_near": {"strings": ["designer_add_utility", "designer_add_weapon"], "anchor": r"^cmp r\w+d, -1$",
                      "pick": "first_call_after"},
    },
    "CShipGrowthStage_UpdateResources": {
        "linux": "CShipGrowthStage::UpdateResources()",
        # rcx = stage; recomputes the stage's cost / upkeep from its hull, sections and components
        "signature": "void (*)(void* stage)",
        "call_near": {"strings": ["designer_add_utility", "designer_add_weapon"], "anchor": r"^cmp r\w+d, -1$",
                      "pick": "first_call_after", "skip": 1},
    },
    "CShipDesign_CalcLongName": {
        "linux": "CShipDesign::CalcLongName()",
        # rcx = design; rebuilds the long name ("<NAME> <ship class>") from the name and hull
        "signature": "void (*)(void* design)",
        "strings": ["LONG_SHIPCLASS_NAME"],
    },
    "CShipGrowthStage_IsValidToSaveForCountry": {
        "linux": "CShipGrowthStage::IsValidToSaveForCountry(EDesignOwner, CCountry const&, CString*) const",
        # rcx = stage, edx = EDesignOwner (0 country), r8 = country, r9 = CString* reason; the ship
        # designer's save check (hull allowed, required components, valid sections and components)
        "signature": "bool (*)(const void* stage, uint32_t owner, const void* country, void* reason)",
        "strings": ["SHIPDESIGNER_SAVEFAIL_INVALID_SHIP_SIZE", "SHIPDESIGNER_SAVEFAIL_WRONG_REQUIRED_COMPONENTS"],
    },
    "NShipDesignUtil_CanBuildComponent": {
        "linux": "NShipDesignUtil::CanBuildComponent(CComponentTemplate const*, EDesignOwner, CShipGrowthStage const&, CComponentSlot const*, CString*)",
        # rcx = component, edx = EDesignOwner (0 country), r8 = stage, r9 = slot (nullptr for a required
        # component), [rsp+0x28] = CString* reason: the designer's check (allowed on this hull, valid
        # for the country, technology, with the missing techs in the reason)
        "signature": "bool (*)(const void* component, uint32_t owner, const void* stage, const void* slot, void* reason)",
        "strings": ["COMPONENT_CANT_BUILD_MISSING_TECH"],
    },
    "CShipDesignerBase_ComponentIsAllowedOnSlot": {
        "linux": "CShipDesignerBase::ComponentIsAllowedOnSlot(CComponentTemplate const*, CComponentSlot const*, CString*) const",
        # UI only: slot size / slot type against the component's, then CanBuildComponent; anchors.py
        # reads those fields and the "any" values out of it
        "signature": "bool (*)(const void* designer, const void* component, const void* slot, void* reason)",
        "pattern": [(r"^movzx eax, byte ptr \[r8 \+ 0x[0-9a-f]+\]$", ""), (r"^cmp al, byte ptr \[rdx \+ 0x[0-9a-f]+\]$", ""),
                    (r"^cmp al, 0xb$", ""), (r"^movzx eax, byte ptr \[r8 \+ 0x[0-9a-f]+\]$", ""),
                    (r"^cmp al, byte ptr \[rdx \+ 0x[0-9a-f]+\]$", ""), (r"^cmp al, 4$", "")],
        "prefilter_bytes": [b"\x3C\x0B", b"\x3C\x04", b"\x41\x0F\xB6\x80"],  # cmp al, 0xb; cmp al, 4; movzx eax, [r8+d32]
        "window": 24,
    },
    "CComponentTemplate_CanBeBuiltBy": {
        "linux": "CComponentTemplate::CanBeBuiltBy(CCountry const&, EDesignOwner) const",
        # rcx = component template, rdx = country, r8d = EDesignOwner (0 country); technology and
        # owner restrictions (what the designer lists as available)
        "signature": "bool (*)(const void* component, const void* country, uint32_t owner)",
        "pattern": [(r"^mov edi, r8d$", ""), (r"^mov rbx, rdx$", ""), (r"^mov r15, rcx$", ""),
                    (r"^test byte ptr \[rcx \+ 0x88\], 1$", ""), (r"^lea rcx, \[rdx \+ 0x18\]$", "")],
        "prefilter_bytes": [b"\xF6\x81\x88\x00\x00\x00\x01"],  # test byte ptr [rcx + 0x88], 1
        "window": 20,
    },
    "CCreateOrUpdateShipDesignCommand_CtorCountry": {
        "linux": "CCreateOrUpdateShipDesignCommand::CCreateOrUpdateShipDesignCommand(CShipDesign const*, TPdxRef<CCountry>)",
        # rcx = command memory (create_or_update_ship_design::kSize), rdx = source design (copy-
        # constructed into +0x20), r8d = country; owner type 0 (country), no federation. The
        # federation / galactic community variants store 1 / 2 as the owner type
        "signature": "void* (*)(void* command, const void* design, uint32_t country)",
        "pattern": [(r"^lea rax, \[rip \+ 0x[0-9a-f]+\]$", ""), (r"^call 0x", ""),
                    (r"^mov dword ptr \[rdi \+ 0x228\], ebx$", ""), (r"^mov dword ptr \[rdi \+ 0x22c\], 0xffffffff$", ""),
                    (r"^mov dword ptr \[rdi \+ 0x230\], esi$", "")],
        "prefilter_bytes": [b"\xC7\x87\x2C\x02\x00\x00\xFF\xFF\xFF\xFF"],  # mov dword ptr [rdi+0x22c], -1
        "window": 30,
    },
    "DrawMovementDebugLines": {
        "linux": "DrawMovementDebugLines()",
        # not called by the bridge; anchors.py reads the CFleetPath / coordinate vtables out of it
        "signature": "void (*)()",
        "strings": ["ETA %.1f days"],
    },
    "CFleetPath_Create": {
        "linux": "CFleetPath::Create(CCelestialCoordinate const&, CCelestialCoordinate const&, CGalacticObject const*, CFleet const*, CSimpleBitMask<EPathFindSettings>)",
        # rcx = path (vt, CPdxArray<SNode> +8: data +0x10, size +0x1C; CGameDate +0x20), rdx = from,
        # r8 = to (CCelestialCoordinate, 0x28 bytes), r9 = avoid system (TPdxNullObject<CGalacticObject>),
        # [rsp+0x20] = fleet, [rsp+0x28] = settings
        "signature": "void (*)(void* path, const void* from, const void* to, const void* avoid, const void* fleet, uint32_t settings)",
        # settings = CalcMovementPathFindSettings: `neg ecx; and ecx, 1; or ecx, 2`, then Create
        "call_near": {"strings": ["ETA %.1f days"], "anchor": r"^or ecx, 2$", "pick": "first_call_after"},
    },
    "CFleet_PathFindSettingsFlag": {
        "linux": "CFleet::CalcMovementPathFindSettings() const (MSVC: the bool part; settings = flag ? 3 : 2)",
        # rcx = fleet; true when the fleet is passive, an AI fleet that must avoid danger, or flagged
        "signature": "bool (*)(const void* fleet)",
        "call_near": {"strings": ["ETA %.1f days"], "anchor": r"^or ecx, 2$", "pick": "last_call_before"},
    },
    "CFleetPath_CalcEstimatedDays": {
        "linux": "CFleetPath::CalcEstimatedDays(CFleet const*, CFixedPoint*) const",
        # rcx = path, rdx = CFixedPoint* out (returned in rax), r8 = fleet, r9 = CFixedPoint[size]
        # per-node days (nullptr when not wanted)
        "signature": "int64_t* (*)(const void* path, int64_t* out_days, const void* fleet, int64_t* per_node)",
        # after the red debug-line colour: two __chkstk probes for the alloca'd buffers, then the call
        "call_near": {"strings": ["ETA %.1f days"], "anchor": r"^mov dword ptr \[rbp \+ 0x[0-9a-f]+\], 0xff0000ff$",
                      "pick": "first_call_after", "skip": 2},
    },
    "CRT_operator_delete": {
        "linux": "operator delete(void*)",
        # frees engine allocations (kRvaEngineAlloc); here: the empty path's node array
        "signature": "void (*)(void* p)",
        # a `jmp` thunk whose chain ends in the CRT's free; the one with the most call sites
        "free_thunk": True,
    },
    # --- helpers the bridge used through hand-written addresses (all calls go through the SDK)
    "PostCommand": {
        "linux": "PostCommandToSession(CCommand*, bool)",
        # rcx = command (ownership passes to the engine), dl = force (skip IsValid)
        "signature": "void (*)(void* command, bool force)",
        "pattern": [(r"^mov qword ptr \[rsp \+ 8\], rbx$", ""), (r"^mov qword ptr \[rsp \+ 0x10\], rbp$", ""),
                    (r"^mov qword ptr \[rsp \+ 0x18\], rsi$", ""), (r"^push rdi$", ""), (r"^sub rsp, 0x30$", ""),
                    (r"^movzx ebp, dl$", ""), (r"^mov rdi, rcx$", "")],
        "prefilter_bytes": [b"\x48\x89\x5c\x24\x08\x48\x89\x6c\x24\x10\x48\x89\x74\x24\x18\x57\x48\x83\xec\x30\x0f\xb6\xea\x48"],
        "window": 8,
    },
    "PdxLocalize": {
        "linux": "PdxLocalize(std::string_view) -> CString (return slot)",
        # rcx = CString* out (constructed here), rdx = {const char*, size_t} key view
        "signature": "void* (*)(void* out_cstring, const void* key_view)",
        "pattern": [(r"^push rbx$", ""), (r"^sub rsp, 0x40$", ""), (r"^mov rbx, rcx$", ""),
                    (r"^movups xmm0, xmmword ptr \[rdx\]$", ""), (r"^movaps xmmword ptr \[rsp \+ 0x20\], xmm0$", ""),
                    (r"^xor r9d, r9d$", ""), (r"^xor r8d, r8d$", ""), (r"^lea rdx, \[rsp \+ 0x20\]$", ""),
                    (r"^lea rcx, \[rsp \+ 0x30\]$", ""), (r"^call 0x", ""), (r"^nop", ""),
                    (r"^movups xmm1, xmmword ptr \[rax\]$", "")],
        "prefilter_bytes": [b"\x0F\x10\x02\x0F\x29\x44\x24\x20\x45\x33\xC9\x45\x33\xC0"],
        "window": 14,
    },
    "CString_Assign": {
        "linux": "CString::assign(char const*, size_t) (std::basic_string assign)",
        # rcx = CString (MSVC string at +0x10: buffer/pointer, size +0x20, capacity +0x28), rdx = chars, r8 = length
        "signature": "void* (*)(void* cstring, const char* chars, size_t length)",
        "pattern": [(r"^mov rbp, qword ptr \[rcx \+ 0x28\]$", ""), (r"^mov rsi, r8$", ""), (r"^mov r15, rdx$", ""),
                    (r"^mov rbx, rcx$", ""), (r"^cmp r8, rbp$", ""), (r"^ja ", ""),
                    (r"^cmp qword ptr \[rcx \+ 0x28\], 0x10$", ""), (r"^lea rdi, \[rcx \+ 0x10\]$", "")],
        "prefilter_bytes": [b"\x48\x8B\x69\x28\x49\x8B\xF0\x4C\x8B\xFA"],
        "window": 16,
    },
    "CString_Free": {
        "linux": "CString::~CString() (frees the heap buffer, back to an empty inline string)",
        "signature": "void (*)(void* cstring)",
        "pattern": [(r"^push rbx$", ""), (r"^sub rsp, 0x20$", ""), (r"^cmp qword ptr \[rcx \+ 0x28\], 0x10$", ""),
                    (r"^mov rbx, rcx$", ""), (r"^jb ", ""), (r"^cmp dword ptr \[rcx\], 1$", ""), (r"^je ", ""),
                    (r"^mov rcx, qword ptr \[rcx \+ 0x10\]$", ""), (r"^call 0x", ""),
                    (r"^mov byte ptr \[rbx \+ 0x10\], 0$", ""), (r"^mov qword ptr \[rbx \+ 0x20\], 0$", ""),
                    (r"^mov qword ptr \[rbx \+ 0x28\], 0xf$", "")],
        "prefilter_bytes": [b"\x48\x83\x79\x28\x10\x48\x8B\xD9"],
        "window": 13,
        "identical_ok": True,  # the linker kept a byte-identical copy
    },
    "CTraitSet_SetTraits": {
        "linux": "CTraitSet::SetTraits(CPdxArray<CSpeciesTrait const*, int> const&)",
        # rcx = trait set (CSpecies::traits), rdx = CPdxArray {vtable, data +8, capacity +0x10, size +0x14}
        "signature": "void (*)(void* trait_set, const void* traits_array)",
        "pattern": [(r"^mov dword ptr \[rcx \+ 0x1c\], 0$", ""), (r"^mov rbx, rcx$", ""),
                    (r"^mov r9d, dword ptr \[rdx \+ 0x14\]$", ""), (r"^add rcx, 8$", ""),
                    (r"^mov r8, qword ptr \[rdx \+ 8\]$", ""), (r"^mov edx, dword ptr \[rcx \+ 0x14\]$", ""),
                    (r"^call 0x", ""), (r"^mov rcx, rbx$", ""), (r"^call 0x", ""), (r"^mov byte ptr \[rbx \+ 0x20\], 0$", "")],
        "prefilter_bytes": [b"\xC7\x41\x1C\x00\x00\x00\x00"],
        "window": 14,
    },
    "CSpecies_CopyCtor": {
        "linux": "CSpecies::CSpecies(CSpecies const&)",
        # rcx = destination (uninitialized, CSpecies size), rdx = source species
        "signature": "void* (*)(void* species, const void* source)",
        "vtable_ref": {"layout": "CSpecies::WriteMembers", "window": 14,
                       "pattern": [r"^mov rsi, rdx$", r"^mov dword ptr \[rcx \+ 0x10\], 0xffffffff$", r"^lea rax, \[rip"]},
    },
    "CSpecies_Dtor": {
        "linux": "CSpecies::~CSpecies()",
        # rcx = species; destroys members in place (what the scalar deleting destructor calls)
        "signature": "void (*)(void* species)",
        "vtable_ref": {"layout": "CSpecies::WriteMembers", "window": 40,
                       "pattern": [r"^mov esi, edx$", r"^test sil, 1$"], "anchor": r"^test sil, 1$", "pick": "last_call_before"},
    },
    "GetLocalizedLeaderName": {
        "linux": "SLeaderName::GetLocalizedName (the %LEADER_1% / %LEADER_2% formatter)",
        # rcx = CString* out, rdx = leader name object, r8d = mode
        "signature": "void (*)(void* out_cstring, const void* name, int mode)",
        "strings": ["%LEADER_1%", "%LEADER_2%"],
        # anchored to the prologue: the body scan runs on into the next function
        "require": [r"^(?:[^|]*\| ){0,10}mov r15d, r8d \| mov rsi, rdx \| mov rdi, rcx \| lea rbx, \[rdx \+ 0x18\]"],
    },
    # --- species modification (trait points as the species view computes them)
    "NSpeciesModification_HasFreeSpeciesTraitPoints": {
        "linux": "NSpeciesModification::HasFreeSpeciesTraitPoints(CCountry const*, CSpecies const*, int*, int*)",
        # rcx = country, rdx = species, r8 = int* free trait points, r9 = int* free trait picks
        # (either may be null); true when both are positive
        "signature": "bool (*)(const void* country, const void* species, int* points, int* picks)",
        # CTopBarSpeciesViewImp::UpdateSelectedSpecies, right before the trait points text box;
        # it forwards the species' class, extra points and trait array to CalcFreeTraitPoints
        "call_near": {"strings": ["selected_species_amount", "selected_species_trait_points"],
                      "anchor": '"selected_species_trait_points"', "pick": "last_call_before",
                      "require": [r"^(?:[^|]*\| ){0,20}lea rax, \[rdx \+ 0x[0-9a-f]+\] \| mov edx, dword ptr \[rdx \+ 0x[0-9a-f]+\]"]},
    },
    "NSpeciesModification_CalcFreeTraitPoints": {
        "linux": "NSpeciesModification::CalcFreeTraitPoints(CCountry const*, int, int, CSpeciesClass const*, CPdxArray<CTrait const*> const&, int*, int*)",
        "signature": "void (*)(const void* country, int extra_points, int extra_picks, const void* species_class, const void* traits, int* points, int* picks)",
        # HasFreeSpeciesTraitPoints' call after it loads the species' extra trait points
        "call_in": {"from": "NSpeciesModification_HasFreeSpeciesTraitPoints", "anchor": r"^mov edx, dword ptr \[rdx \+ 0x[0-9a-f]+\]$",
                    "occurrence": 0, "pick": "first_call_after"},
    },
    "CTrait_GetCost": {
        "linux": "CTrait::GetCost(CCountry const*) const",
        # rcx = trait, rdx = country (null: the base cost); trait points it costs for that country
        "signature": "int (*)(const void* trait, const void* country)",
        # CalcFreeTraitPoints' only direct call in its loop over the trait array
        "call_in": {"from": "NSpeciesModification_CalcFreeTraitPoints", "anchor": r"^movsxd r\w+, dword ptr \[r\w+ \+ 0x14\]$",
                    "pick": "first_call_after"},
    },
    "CCountry_CalcAllPops": {
        "linux": "CCountry::CalcAllPops() const",
        # rcx = country; pops on all its owned colonies
        "signature": "int (*)(const void* country)",
        # the observer outliner's country tooltip: the count, then "NUM_POPS"
        "call_near": {"strings": ["NUM_EMPIRE_COLONIES", "CLICK_TO_OBSERVE"], "anchor": '"NUM_POPS"',
                      "pick": "last_call_before"},
    },
    # --- event options as the event window builds them (any window type: standard, leader story)
    "CEventWindow_Setup": {
        "linux": "CEventWindow::Setup()",
        # rcx = event window; builds the window and its option buttons
        "signature": "void (*)(void* window)",
        "strings": ["Triggered Event %s has no valid options!", "event_option_offset"],
    },
    "CEventWindow_ForEachShownOption": {
        "linux": "(inlined into CEventWindow::Setup) the options shown: the matching exclusive one, else every potential one",
        # rcx = scope, dl = window flag, r8 = event options array, r9 = callback object
        "signature": "void (*)(const void* scope, bool flag, const void* options, void* callback)",
        # Setup's call right after it loads the window flag byte
        "call_in": {"from": "CEventWindow_Setup", "anchor": r"^movzx edx, byte ptr \[r\w+ \+ 0x[0-9a-f]+\]$",
                    "pick": "first_call_after"},
    },
    "CEventOption_FindMatchingPotentialExclusiveOptionIndex": {
        "linux": "CEventOption::FindMatchingPotentialExclusiveOptionIndex(CEventScope const&, bool, CPdxArray<...> const&)",
        # rcx = scope, dl = window flag, r8 = event options array; the one option to show, or -1
        "signature": "int (*)(const void* scope, bool flag, const void* options)",
        "call_in": {"from": "CEventWindow_ForEachShownOption", "anchor": r"^movzx r\w+, dl$", "pick": "first_call_after"},
    },
    "CEventOption_IsPotentialIgnoreExclusive": {
        "linux": "CEventOption::IsPotentialIgnoreExclusive(CEventScope const&, bool, bool) const",
        # rcx = option, rdx = scope, r8b = window flag, r9b = true (as the window passes it)
        "signature": "bool (*)(const void* option, const void* scope, bool flag, bool b)",
        "call_in": {"from": "CEventWindow_ForEachShownOption", "anchor": r"^mov r9b, 1$", "pick": "first_call_after"},
    },
    "CEventWindow_AddOptionButton": {
        "linux": "CEventWindow::Setup()::$_4 (creates one option button)",
        # rcx = callback object, edx = option index, r8 = option
        "signature": "void (*)(void* callback, int index, const void* option)",
        "call_in": {"from": "CEventWindow_ForEachShownOption", "anchor": r"^mov r9b, 1$", "pick": "first_call_after",
                    "skip": 1},
    },
    "CEventOption_GetName": {
        "linux": "CEventOption::GetName(CEventScope const&) const",
        # rcx = the option's name (option + sdk::rt::CEventOption_name; 4.6.0 passes the option itself, so the
        # offset is 0), rdx = CString* out, r8 = scope; the button text
        "signature": "void* (*)(const void* option_name, void* out_cstring, const void* scope)",
        # the button builder's call after it addresses the window's scope (`add r8, S` on the captured window;
        # 4.5 addressed the option's name with `lea rcx, [option + N]` instead)
        "call_in": {"from": "CEventWindow_AddOptionButton", "anchor": r"^(lea rcx, \[r\w+ \+ 0x[0-9a-f]{3,}\]|add r8, 0x[0-9a-f]+)$",
                    "occurrence": 0, "pick": "first_call_after"},
    },
    "CEventOption_IsAllowedSkipPotential": {
        "linux": "CEventOption::IsAllowedSkipPotential(CEventScope const&) const",
        # rcx = option, rdx = scope; whether the button is enabled
        "signature": "bool (*)(const void* option, const void* scope)",
        # the last direct call before the button stores its option index
        "call_in": {"from": "CEventWindow_AddOptionButton", "anchor": r"^mov dword ptr \[r(?!sp)\w+ \+ 0x20\], r\w+d$",
                    "pick": "last_call_before"},
    },
    "CGameState_OnSavedGameStarted": {
        "linux": "CGameState::OnSavedGameStarted()",
        # rcx = game state. Runs once when a loaded save (single player, multiplayer host or joining client)
        # starts, from CInGameIdler::RestoreDeviceObjects; fires on_single_player_save_game_load when the
        # idler's multiplayer flag is off
        "signature": "void (*)(void* game_state)",
        "strings": ["on_single_player_save_game_load"],
    },
    "CGameState_OnNewGameStarted": {
        "linux": "CGameState::OnNewGameStarted()",
        # rcx = game state. Runs once when a new galaxy starts, from CInGameIdler::RestoreDeviceObjects:
        # fires on_game_start, then CCountry::OnNewGameStarted for every country
        "signature": "void (*)(void* game_state)",
        "strings": ["on_game_start"],
    },
    "CIsMultiplayerTrigger_ActualEvaluate": {
        "linux": "CIsMultiplayerTrigger::ActualEvaluate(CEventScope&) const",
        # rcx = scope. `is_multiplayer = yes/no`: CGameIdler::IsMultiplayer() of g_CurrentInGameIdler (null =
        # no) compared with the trigger's yes/no byte; the getter is inlined, so this is where the flag's
        # offset is visible (anchors.py reads it)
        "signature": "bool (*)(const void* scope)",
        "pattern": [(r"^mov rax, qword ptr \[rip", "]"), (r"^test rax, rax$", ""), (r"^je ", ""),
                    (r"^cmp byte ptr \[rax \+ 0x[0-9a-f]+\], 0$", ""), (r"^je ", ""),
                    (r"^movzx eax, byte ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^mov edx, 1$", ""),
                    (r"^cmp edx, eax$", ""), (r"^sete al$", ""), (r"^ret", "")],
        "prefilter_bytes": [b"\x80\xB8\x80\x01\x00\x00\x00"],  # cmp byte ptr [rax + 0x180], 0
        "window": 14,
    },
    # --- shipyard: a ship buildable for a design, as the starbase's ship list builds it
    "CShipDesignImplementation_Ctor": {
        "linux": "CShipDesignImplementation::CShipDesignImplementation(TPdxRef<CShipDesign>, int)",
        # rcx = implementation (sdk::rt::CShipDesignImplementation_size bytes), edx = design id,
        # r8d = growth stage (0 for a new ship); computes the design's values (RecalcSpecialValues).
        # Destroy with the vtable's deleting destructor (sdk::vt::CShipDesignImplementation_Destroy), flag 0
        "signature": "void* (*)(void* impl, uint32_t design_id, int growth_stage)",
        "pattern": [(r"^mov edi, r8d$", ""), (r"^mov ebx, edx$", ""), (r"^mov rsi, rcx$", ""),
                    (r"^lea rax, \[rip", ""), (r"^mov qword ptr \[rcx\], rax$", ""),
                    (r"^mov qword ptr \[rcx \+ 8\], 0$", ""), (r"^add rcx, 0x10$", ""), (r"^call 0x", ""),
                    (r"^mov dword ptr \[rsi \+ 0x[0-9a-f]+\], edi$", ""), (r"^lea rax, \[rip", ""),
                    (r"^mov qword ptr \[rsi\], rax$", ""), (r"^mov dword ptr \[rsi \+ 0x[0-9a-f]+\], ebx$", ""),
                    (r"^mov dword ptr \[rsi \+ 0x[0-9a-f]+\], 0xffffffff$", ""), (r"^mov rcx, rsi$", ""), (r"^call 0x", "")],
        "prefilter_bytes": [b"\x41\x8B\xF8\x8B\xDA"],  # mov edi, r8d; mov ebx, edx
        "window": 24,
    },
    "NConstruction_CreateColonyShipBuildable": {
        "linux": "NConstruction::CreateBuildable(CRefObjectOrbitableRef<CFleetOrbitableEnumType>, CShipDesignImplementation const&, SColonizationData const&)",
        # rcx = CBuildableBase** out, rdx = orbitable ref, r8 = implementation, r9 = SColonizationData
        # {designation +8, species +0x10, automation +0x14} (sdk::ent::SColonizationData); one
        # CBuildableColonyShip, as the starbase view builds a colony ship after picking the species
        "signature": "void** (*)(void** out, const void* orbitable, const void* impl, const void* colonization)",
        "pattern": [(r"^mov rbx, r9$", ""), (r"^mov rbp, r8$", ""), (r"^mov rsi, rdx$", ""), (r"^mov rdi, rcx$", ""),
                    (r"^mov ecx, 0x[0-9a-f]+$", ""), (r"^call 0x", "")],
        "prefilter_bytes": [b"\x49\x8B\xD9\x49\x8B\xE8"],  # mov rbx, r9; mov rbp, r8
        "window": 14,
    },
    "CMegaStructureType_CalcCostTable": {
        "linux": "CEconomicUnit<CStandardEconomicUnit<CMegaStructureType, CCountry, CEconomicUnitScopeRef<CCountry, void>>>::CalcTable<0>(CResourceTable&, CFixedPoint, bool) const",
        # rcx = {u32 country, u32 -1, scope (megastructure + CMegaStructure_economic_scope), type}, rdx =
        # CResourceTable* cost, r8d = 100000 (CFixedPoint 1), r9b = 0: what the upgrade command charges
        "signature": "void (*)(const void* unit, void* cost, int64_t multiplier, bool flag)",
        "call_in": {"command": "upgrade_megastructure_command", "slot": 9, "anchor": r"^mov r8d, 0x186a0$",
                    "pick": "first_call_after"},
    },
    "CCountry_CanHireLeader": {
        "linux": "CCountry::CanHireLeader(CLeader const*, CString*) const",
        # rcx = country, rdx = leader (a pool candidate), r8 = CString* reason; costs the leader with
        # CLeader_CalcCostTable and checks the country can pay (the only CANNOT_AFFORD_TO_HIRE user)
        "signature": "bool (*)(const void* country, const void* leader, void* reason)",
        "strings": ["CANNOT_AFFORD_TO_HIRE"],
    },
    "CLeader_CalcCostTable": {
        "linux": "CLeader::CalcTable<(NEconomicUnitTable::EEconomicUnitTableType)0>(CResourceTable&, CFixedPoint, bool) const",
        # rcx = leader, rdx = CResourceTable* cost, r8d = 100000 (CFixedPoint 1), r9b = 0: the
        # recruitment cost (the leader class's resources.cost in the leader's scope)
        "signature": "void (*)(const void* leader, void* cost, int64_t multiplier, bool flag)",
        "call_in": {"from": "CCountry_CanHireLeader", "anchor": r"^mov r8d, 0x186a0$", "pick": "first_call_after"},
    },
    "CMegaStructureType_IsPotentiallyUpgradableFrom": {
        "linux": "CMegaStructureType::IsPotentiallyUpgradableFrom(CCountry const*, CMegaStructure const*) const",
        # rcx = target type, rdx = country, r8 = megastructure: whether the type is an upgrade the
        # megastructure's view offers at all (upgrade_from, owner, potential); no reason text
        "signature": "bool (*)(const void* type, const void* country, const void* megastructure)",
        # the megastructure's owner (CMegaStructure::owner) and type (::type) read from r8
        "pattern": [(r"^mov r14, r8$", ""), (r"^mov rbp, rdx$", ""), (r"^mov r15, rcx$", ""),
                    (r"^mov edx, dword ptr \[r8 \+ 0x1d0\]$", ""), (r"^mov rsi, qword ptr \[r8 \+ 0x178\]$", ""),
                    (r"^cmp rbx, rbp$", "")],
        "prefilter_bytes": [b"\x4D\x8B\xF0\x48\x8B\xEA\x4C\x8B\xF9"],  # mov r14, r8; mov rbp, rdx; mov r15, rcx
        "window": 30,
    },
    "CMegaStructureType_IsPotentialInBuildMenu": {
        "linux": "CMegaStructureType::IsPotentialInBuildMenu(CCountry const&, CFleet const&) const",
        # rcx = type, rdx = country, r8 = construction fleet: whether the construction ship's build
        # menu lists the type (potential, then build_menu_potential)
        "signature": "bool (*)(const void* type, const void* country, const void* fleet)",
        "strings": [".build_menu_potential"],
    },
    "CCountry_HasPotentiallyBuildableMegaStructureForPlanet": {
        "linux": "CCountry::HasPotentiallyBuildableMegaStructureForPlanet(CPlanet const&, CFleet const&) const",
        # rcx = country, rdx = planet, r8 = fleet. Walks the megastructure types: planet-placed
        # (build type 0), IsPotentialInBuildMenu, IsPotentiallyBuildable, then the type's
        # placement rules (CPlacementRules::IsPossible) for the planet
        "signature": "bool (*)(const void* country, const void* planet, const void* fleet)",
        "pattern": [(r"^mov rbp, qword ptr \[rip \+ 0x", ""), (r"^cmp dword ptr \[rbp \+ 0x64\], ebx$", ""),
                    (r"^mov rdi, qword ptr \[rsi \+ rax\]$", ""), (r"^cmp dword ptr \[rdi \+ 0x[0-9a-f]+\], 0$", ""),
                    (r"^call 0x", ""), (r"^call 0x", ""), (r"^lea rcx, \[rdi \+ 0x[0-9a-f]+\]$", ""), (r"^call 0x", "")],
        "prefilter_bytes": [b"\x39\x5D\x64"],  # cmp dword ptr [rbp + 0x64], ebx (the type count)
        "window": 40,
    },
    "CMegaStructureType_IsPotentiallyBuildable": {
        "linux": "CMegaStructureType::IsPotentiallyBuildable(CCountry const&, CFleet const&) const",
        # rcx = type, rdx = country, r8 = fleet: the build menu's second filter (the menu lists a
        # type when IsPotentialInBuildMenu and this hold; upgrade stages fail it)
        "signature": "bool (*)(const void* type, const void* country, const void* fleet)",
        "call_in": {"from": "CCountry_HasPotentiallyBuildableMegaStructureForPlanet",
                    "anchor": r"^cmp dword ptr \[rdi \+ 0x[0-9a-f]+\], 0$", "pick": "first_call_after", "skip": 1},
    },
    "CPlacementRules_IsPossible": {
        "linux": "CPlacementRules::IsPossible(CPlanet const*, CCountry const*, CString*) const",
        # rcx = the type's placement rules (CMegaStructureType_placement_rules), rdx = planet,
        # r8 = country, r9 = CString* reason
        "signature": "bool (*)(const void* rules, const void* planet, const void* country, void* reason)",
        "call_in": {"from": "CCountry_HasPotentiallyBuildableMegaStructureForPlanet",
                    "anchor": r"^lea rcx, \[rdi \+ 0x[0-9a-f]+\]$", "pick": "first_call_after"},
    },
    "CGalacticObject_CalcFTLPointWith": {
        "linux": "CGalacticObject::CalcFTLPointWith(CCelestialCoordinate const&) const",
        # rcx = system, rdx = CCelestialCoordinate* out, r8 = a coordinate elsewhere (another
        # system's): the point on the system's edge toward it (FTL radius * 1.05), origin = system.
        # Where the AI places outside-gravity-well megastructures
        "signature": "void* (*)(const void* system, void* out_coordinate, const void* toward)",
        "pattern": [(r"^mov rdi, rdx$", ""), (r"^mov eax, 0xb504f333$", ""), (r"^mov rdx, qword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""),
                    (r"^mov rsi, rcx$", ""), (r"^mov r10, r8$", "")],
        "prefilter_bytes": [b"\xB8\x33\xF3\x04\xB5"],  # mov eax, 0xb504f333
        "window": 12,
    },
    "CMegaStructureType_CanAfford": {
        "linux": "CMegaStructureType::CanAfford(CCountry const&, CString*) const",
        # rcx = type, rdx = country, r8 = CString* reason; costs the type in the country's economic
        # scope (CCountry_economic_scope) with CMegaStructureType_CalcCostTable's CalcTable
        "signature": "bool (*)(const void* type, const void* country, void* reason)",
        "pattern": [(r"^mov rsi, r8$", ""), (r"^mov rbx, rdx$", ""), (r"^mov r8, rcx$", ""),
                    (r"^lea rcx, \[rdx \+ 0x[0-9a-f]+\]$", ""), (r"^mov eax, dword ptr \[rdx \+ 0x20\]$", ""),
                    (r"^mov dword ptr \[rbp \+ 4\], 0xffffffff$", "")],
        "prefilter_bytes": [b"\x49\x8B\xF0\x48\x8B\xDA\x4C\x8B\xC1"],  # mov rsi, r8; mov rbx, rdx; mov r8, rcx
        "window": 60,
    },
    "CStarbase_GetShipsBuildQueueRef": {
        "linux": "CStarbase::GetShipsBuildQueueRef() const",
        # rcx = starbase, rdx = TPdxRef<CConstructionQueue>* out; the queue its shipyard builds into:
        # its ship's single queue (+0x104) when the carrier uses one, else its own shipyard queue
        # (sdk::ent::CStarbase::shipyard_build_queue; the main queue getter reads build_queue instead)
        "signature": "uint32_t* (*)(const void* starbase, uint32_t* out)",
        "pattern": [(r"^mov rdi, rdx$", ""), (r"^mov rsi, rcx$", ""), (r"^call qword ptr \[rax \+ 0x[0-9a-f]+\]$", ""),
                    (r"^mov eax, dword ptr \[rbx \+ 0x[0-9a-f]+\]$", ""), (r"^mov eax, dword ptr \[rsi \+ 0x884\]$", "")],
        "prefilter_bytes": [b"\x84\x08\x00\x00"],
        "window": 50,
    },
    "NConstruction_CreateShipBuildable": {
        "linux": "NConstruction::CreateBuildable(CRefObjectOrbitableRef<CFleetOrbitableEnumType>, CShipDesignImplementation const&)",
        # rcx = CBuildableBase** out (engine heap object, or null), rdx = orbitable ref {id +0, type
        # byte +4, has_extra +8, extra +0x10}, r8 = implementation; the ship, federation or galactic
        # community buildable by the design's owner type (three 0x560-byte allocations)
        "signature": "void** (*)(void** out, const void* orbitable, const void* impl)",
        "pattern": [(r"^mov rsi, r8$", ""), (r"^mov rbx, rdx$", ""), (r"^mov rdi, rcx$", ""),
                    (r"^mov rax, qword ptr \[r8\]$", ""), (r"^mov rcx, r8$", ""), (r"^call qword ptr \[rax \+ 0x[0-9a-f]+\]$", "")],
        "prefilter_bytes": [b"\xB9\x60\x05\x00\x00"],
        "window": 16,
    },
    # --- UI entry points (the bridge checks the object's vtable before calling)
    "CMessage_LeftClick": {
        "linux": "CMessage::LeftClick()",
        # rcx = notification (CMessage); opens what the notification points at (event, view, camera)
        "signature": "void (*)(void* message)",
        "pattern": [(r"^mov rdi, rcx$", ""), (r"^mov rax, qword ptr \[rcx\]$", ""), (r"^call qword ptr \[rax \+ 0x38\]$", ""),
                    (r"^test al, al$", ""), (r"^je ", ""), (r"^mov rax, qword ptr \[rdi \+ 0x18\]$", ""),
                    (r"^cmp byte ptr \[rax \+ 0x148\], 0$", "")],
        "prefilter_bytes": [b"\x80\xB8\x48\x01\x00\x00\x00"],
        "window": 20,
    },
    "CAlertIconsWindow_Click": {
        "linux": "CAlertManager::Click(CGuiObject*)",
        # rcx = alert icons window (CInGameIdler's alerticon_window), rdx = the clicked alert banner;
        # dispatches to the alert type's handler
        "signature": "void (*)(void* alert_window, void* banner)",
        "strings": ["alerticon_banner", "minor_artifacts"],
    },
    "CStartScreenWindow_Close": {
        "linux": "CStartScreenWindow::Close()",
        # rcx = start screen window: hides it, focuses the capital, fires on_press_begin
        "signature": "void (*)(void* window)",
        "strings": ["on_press_begin"],
    },
    "CRT_purecall": {
        "linux": "__cxa_pure_virtual (MSVC: _purecall)",
        "signature": "void (*)()  -- calls the registered purecall handler, then abort()",
        # the static CRT's _purecall: fill for every pure slot in abstract vtables
        "mnemonics": ["sub", "call", "test", "je", "call", "call"],
        "min_rdata_refs": 100,
    },
    # ------------------------------------------------------------------ stellaris-perf plugin targets
    # The functions and call sites the perf plugin hooks or patches. Each is related to functions located
    # above (callers, callees, call sites, vtable slots, call sequences), so a game patch needs a new dump
    # and no new addresses.
    "CGameState_MicroUpdate": {
        "linux": "CGameState::MicroUpdate()",
        # rcx = game state: the sub-day tick (movement, combat); the tick callee running UpdateShipParallel
        "signature": "void (*)(void* game_state)",
        "callee_of": {"from": "CGameState_HandleTurnTick", "calls": ["CGameState_UpdateShipParallel"]},
    },
    "CGameState_DailyUpdate": {
        "linux": "CGameState::DailyUpdate()",
        # rcx = game state; its random-number log is scoped "DailyUpdate"
        "signature": "void (*)(void* game_state)",
        "strings": ["DailyUpdate"],
    },
    "CGameState_MonthlyUpdate": {
        "linux": "CGameState::MonthlyUpdate()",
        "signature": "void (*)(void* game_state)",
        "strings": ["CGameState::MonthlyUpdate generated %i random numbers, last one is %i"],
    },
    "CGameState_YearlyUpdate": {
        "linux": "CGameState::YearlyUpdate() (inlined into HandleTurnTick on Linux)",
        # in the tick, the first call after MonthlyUpdate's whose game-state argument follows a
        # profiler-scope call (`lea rcx, [scope]; call; mov rcx, rsi; call YearlyUpdate`)
        "signature": "void (*)(void* game_state)",
        "call_in": {"from": "CGameState_HandleTurnTick", "anchor": r"^call ${CGameState_MonthlyUpdate}$",
                    "pick": "first_call_after", "preceded_by": r"call 0x[0-9a-f]+ \| mov rcx, r\w+$"},
    },
    "CGameState_ProcessAI": {
        "linux": "CGameState::ProcessAI() (inlined into HandleTurnTick on Linux)",
        # the game-state call after MicroUpdate in the tick (`cmp r14d, 4; jne; mov rcx, rsi; call`)
        "signature": "void (*)(void* game_state)",
        "call_in": {"from": "CGameState_HandleTurnTick", "anchor": r"^call ${CGameState_MicroUpdate}$",
                    "pick": "first_call_after", "preceded_by": r"mov rcx, r\w+$"},
    },
    "UpdateAIParallel": {
        "linux": "UpdateAIParallel(CCountryAI* const*, int)",
        # rcx = the countries' AIs, edx = count: the per-tick parallel-for over them; the one ProcessAI
        # callee that logs random numbers
        "signature": "void (*)(void* const* country_ais, int count)",
        "callee_of": {"from": "CGameState_ProcessAI", "calls": ["CRandomLog_Get"]},
    },
    "CPdxParallelForDescriptor_Ctor": {
        "linux": "CPdxParallelForDescriptor::CPdxParallelForDescriptor(int, int, int, int, std::pair<CPdxTaskScheduler*, int>*)",
        # rcx = descriptor (+0x14 task count, +0x18 chunk size), edx = begin, r8d = end, r9d = job type,
        # [rsp+0x28] = max tasks (unused on Windows), [rsp+0x30] = scheduler / priority pair: the task
        # count is the priority's thread count + 1, the chunk the range divided by it
        "signature": "void* (*)(void* descriptor, int begin, int end, int job_type, int max_tasks, const void* scheduler_priority)",
        "pattern": [(r"^mov r11, rcx$", ""), (r"^mov r10, qword ptr \[rsp \+ 0x30\]$", ""), (r"^mov edi, r8d$", ""),
                    (r"^mov esi, r9d$", ""), (r"^cmovne rbx, rax$", ""), (r"^cdq", ""), (r"^idiv ecx$", "")],
        "prefilter_bytes": [b"\x48\x0F\x45\xD8"],  # cmovne rbx, rax
        "window": 50,
    },
    # --- saving: CInGameIdler::Update's successor slot tail-calls CSaveGameTaskManager::Update every frame
    "CSaveGameTaskManager_WriteSaveFiles": {
        "linux": "CSaveGameTaskManager::Update(bool)::$_0 (zips and writes the gamestate and meta files)",
        "signature": "void (*)(void* manager)",
        "strings": ["Failed to write save file!, Failed Zipping Gamestate!", "Failed to write save file!, Failed Zipping Meta Data!"],
    },
    "CSaveGameTaskManager_FinishWrite": {
        "linux": "the write step's small caller inside CSaveGameTaskManager::Update (waits for the dump task, then writes the files)",
        "signature": "void (*)(void* manager)",
        "caller_of": {"of": "CSaveGameTaskManager_WriteSaveFiles", "max_instr": 20, "min_callers": 1},
        "emit": False,
    },
    "CSaveGameTaskManager_Update": {
        "linux": "CSaveGameTaskManager::Update(bool)",
        # rcx = manager, dl = wait: runs the queued save's dump task on the main thread (the in-game idler
        # tail-calls it every frame; the OOS dump calls it with wait = false)
        "signature": "void (*)(void* manager, bool wait)",
        "caller_of": "CSaveGameTaskManager_FinishWrite",
    },
    "CInGameIdler_UpdateSaveGame": {
        "linux": "CInGameIdler virtual after Update: `mov rcx, [this + save_manager]; jmp CSaveGameTaskManager::Update`",
        "signature": "void (*)(void* in_game_idler)",
        "caller_of": {"of": "CSaveGameTaskManager_Update", "via_jmp": True},
    },
    "CInGameIdler_Update": {
        "linux": "CInGameIdler::Update()",
        # rcx = in-game idler: the per-frame in-game update (input, views, alerts, the tick's trigger).
        # A second idler class shares the vtable layout (21 of 30 slots) with a much smaller Update
        "signature": "void (*)(void* in_game_idler)",
        "vtable_sibling": {"of": "CInGameIdler_UpdateSaveGame", "delta": -1, "pick": "largest"},
    },
    # --- the frame
    "CGameIdler_Idle": {
        "linux": "CGameIdler::Idle(bool)",
        # rcx = idler: one frame (input, the GUI update, the simulation tick, the GUI draw; the screenshot
        # key writes to screenshots/)
        "signature": "void (*)(void* idler, bool)",
        "strings": ["screenshots/"],
    },
    "CGameIdler_DrawStep": {
        "linux": "CGameIdler draw step (vtable slot Idle + 10): one frame's GUI and world draw",
        "signature": "void (*)(void* idler)",
        "vtable_sibling": {"of": "CGameIdler_Idle", "delta": 10},
    },
    "Application_Update": {
        "linux": "the frame's engine-side update (task scheduler, audio, ...; it builds a parallel-for descriptor)",
        "signature": "void (*)(void* app, ...)",
        "callee_of": {"from": "CGameIdler_Idle", "calls": ["CPdxParallelForDescriptor_Ctor"]},
    },
    "CGameIdler_UpdateCall": {
        "linux": "CGameIdler::Idle -> CApplication::Update (entities and particles, once a frame)",
        "signature": "call rel32",
        "site": {"in": "CGameIdler_Idle", "target": "Application_Update", "count": 1, "index": 0},
    },
    "Application_Update_OtherCaller": {
        "linux": "the second caller of Application_Update (frames without an idler)",
        "signature": "void (*)(void*)",
        "caller_of": {"of": "Application_Update", "exclude": ["CGameIdler_Idle"]},
        "emit": False,
    },
    "Gui_Update": {
        "linux": "the GUI update (mouse deltas from the input's virtual position getter, then the window tree's update)",
        "signature": "void (*)(void* gui, void* input, void*, void*)",
        "common_callee": {"of": ["CGameIdler_Idle", "Application_Update_OtherCaller"], "exclude": ["Application_Update"], "min_instr": 300},
    },
    # --- the tooltip manager (once a frame from CGameIdler::Idle), the fleet window, the selection
    "CTooltipManager_Update": {
        "linux": "CTooltipManager::Update()",
        # rcx = manager. Resets its static CToolTip, asks the hovered GUI object's tooltip handler for the content
        # (slot 0 of the handler, then both texts trimmed) and, when that has none, the idler; the rest compares the
        # text with the shown tooltip window's, runs the hover timers and places the window
        "signature": "void (*)(void* manager)",
        "callee_of": {"from": "CGameIdler_Idle",
                      "require": [r"call qword ptr \[rax\] \| test al, al \| je 0x[0-9a-f]+ \| lea rcx, \[rip \+ 0x[0-9a-f]+\] \| call 0x[0-9a-f]+ \| "
                                  r"lea rcx, \[rip \+ 0x[0-9a-f]+\] \| call 0x[0-9a-f]+ \| jmp "]},
    },
    "CTooltipManager_Update_GetHandler": {
        "linux": "the hovered object's tooltip handler getter (a CGuiObject virtual) called by CTooltipManager::Update",
        # rcx = the hovered CGuiObject, rax = its vtable. The handler it returns is used once, a few instructions
        # later and only when it is not null: `call qword ptr [rax]`, GetToolTip(handler, object, the static CToolTip)
        "signature": "call qword ptr [rax + sdk::vt::CGuiObject_GetToolTipHandler * 8]",
        "site": {"in": "CTooltipManager_Update", "min_size": 5, "after": 18,
                 "indirect": r" @ call qword ptr \[rax \+ 0x[0-9a-f]+\] \| mov rcx, rax \| (?:(?!call |mov rcx|lea rcx)[^|]+ \| )*?"
                             r"test rcx, rcx \| je 0x[0-9a-f]+ \| mov rax, qword ptr \[rcx\] \| lea r8, \[rip \+ 0x[0-9a-f]+\] \| "
                             r"mov rdx, r\d+ \| call qword ptr \[rax\] \| test al, al"},
    },
    "CTooltipManager_Update_BuildToolTip": {
        "linux": "the idler's BuildToolTip(CGuiObject*, CToolTip&) (virtual) called by CTooltipManager::Update",
        # rcx = g_CurrentIdler, rdx = the hovered object or null, r8 = the static CToolTip; al = there is a tooltip.
        # Reached when the object has no handler or the handler has no tooltip (the map and what lies on it)
        "signature": "call qword ptr [rax + sdk::vt::CGameIdler_BuildToolTip * 8]",
        "site": {"in": "CTooltipManager_Update", "min_size": 5, "before": 4, "after": 2,
                 "indirect": r"mov rcx, qword ptr \[rip \+ 0x[0-9a-f]+\] \| mov rax, qword ptr \[rcx\] \| "
                             r"lea r8, \[rip \+ 0x[0-9a-f]+\] \| mov rdx, r\d+ @ "
                             r"call qword ptr \[rax \+ 0x[0-9a-f]+\] \| test al, al \| jne 0x[0-9a-f]+"},
    },
    "CFleetViewEntry_OnUpdate": {
        "linux": "CFleetViewEntry::OnUpdate() (no body in the Linux decompile)",
        # rcx = entry: one selected fleet's entry in the fleet window, every frame it is shown: the name, the power
        # (CFleet::BuildFleetOffensivePowerString, every ship's stats from scratch), hull / armor / shields, cloaking,
        # the orders and the ship list. CFleetViewEntry::GetToolTip shares the window's element names, not these
        "signature": "void (*)(void* entry)",
        "strings": ["GFX_armada_command_button_none", "fleet_power", "growth_progress_bar"],
    },
    "CInGameIdler_Select": {
        "linux": "CInGameIdler::Select(CSelectable const*)",
        # rcx = idler, rdx = the object's CSelectable base (a fleet's is at sdk::rt::CFleet_selectable): what a click
        # on the object does. An active fleet order or megastructure action takes it; otherwise it replaces the selection
        "signature": "void (*)(void* idler, const void* selectable)",
        "pattern": [(r"^mov rsi, rdx$", ""), (r"^mov rbx, rcx$", ""), (r"^call 0x", ""), (r"^mov rcx, qword ptr \[rbx \+ 0x[0-9a-f]+\]$", ""),
                    (r"^test al, al$", ""), (r"^mov edx, 1$", ""), (r"^call qword ptr \[rax\]$", ""),
                    (r"^cmp byte ptr \[rip \+ 0x[0-9a-f]+\], dil$", ""), (r"^call qword ptr \[rax \+ 0x30\]$", ""),
                    (r"^call qword ptr \[rax \+ 0x38\]$", "")],
        "prefilter_bytes": [b"\x48\x8B\xF2\x48\x8B\xD9\xE8"],  # mov rsi, rdx; mov rbx, rcx; call
        "window": 70,
    },
    # --- answers the GUI asks for again every frame
    "NFleetUtil_CanAffordUpgrade": {
        "linux": "NFleetUtil::CanAffordUpgrade(CFleet const&, CString*)",
        # rcx = fleet, rdx = CString* reason or null: the upgrade cost of every ship of the fleet (CShip::CalcUpgradeCost:
        # each component's resource tables) against the owner's treasury and income; the reason is the localized cost
        # and income text. Called by the fleet window's upgrade button every frame and by the upgrade command's IsValid
        "signature": "bool (*)(const void* fleet, void* reason)",
        "strings": ["FLEET_UPGRADE_CANT_AFFORD_EVER_TOOLTIP", "MISSING_TREASURY"],
    },
    "CFleetActionUpgradeButton_IsValid": {
        "linux": "CFleetActionUpgradeButton::IsValid(CString*) const",
        # rcx = button, rdx = CString* reason: asked by the fleet window's action button update every frame
        "signature": "bool (*)(const void* button, void* reason)",
        "strings": ["SHIPS_NOT_UPGRADABLE"],
    },
    "CFleetActionUpgradeButton_IsValid_CanAffordUpgrade": {
        "linux": "the NFleetUtil::CanAffordUpgrade call inside CFleetActionUpgradeButton::IsValid (the GUI's, not the command's)",
        "signature": "call NFleetUtil_CanAffordUpgrade",
        "site": {"in": "CFleetActionUpgradeButton_IsValid", "target": "NFleetUtil_CanAffordUpgrade", "index": 0, "count": 1},
    },
    "CFleetMovementManager_CalcCanMoveTo": {
        "linux": "CFleetMovementManager::CalcCanMoveTo(CGalacticObject const*, CAICacheHelper*, CString*) const",
        # rcx = the fleet's movement manager, rdx = the target system, r8 = the AI's path cache or null, r9 = CString*
        # reason or null. Without a cache and unless the fleet's current path already reaches the system: a FindPath
        # over the galaxy. Both CFleet::CalcCanMoveTo overloads are inlined into their callers on Windows
        "signature": "bool (*)(const void* movement_manager, const void* system, void* ai_cache, void* reason)",
        "strings": ["FLEET_NO_PATH_SYSTEM_LOCKED"],
        "filters": {"min_callers": 20},
    },
    "CInGameIdler_UpdateCursor": {
        "linux": "CInGameIdler::UpdateCursor()",
        # rcx = idler: picks the mouse cursor every frame. With a fleet of the player selected and the mouse over a
        # system in the galaxy view it asks CalcCanMoveTo for that system (the "can move" / "cannot" cursor)
        "signature": "void (*)(void* idler)",
        "caller_of": {"of": "CFleetMovementManager_CalcCanMoveTo", "called_from": "CInGameIdler_Update"},
    },
    "CInGameIdler_UpdateCursor_CalcCanMoveTo": {
        "linux": "the CalcCanMoveTo call inside CInGameIdler::UpdateCursor (no cache, no reason: only the cursor depends on it)",
        "signature": "call CFleetMovementManager_CalcCanMoveTo",
        "site": {"in": "CInGameIdler_UpdateCursor", "target": "CFleetMovementManager_CalcCanMoveTo", "index": 0, "count": 1},
    },
    "CGalacticObjectMapIcon_UpdateHoverIndicator": {
        "linux": "CGalacticObjectMapIcon::UpdateHoverIndicator(SGalacticObjectMapIconUpdateData const&)",
        # the hovered system icon's indicator: CalcCanMoveTo for every selected mobile fleet, every icon update. Like
        # UpdateCursor it tells the jump drive / astral jump orders (0x1a, 0x1b) apart by their type ids
        "signature": "void (*)(void* icon, const void* update_data)",
        "caller_of": {"of": "CFleetMovementManager_CalcCanMoveTo", "exclude": ["CInGameIdler_UpdateCursor"],
                      "require": [r"(?:cmp|sub) e\w+, 0x1a(?: \||$)", r"(?:cmp|sub) e\w+, 0x1b(?: \||$)"]},
    },
    "CGalacticObjectMapIcon_UpdateHoverIndicator_CalcCanMoveTo": {
        "linux": "the CalcCanMoveTo call inside CGalacticObjectMapIcon::UpdateHoverIndicator (only the indicator depends on it)",
        "signature": "call CFleetMovementManager_CalcCanMoveTo",
        "site": {"in": "CGalacticObjectMapIcon_UpdateHoverIndicator", "target": "CFleetMovementManager_CalcCanMoveTo", "index": 0,
                 "count": 1},
    },
    # --- which design is a ship's latest: every candidate design's upkeep of the ship size's evaluation resource
    "CCountry_GetLatestShipDesignOfClass": {
        "linux": "CCountry::GetLatestShipDesignOfClass(EShipClass, EShipConstructionType, CPersistentName const*, "
                 "CCountry::SLatestShipDesignFilter const&, CEventScope*) const",
        # the lookup by ship class (stations): every design of the class the country can build, ranked by its energy
        # upkeep. Not hooked; the anchor of the rules below
        "signature": "(not called by the plugin)",
        "strings": ["Tried to get latest ship design of military ship class for country %s (%u)"],
        # 4.6.0: a smaller function (168 instructions) references the message too
        "filters": {"min_instr": 300},
        "emit": False,
    },
    "CShipGrowthStageEconomicUnit_CalcUpkeepResource": {
        "linux": "CFixedPoint CEconomicUnitCollection<CShipGrowthStageEconomicUnit>::CalcResource<(NEconomicUnitTable::EEconomicUnitTableType)2>"
                 "(CStrategicResource const&, CFixedPoint, STooltipFormatConfig*) const",
        # rcx = the unit (sdk::rt::CShipGrowthStageEconomicUnit_*: owner id, growth stage, the owner's modifier), rdx = the
        # result (returned), r8 = the resource, r9 = a multiplier (100000 = 1), [rsp+0x20] = tooltip config or null. One
        # design's upkeep of one resource: for the hull and every distinct component template the table's value, then,
        # unless that value is 0, the category's multipliers (the two functions below) up the category's parents
        "signature": "int64_t* (*)(const void* unit, int64_t* out, const void* resource, int64_t mult, void* tooltip)",
        "callee_of": {"from": "CCountry_GetLatestShipDesignOfClass", "min_instr": 250,
                      "require": [r"test byte ptr \[r\w+ \+ 0x[0-9a-f]+\], 0xc0", r"movabs rax, 0x8000000000"]},
    },
    "CCountry_GetLatestShipDesign": {
        "linux": "CCountry::GetLatestShipDesign(CShipSize const*, EDesignOwner, CPersistentName const*, bool, bool, "
                 "CFixedResourceTable const*, bool) const",
        # rcx = country, rdx = the result (sdk::rt::SLatestShipDesign_*, returned), r8 = ship size, r9d = whose designs
        # (own, federation, galactic community), then on the stack: the name a design is preferred for (or null),
        # "auto-generated designs only", "only what the country can build", the restricting table (its slot is not
        # read by this build), one more flag. Every design of that size is ranked by CalcUpkeepResource of the size's
        # evaluation_resource (energy unless scripted). CShip::CalcLatestDesign asks it for every ship the upgrade
        # checks look at
        "signature": "void* (*)(const void* country, void* out, const void* size, int32_t owner, const void* name, bool auto_only, "
                     "bool buildable_only, const void* table, bool flag)",
        "caller_of": {"of": "CShipGrowthStageEconomicUnit_CalcUpkeepResource", "exclude": ["CCountry_GetLatestShipDesignOfClass"],
                      "calls": {"CShipGrowthStageEconomicUnit_CalcUpkeepResource": 2}},
    },
    "CEconomicUnitBase_ApplyGlobalMultModifiers_Upkeep": {
        "linux": "CEconomicUnitBase<T>::ApplyEconomicGlobalMultModifiers<(NEconomicUnitTable::EEconomicUnitTableType)2>"
                 "(CEconomicCategory const&, CEventScope const&, CModifier const&, CFixedPoint&, STooltipFormatConfig*) const",
        # rcx is not read (the unit), rdx = category, r8 = scope, r9 = modifier, [rsp+0x20] = the sum it adds to,
        # [rsp+0x28] = tooltip config or null: the category's and its parents' upkeep multipliers that are not tied to
        # a resource, the triggered ones after their trigger. The same for every table of that category in that scope
        "signature": "uint64_t (*)(void* unit, const void* category, const void* scope, const void* modifier, int64_t* sum, void* tooltip)",
        "call_in": {"from": "CShipGrowthStageEconomicUnit_CalcUpkeepResource",
                    "anchor": r"^test byte ptr \[r\w+ \+ 0x[0-9a-f]+\], 0xc0$", "occurrence": 0, "pick": "first_call_after", "skip": 1},
    },
    "CEconomicUnitBase_ApplyPerResourceMultModifiers_Upkeep": {
        "linux": "CEconomicUnitBase<T>::ApplyEconomicPerResourceMultModifiers<(NEconomicUnitTable::EEconomicUnitTableType)2>"
                 "(CEconomicCategory const&, CEventScope const&, CStrategicResource const&, CModifier const&, CFixedPoint&, "
                 "STooltipFormatConfig*) const",
        # like the global one with the resource in r9 and the modifier, the sum and the tooltip config on the stack
        "signature": "uint64_t (*)(void* unit, const void* category, const void* scope, const void* resource, const void* modifier, "
                     "int64_t* sum, void* tooltip)",
        "call_in": {"from": "CShipGrowthStageEconomicUnit_CalcUpkeepResource",
                    "anchor": r"^test byte ptr \[r\w+ \+ 0x[0-9a-f]+\], 0xc0$", "occurrence": 0, "pick": "first_call_after", "skip": 2},
    },
    "CShipGrowthStageEconomicUnit_CalcUpkeepResource_GlobalMult": {
        "linux": "the ApplyEconomicGlobalMultModifiers call inside a design's CalcResource<upkeep> (once per table with a value)",
        "signature": "call CEconomicUnitBase_ApplyGlobalMultModifiers_Upkeep",
        "site": {"in": "CShipGrowthStageEconomicUnit_CalcUpkeepResource", "target": "CEconomicUnitBase_ApplyGlobalMultModifiers_Upkeep",
                 "index": 0, "count": 1},
    },
    "CShipGrowthStageEconomicUnit_CalcUpkeepResource_PerResourceMult": {
        "linux": "the ApplyEconomicPerResourceMultModifiers call that follows it",
        "signature": "call CEconomicUnitBase_ApplyPerResourceMultModifiers_Upkeep",
        "site": {"in": "CShipGrowthStageEconomicUnit_CalcUpkeepResource",
                 "target": "CEconomicUnitBase_ApplyPerResourceMultModifiers_Upkeep", "index": 0, "count": 1},
    },
    "CSession_Update": {
        "linux": "CSession::Update()",
        # rcx = session: runs the queued commands (the players' and CTurnTickCommand, the simulation's day). Called by
        # the application's update and, when several ticks fit into a frame, from inside the in-game idler's update
        "signature": "uint64_t (*)(void* session)",
        "strings": ["Update within execution. Skipping."],
    },
    # --- the CRT's formatting (the save writer's number formatting goes through these)
    "CRT_sprintf": {
        "linux": "sprintf(char*, char const*, ...) (the UCRT inline: _vsprintf_l with the legacy null-termination option)",
        "signature": "int (*)(char* buf, const char* fmt, ...)",
        "pattern": [(r"^mov qword ptr \[rsp \+ 0x10\], rdx$", ""), (r"^mov qword ptr \[rsp \+ 0x18\], r8$", ""),
                    (r"^mov qword ptr \[rsp \+ 0x20\], r9$", ""), (r"^mov rbx, rdx$", ""), (r"^mov rdi, rcx$", ""), (r"^call 0x", ""),
                    (r"^mov r9, rbx$", ""), (r"^or rcx, 1$", ""), (r"^call 0x", ""), (r"^test eax, eax$", ""), (r"^cmovs eax, ebx$", "")],
        "prefilter_bytes": [b"\x48\x83\xC9\x01"],  # or rcx, 1
        "window": 24,
        "max_len": 30,
        "filters": {"min_callers": 20},
    },
    "CRT_snprintf": {
        "linux": "snprintf(char*, size_t, char const*, ...) (the UCRT inline: _vsnprintf_l with the standard snprintf option)",
        "signature": "int (*)(char* buf, size_t n, const char* fmt, ...)",
        "pattern": [(r"^mov qword ptr \[rsp \+ 0x18\], r8$", ""), (r"^mov qword ptr \[rsp \+ 0x20\], r9$", ""), (r"^mov rbx, r8$", ""),
                    (r"^test rdx, rdx$", ""), (r"^je ", ""), (r"^call 0x", ""), (r"^cmp eax, esi$", ""), (r"^jne ", ""), (r"^call 0x", ""),
                    (r"^or rcx, 2$", ""), (r"^call 0x", ""), (r"^cmovs eax, esi$", "")],
        "prefilter_bytes": [b"\x48\x83\xC9\x02"],  # or rcx, 2
        "window": 30,
        "max_len": 34,
    },
    "CRT_stdio_printf_options": {
        "linux": "__local_stdio_printf_options()",
        "signature": "uint64_t* (*)()",
        "call_in": {"from": "CRT_sprintf", "call_index": 0},
    },
    "CRT_stdio_common_vsprintf": {
        "linux": "__stdio_common_vsprintf(unsigned __int64, char*, size_t, char const*, __crt_locale_pointers*, char*) (the jump thunk)",
        "signature": "int (*)(uint64_t options, char* buf, size_t count, const char* fmt, void* locale, va_list args)",
        "call_in": {"from": "CRT_sprintf", "call_index": 1},
    },
    "CMeanTimeToHappen_GetRawFactor": {
        "linux": "CMeanTimeToHappen::GetRawFactor(CFixedPoint*, CEventScope const&) const",
        # rcx = MTTH {base factor +0x10, modifier array data +0x20 / size +0x2c}, rdx = CFixedPoint* out
        # (returned), r8 = scope: the base, then every modifier's virtual Apply(out, scope) (slot 4 since 4.6.0)
        "signature": "int64_t* (*)(const void* mtth, int64_t* out, const void* scope)",
        "pattern": [(r"^mov rax, qword ptr \[rcx \+ 0x10\]$", ""), (r"^mov rbp, r8$", ""), (r"^mov qword ptr \[rdx\], rax$", ""),
                    (r"^mov rdi, rdx$", ""), (r"^mov rbx, qword ptr \[rcx \+ 0x20\]$", ""), (r"^movsxd rax, dword ptr \[rcx \+ 0x2c\]$", ""),
                    (r"^lea rsi, \[rbx \+ rax\*8\]$", ""), (r"^call qword ptr \[rax \+ 0x20\]$", "")],
        "prefilter_bytes": [b"\x48\x8B\x41\x10\x49\x8B\xE8"],  # mov rax, [rcx + 0x10]; mov rbp, r8
        "window": 24,
    },
    # --- the save writer (CWriter over a CMemoryFile)
    "CWriter_WriteIndent": {
        "linux": "CWriter::WriteIndent() (the first call of the token writer; in text mode: depth indent tokens, token 0x11)",
        "signature": "void (*)(void* writer)",
        "call_in": {"from": "helper:write_token", "call_index": 0},
    },
    "CWriter_WriteTokenText": {
        "linux": "CWriter::Write(CToken(id, CStaticLexer::GetString(id))) (the text-mode token write; the token writer's second call)",
        "signature": "void (*)(void* writer, int token_id)",
        "call_in": {"from": "helper:write_token", "call_index": 1},
    },
    "CStaticLexer_Table": {
        "linux": "CStaticLexer's token table accessor (a thread-safe static: strings +0x70, count +0x7c, built count +0x80)",
        "signature": "void* (*)()",
        "call_in": {"from": "CWriter_WriteIndent", "call_index": 0},
    },
    "CStaticLexer_RebuildTable": {
        "linux": "rebuilds the token table's strings when its counts differ",
        "signature": "void (*)()",
        "call_in": {"from": "CWriter_WriteIndent", "call_index": 1},
    },
    "CWriter_WriteString": {
        "linux": "CWriter::WriteString(char const*, bool, bool)",
        # rcx = writer, rdx = chars, r8b = no_eol, r9b = unquoted: quotes the string, escaping backslashes
        # and quotes
        "signature": "void (*)(void* writer, const char* s, bool no_eol, bool unquoted)",
        "pattern": [(r"^movzx r14d, r8b$", ""), (r"^mov rbx, rdx$", ""), (r"^mov r13, rcx$", ""), (r"^cmp byte ptr \[rcx \+ 0x18\], 0$", ""),
                    (r"^test r9b, r9b$", ""), (r"^call ", "${CString_Assign}"), (r"^mov edx, 0x5c$", ""), (r"^cmp byte ptr \[rax\], 0x5c$", "")],
        "prefilter_bytes": [b"\xBA\x5C\x00\x00\x00"],  # mov edx, 0x5c
        "window": 80,
    },
    "CWriter_WriteCString": {
        "linux": "CWriter::Write(CToken(CString const&)) (a string token built from a CString)",
        "signature": "void (*)(void* writer, const void* cstring)",
        "pattern": [(r"^mov qword ptr \[rsp \+ 0x38\], 0x100$", ""), (r"^mov ebp, dword ptr \[rdx \+ 0x20\]$", ""), (r"^lea rdi, \[rdx \+ 0x10\]$", ""),
                    (r"^cmp qword ptr \[rdi \+ 0x18\], 0x10$", ""), (r"^mov dword ptr \[rsp \+ 0x20\], 0xf$", "")],
        "prefilter_bytes": [b"\xC7\x44\x24\x20\x0F\x00\x00\x00"],  # mov dword ptr [rsp + 0x20], 0xf
        "window": 30,
    },
    "CMemoryFile_WriteData": {
        "linux": "CMemoryFile::WriteData(void const*, int) (vtable slot 9)",
        # rcx = file, rdx = bytes, r8d = count: into the blob (+0x80) past the position (+0x94), growing it,
        # or into the fixed buffer (overflow flag +0x9c)
        "signature": "void (*)(void* file, const void* data, int n)",
        "pattern": [(r"^cmp qword ptr \[rcx \+ 0x[0-9a-f]+\], 0$", ""), (r"^mov rbp, rdx$", ""), (r"^mov edi, r8d$", ""), (r"^mov rbx, rcx$", ""),
                    (r"^call qword ptr \[rax \+ 0x[0-9a-f]+\]$", ""), (r"^movsxd rcx, dword ptr \[rbx \+ 0x[0-9a-f]+\]$", ""),
                    (r"^lea esi, \[rcx \+ rdi\]$", ""), (r"^cmp eax, esi$", ""), (r"^cmovl esi, eax$", ""), (r"^sub esi, ecx$", "")],
        "prefilter_bytes": [b"\x0F\x4C\xF0"],  # cmovl esi, eax
        "window": 24,
        "filters": {"min_rdata_refs": 1},
    },
    "CFile_WriteCStr": {
        "linux": "CFile::Write(char const*) (vtable slot 6: strlen, then WriteData)",
        "signature": "void (*)(void* file, const char* s)",
        "vtable_sibling": {"of": "CMemoryFile_WriteData", "delta": -3},
    },
    "CMemoryFile_GetSize": {
        "linux": "CMemoryFile::GetSize() (vtable slot 16: the blob's size when there is a blob)",
        "signature": "int (*)(void* file)",
        "vtable_sibling": {"of": "CMemoryFile_WriteData", "delta": 7},
    },
    # --- factions, pop jobs, colonies and pop groups
    "CPopFaction_UpdateSupportAndApproval": {
        "linux": "CPopFaction::UpdateSupportAndApproval()",
        # rcx = faction: recomputes support (+0x48) and approval (+0x58); when either changed, invalidates
        # the nodes of its countries and flags the country
        "signature": "void (*)(void* faction)",
        # (4.6.0: the IsAlive call became a byte test at +0x18)
        "pattern": [(r"^cmp byte ptr \[rcx \+ 0x18\], 0$", ""), (r"^mov rbp, rcx$", ""), (r"^lea rdx, \[rsp \+ 0x20\]$", ""),
                    (r"^xor r8d, r8d$", ""), (r"^mov rdi, qword ptr \[rcx \+ 0x50\]$", ""), (r"^call 0x", ""),
                    (r"^mov rbx, qword ptr \[rbp \+ 0x58\]$", ""), (r"^movups xmm0, xmmword ptr \[rax\]$", ""),
                    (r"^movups xmmword ptr \[rbp \+ 0x48\], xmm0$", "")],
        "prefilter_bytes": [b"\x0F\x11\x45\x48"],  # movups xmmword ptr [rbp + 0x48], xmm0
        "window": 30,
    },
    "NColonyUpdate_DailyUpdatePopJobs": {
        "linux": "NColonyUpdate's daily pop-job passes (the cheat-mode variant: both passes of UpdatePopJobs, nothing else)",
        "signature": "void (*)(void* data)",
        "callee_of": {"from": "CGameState_DailyUpdate", "max_instr": 40, "calls_total": 2, "calls_distinct": 1},
    },
    "NPlanetJobs_UpdatePopJobs": {
        "linux": "NPlanetJobs::UpdatePopJobs(SPopJobsUpdateData&, CPdxArray<TPdxRef<CColony>> const&)",
        # rcx = data, rdx = colony array {begin, end}: refreshes each colony's node, then assigns pops to jobs
        "signature": "void (*)(void* data, const void* colonies)",
        "call_in": {"from": "NColonyUpdate_DailyUpdatePopJobs", "call_index": 0},
    },
    # --- the modifier node graph: Clear, InvalidateChildren, the cascade, the country's nodes
    "CModifierNodeBase_Clear": {
        "linux": "NModifierNode::CModifierNodeBase<CModifier, EModifierNodeCategory>::Clear()",
        # rcx = node: clears its modifier (+0x50) and, if registered, marks it dirty, invalidates the children
        # (mask -1) and registers it (AddInvalid)
        "signature": "void (*)(void* node)",
        "pattern": [(r"^push rbx$", ""), (r"^sub rsp, 0x20$", ""), (r"^mov rbx, rcx$", ""), (r"^add rcx, 0x[0-9a-f]+$", ""), (r"^call 0x", ""),
                    (r"^cmp dword ptr \[rbx \+ 8\], -1$", ""), (r"^je ", ""), (r"^mov eax, 1$", ""), (r"^mov edx, 0xffffffff$", ""),
                    (r"^xchg byte ptr \[rbx \+ 0x[0-9a-f]+\], al$", ""), (r"^mov rcx, rbx$", ""), (r"^call 0x", ""),
                    (r"^jmp ", "${CModifierNodeManager_AddInvalid}")],
        "prefilter_bytes": [b"\x83\x7B\x08\xFF"],  # cmp dword ptr [rbx + 8], -1
        "window": 24,
        "max_len": 24,
        # other node types have Clear functions of the same shape; this one is what the pop-job pass calls
        "filters": {"called_from": "NPlanetJobs_UpdatePopJobs"},
    },
    "CPdxModifier_Clear": {
        "linux": "CPdxModifier<CModifier, ...>::Clear()",
        # rcx = modifier: detaches the entries through the virtual slot 16 and returns them to the pool
        "signature": "void (*)(void* modifier)",
        "call_in": {"from": "CModifierNodeBase_Clear", "call_index": 0},
    },
    "CModifierNodeBase_InvalidateChildren": {
        "linux": "NModifierNode::CModifierNodeBase<CModifier, EModifierNodeCategory>::InvalidateChildren(unsigned int)",
        # rcx = node, edx = category mask (-1 = all): marks every child dirty (Invalidate) and unlinks it
        "signature": "void (*)(void* node, uint32_t mask)",
        "call_in": {"from": "CModifierNodeBase_Clear", "call_index": 1},
    },
    "CModifier_ClearEntries": {
        "linux": "CModifier's virtual Clear (the node modifier's vtable slot 16; the first step of every rebuild)",
        # rcx = modifier: clears the pool allocator (+0x88) and both entry counts
        "signature": "void (*)(void* modifier)",
        "pattern": [(r"^push rbx$", ""), (r"^sub rsp, 0x20$", ""), (r"^mov rbx, rcx$", ""), (r"^add rcx, 0x[0-9a-f]+$", ""), (r"^call 0x", ""),
                    (r"^xor eax, eax$", ""), (r"^mov dword ptr \[rbx \+ 0x1c\], eax$", ""), (r"^mov dword ptr \[rbx \+ 0x44\], eax$", "")],
        "prefilter_bytes": [b"\x89\x43\x1C\x89\x43\x44"],  # mov [rbx + 0x1c], eax; mov [rbx + 0x44], eax
        "window": 12,
        "max_len": 14,
        "filters": {"min_rdata_refs": 2},
    },
    "CModifierNodeBase_Invalidate": {
        "linux": "NModifierNode::CModifierNodeBase<CModifier, EModifierNodeCategory>::Invalidate(unsigned int) (InvalidateChildren's per-child step)",
        # rcx = child, edx = mask: when the child's category filter (+0xfc) accepts the mask, marks it dirty,
        # cascades to its children and registers it (AddInvalid); returns whether it did
        "signature": "bool (*)(void* node, uint32_t mask)",
        "call_in": {"from": "CModifierNodeBase_InvalidateChildren", "call_index": 0},
    },
    "CModifierNodeBase_Invalidate_AddInvalid": {
        "linux": "the AddInvalid call inside CModifierNodeBase::Invalidate (its return address marks a cascaded invalidation)",
        "signature": "call CModifierNodeManager_AddInvalid",
        "site": {"in": "CModifierNodeBase_Invalidate", "target": "CModifierNodeManager_AddInvalid", "index": 0, "count": 1},
    },
    "CCountry_InvalidateModifier": {
        "linux": "CCountry::InvalidateModifier()",
        # rcx = country: invalidates its three modifier nodes (the main one first); called wherever a
        # country's modifiers may change
        "signature": "void (*)(void* country)",
        "caller_of": {"of": "CModifierNodeBase_InvalidateChildren",
                      "calls": {"CModifierNodeBase_InvalidateChildren": 3, "CModifierNodeManager_AddInvalid": 3}, "min_callers": 20},
    },
    "CCountryRelayNetworkManager_UpdateRelayNetwork": {
        "linux": "CCountryRelayNetworkManager::UpdateRelayNetwork() (MSVC passes the country itself)",
        # rcx = country: recomputes the relay network's systems; when they changed, invalidates the country's
        # modifier and the relay network node
        "signature": "void (*)(void* country)",
        # 4.6.0: the faction update (above) and a virtual with no direct callers have the same calls
        "caller_of": {"of": "CCountry_InvalidateModifier",
                      "calls": {"CModifierNodeBase_InvalidateChildren": 1, "CModifierNodeManager_AddInvalid": 1}, "max_instr": 200,
                      "exclude": ["CPopFaction_UpdateSupportAndApproval"], "min_callers": 1},
    },
    "CCountry_InvalidateRelayNetworkModifier": {
        "linux": "the relay network node's InvalidateModifier (the node UpdateRelayNetwork invalidates inline)",
        "signature": "void (*)(void* country)",
        "node_invalidator": {"offset_from": "CCountryRelayNetworkManager_UpdateRelayNetwork", "before_call": "CModifierNodeBase_InvalidateChildren"},
    },
    "CCountry_InvalidateModifier_InvalidateChildren": {
        "linux": "the main node's InvalidateChildren call in CCountry::InvalidateModifier",
        "signature": "call CModifierNodeBase_InvalidateChildren",
        "site": {"in": "CCountry_InvalidateModifier", "target": "CModifierNodeBase_InvalidateChildren", "index": 0, "count": 3},
    },
    "CCountryRelayNetworkManager_UpdateRelayNetwork_InvalidateChildren": {
        "linux": "the relay node's inlined InvalidateChildren call in UpdateRelayNetwork",
        "signature": "call CModifierNodeBase_InvalidateChildren",
        "site": {"in": "CCountryRelayNetworkManager_UpdateRelayNetwork", "target": "CModifierNodeBase_InvalidateChildren", "index": 0, "count": 1},
    },
    "CCountry_InvalidateRelayNetworkModifier_InvalidateChildren": {
        "linux": "the InvalidateChildren call of the relay node's InvalidateModifier",
        "signature": "call CModifierNodeBase_InvalidateChildren",
        "site": {"in": "CCountry_InvalidateRelayNetworkModifier", "target": "CModifierNodeBase_InvalidateChildren", "index": 0, "count": 1},
    },
    "NColonyUpdate_MonthlyUpdate": {
        "linux": "NColonyUpdate::MonthlyUpdate()",
        # growth, migration, decline, assembly and the two pop-job passes over every colony
        "signature": "void (*)(void* data)",
        "caller_of": {"of": "NPlanetJobs_UpdatePopJobs", "calls": {"NPlanetJobs_UpdatePopJobs": 2}, "called_from": "CGameState_MonthlyUpdate"},
    },
    "NColonyUpdate_MonthlyUpdate_UpdatePopJobs_0": {
        "linux": "the first pop-job pass of NColonyUpdate::MonthlyUpdate",
        "signature": "call NPlanetJobs_UpdatePopJobs",
        "site": {"in": "NColonyUpdate_MonthlyUpdate", "target": "NPlanetJobs_UpdatePopJobs", "index": 0, "count": 2},
    },
    "NColonyUpdate_MonthlyUpdate_UpdatePopJobs_1": {
        "linux": "the second pop-job pass of NColonyUpdate::MonthlyUpdate",
        "signature": "call NPlanetJobs_UpdatePopJobs",
        "site": {"in": "NColonyUpdate_MonthlyUpdate", "target": "NPlanetJobs_UpdatePopJobs", "index": 1, "count": 2},
    },
    "NColonyUpdate_DailyUpdatePopJobs_UpdatePopJobs_0": {
        "linux": "the first pop-job pass of the daily (cheat-mode) variant",
        "signature": "call NPlanetJobs_UpdatePopJobs",
        "site": {"in": "NColonyUpdate_DailyUpdatePopJobs", "target": "NPlanetJobs_UpdatePopJobs", "index": 0, "count": 2},
    },
    "NColonyUpdate_DailyUpdatePopJobs_UpdatePopJobs_1": {
        "linux": "the second pop-job pass of the daily (cheat-mode) variant",
        "signature": "call NPlanetJobs_UpdatePopJobs",
        "site": {"in": "NColonyUpdate_DailyUpdatePopJobs", "target": "NPlanetJobs_UpdatePopJobs", "index": 1, "count": 2},
    },
    "NPlanetJobs_UpdatePopJobs_ColonyNodeUpdate": {
        "linux": "the colony node refresh in UpdatePopJobs' opening loop over the colonies",
        "signature": "call CModifierNodeBase_Update",
        "site": {"in": "NPlanetJobs_UpdatePopJobs", "target": "CModifierNodeBase_Update", "index": 0},
    },
    "NColonyUpdate_MonthlyOrDailyUpdatePopJobsInColony": {
        "linux": "NColonyUpdate::MonthlyOrDailyUpdatePopJobsInColony(SPopJobsUpdateData&, CColony&)",
        # rcx = data, rdx = colony: one colony's pop-job pass (its node refreshed, then UpdatePopJobs)
        "signature": "void (*)(void* data, void* colony)",
        "caller_of": {"of": "NPlanetJobs_UpdatePopJobs", "calls": {"NPlanetJobs_UpdatePopJobs": 1}},
    },
    "CColony_DailyUpdateSerial": {
        "linux": "CColony::DailyUpdateSerial(CGameDate)",
        # rcx = colony: the serial part of a colony's daily update (the modifier invalidation, the pop-job pass,
        # the job events). Up to 4.6.2 this was emitted as CColony_MonthlyUpdateSerial: since 4.6.0 the monthly
        # function no longer runs the pop-job pass, and this, its only long caller, is the daily one
        "signature": "void (*)(void* colony, const void* date)",
        "caller_of": {"of": "NColonyUpdate_MonthlyOrDailyUpdatePopJobsInColony", "min_instr": 150},
    },
    "CColony_MonthlySerialRandomLog": {
        "linux": "(inlined) CColony::MonthlyUpdateSerial's CRandomLog::Log(\"MonthlySerial\", ..., \"IsUnderColonization\")",
        # the random-log helper MonthlyUpdateSerial calls first; it alone references both log keys
        "signature": "void (*)(...)",
        "strings": ["MonthlySerial", "IsUnderColonization"],
    },
    "CColony_MonthlyUpdateSerial": {
        "linux": "CColony::MonthlyUpdateSerial(CColonyDemographyCalculator::SDemographySafePrivate const&, int const*)",
        # rcx = colony, rdx = the demography pass's private data, r8 = counts: the serial part of a colony's
        # monthly update (the random log, GrowColonists, then ApplyMonthlyGrowth / Assembly / Decline, OR'd, and
        # the modifier invalidation when one of them changed something)
        "signature": "void (*)(void* colony, const void* demography, const int* counts)",
        "caller_of": "CColony_MonthlySerialRandomLog",
    },
    "CColony_InvalidateModifier": {
        "linux": "CColony::InvalidateModifier()",
        # rcx = colony: marks the colony node dirty and registers it (its first use in DailyUpdateSerial)
        "signature": "void (*)(void* colony)",
        "call_in": {"from": "CColony_DailyUpdateSerial", "call_index": 0},
    },
    "CColony_MicroUpdateCachedValues": {
        "linux": "CColony::MicroUpdateCachedValues(CModifier*)",
        # rcx = colony, rdx = the colony's cached-values modifier: true when the values changed. The call
        # between the colony node's Update and CColony::InvalidateModifier wherever pops are added or removed
        "signature": "bool (*)(void* colony, void* modifier)",
        "call_seq": {"seq": ["CModifierNodeBase_Update", None, "CColony_InvalidateModifier"], "within": 8, "capture": 1},
    },
    "CPopGroup_AddSize": {
        "linux": "CPopGroup::AddSize(int, ...)",
        # rcx = pop group, edx = amount (clamped so the size stays >= 0), r8 = extra: size += amount, then the
        # colony's OnAddPops / OnRemovePops
        "signature": "void (*)(void* pop_group, int amount, void* extra)",
        "pattern": [(r"^mov rbx, rcx$", ""), (r"^mov ecx, dword ptr \[rcx \+ ${ent:CPopGroup::size}\]$", ""), (r"^mov rbp, r8$", ""),
                    (r"^mov edi, edx$", ""), (r"^test edx, edx$", ""), (r"^jns ", ""), (r"^neg eax$", ""), (r"^cmovl edi, eax$", ""),
                    (r"^lea eax, \[rcx \+ rdi\]$", ""), (r"^mov dword ptr \[rbx \+ ${ent:CPopGroup::size}\], eax$", "")],
        "prefilter": ["${ent:CPopGroup::size}"],
        "window": 20,
    },
    "CPopGroup_MoveSizeFrom": {
        "linux": "CPopGroup::MoveSizeFrom(CPopGroup&, int, ...)",
        # rcx = destination group, rdx = source group, r8d = amount, r9 = extra
        "signature": "void (*)(void* dst, void* src, int amount, void* extra)",
        "pattern": [(r"^mov esi, r8d$", ""), (r"^mov rdi, rdx$", ""), (r"^mov r14, rcx$", ""), (r"^mov ecx, r8d$", ""), (r"^neg ecx$", ""),
                    (r"^mov edx, dword ptr \[rdx \+ ${ent:CPopGroup::size}\]$", ""), (r"^cmovl ebx, eax$", ""),
                    (r"^lea eax, \[rdx \+ rbx\]$", ""), (r"^mov dword ptr \[rdi \+ ${ent:CPopGroup::size}\], eax$", "")],
        "prefilter": ["${ent:CPopGroup::size}"],
        "window": 30,
    },
    "CColony_OnAddPops": {
        "linux": "CColony::OnAddPops(...) (the lower-addressed of the two colony callbacks of CPopGroup::AddSize, as in the source order; both refresh the node, recompute the cached values and invalidate)",
        "signature": "void (*)(void* colony, ...)",
        "callee_of": {"from": "CPopGroup_AddSize", "calls": ["CColony_MicroUpdateCachedValues", "CColony_InvalidateModifier"], "pick": "lowest"},
    },
    "CColony_OnRemovePops": {
        "linux": "CColony::OnRemovePops(...) (the higher-addressed of the two colony callbacks of CPopGroup::AddSize)",
        "signature": "void (*)(void* colony, ...)",
        "callee_of": {"from": "CPopGroup_AddSize", "calls": ["CColony_MicroUpdateCachedValues", "CColony_InvalidateModifier"], "pick": "highest"},
    },
    "CColony_OnAddPops_NodeUpdate": {
        "linux": "the colony node's Update in OnAddPops",
        "signature": "call CModifierNodeBase_Update",
        "site": {"in": "CColony_OnAddPops", "target": "CModifierNodeBase_Update", "index": 0, "count": 1},
    },
    "CColony_OnAddPops_CachedValues": {
        "linux": "the MicroUpdateCachedValues call in OnAddPops",
        "signature": "call CColony_MicroUpdateCachedValues",
        "site": {"in": "CColony_OnAddPops", "target": "CColony_MicroUpdateCachedValues", "index": 0, "count": 1},
    },
    "CColony_OnRemovePops_NodeUpdate": {
        "linux": "the colony node's Update in OnRemovePops",
        "signature": "call CModifierNodeBase_Update",
        "site": {"in": "CColony_OnRemovePops", "target": "CModifierNodeBase_Update", "index": 0, "count": 1},
    },
    "CColony_OnRemovePops_CachedValues": {
        "linux": "the MicroUpdateCachedValues call in OnRemovePops",
        "signature": "call CColony_MicroUpdateCachedValues",
        "site": {"in": "CColony_OnRemovePops", "target": "CColony_MicroUpdateCachedValues", "index": 0, "count": 1},
    },
    "CColony_AddSizeToPopGroup": {
        "linux": "CColony::AddSizeToPopGroup (finds or creates the pop group, adds the size; a new group's node is refreshed at once)",
        "signature": "void* (*)(void* colony, const void* key, int amount, void* extra)",
        "caller_of": {"of": "CPopGroup_AddSize", "calls": {"CPopGroup_AddSize": 2, "CModifierNodeBase_Update": 1}, "max_instr": 80},
    },
    "CColony_MoveSizeToPopGroup": {
        "linux": "CColony::MoveSizeToPopGroup (finds or creates the destination group, moves the size; both nodes are refreshed for a new group)",
        "signature": "void* (*)(void* colony, const void* key, void* src, int amount, void* extra)",
        "caller_of": {"of": "CPopGroup_MoveSizeFrom", "calls": {"CPopGroup_MoveSizeFrom": 2, "CModifierNodeBase_Update": 2}, "max_instr": 80},
    },
    "CColony_AddSizeToPopGroup_NodeUpdate": {
        "linux": "the new pop group's node Update in CColony::AddSizeToPopGroup",
        "signature": "call CModifierNodeBase_Update",
        "site": {"in": "CColony_AddSizeToPopGroup", "target": "CModifierNodeBase_Update", "index": 0, "count": 1},
    },
    "CColony_MoveSizeToPopGroup_NodeUpdate_0": {
        "linux": "the source group's node Update in CColony::MoveSizeToPopGroup",
        "signature": "call CModifierNodeBase_Update",
        "site": {"in": "CColony_MoveSizeToPopGroup", "target": "CModifierNodeBase_Update", "index": 0, "count": 2},
    },
    "CColony_MoveSizeToPopGroup_NodeUpdate_1": {
        "linux": "the new group's node Update in CColony::MoveSizeToPopGroup",
        "signature": "call CModifierNodeBase_Update",
        "site": {"in": "CColony_MoveSizeToPopGroup", "target": "CModifierNodeBase_Update", "index": 1, "count": 2},
    },
    "NPlanetJobs_AssignPopsToJobsColony": {
        "linux": "NPlanetJobs::AssignPopsToJobs(CColony&) (prepares the assignment data, then tail-calls the data overload)",
        "signature": "void (*)(void* colony)",
        "callee_of": {"from": "NPlanetJobs_UpdatePopJobs", "tail_call": True, "min_instr": 40, "max_instr": 200},
        "emit": False,
    },
    "NPlanetJobs_AssignPopsToJobs": {
        "linux": "NPlanetJobs::AssignPopsToJobs(SPopJobAssignmentUpdateData&)",
        # the tail of every UpdatePopJobs pass; promotions move pops between groups (MoveSizeFrom) here
        "signature": "void (*)(void* data)",
        "tail_target": {"from": "NPlanetJobs_AssignPopsToJobsColony"},
    },
    "NPlanetJobs_AssignPopsToJobs_NodeUpdate_0": {
        "linux": "the source group's node Update after a promotion's MoveSizeFrom in AssignPopsToJobs",
        "signature": "call CModifierNodeBase_Update",
        "site": {"in": "NPlanetJobs_AssignPopsToJobs", "target": "CModifierNodeBase_Update", "index": 0, "count": 2},
    },
    "NPlanetJobs_AssignPopsToJobs_NodeUpdate_1": {
        "linux": "the new group's node Update after a promotion's MoveSizeFrom in AssignPopsToJobs",
        "signature": "call CModifierNodeBase_Update",
        "site": {"in": "NPlanetJobs_AssignPopsToJobs", "target": "CModifierNodeBase_Update", "index": 1, "count": 2},
    },
    "CColony_CalculateModifier": {
        "linux": "CColony::CalculateModifier(CModifier*) (the colony node's rebuild delegate: only referenced by address)",
        "signature": "void (*)(void* colony, void* modifier)",
        "pattern": [(r"^mov rax, qword ptr \[rcx \+ 8\]$", ""), (r"^add rcx, 8$", ""), (r"^call qword ptr \[rax \+ 8\]$", ""),
                    (r"^test al, al$", ""), (r"^je ", ""), (r"^mov eax, dword ptr \[r\w+ \+ 0x[0-9a-f]+\]$", ""), (r"^shr eax, 2$", ""),
                    (r"^test al, 1$", ""), (r"^jne ", ""), (r"^mov rcx, qword ptr \[r\w+ \+ 0x[0-9a-f]+\]$", "")],
        "prefilter_bytes": [b"\xC1\xE8\x02\xA8\x01"],  # shr eax, 2; test al, 1
        "window": 24,
        "filters": {"max_callers": 0, "min_lea_refs": 1},
    },
    "CPlanet_CalculateModifier": {
        "linux": "CPlanet::CalculateModifier(CModifier*) (the planet node's rebuild delegate: only referenced by address)",
        "signature": "void (*)(void* planet, void* modifier)",
        "pattern": [(r"^mov rax, qword ptr \[rcx\]$", ""), (r"^call qword ptr \[rax \+ 0x20\]$", ""), (r"^test al, al$", ""), (r"^je ", ""),
                    (r"^mov rax, qword ptr \[rip \+ 0x[0-9a-f]+\]$", ""), (r"^mov r8d, 0x186a0$", ""), (r"^mov r\w+, 0xffffffff$", ""),
                    (r"^mov rdx, qword ptr \[rax \+ 0x[0-9a-f]+\]$", ""), (r"^call 0x", "")],
        "prefilter": [0x186A0],
        "window": 30,
        "filters": {"max_callers": 0, "min_lea_refs": 1, "calls": ["CModifierNodeBase_InvalidateChildren"]},
    },
    # --- perf startup (perf_startup.cpp): the stretch between the full loading bar and the main menu
    "CLogger_FormatLine": {
        # Keep the generated SDK declaration stable. The 4.6 symbol is
        # CFileLogger::Log(int, CString const&, int, CString const&).
        "linux": "the logger's line writer behind CPdxLogFileAndLine / CLogStream (no symbol: inlined into the sinks' caller)",
        # rcx = logger, r8 = source CString, r9d = line, fifth argument = message. Builds "[hh:mm:ss][file:line]: message" on
        # its stack, then replaces every "\n" by "\r\n" one std::string::replace at a time (quadratic in the length:
        # CModifier::LogDefinitions' one 4 MB message), then hands the text to the sinks
        "signature": "void (*)(void* logger, ...)",
        "strings": ["[%02d:%02d:%02d]", "[%s:%d]"],
    },
    "CString_Append": {
        "linux": "CString::append(char const*, size_t) (std::basic_string append)",
        # rcx = CString (MSVC string at +0x10), rdx = chars, r8 = length; grows through the engine's allocator
        "signature": "void* (*)(void* cstring, const char* chars, size_t length)",
        "pattern": [(r"^push rbx$", ""), (r"^push rsi$", ""), (r"^push rdi$", ""), (r"^push r13$", ""), (r"^sub rsp, 0x28$", ""),
                    (r"^mov rsi, rcx$", ""), (r"^mov rdi, r8$", ""), (r"^mov rcx, qword ptr \[rcx \+ 0x20\]$", ""),
                    (r"^mov r13, rdx$", ""), (r"^mov r8, qword ptr \[rsi \+ 0x28\]$", ""), (r"^lea rbx, \[rsi \+ 0x10\]$", "")],
        "prefilter_bytes": [b"\x48\x8B\xF1\x49\x8B\xF8\x48\x8B\x49\x20"],
        "window": 12,
        "identical_ok": True,
        "filters": {"called_from": "CLogger_FormatLine"},
    },
    "CString_Replace": {
        "linux": "CString::replace(size_t pos, size_t count, char const*, size_t) (std::basic_string replace)",
        # rcx = CString, rdx = position, r8 = count replaced, r9 = chars, [rsp+0x28] = their length
        "signature": "void* (*)(void* cstring, size_t pos, size_t count, const char* chars, size_t length)",
        "pattern": [(r"^push rbp$", ""), (r"^push rdi$", ""), (r"^push r15$", ""), (r"^sub rsp, 0x50$", ""), (r"^mov rdi, r8$", ""),
                    (r"^mov r15, r9$", ""), (r"^mov r8, qword ptr \[rcx \+ 0x20\]$", ""), (r"^mov rbp, rcx$", ""),
                    (r"^cmp r8, rdx$", ""), (r"^jb ", "")],
        "prefilter_bytes": [b"\x49\x8B\xF8\x4D\x8B\xF9\x4C\x8B\x41\x20"],
        "window": 11,
        "identical_ok": True,
        "filters": {"called_from": "CLogger_FormatLine"},
    },
    "CLogger_FormatLine_NewlineReplace": {
        "linux": "the replace(pos, 1, \"\\r\\n\", 2) call of the line writer's newline loop (memchr for '\\n', replace, skip 2)",
        "signature": "call CString_Replace",
        "site": {"in": "CLogger_FormatLine", "target": "CString_Replace", "index": 0, "count": 1},
    },
    "CPdxModifier_TryReadMember": {
        "linux": "CPdxModifier<ModifierType, ModifierCategory, CModifier, CDefaultPdxModifierValueReader>::TryReadMember(CReader&, int)",
        # rcx = modifier, rdx = reader, r8d = token. Every entry of every modifier block read: a linear scan of
        # CModifier::_Definitions for the definition whose token it is (about 47,000 in 4.6.0, 0xB0 bytes apart)
        "signature": "bool (*)(void* modifier, void* reader, int token)",
        "strings": ["Modifier has entry not allowed by category: %s"],
        "require": [r"cmp r8d, 0x1b"],
    },
    "CReader_FindVariable": {
        "linux": "(inlined into CReader::ParseAdvancedStatementWithVariables and the readers of @variables) the lookup of a "
                 "scripted variable by its name's token in one variable array",
        # ecx = token, rdx = the variable array (CPdxArray: data, count), r8 = the value out (CToken). A linear scan;
        # with the global scripted variables (a static array) it runs over every @variable of the game and its mods
        "signature": "bool (*)(int token, const void* variables, void* out_value)",
        "pattern": [(r"^push r14$", ""), (r"^sub rsp, 0x20$", ""), (r"^movsxd rax, dword ptr \[rdx \+ 0x14\]$", ""),
                    (r"^xor r9d, r9d$", ""), (r"^mov r14, r8$", ""), (r"^test eax, eax$", ""), (r"^jle ", ""),
                    (r"^mov r8, qword ptr \[rdx \+ 8\]$", ""), (r"^mov r10, rax$", ""), (r"^mov edx, r9d$", ""),
                    (r"^lea rax, \[r8 \+ 0x[0-9a-f]+\]$", ""), (r"^cmp dword ptr \[rax\], ecx$", ""), (r"^je ", ""),
                    (r"^inc r9d$", ""), (r"^inc rdx$", ""), (r"^add rax, 0x[0-9a-f]+$", "")],
        "prefilter_bytes": [b"\x48\x63\x42\x14\x45\x33\xC9\x4D\x8B\xF0"],
        "window": 17,
    },
    "CEffectDatabase_RemoveInstance": {
        "linux": "(inlined into CEffect::~CEffect) the removal of an effect instance from the effect database's instance list",
        # rcx = the database (instance array: data, count; the count of instances PostInit has not reached yet), rdx =
        # the effect. Scans the array from the front for the pointer, although a destroyed effect is mostly a recent one
        # at the back (the temporary effects of the scripting documentation, of scripted effect expansion)
        "signature": "void (*)(void* database, void* effect)",
        "pattern": [(r"^mov qword ptr \[rsp \+ 8\], rbx$", ""), (r"^push rdi$", ""), (r"^sub rsp, 0x20$", ""), (r"^mov rdi, rdx$", ""),
                    (r"^xor r8d, r8d$", ""), (r"^movsxd rdx, dword ptr \[rcx \+ 0x14\]$", ""), (r"^mov rbx, rcx$", ""),
                    (r"^test edx, edx$", ""), (r"^jle ", ""), (r"^mov rax, qword ptr \[rcx \+ 8\]$", ""), (r"^xor r9d, r9d$", ""),
                    (r"^cmp qword ptr \[rax\], rdi$", ""), (r"^je ", ""), (r"^inc r8d$", ""), (r"^inc r9$", ""),
                    (r"^add rax, 8$", ""), (r"^cmp r9, rdx$", ""), (r"^jl ", ""), (r"^jmp ", ""), (r"^cmp r8d, -1$", ""),
                    (r"^jle ", ""), (r"^mov ecx, dword ptr \[rcx \+ 0x[0-9a-f]+\]$", "")],
        "prefilter_bytes": [b"\x48\x8B\xFA\x45\x33\xC0\x48\x63\x51\x14\x48\x8B\xD9"],
        "window": 23,
    },
    "CDeferredResolver_Register": {
        "linux": "CGlobalDeferredDatabaseObjectResolver::Register_Internal(CGlobalDeferredDatabaseObject const*, CString const&, "
                 "CString const&, std::function<bool (CString const&)>&&)",
        # rcx = the resolver, rdx = the object that owns the reference (may be null), r8 = key, r9 = database name,
        # stack = the resolving function. While the resolver's "deferring" flag is set (script databases still loading)
        # the reference is appended to the resolver's array; afterwards it is resolved at once. The only place that
        # appends. The database loader inlines Run() and so references the string as well; it has one caller
        "signature": "void (*)(void* resolver, const void* owner, const void* key, const void* database, void* resolve)",
        "strings": ["Failed to deferred read key reference %s from database %s"],
        "filters": {"min_callers": 50},
    },
    "CDeferredResolver_Unregister": {
        "linux": "CGlobalDeferredDatabaseObjectResolver::Unregister(CGlobalDeferredDatabaseObject const&)",
        # rcx = the resolver, rdx = the object being destroyed (every CTrigger, CEffect, ... destructor). Walks the
        # whole array of pending references from the back and removes those the object owns: a full scan per
        # destroyed object, while the array grows through the whole database load
        "signature": "void (*)(void* resolver, const void* owner)",
        "pattern": [(r"^mov r14d, dword ptr \[rcx \+ 0x14\]$", ""), (r"^sub r14d, 1$", ""), (r"^js ", ""), (r"^movsxd rax, r14d$", ""),
                    (r"^imul r15, rax, 0x[0-9a-f]+$", ""), (r"^mov rax, qword ptr \[rcx \+ 8\]$", ""),
                    (r"^cmp qword ptr \[rax \+ r15 \+ 0x[0-9a-f]+\], rdx$", ""), (r"^jne ", "")],
        "prefilter_bytes": [b"\x44\x8B\x71\x14\x41\x83\xEE\x01"],
        "window": 36,
        "filters": {"min_callers": 20},
    },
    "CModifier_TryAddDynamicModifier": {
        "linux": "CModifier::TryAddDynamicModifier(ModifierType&, CString const&, bool, bool, bool, int, bool, bool, "
                 "ModifierCategory, bool, CFixedPoint, bool)",
        # rcx = the type out, rdx = the modifier's name. Turns the name into a token, then scans all of
        # CModifier::_Definitions for it (found: updates that definition's flags; absent: AddDefinition with the icon
        # name "mod_" + name). Called for every generated modifier (per ship size, building, job, resource...)
        "signature": "bool (*)(int* out_type, const void* name, ...)",
        "pattern": [(r"^movsxd rax, dword ptr \[rip \+ 0x", ""), (r"^test eax, eax$", ""), (r"^jle ", ""), (r"^xor r9d, r9d$", ""),
                    (r"^mov r8, qword ptr \[rip \+ 0x", ""), (r"^cmp dword ptr \[r8 \+ 0x[0-9a-f]+\], ebx$", ""), (r"^je ", ""),
                    (r"^inc r9$", ""), (r"^add r8, 0x[0-9a-f]+$", ""), (r"^cmp r9, rax$", ""), (r"^jl ", ""),
                    (r"^mov dword ptr \[rsi\], eax$", ""), (r"^mov dword ptr \[rsp \+ 0x[0-9a-f]+\], 0x5f646f6d$", "")],
        "prefilter_bytes": [b"\x6D\x6F\x64\x5F", b"\x49\xFF\xC1\x49\x81\xC0"],
        "window": 40,
    },
    # --- perf startup, group 3 (perf_startup_script.cpp): script parsing and scripted effect / trigger expansion
    "CTraitDatabase_FindByName": {
        "linux": "(inlined into CTraitDatabase::Get / the readers of trait keys) the lookup of a trait by its key",
        # rcx = the trait database, rdx = the key (CString). The traits are kept per group in a hash table of arrays;
        # the lookup walks every slot of the table and compares the key with every trait's of every array: a full scan
        # with a string comparison per trait, for every trait read (is the key taken?) and every trait reference
        "signature": "void* (*)(const void* database, const void* key)",
        "pattern": [(r"^mov qword ptr \[rsp \+ 0x10\], rdx$", ""), (r"^push rbx$", ""), (r"^sub rsp, 0x50$", ""),
                    (r"^mov r9, qword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^mov r8, rcx$", ""), (r"^mov rbx, r9$", ""),
                    (r"^cmp byte ptr \[r9 \+ 4\], 0$", ""), (r"^jne ", ""), (r"^nop", ""), (r"^mov rax, rbx$", ""),
                    (r"^add rbx, 0x[0-9a-f]+$", ""), (r"^cmp byte ptr \[rax \+ 0x[0-9a-f]+\], 0$", ""), (r"^je ", ""),
                    (r"^movzx ecx, byte ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^mov eax, dword ptr \[r8 \+ 0x[0-9a-f]+\]$", "")],
        "prefilter_bytes": [b"\x4C\x8B\xC1\x49\x8B\xD9\x41\x80\x79\x04\x00"],
        "window": 16,
        "filters": {"min_callers": 15},
    },
    "CMetaScriptTemplate_ProcessSourceForArguments": {
        "linux": "CMetaScriptTemplate::ProcessSourceForArguments(CString&, CPdxArray<std::pair<CString, CString>, int> const&, "
                 "CPdxArray<CMetaScriptTemplate::SArgumentData, int> const&)",
        # rcx = the source text being generated, rdx = the call's arguments, r8 = the template's $ARGUMENT$ places
        # (name, start, end), ascending. From the last place to the first: source = source[0, start) + value +
        # source[end, ...), each through three temporary strings and two strlen passes over the whole text: quadratic
        # in the template's size for every instance of a scripted effect or trigger that takes arguments
        "signature": "void (*)(void* source_cstring, const void* arguments, const void* places)",
        "pattern": [(r"^mov r13, r8$", ""), (r"^mov r12, rdx$", ""), (r"^mov r14, rcx$", ""), (r"^xor edi, edi$", ""),
                    (r"^mov dword ptr \[rbp \+ 0x[0-9a-f]+\], edi$", ""), (r"^mov esi, dword ptr \[r8 \+ 0x14\]$", ""),
                    (r"^sub esi, 1$", ""), (r"^js ", ""), (r"^movsxd rax, esi$", ""), (r"^imul r15, rax, 0x[0-9a-f]+$", "")],
        "prefilter_bytes": [b"\x41\x8B\x70\x14\x83\xEE\x01"],
        "window": 22,
    },
    "CMetaScriptTemplate_GetArgumentValue": {
        "linux": "CMetaScriptTemplate::GetArgumentValue(CPdxArray<std::pair<CString, CString>, int> const&, "
                 "CPdxArray<CMetaScriptTemplate::SArgumentData, int> const&, CMetaScriptTemplate::SArgumentData const&)",
        # rcx = the value out (a CString it constructs), rdx = the call's arguments, r8 = the places, r9 = the place.
        # The argument's value, else the place's default, else another place's value; writes nothing but the result
        "signature": "void* (*)(void* out_cstring, const void* arguments, const void* places, const void* place)",
        "call_in": {"from": "CMetaScriptTemplate_ProcessSourceForArguments", "call_index": 0},
    },
    "CModifier_TryReadMember": {
        "linux": "CModifier::TryReadMember(CReader&, int) (the override that first tries the entry as a static modifier's key)",
        "signature": "bool (*)(void* modifier, void* reader, int token)",
        "caller_of": "CPdxModifier_TryReadMember",
        "emit": False,
    },
    "CStaticModifierDatabase_Find": {
        "linux": "(inlined into the users of TGameDatabase<CStaticModifierDatabase>) the lookup of a static modifier by its key",
        # rcx = the database (the array of its objects), rdx = the key (CString). Compares the key with every static
        # modifier's in turn; the first with that key is the answer, unless it is marked removed (then the null object)
        "signature": "void* (*)(const void* database, const void* key)",
        "pattern": [(r"^mov ebp, dword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^xor ebx, ebx$", ""), (r"^test ebp, ebp$", ""), (r"^jle ", ""),
                    (r"^mov r15, qword ptr \[rdx \+ 0x28\]$", ""), (r"^lea rsi, \[rdx \+ 0x10\]$", ""),
                    (r"^mov r14, qword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^mov r12, qword ptr \[rdx \+ 0x20\]$", "")],
        "prefilter_bytes": [b"\x33\xDB\x85\xED\x7E", b"\x4C\x8B\x7A\x28\x48\x8D\x72\x10"],
        "window": 18,
        "filters": {"called_from": "CModifier_TryReadMember"},
    },
    "CStaticLexer_RebuildLookup": {
        "linux": "CStaticLexer::RebuildLookup()",
        # no arguments. The token -> name table behind CStaticLexer::GetString: empties every name, resizes the table
        # to the token count, then copies the name of every static token (about 10,000) and of every dynamic token.
        # GetString calls it whenever it is asked for a token past the table's end, so after every new dynamic token
        "signature": "void (*)()",
        "pattern": [(r"^add rsi, 0x120$", ""), (r"^cmp rsi, 0x[0-9a-f]+$", ""), (r"^jl ", ""), (r"^mov esi, r14d$", ""),
                    (r"^cmp dword ptr \[rdi \+ 0x[0-9a-f]+\], r14d$", ""), (r"^jle ", "")],
        "prefilter_bytes": [b"\x48\x81\xC6\x20\x01\x00\x00\x48\x81\xFE"],
        "window": 60,
        "filters": {"min_callers": 100},
    },
    "CStaticLexer_Get": {
        "linux": "CStaticLexer::GetStaticLexer() / AccessStaticLexer()",
        "signature": "void* (*)()",
        "call_in": {"from": "CStaticLexer_RebuildLookup", "call_index": 0},
    },
    "CPdxArray_CString_SetSize": {
        "linux": "CPdxArray<CString, int>::SetSizeAndEmplace<>(int)",
        # rcx = the array, edx = the new size; new elements are empty strings
        "signature": "void (*)(void* array, int size)",
        "call_in": {"from": "CStaticLexer_RebuildLookup", "call_index": 1},
    },
    "CReader_ReadVariable": {
        "linux": "CReader::ParseAdvancedStatementWithVariables(...) (the reader of an @variable reference)",
        # looks the variable up in the reader's own array through CReader_FindVariable and then, inline, in the global
        # scripted variables: a second copy of the linear scan
        "signature": "void (*)(void* out_token, void* reader, ...)",
        "strings": ["unknown variable [%s]. %s"],
    },
    "CString_ReplaceAll": {
        "linux": "CString::ReplaceAll(char const*, char const*)",
        # rcx = CString, rdx = what to find, r8 = what to put there. Finds the next occurrence, std::string::replace,
        # searches on behind the replacement: every replacement of another length moves the rest of the text. An
        # inline_script's text goes through it once per parameter (CreateInlineScriptReader), a generated scripted
        # effect's four times (CMetaScriptTemplate::GenerateSource, the escapes)
        "signature": "void (*)(void* cstring, const char* from, const char* to)",
        "pattern": [(r"^mov rbx, r8$", ""), (r"^mov rdi, rdx$", ""), (r"^mov r13, rcx$", ""), (r"^mov rsi, 0xffffffffffffffff$", "")],
        "prefilter_bytes": [b"\x49\x8B\xD8\x48\x8B\xFA\x4C\x8B\xE9\x48\xC7\xC6\xFF\xFF\xFF\xFF"],
        "window": 14,
        "filters": {"calls": ["CString_Replace"]},
    },
    # ---- trigger evaluation (the perf plugin's trigger_eval)
    "CTrigger_Evaluate": {
        "linux": "CTrigger::Evaluate(CEventScope&) const",
        # rcx = trigger, rdx = scope. Every trigger class's Evaluate slot but CContextTrigger's: the script profiler's
        # switch, then the virtual IsScopeOk and, when that passes, the virtual ActualEvaluate
        "signature": "uint32_t (*)(const void* trigger, void* scope)",
        "pattern": [(r"^cmp byte ptr \[rip \+ 0x[0-9a-f]+\], bpl$", ""),
                    (r"^movsxd rbx, dword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""),
                    (r"^call qword ptr \[rax \+ 0x[0-9a-f]+\]$", ""), (r"^test al, al$", ""), (r"^jne ", ""), (r"^xor sil, sil$", ""),
                    (r"^call qword ptr \[rax \+ 0x[0-9a-f]+\]$", "")],
        "prefilter_bytes": [b"\x40\x38\x2d"],  # cmp byte ptr [rip + x], bpl
        "window": 70,
        "filters": {"min_rdata_refs": 1000},  # a slot of every trigger vtable (1183 in 4.6.2)
    },
    "CTrigger_IsScopeOk": {
        "linux": "CTrigger::IsScopeOk(CEventScope const&) const",
        # the supported-scopes mask (a virtual) against the scope's type, the scope's IsValid, the class's "any scope"
        # virtual, then the "Wrong scope for trigger" error
        "signature": "bool (*)(const void* trigger, void* scope)",
        "vtable_sibling": {"of": "CTrigger_Evaluate", "delta": 21},
    },
    "CAndTrigger_ActualEvaluate": {
        "linux": "CAndTrigger::ActualEvaluate(CEventScope&) const",
        # every child's Evaluate until one is false; hands the tooltip's user-data map down when the trigger has one
        "signature": "bool (*)(const void* trigger, void* scope)",
        "pattern": [(r"^movsxd r15, dword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^cmp byte ptr \[rdi \+ 8\], 0$", ""),
                    (r"^cmp qword ptr \[rdi \+ 0x[0-9a-f]+\], 0$", ""), (r"^call qword ptr \[rax \+ 0x[0-9a-f]+\]$", ""),
                    (r"^lea rax, \[rdi \+ 0x10\]$", ""), (r"^call qword ptr \[rax \+ 0x[0-9a-f]+\]$", "")],
        "prefilter_bytes": [b"\x80\x7f\x08\x00"],
        "window": 60,
        "filters": {"min_rdata_refs": 5},
    },
    "COrTrigger_ActualEvaluate": {
        "linux": "COrTrigger::ActualEvaluate(CEventScope&) const",
        "signature": "bool (*)(const void* trigger, void* scope)",
        "pattern": [(r"^movsxd rdi, dword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^mov rbp, rdx$", ""), (r"^mov rsi, rcx$", ""),
                    (r"^call qword ptr \[rax \+ 0x[0-9a-f]+\]$", ""), (r"^test al, al$", ""), (r"^jne ", ""), (r"^inc rbx$", ""),
                    (r"^cmp rbx, rdi$", ""), (r"^jl ", ""), (r"^xor al, al$", "")],
        "prefilter_bytes": [b"\x48\x63\xb9"],
        "window": 40,
        "max_len": 40,
    },
    "CNorTrigger_ActualEvaluate": {
        "linux": "CNotTrigger::ActualEvaluate(CEventScope&) const (NOT and NOR)",
        "signature": "bool (*)(const void* trigger, void* scope)",
        "pattern": [(r"^movsxd rdi, dword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^mov rbp, rdx$", ""), (r"^mov rsi, rcx$", ""),
                    (r"^call qword ptr \[rax \+ 0x[0-9a-f]+\]$", ""), (r"^cmp al, 1$", ""), (r"^je ", ""), (r"^inc rbx$", ""),
                    (r"^cmp rbx, rdi$", ""), (r"^jl ", ""), (r"^mov al, 1$", "")],
        "prefilter_bytes": [b"\x48\x63\xb9"],
        "window": 40,
        "max_len": 40,
    },
    "CNandTrigger_ActualEvaluate": {
        "linux": "CNandTrigger::ActualEvaluate(CEventScope&) const",
        "signature": "bool (*)(const void* trigger, void* scope)",
        "pattern": [(r"^movsxd rdi, dword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^mov rbp, rdx$", ""), (r"^mov rsi, rcx$", ""),
                    (r"^call qword ptr \[rax \+ 0x[0-9a-f]+\]$", ""), (r"^test al, al$", ""), (r"^je ", ""), (r"^inc rbx$", ""),
                    (r"^cmp rbx, rdi$", ""), (r"^jl ", ""), (r"^xor al, al$", "")],
        "prefilter_bytes": [b"\x48\x63\xb9"],
        "window": 40,
        "max_len": 40,
    },
    "CScriptedTrigger_ActualEvaluate": {
        "linux": "CScriptedTrigger::ActualEvaluate(CEventScope&) const",
        # the shared inner trigger of (template, arguments): its result against the expected yes / no, or a value compare
        "signature": "bool (*)(const void* trigger, void* scope)",
        "pattern": [(r"^mov rcx, qword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^test rcx, rcx$", ""), (r"^jne ", ""), (r"^xor al, al$", ""),
                    (r"^movzx eax, byte ptr \[rbx \+ 0x[0-9a-f]+\]$", ""), (r"^cmp al, 1$", ""), (r"^jne ", ""),
                    (r"^call qword ptr \[rax \+ 0x[0-9a-f]+\]$", ""), (r"^cmp byte ptr \[rbx \+ 0x[0-9a-f]+\], 1$", ""),
                    (r"^cmp byte ptr \[rbx \+ 0x[0-9a-f]+\], al$", "")],
        "prefilter_bytes": [b"\x3c\x01\x75"],
        "window": 40,
    },
    "CContextTrigger_Evaluate": {
        "linux": "CContextTrigger::Evaluate(CEventScope&) const",
        # a scope change (`owner = { }`): the target's scope, its IsValid, then CTrigger::Evaluate with the new scope
        "signature": "uint32_t (*)(const void* trigger, void* scope)",
        "caller_of": {"of": "CTrigger_Evaluate", "calls": ["CEventTarget_GetScope"]},
    },
    "CContextTrigger_Evaluate_Base": {
        "linux": "the CTrigger::Evaluate call inside CContextTrigger::Evaluate (the new scope was found valid just before)",
        "signature": "call CTrigger_Evaluate",
        "site": {"in": "CContextTrigger_Evaluate", "target": "CTrigger_Evaluate", "index": 0, "count": 1},
    },
    # ---- the per-ship part of the micro update (the perf plugin's ship_combat_only)
    "CShip_MicroUpdateParallel": {
        "linux": "CShip::MicroUpdateParallel(SCombatParticipants const&, unsigned int)",
        # rcx = ship, edx = the ship's random number of this tick, r8 = its fleet's combat participants. Hashes the
        # number with the fixed seed 0x5ea6ba9f, then returns at once unless the ship's fleet is in combat
        "signature": "void (*)(void* ship, uint32_t rng, const void* combat_participants)",
        "pattern": [(r"^push rbp$", ""), (r"^push rsi$", ""), (r"^push r13$", ""), (r"^push r15$", ""), (r"^sub rsp, 0x[0-9a-f]+$", ""),
                    (r"^imul eax, edx, 0x4ad685b3$", ""), (r"^mov r13, rcx$", ""), (r"^mov edx, 0x5ea6ba9f$", ""), (r"^mov r15, r8$", "")],
        "prefilter": [0x4AD685B3, 0x5EA6BA9F],
        "window": 20,
    },
    "CShipUpdateParallelFunc_operator": {
        "linux": "(anonymous namespace)::CShipUpdateParallelFunc::operator()(CPdxRange const&)",
        # rcx = {ship array object*, random array object*, combat participants map*}, rdx = {begin, end}: per index the
        # ship's fleet, the fleet's entry of the map (copied) and CShip::MicroUpdateParallel(ship, random[i], entry)
        "signature": "void (*)(void* closure, const int32_t* range)",
        "caller_of": {"of": "CShip_MicroUpdateParallel", "called_from": "CGameState_UpdateShipParallel"},
    },
    "CShipUpdateParallelFunc_RunRange": {
        "linux": "CPdxParallelFor instantiation for CShipUpdateParallelFunc (range form: builds its own descriptor)",
        # rcx = the functor's closure, edx = begin, r8d = end, r9d = job type. UpdateShipParallel's path when several
        # ticks make a turn
        "signature": "void (*)(void* closure, int begin, int end, int job_type)",
        "callee_of": {"from": "CGameState_UpdateShipParallel", "calls": ["CShipUpdateParallelFunc_operator", "CPdxParallelForDescriptor_Ctor"]},
    },
    "CShipUpdateParallelFunc_Run": {
        "linux": "CPdxParallelFor instantiation for CShipUpdateParallelFunc (descriptor form)",
        # rcx = a ready CPdxParallelForDescriptor, rdx = the functor's closure: one task count and chunk size from the
        # descriptor; with one task the functor runs over the whole range on the calling thread
        "signature": "void (*)(void* descriptor, void* closure)",
        "callee_of": {"from": "CGameState_UpdateShipParallel", "calls": ["CShipUpdateParallelFunc_operator"],
                      "exclude": ["CShipUpdateParallelFunc_RunRange"]},
    },
    "CRandom_GetIntegersForMacro": {
        "linux": "CRandom::GetIntegersForMacro(char const*, unsigned int, int*, unsigned int)",
        # rcx = file, edx = line (both for the random log), r8 = out, r9d = count. Value k is a hash of (seed, counter + k);
        # the counter and its shadow (CSystem::_nRandomCount) end at counter + count. Main thread, outside the forbidden zone
        "signature": "void (*)(const char* file, uint32_t line, int32_t* out, uint32_t count)",
        "strings": ["Generated %i random numbers, first one is %i"],
    },
    "CShip_HasCombat": {
        "linux": "CShip::HasCombat() const",
        # the ship's fleet from the fleet database, then CFleetCombatManager::HasCombat inlined (the manager's owner has
        # ships and the manager has combatants): the test CShip::MicroUpdateParallel returns on
        "signature": "bool (*)(const void* ship)",
        "pattern": [(r"^mov rdx, qword ptr \[rip \+ 0x[0-9a-f]+\]$", ""), (r"^test rdx, rdx$", ""), (r"^je ", ""),
                    (r"^mov r8d, dword ptr \[rcx \+ ", "${ent:CShip::fleet}]"), (r"^mov eax, r8d$", ""), (r"^and eax, 0xffffff$", ""),
                    (r"^mov rax, qword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^cmp dword ptr \[rax \+ 0x[0-9a-f]+\], 0$", ""), (r"^jne ", ""),
                    (r"^xor al, al$", ""), (r"^ret", ""), (r"^cmp dword ptr \[rcx \+ 0x[0-9a-f]+\], 0$", ""), (r"^setne al$", "")],
        "prefilter": ["${ent:CShip::fleet}"],
        "window": 40,
        "max_len": 40,
    },
    # ---- the fleets' serial daily update (the perf plugin's fleet_daily_dead_code)
    "CFleet_DailyUpdateSerial": {
        "linux": "CFleet::DailyUpdateSerial()",
        # rcx = fleet: combat and disengage checks, then the armada, orders, automatic movement and mission handlers,
        # the origin / leader block and the command limit; main thread, once per fleet and day
        "signature": "void (*)(void* fleet)",
        "pattern": [(r"^push rdi$", ""), (r"^sub rsp, 0x30$", ""), (r"^mov rdi, rcx$", ""), (r"^call 0x", ""), (r"^test al, al$", ""), (r"^jne ", ""),
                    (r"^mov eax, dword ptr \[rdi \+ 0x[0-9a-f]+\]$", ""), (r"^shr eax, 5$", ""), (r"^test al, 1$", ""), (r"^jne ", ""),
                    (r"^mov rcx, rdi$", ""), (r"^call 0x", ""), (r"^test al, al$", ""), (r"^jne ", ""),
                    (r"^mov eax, dword ptr \[rdi \+ 0x[0-9a-f]+\]$", ""), (r"^cmp eax, 2$", ""), (r"^jne ", ""),
                    (r"^lea rcx, \[rdi \+ 0x[0-9a-f]+\]$", "")],
        "prefilter": [0x40000, 0x2A0],
        "window": 24,
    },
    "CFleet_DeadShipArray": {
        "linux": "(no counterpart: a dead step GCC removed)",
        # rcx = fleet: fills a stack array with the fleet's ship pointers and returns; nothing reads the array. The
        # one callee of DailyUpdateSerial with a single caller, a single call (the stack probe) and an alloca
        "signature": "void (*)(void* fleet)",
        "callee_of": {"from": "CFleet_DailyUpdateSerial", "max_callers": 1, "calls_total": 1, "max_instr": 100, "require": [r"sub rsp, rdx"]},
    },
    # The outer loop and the nested, smoothing-only path. Both drive the same UpdateOneFrame.
    "CGameState_RenderFrame": {
        "linux": "CGameState::RenderFrame(char const*, int)",
        # The release build has discarded the file/line arguments. Of the calls shared by
        # micro updates, AI and the colony pass, only this one directly calls UpdateOneFrame.
        "signature": "(not called by the plugin)",
        "common_callee": {"of": ["CGameState_MicroUpdate", "UpdateAIParallel", "NColonyUpdate_MonthlyUpdate"],
                          "calls_total": 1, "min_callers": 20,
                          "require": [r"xor edx, edx \| mov rcx, r\w+ \| call 0x"]},
    },
    "CApplication_UpdateOneFrame": {
        "linux": "CApplication::UpdateOneFrame(bool)",
        "signature": "void (*)(void* application, bool outer)",
        "callee_of": {"from": "CGameState_RenderFrame", "min_instr": 100},
    },
    "CApplication_Run": {
        "linux": "CApplication::Run()",
        "signature": "void (*)(void* application)",
        "caller_of": {"of": "CApplication_UpdateOneFrame", "exclude": ["CGameState_RenderFrame"],
                      "require": [r"mov dl, 1 \| mov rcx, r\w+ \| call ${CApplication_UpdateOneFrame}"]},
    },
    "CInGameIdler_CheckTick": {
        "linux": "CInGameIdler::CheckTick(float)",
        "signature": "bool (*)(void* idler, float delta)",
        "callee_of": {"from": "CInGameIdler_Update", "calls": ["CSession_Update"]},
    },
    "CTurnTickCommand_Execute": {
        "linux": "CTurnTickCommand::Execute()",
        "signature": "void (*)(void* command)",
        "caller_of": {"of": "CGameState_HandleTurnTick", "via_jmp": True, "min_rdata_refs": 1},
    },
    "CGameState_IsRenderFrameNeeded": {
        "linux": "CGameState::IsRenderFrameNeeded(bool, double) const",
        # Only the state and the boolean are live; the time allowance is a constant here.
        "signature": "bool (*)(const void* state, bool force)",
        "common_callee": {"of": ["CGameState_HandleTurnTick", "CGameState_MicroUpdate", "CGameState_DailyUpdate"],
                          "calls_total": 1, "max_instr": 65, "require": [r"cmp dword ptr \[rip [^\]]+\], 1 \| jne "]},
    },
    # --- in-game draw path (profiling boundaries, not a second-thread rendering API)
    "CInGameIdler_RenderInternal": {
        "linux": "CInGameIdler::RenderInternal(bool)",
        # A screenshot notification after the two map passes. The same map and camera are
        # passed to the same target twice, with pass 0 and pass 1 around the object buckets.
        "signature": "void (*)(void* in_game_idler, bool check_refresh)",
        "strings": ["SCREENSHOT_TAKEN"],
        "filters": {"min_rdata_refs": 1, "require": [
            r"test dl, dl \| je 0x[0-9a-f]+ \| movsd xmm1, qword ptr \[rip [^|]+\| call 0x[0-9a-f]+ \| test al, al",
            r"xor r8d, r8d \| (mov rdx, r\w+ \| mov rcx, qword ptr \[r\w+ \+ 0x[0-9a-f]+\] \| call 0x[0-9a-f]+) \| "
            r"cmp byte ptr \[rip [^|]+\| je 0x[0-9a-f]+ \| mov rcx, r\w+ \| call 0x[0-9a-f]+ \| mov r8d, 1 \| \1 \|"]},
    },
    "CInGameIdler_IsRenderNeeded": {
        "linux": "CInGameIdler::IsRenderNeeded(double) const",
        # Check elapsed time against 1 / min(max(30,refresh),max(30,cap)) - margin.
        "signature": "bool (*)(const void* in_game_idler, double margin_seconds)",
        "callee_of": {"from": "CInGameIdler_RenderInternal", "max_instr": 64, "require": [
            r"mov \w+, 0x1e \| .*cmovg .*cmovg .*cmovl .*divss .*subsd .*comisd .*setbe al"]},
    },
    # Both paths must reach the same predicate. These are verification sites, not two separate hooks.
    "CInGameIdler_RenderInternal_CheckRefresh": {
        "linux": "the optional refresh check in CInGameIdler::RenderInternal",
        "signature": "call CInGameIdler_IsRenderNeeded",
        "site": {"in": "CInGameIdler_RenderInternal", "target": "CInGameIdler_IsRenderNeeded", "index": 0, "count": 1},
    },
    "CGameState_IsRenderFrameNeeded_CheckRefresh": {
        "linux": "the frame smoothing refresh check in CGameState::IsRenderFrameNeeded",
        "signature": "call CInGameIdler_IsRenderNeeded",
        "site": {"in": "CGameState_IsRenderFrameNeeded", "target": "CInGameIdler_IsRenderNeeded", "index": 0, "count": 1},
    },
    "CGraphicalMap_Render": {
        "linux": "CGraphicalMap::Render(CGameCamera const&, EGraphicalMapRenderPass)",
        "signature": "void (*)(void* map, const void* camera, int pass)",
        "call_in": {"from": "CInGameIdler_RenderInternal", "anchor": r"^mov edx, 3$", "occurrence": 0,
                    "pick": "first_call_after", "preceded_by": r"^xor r8d, r8d \| mov rdx, r\w+ \| mov rcx, qword ptr "},
    },
    "CGraphicalMap_PreRenderLights": {
        "linux": "CGraphicalMap::PreRender light-index update (MSVC chooses the scale in the caller)",
        # PreRender lights, SetRenderTarget, indirect Clear, first map pass.
        "signature": "(not called by the plugin)",
        "call_in": {"from": "CInGameIdler_RenderInternal", "anchor": r"^call ${CGraphicalMap_Render}$",
                    "occurrence": 0, "pick": "last_call_before", "skip": 1},
    },
    "CInGameIdler_RenderObjects": {
        "linux": "CInGameIdler::RenderObjects()",
        "signature": "void (*)(void* in_game_idler)",
        "call_in": {"from": "CInGameIdler_RenderInternal", "anchor": r"^call ${CGraphicalMap_Render}$",
                    "occurrence": 0, "pick": "first_call_after"},
    },
    "CGraphicalMap_PostRender": {
        "linux": "CGraphicalMap::PostRender(CCamera const&)",
        "signature": "void (*)(void* map, const void* camera)",
        "call_in": {"from": "CInGameIdler_RenderInternal", "anchor": r"^call ${CGraphicalMap_Render}$",
                    "occurrence": 1, "pick": "first_call_after"},
    },
    "CGraphics_Render2dObjectsToScreen": {
        "linux": "CGraphics::Render2dObjectsToScreen()",
        # GUI batch and particle debug info; restores depth and rasterizer state through
        # the backend dispatch table. The always-in-front pass omits particle debug info.
        "signature": "void (*)(void* graphics)",
        "callee_of": {"from": "CInGameIdler_RenderInternal", "calls_total": 4, "require": [
            r"call r8 \| .*call qword ptr \[rip .*call r8 \| .*jmp qword ptr \[rip "]},
    },
    "CGraphics_RenderAlwaysInFrontObjectsToScreen": {
        "linux": "CGraphics::RenderAlwaysInFrontObjectsToScreen()",
        "signature": "void (*)(void* graphics)",
        "call_in": {"from": "CInGameIdler_RenderInternal", "anchor": r"^call ${CGraphics_Render2dObjectsToScreen}$",
                    "occurrence": 0, "pick": "first_call_after"},
    },
    "CGraphics_EndScene": {
        "linux": "CGraphics::EndScene()",
        # DebugDraw inlined: debug texture bounds at -0.75 and +0.75 before backend EndScene.
        "signature": "void (*)(void* graphics)",
        "callee_of": {"from": "CInGameIdler_RenderInternal", "require": [
            r"0xbf400000 \| .*0x3f400000 \| .*call qword ptr \[rip "]},
    },
    "CGraphics_PresentScene": {
        "linux": "CGraphics::PresentScene()",
        # Stores the backend's success flag and the elapsed time in g_vPresentGfxTime.
        "signature": "void (*)(void* graphics)",
        "callee_of": {"from": "CInGameIdler_RenderInternal", "require": [
            r"call rax \| mov byte ptr \[r\w+ \+ 0x[0-9a-f]+\], al \| .*divsd .*movsd qword ptr \[rip "]},
    },
    "GfxCreateMasterContextDX11": {
        "linux": "(Windows only: DX11 master context creation and context array initialization)",
        "signature": "(not called by the plugin)",
        "strings": ["Failed to create D3D11 device"],
        # Unlike the adapter probe, this allocates and walks a context array with a common stride.
        "filters": {"require": [r"mov ecx, (0x[0-9a-f]+) \| call .*lea rcx, \[rcx \+ \1\] \| .*0xb000 \| .*0xa100 \| .*0xa000 \| .*call qword ptr \[rip "]},
    },
    "GfxPresentDX11": {
        "linux": "(Windows DX11 counterpart of GfxPresentOpenGL: finish/execute optional command lists, then Present)",
        "signature": "(not called by the plugin)",
        "strings": ["Present failed"],
        "filters": {"require": [r"call qword ptr \[r\w+ \+ 0x[0-9a-f]+\] \| test eax, eax \| js .*setne .*call qword ptr .*setns "]},
    },
    "CGameState_RenderFrameIfNeeded": {
        "linux": "CGameState::RenderFrameIfNeeded(bool, char const*, int)",
        "signature": "void (*)(void* state, bool force)",
        "caller_of": {"of": "CGameState_RenderFrame", "via_jmp": True, "max_instr": 12, "calls": ["CGameState_IsRenderFrameNeeded"]},
    },
    # Wait diagnostics. The AI wrapper itself can draw *after* the join; only
    # the descriptor runner contains the work-stealing loop.
    "CPdxTask_Wait": {
        "linux": "the task handle's wait for a terminal state (pause, then yield)",
        "signature": "void (*)(void* handle)",
        "callee_of": {"from": "CShipUpdateParallelFunc_Run", "max_instr": 80, "require": [
            r"mov rbx, qword ptr \[rcx \+ 0x[0-9a-f]+\] \| test rbx, rbx .*movzx eax, byte ptr \[rbx \+ 0x[0-9a-f]+\] \| cmp al, 2",
            r"pause .*sub al, 2 \| cmp al, 1 \| jbe .*call 0x"]},
    },
    "UpdateAIParallel_Run": {
        "linux": "parallel-for over countries: the descriptor runner which can draw while joining",
        "signature": "void (*)(void* descriptor, void* closure)",
        "callee_of": {"from": "UpdateAIParallel", "calls": ["CPdxTask_Wait", "CGameState_RenderFrame", "CInGameIdler_IsRenderNeeded"],
                      "require": [r"lock cmpxchg .*pause .*movaps xmm1, xmm6"]},
    },
    "UpdateAIParallel_Poll": {
        "linux": "refresh test after stealing a task or finding no work in the AI runner",
        "signature": "call CInGameIdler_IsRenderNeeded",
        "site": {"in": "UpdateAIParallel_Run", "target": "CInGameIdler_IsRenderNeeded", "count": 1, "index": 0},
    },
    "CShipUpdateParallelFunc_Poll": {
        "linux": "refresh test after stealing a task or finding no work in the ship runner",
        "signature": "call CInGameIdler_IsRenderNeeded",
        "site": {"in": "CShipUpdateParallelFunc_Run", "target": "CInGameIdler_IsRenderNeeded", "count": 1, "index": 0},
    },
    "ParallelFor_AfterChunk": {
        "linux": "main-thread frame check between two parallel-for chunk claims",
        "signature": "(not called by the plugin)",
        "caller_of": {"of": "CGameState_RenderFrame", "calls": ["CInGameIdler_IsRenderNeeded"], "calls_total": 2,
                      "max_instr": 64, "require": [r"movsd qword ptr \[rsp \+ 8\], xmm0 .*mov ebx, dword ptr \[rip "]},
    },
    "ParallelFor_ChunkPoll": {
        "linux": "refresh test in the main-thread chunk callback (not a wait)",
        "signature": "call CInGameIdler_IsRenderNeeded",
        "site": {"in": "ParallelFor_AfterChunk", "target": "CInGameIdler_IsRenderNeeded", "count": 1, "index": 0},
    },
    "CGraphicalMap_UpdateShips": {
        "linux": "CGraphicalMap::UpdateShips(float, float)",
        "signature": "void (*)(void* map, float, float)",
        # Called with two deltas from the idler, scans the map's graphics array and
        # dispatches the normal or empty-system update of the same ship manager.
        "callee_of": {"from": "CInGameIdler_Update", "require": [
            r"imul r8, rax, (0x[0-9a-f]+) \| add r8, rdx .*add rdx, \1 \| cmp rdx, r8 \| jne .*"
            r"call 0x[0-9a-f]+ \| jmp 0x[0-9a-f]+ \| mov rcx, qword ptr \[r14 \+ 0x[0-9a-f]+\] \| call 0x"]},
    },
    "CShipGraphicsManager_Update": {
        "linux": "CShipGraphicsManager::Update(float, float, CGalacticObject const*)",
        "signature": "void (*)(void* manager, float, float, const void* system)",
        "callee_of": {"from": "CGraphicalMap_UpdateShips", "require": [
            r"mov eax, dword ptr \[r15\] \| mov r8, qword ptr \[rip .*mov rax, qword ptr \[rsi\] \| mov rcx, rsi \| "
            r"call qword ptr \[rax \+ 0x[0-9a-f]+\] \| test al, al .*add r15, 4 \| cmp r15, r12 \| jne "]},
    },
    "CGuiGraphics_Render2dTree": {
        "linux": "CGuiGraphics::Render2dTree (recursive traversal for the normal and always-in-front layers)",
        "signature": "(not called by the plugin)",
        "common_callee": {"of": ["CGraphics_Render2dObjectsToScreen", "CGraphics_RenderAlwaysInFrontObjectsToScreen"],
                          "calls_total": 4, "min_instr": 80},
    },
    "CGuiGraphics_Render2dTree_Visible": {
        "linux": "the first virtual visibility test of each sibling in CGuiGraphics::Render2dTree",
        "signature": "bool (*)(const void* graphical_object)",
        "site": {"in": "CGuiGraphics_Render2dTree", "before": 2, "after": 3,
                 "indirect": r"^mov rax, qword ptr \[rbx\] \| mov rcx, rbx @ call qword ptr \[rax \+ 0x[0-9a-f]+\] \| "
                             r"cmp qword ptr \[rbx \+ 0x[0-9a-f]+\], 0 \| mov byte ptr .+?, al \| je "},
    },
    "CGuiGraphics_RenderGfx2dList": {
        "linux": "CGuiGraphics::RenderGfx2dList(CPdxArray<CGraphicalObject*, int> const&)",
        "signature": "void (*)(void* gui_graphics, const void* list)",
        "common_callee": {"of": ["CGraphics_Render2dObjectsToScreen", "CGraphics_RenderAlwaysInFrontObjectsToScreen"],
                          "calls_total": 0, "min_instr": 80},
    },
    # Diagnostic boundaries only. Time the lifetime of this in-memory scope
    # dump, not every CContextTrigger::Evaluate (most switches succeed).
    "CEventScope_WriteMembers": {
        "linux": "CEventScope::WriteMembers(CWriter&)",
        # The context error dumps the input scope through its virtual. Three
        # self-checked object links (ROOT / FROM / PREV), then event targets.
        "signature": "void (*)(const void* scope, void* writer)",
        "caller_of": {"of": "CWriter_WriteIndent", "calls": ["CWriter_WriteTokenText"],
                      "min_rdata_refs": 1, "require": [
            r"mov rbx, rdx \| mov rsi, rcx \| call .*mov edx, 3 \| mov rcx, rbx \| call ${CWriter_WriteTokenText}",
            r"(?:mov rdi, qword ptr \[rsi \+ \w+\] \| cmp rdi, rsi .*?call qword ptr \[rax \+ 8\] \| ){3}"
            r"cmp rsi, qword ptr \[rsi \+ \w+\] \| jne .*mov rcx, qword ptr \[rsi \+ \w+\]"]},
    },
    "CMemoryFile_OpenBlob": {
        "linux": "CMemoryFile::CMemoryFile(CBlob&, ..., ..., bool)",
        "signature": "void* (*)(void* file, void* blob, int, int, bool)",
        "callee_of": {"from": "CContextTrigger_Evaluate", "calls": ["CString_Assign"], "require": [
            r"mov rdi, rdx \| mov rbx, rcx .*mov dword ptr \[rcx \+ \w+\], r8d \| mov dword ptr \[rcx \+ \w+\], r9d",
            r"mov qword ptr \[rbx \+ \w+\], rdi .*movzx eax, byte ptr \[rsp \+ \w+\]"]},
    },
    "CMemoryFile_CloseBlob": {
        "linux": "CMemoryFile::~CMemoryFile()",
        "signature": "void (*)(void* file)",
        "callee_of": {"from": "CContextTrigger_Evaluate", "require": [
            r"cmp byte ptr \[rcx \+ \w+\], 0 \| lea rax, \[rip .*mov qword ptr \[rcx\], rax \| mov rbx, rcx \| je .*mov rcx, qword ptr \[rcx \+ \w+\]"]},
    },
    "CBlob_GetString": {
        "linux": "CBlob::GetString() const",
        "signature": "void* (*)(const void* blob, void* result)",
        "callee_of": {"from": "CContextTrigger_Evaluate", "require": [
            r"mov rsi, rdx \| mov rbx, rcx .*mov r14d, dword ptr \[rcx \+ \w+\] \| test r14d, r14d",
            r"mov ecx, r14d \| call .*movsxd r8, dword ptr .*call .*call qword ptr \[rax \+ \w+\]"]},
    },
    "CPdxLogFileAndLine_Print": {
        "linux": "CPdxLogFileAndLine::operator()(char const*, ...) const",
        "signature": "(diagnostic boundary; do not forward variable arguments)",
        "callee_of": {"from": "CContextTrigger_Evaluate", "calls": ["CRT_stdio_printf_options"], "require": [
            r"mov qword ptr \[rsp \+ 0x10\], rdx \| mov qword ptr \[rsp \+ 0x18\], r8 \| mov qword ptr \[rsp \+ 0x20\], r9",
            r"mov r9d, 0x1fff \| lea r8d, \[r9 \+ 1\]"]},
    },
    "CRT_stdio_common_vsnprintf_s": {
        "linux": "bounded message formatter used by CPdxLogFileAndLine::operator() (Windows CRT)",
        "signature": "int (*)(uint64_t, char*, size_t, size_t, const char*, void*, va_list)",
        "callee_of": {"from": "CPdxLogFileAndLine_Print", "require": [
            r"cmp qword ptr \[rsp \+ 0x70\], 0 \| mov rbp, r9 \| mov rsi, r8 \| mov rdi, rdx \| mov r12, rcx",
            r"test r9, r9 \| jne .*test rdx, rdx .*test r8, r8"]},
    },
    "CPdxLogFileAndLine_Format": {
        "linux": "bounded printf before dispatch to the sinks (including the literal format fallback)",
        "signature": "call CRT_stdio_common_vsnprintf_s",
        "site": {"in": "CPdxLogFileAndLine_Print", "target": "CRT_stdio_common_vsnprintf_s", "count": 1, "index": 0},
    },
    "CContextTrigger_ErrorOpen": {
        "linux": "CContextTrigger::Evaluate: open scope diagnostic buffer",
        "signature": "call CMemoryFile_OpenBlob",
        "site": {"in": "CContextTrigger_Evaluate", "target": "CMemoryFile_OpenBlob", "count": 1, "index": 0},
    },
    "CContextTrigger_ErrorClose": {
        "linux": "CContextTrigger::Evaluate: close scope diagnostic buffer",
        "signature": "call CMemoryFile_CloseBlob",
        "site": {"in": "CContextTrigger_Evaluate", "target": "CMemoryFile_CloseBlob", "count": 1, "index": 0},
    },
    "CContextTrigger_ErrorText": {
        "linux": "CContextTrigger::Evaluate: read back serialized scope",
        "signature": "call CBlob_GetString",
        "site": {"in": "CContextTrigger_Evaluate", "target": "CBlob_GetString", "count": 1, "index": 0},
    },
    "CLogger_WriteBytes": {
        "linux": "log file byte sink after the optional duplicate test",
        "signature": "uint64_t (*)(void* sink, const char* data, unsigned bytes)",
        "callee_of": {"from": "CLogger_FormatLine", "calls_total": 1, "require": [
            r"mov ebx, r8d \| mov r8d, r8d \| mov rcx, qword ptr \[rax\] \| call .*idiv rbx .*cmove rax, rbx"]},
    },
    "CLogger_WriteLine": {
        "linux": "CLogger: write a nonempty log line",
        "signature": "call CLogger_WriteBytes",
        "site": {"in": "CLogger_FormatLine", "target": "CLogger_WriteBytes", "count": 1, "index": 0},
    },
    "CLogger_HashText": {
        "linux": "optional duplicate key: hash of source or message, called twice on that path",
        "signature": "unsigned (*)(unsigned seed, const void* bytes, unsigned count)",
        "callee_of": {"from": "CLogger_FormatLine", "calls_total": 1, "require": [
            r"mov ebx, r8d .*mov r9d, r8d .*mov r8, rdx .*call .*xor ecx, ebx"]},
    },
    "CLogger_HashMessage": {
        "linux": "second of the two string hash calls, before the three-field key lookup",
        "signature": "call CLogger_HashText",
        "site": {"in": "CLogger_FormatLine", "target": "CLogger_HashText", "count": 2, "index": 1},
    },
    # Distance queries and fleet routing use different A* policies. Only the four
    # checked membership calls below can be replaced, never the general ID lookup.
    "BypassIds_Contains": {
        "linux": "CPdxArray<TPdxRef<CBypass>>::ContainsSorted (unsigned lower bound)",
        "signature": "bool (*)(const void* array, const uint32_t* id)",
        "prefilter_bytes": [b"\x41\x39\x1c\x90", b"\x4c\x0f\x42\xc1"],
        "window": 42,
        "pattern": [(r"mov r10, qword ptr \[rcx \+ \w+\]", ""), (r"mov r11, rdx", ""),
                    (r"movsxd r9, dword ptr \[rcx \+ \w+\]", ""), (r"mov ebx, dword ptr \[rdx\]", ""),
                    (r"shr rdx, 1", ""), (r"cmp dword ptr \[r8 \+ rdx\*4\], ebx", ""),
                    (r"cmovb r8, rcx", ""), (r"cmp dword ptr \[r11\], ecx", ""), (r"setne al", "")],
    },
    "CGameState_RecalculateCachedData": {
        "linux": "CGameState::RecalculateCachedData()",
        "signature": "void (*)(void*)",
        "strings": ["Recalc cached data real time: "],
    },
    "CCountry_UpdateBorderDistancePair": {
        "linux": "NDiplomacyUtil::CalcBorderDistanceBetween and update both relations (inlined)",
        "signature": "void (*)(void*, void*, void*, void*)",
        "prefilter_bytes": [b"\x48\x8b\xce\x0f\x4c\xeb"],
        "window": 48,
        "pattern": [(r"lea rcx, \[rbp \+ \w+\]", ""), (r"mov rdx, r14", ""), (r"call ", ""),
                    (r"lea rcx, \[r14 \+ \w+\]", ""), (r"mov rdx, rbp", ""), (r"call ", ""),
                    (r"cmovl ebp, ebx", ""), (r"mov dword ptr \[rsi \+ \w+\], ebp", ""),
                    (r"mov dword ptr \[rdi \+ \w+\], ebp", "")],
        "filters": {"calls_total": 2, "calls_distinct": 1},
    },
    "CCountryBorderManager_CalcBorderDistance": {
        "linux": "CCountryBorderManager::CalcBorderDistance(CCountry const*, bool) const",
        "signature": "int (*)(void*, const void*, bool)",
        "callee_of": {"from": "CCountry_UpdateBorderDistancePair", "min_instr": 70},
    },
    "CGameState_CalcBorders": {
        "linux": "CGameState::CalcBorders(bool, bool, bool)",
        "signature": "void (*)(void*, bool, bool, bool)",
        "caller_of": {"of": "CGameState_RenderFrame", "called_from": "CGameState_DailyUpdate",
                      "calls": ["CInGameIdler_IsRenderNeeded"],
                      "require": [r"mov byte ptr \[rsp \+ \w+\], r9b \| mov byte ptr \[rsp \+ \w+\], r8b \| "
                                  r"mov byte ptr \[rsp \+ \w+\], dl .*movzx esi, r8b .*test r8b, r8b"]},
    },
    "Diplomacy_CalcBorderDistanceBetween": {
        "linux": "NDiplomacyUtil::CalcBorderDistanceBetween(CCountry const*, CCountry const*)",
        "signature": "int (*)(void*, void*)",
        "caller_of": {"of": "CCountryBorderManager_CalcBorderDistance", "calls_total": 2,
                      "calls": {"CCountryBorderManager_CalcBorderDistance": 2}, "max_instr": 32},
    },
    "CCountry_BypassDistance": {
        "linux": "CCountry::GetBypassPathInfoInternal (distance, cache lookup first)",
        "signature": "void* (*)(void* country, void* out, const void* from, const void* to)",
        "callee_of": {"from": "CCountryBorderManager_CalcBorderDistance", "calls_total": 3,
                      "require": [r"lock xadd .*call 0x[0-9a-f]+.*lock bts"]},
    },
    "FleetBypass_FindPath": {
        "linux": "FindPath(SFleetData const&, SPathfindingParameters const&, CPath*)",
        "signature": "bool (*)(void*, void*, void*)",
        "callee_of": {"from": "CFleetPath_Create", "calls_total": 3, "calls_distinct": 2,
                      "require": [r"call qword ptr \[rax \+ \w+\] \| test al, al .*call qword ptr \[rax \+ \w+\] \| test al, al .*cmp dword ptr \[rbx \+ \w+\], 0"]},
    },
    "FleetBypass_Hyperlane": {
        "linux": "FindPathHyperlane(SFleetData const&, SPathfindingParameters const&, CPath*)",
        "signature": "bool (*)(void*, void*, uint32_t, void*)",
        "callee_of": {"from": "FleetBypass_FindPath", "calls_total": 4, "calls_distinct": 4,
                      "require": [r"shr eax, 3 \| test al, 1 .*test r9b, 1 .*call .*call .*cmp dword ptr \[rdi \+ \w+\], 0"]},
    },
    "CountryBypass_ValidateEdge": {
        "linux": "CAStarHyperlaneWithBypassConfigPolicy<SCountryBypassValidator,...>::ValidateAdjacency",
        "signature": "int (*)(const void*, const void*, int, void*)",
        "caller_of": {"of": "BypassIds_Contains", "min_callers": 2, "calls": {"BypassIds_Contains": 3}, "require": [
            r"mov r14, qword ptr \[rcx\].*cmp r14, rdx.*mov edi, dword ptr \[r14 \+ \w+\].*cmp ebx, edi",
            r"lea rcx, \[rbx \+ \w+\] \| lea rdx, \[rsp \+ \w+\] \| call ${BypassIds_Contains}.*"
            r"mov rbx, qword ptr \[r12\].*call ${BypassIds_Contains}.*call ${BypassIds_Contains}"]},
    },
    "FleetBypass_ValidateEdge": {
        "linux": "CAStarHyperlaneWithBypassConfigPolicy<SFindFleetPathValidatorFuncEvasiveContested,...>::ValidateAdjacency",
        "signature": "int (*)(const void*, const void*, int, void*, void*)",
        "caller_of": {"of": "BypassIds_Contains", "min_callers": 2, "calls": {"BypassIds_Contains": 1}, "require": [
            r"mov rbx, qword ptr \[rcx\].*cmp rbx, rdx.*mov esi, dword ptr \[rbx \+ \w+\].*cmp r8d, esi",
            r"call ${BypassIds_Contains}.*mov rdx, rbx \| call .*mov rdx, r15 \| call .*cmp eax, 1"]},
    },
    "CountryBypass_Search": {
        "linux": "CAStarAlgorithm<SCountryBypassValidator, distance>::FindPath",
        "signature": "void* (*)(void* result, void* from, void* to, void* path, void** country, void* cache, void* lock)",
        "caller_of": {"of": "CountryBypass_ValidateEdge", "called_from": "CCountry_BypassDistance", "require": [
            r"mov qword ptr \[rsp \+ \w+\], r9 \| mov qword ptr \[rsp \+ \w+\], r8.*"
            r"mov rcx, r13 \| call ${CountryBypass_ValidateEdge}.*"
            r"mov rdx, r13.*mov rcx, rbx \| call 0x[0-9a-f]+"]},
    },
    "FleetBypass_Search": {
        "linux": "CAStarAlgorithm<SFindFleetPathValidatorFuncEvasiveContested,...>::FindPath",
        "signature": "void* (*)(void* result, void* from, void* to, void* path, const void* data, void** country)",
        "caller_of": {"of": "FleetBypass_ValidateEdge", "called_from": "FleetBypass_Hyperlane", "require": [
            r"mov qword ptr \[rsp \+ \w+\], r9 \| mov qword ptr \[rsp \+ \w+\], r8.*"
            r"mov rcx, r13 \| call ${FleetBypass_ValidateEdge}.*"
            r"mov rcx, r13 \| call 0x[0-9a-f]+ \| mov rcx, qword ptr \[rax\]"]},
    },
    "CountryBypass_Finish": {
        "linux": "country distance A* solution: materialize path and populate country cache",
        # The hidden result parameter and the two unused argument slots matter:
        # the two cache arguments are at caller RSP+28h/+30h, NOT +20h/+28h.
        "signature": "void* (*)(void*, const void* goal, void*, void* path, void*, void* cache, void* lock)",
        "callee_of": {"from": "CountryBypass_Search", "require": [
            r"mov rsi, r9 \| mov rdi, rdx.*mov ecx, dword ptr \[rdi \+ \w+\].*mov rdi, qword ptr \[rdi \+ \w+\].*"
            r"dec cx.*mov qword ptr \[r13\], rax \| mov word ptr \[r13 \+ \w+\], cx"]},
    },
    "FleetBypass_Finish": {
        "linux": "fleet A* solution: prepend each system and method, return goal cost",
        "signature": "const void* (*)(const void* goal, void*, void* path)",
        "callee_of": {"from": "FleetBypass_Search", "require": [
            r"mov rdi, r8 \| mov rbp, rcx \| mov rbx, rcx.*mov edx, dword ptr \[rbx \+ \w+\].*"
            r"mov rbx, qword ptr \[rbx \+ \w+\] \| test rbx, rbx .*lea rax, \[rbp \+ \w+\]"]},
    },
    # Automatic designs and country-only gateway rows. Unique, relocation-free
    # opcode windows plus ordered operand checks; see perf_layouts for dataflow.
    "Auto_Create": {
        "linux": 'CCountry::CreateShipDesign',
        "signature": 'Win64 integer ABI / 7 args',
        "strings": ['Creating Military Ship Design! Random: %u'],
    },
    "Auto_Defaults": {
        "linux": 'CCountry::SetDefaultShipDesigns',
        "signature": 'Win64 integer ABI / 3 args',
        "prefilter_bytes": [bytes.fromhex("48 8b f9 4c 8b 88 80 00 00 00")],
        "window": 9,
        "pattern": [('mov rdi, rcx$', ''),
                    ('mov r9, qword ptr \\[rax \\+ 0x80\\]$', '')],
    },
    "Auto_Add": {
        "linux": 'CCountry::CreateAndAddDefaultShipDesign',
        "signature": 'Win64 integer ABI / 6 args',
        "prefilter_bytes": [bytes.fromhex("33 ff 48 89 7c 24 28 45 8b cd")],
        "window": 23,
        "pattern": [('xor edi, edi$', ''),
                    ('mov qword ptr \\[rsp \\+ 0x28\\], rdi$', ''),
                    ('mov r9d, r13d$', '')],
    },
    "Auto_Commit": {
        "linux": 'CCountry::ReplaceAutoGenDesign',
        "signature": 'Win64 integer ABI / 4 args',
        "prefilter_bytes": [bytes.fromhex("48 89 45 a7 c6 44 24 40 01")],
        "window": 28,
        "pattern": [('mov qword ptr \\[rbp \\- 0x59\\], rax$', ''),
                    ('mov byte ptr \\[rsp \\+ 0x40\\], 1$', '')],
    },
    "Auto_Sections": {
        "linux": 'CCountry::AddRandomSectionsToShipDesign',
        "signature": 'Win64 integer ABI / 3 args',
        "prefilter_bytes": [bytes.fromhex("45 33 e4 45 8b ec 8b 42 2c")],
        "window": 24,
        "pattern": [('xor r12d, r12d$', ''),
                    ('mov r13d, r12d$', ''),
                    ('mov eax, dword ptr \\[rdx \\+ 0x2c\\]$', '')],
    },
    "Auto_Populate": {
        "linux": 'CCountry::populate ship components',
        "signature": 'Win64 integer ABI / 3 args',
        "prefilter_bytes": [bytes.fromhex("41 57 48 83 ec 30 8b 42 2c")],
        "window": 12,
        "pattern": [('push r15$', ''),
                    ('sub rsp, 0x30$', ''),
                    ('mov eax, dword ptr \\[rdx \\+ 0x2c\\]$', '')],
    },
    "Auto_MainSlots": {
        "linux": 'section component pass',
        "signature": 'Win64 integer ABI / 5 args',
        "prefilter_bytes": [bytes.fromhex("45 33 f6 4c 89 b5 f8 00 00 00")],
        "window": 27,
        "pattern": [('xor r14d, r14d$', ''),
                    ('mov qword ptr \\[rbp \\+ 0xf8\\], r14$', '')],
    },
    "Auto_AltSlots": {
        "linux": 'alternate section pass',
        "signature": 'Win64 integer ABI / 5 args',
        "prefilter_bytes": [bytes.fromhex("41 57 48 8d ac 24 48 fc ff ff")],
        "window": 15,
        "pattern": [('push r15$', ''),
                    ('lea rbp, \\[rsp \\- 0x3b8\\]$', '')],
    },
    "Auto_Candidates": {
        "linux": 'component slot candidate enumeration',
        "signature": 'Win64 integer ABI / 10 args',
        "prefilter_bytes": [bytes.fromhex("48 8d 6c 24 30 49 8b 41 08")],
        "window": 19,
        "pattern": [('lea rbp, \\[rsp \\+ 0x30\\]$', ''),
                    ('mov rax, qword ptr \\[r9 \\+ 8\\]$', '')],
    },
    "Auto_Weight": {
        "linux": 'CComponentTemplate::CalcAIWeight',
        "signature": 'Win64 integer ABI / 3 args',
        "strings": ['.ai_weight', 'component_template.'],
    },
    "Auto_Filter": {
        "linux": 'component slot availability filter',
        "signature": 'Win64 integer ABI / 6 args',
        "prefilter_bytes": [bytes.fromhex("48 8b d9 44 0f b6 90 ec 00 00 00")],
        "window": 13,
        "pattern": [('mov rbx, rcx$', ''),
                    ('movzx r10d, byte ptr \\[rax \\+ 0xec\\]$', '')],
    },
    # Per-fitting CanBeBuiltBy: allow one positive has_technology leaf.
    # The leaf saves this in R9 across the country getter, then uses a compact
    # tech -> level-index table. perf_layouts independently resolves the token
    # factory and checks the actual virtual slots and both constant masks.
    "AutoBuild_actual": {
        "linux": "has_technology: ActualEvaluate(CEventScope&) const",
        "signature": "bool (*)(const void* trigger, void* scope)",
        "prefilter_bytes": [bytes.fromhex("4C 8B C9 48 8B CA E8")],
        "window": 28,
        "pattern": [(r"^mov r9, rcx$", ""), (r"^mov rcx, rdx$", ""), (r"^call 0x", ""),
                    (r"^mov r10d, dword ptr \[r9 \+ ", ""), (r"^mov r8, rax$", ""),
                    (r"^mov rcx, qword ptr \[r9 \+ ", ""), (r"^movsxd rdx, dword ptr \[rcx \+ ", ""),
                    (r"^movsxd rdx, dword ptr \[rax \+ rdx\*4\]$", ""),
                    (r"^lea rcx, \[rdx \+ rdx\*4\]$", ""),
                    (r"^cmp dword ptr \[rax \+ rcx\*8 \+ 8\], r10d$", ""), (r"^setge al$", "")],
        "filters": {"calls_total": 1, "min_rdata_refs": 1},
    },
    "AutoBuild_maskAny": {
        "linux": "CAndTrigger::GetSupportedScopes() const",
        "signature": "uint64_t (*)(const void* trigger)",
        "vtable_sibling": {"of": "CAndTrigger_ActualEvaluate", "delta": 11, "max_instr": 2,
                           "require": [r"^xor eax, eax \| ret"]},
    },
    "AutoBuild_maskCountry": {
        "linux": "has_technology: GetSupportedScopes() const",
        "signature": "uint64_t (*)(const void* trigger)",
        "vtable_sibling": {"of": "AutoBuild_actual", "delta": 11, "max_instr": 2,
                           "require": [r"^mov eax, 4 \| ret"]},
    },
    "Auto_Available": {
        "linux": 'CComponentTemplate::CanBeBuiltBy',
        "signature": 'Win64 integer ABI / 3 args',
        "prefilter_bytes": [bytes.fromhex("41 8b 87 88 00 00 00 d1 e8")],
        "window": 28,
        "pattern": [('mov eax, dword ptr \\[r15 \\+ 0x88\\]$', ''),
                    ('shr eax, 1$', '')],
    },
    "Auto_Potential": {
        "linux": 'CComponentTemplate::IsValidForCountry',
        "signature": 'Win64 integer ABI / 2 args',
        "prefilter_bytes": [bytes.fromhex("48 8b f1 45 33 ff 44 89 bd 60 01 00 00")],
        "window": 17,
        "pattern": [('mov rsi, rcx$', ''),
                    ('xor r15d, r15d$', ''),
                    ('mov dword ptr \\[rbp \\+ 0x160\\], r15d$', '')],
    },
    "Auto_Possible": {
        "linux": 'CComponentTemplate::IsAllowed',
        "signature": 'Win64 integer ABI / 5 args',
        "prefilter_bytes": [bytes.fromhex("48 8b f9 c7 44 24 58 00 00 00 00")],
        "window": 21,
        "pattern": [('mov rdi, rcx$', ''),
                    ('mov dword ptr \\[rsp \\+ 0x58\\], 0$', '')],
    },
    "Auto_And": {
        "linux": 'CTechnologyPrereqNodeAnd::IsValidFor',
        "signature": 'Win64 integer ABI / 4 args',
        "strings": ['missing_prereq_techs_and'],
    },
    "Auto_Tech": {
        "linux": 'CTechnologyPrereqNodeTech::IsValidFor',
        "signature": 'Win64 integer ABI / 4 args',
        "prefilter_bytes": [bytes.fromhex("48 8b 41 18 8b 8a e4 1a 00 00")],
        "window": 22,
        "pattern": [('mov rax, qword ptr \\[rcx \\+ 0x18\\]$', ''),
                    ('mov ecx, dword ptr \\[rdx \\+ 0x1ae4\\]$', '')],
    },
    "Auto_Name": {
        "linux": 'CShipDesign::CalcLongName',
        "signature": 'Win64 integer ABI / 2 args',
        "prefilter_bytes": [bytes.fromhex("44 89 bd c0 01 00 00 8b 41 30")],
        "window": 16,
        "pattern": [('mov dword ptr \\[rbp \\+ 0x1c0\\], r15d$', ''),
                    ('mov eax, dword ptr \\[rcx \\+ 0x30\\]$', '')],
    },
    "Auto_Valid": {
        "linux": 'CShipDesign::IsValidToSaveForCountry',
        "signature": 'Win64 integer ABI / 3 args',
        "prefilter_bytes": [bytes.fromhex("41 b4 01 45 33 ff 4c 39 79 60")],
        "window": 18,
        "pattern": [('mov r12b, 1$', ''),
                    ('xor r15d, r15d$', ''),
                    ('cmp qword ptr \\[rcx \\+ 0x60\\], r15$', '')],
    },
    "Auto_Random": {
        "linux": 'CRandom::GetIntegerForMacro',
        "signature": 'Win64 integer ABI / 2 args',
        "prefilter_bytes": [bytes.fromhex("89 54 24 38 48 89 44 24 30 8b fa")],
        "window": 12,
        "pattern": [('mov dword ptr \\[rsp \\+ 0x38\\], edx$', ''),
                    ('mov qword ptr \\[rsp \\+ 0x30\\], rax$', ''),
                    ('mov edi, edx$', '')],
    },
    # Micro-tick: verify each boundary by its own data flow, not its ordinal in the game loop.
    "Micro_ShipSerial": {
        "linux": "CShip::MicroUpdateSerial()",
        "signature": "void (*)(void*)",
        "callee_of": {"from": "CGameState_MicroUpdate", "require": [
            r"cmp dword ptr \[rax \+ .*setne al .*movsxd rsi, dword ptr \[r13",
            r"movsxd rdi, dword ptr \[r14 .*lea rdx, \[rsp .*mov rcx, qword ptr \[rcx \+ rbx\*8\]"]},
    },
    "Micro_Craft": {
        "linux": "CStrikeCraftComponent::MicroUpdateSerial",
        "signature": "void (*)(void*, const void*)",
        "callee_of": {"from": "Micro_ShipSerial", "require": [
            r"call qword ptr \[rax \+ .*cmp dword ptr \[rdx\], 0x1bf",
            r"add qword ptr \[rdi .* -0x186a0 .*add rax, 0x2710"]},
    },
    "Micro_CraftLimit": {
        "linux": "strike craft cap (multiplicative + additive)",
        "signature": "int (*)(int, const void*)",
        "callee_of": {"from": "Micro_Craft", "calls_total": 0, "require": [
            r"cmp dword ptr \[r9 \+ rdx\*4\], 0x1c1 .*cmp dword ptr \[r9 \+ rdx\*4\], 0x1c0"]},
    },
    "Micro_AddCraft": {
        "linux": "CStrikeCraftManager::AddCraft",
        "signature": "void (*)(void*, void*, void*)",
        "callee_of": {"from": "Micro_Craft", "require": [
            r"mov r14, rcx .*movsxd rbx, dword ptr \[r14 .*mul rcx .*mov dword ptr \[r14"]},
    },
    "Micro_CraftSweep": {
        "linux": "CStrikeCraftManager::MicroUpdateSerial",
        "signature": "void (*)(void*)",
        "callee_of": {"from": "CGameState_MicroUpdate", "require": [
            r"mov r8d, dword ptr \[rcx .*movzx eax, byte ptr \[rbx .*mov dword ptr \[r13 \+ r12\], 0xffffffff"]},
    },
    "Micro_ShipCtor": {
        "linux": "CShip::CShip()",
        "signature": "CShip* (*)(CShip*)",
        "vtable_ref": {"layout": "CShip::WriteMembers", "pattern": [
            r"mov dword ptr \[rcx .*0xffffffff", r"add rcx, 0x40", r"mov qword ptr \[rdi\], rax", r"mov dword ptr \[rdi .*0x10884"]},
    },
    "Micro_Insert": {
        "linux": "CombatParticipantsPerFleet::EmplaceWithHash",
        "signature": "void* (*)(void*,void*,unsigned,const void*,void*)",
        "callee_of": {"from": "CGameState_MicroUpdate", "require": [
            r"movsxd r15, r8d .*inc bl .*divss xmm1, xmm0 .*comiss xmm1, dword ptr \[rip",
            r"mov byte ptr \[rdi .* bl .*mov eax, dword ptr \[r9\].*mov byte ptr \[rsi .* 1"]},
    },
    "Micro_Move": {
        "linux": "SCombatParticipants::SCombatParticipants(SCombatParticipants&&)",
        "signature": "void* (*)(void*,void*)",
        "common_callee": {"of": ["CGameState_MicroUpdate", "Micro_Insert"], "require": [
            r"(call qword ptr \[rax \+ 0x10\] .*?){7}movzx eax, word ptr \[rbx"]},
    },
    "Micro_Destroy": {
        "linux": "SCombatParticipants::~SCombatParticipants",
        "signature": "void (*)(void*)",
        "common_callee": {"of": ["CGameState_MicroUpdate", "Micro_Insert"], "require": [
            r"mov dword ptr \[rcx .* edi .*mov rcx, qword ptr \[rcx .*mov dword ptr \[rbx .* edi"]},
    },
    "Micro_Find": {
        "linux": "CombatParticipantsPerFleet::Find",
        "signature": "void* (*)(const void*,void*,const unsigned*)",
        "callee_of": {"from": "CGameState_MicroUpdate", "require": [
            r"movzx eax, byte ptr \[r8\] .*xor eax, 0x811c9dc5 .*imul .*0x1000193 .*inc cl .*mov qword ptr \[r10\], rax"]},
    },
    "Micro_CraftCall": {
        "linux": "serial component loop", "signature": "call Micro_Craft",
        "site": {"in": "Micro_ShipSerial", "target": "Micro_Craft", "index": 0, "count": 1},
    },
    "Micro_InsertCall": {
        "linux": "serial fleet loop", "signature": "call Micro_Insert",
        "site": {"in": "CGameState_MicroUpdate", "target": "Micro_Insert", "index": 0, "count": 1},
    },
    "Micro_FindCall": {
        "linux": "fleet consumer", "signature": "call Micro_Find",
        "site": {"in": "CGameState_MicroUpdate", "target": "Micro_Find", "index": 0, "count": 1},
    },
    "Micro_ClearCall": {
        "linux": "previous tick's occupied slots", "signature": "call Micro_Destroy",
        "site": {"in": "CGameState_MicroUpdate", "target": "Micro_Destroy", "index": 0, "count": 2},
    },
    "Micro_GetModifier": {
        "linux": "ship modifier accessor (leaf)",
        "signature": "const void* (*)(const void*)",
        "micro_virtual": "ship",
    },
    "Micro_SwapArray": {
        "linux": "SCombatParticipants CPdxArray transfer (leaf)",
        "signature": "void (*)(void*, void*)",
        "micro_virtual": "arrays",
    },
    "Gate_Collect": {
        "linux": 'country bypass scratch-array builder',
        "signature": 'Win64 integer ABI / 1 args',
        "prefilter_bytes": [bytes.fromhex("48 8b 18 4c 03 f3 41 80 3e 00")],
        "window": 16,
        "pattern": [('mov rbx, qword ptr \\[rax\\]$', ''),
                    ('add r14, rbx$', ''),
                    ('cmp byte ptr \\[r14\\], 0$', '')],
    },
    "Gate_Append": {
        "linux": 'append bypass ID range',
        "signature": 'void (*)(void*,int,const uint32_t*,int)',
        "callee_of": {'from': 'Gate_Collect', 'min_instr': 60, 'require': ['mov.*r9d .*shl .*|mov.*r9d .*lea .*']},
    },
    "Gate_Write": {
        "linux": 'CBypass::WriteMembers (serializer subobject)',
        "signature": 'Win64 integer ABI / 2 args',
        "prefilter_bytes": [bytes.fromhex("0f b6 5e 58 ba 39 2f 00 00")],
        "window": 24,
        "pattern": [('movzx ebx, byte ptr \\[rsi \\+ 0x58\\]$', ''),
                    ('mov edx, 0x2f39$', '')],
    },
    "Auto_CheckTech": {
        "linux": 'Auto_CheckTech',
        "signature": 'call Auto_And',
        "site": {'in': 'Auto_Available', 'target': 'Auto_And', 'index': 0, 'count': 1},
    },
    # CCountry::UpgradeComponents is also the final pass of normal fitting.
    # It is the unique callee that itself enumerates weapon candidates.
    "Research_Upgrade": {
        "linux": "CCountry::UpgradeComponents",
        "signature": "bool (*)(CCountry*, CShipGrowthStage*, bool, CStarbase*)",
        "callee_of": {"from": "Auto_Populate", "calls": {"Auto_Candidates": 1},
                      "require": [r"mov rsi, r9 \| mov r15, rdx", r"movzx eax, r12b \| add rsp, "]},
    },
    "Research_Nation": {
        "linux": "CCountry::UpgradeShipComponents",
        "signature": "void (*)(CCountry*)",
        "caller_of": {"of": "Research_Upgrade", "calls": {"Research_Upgrade": 2},
                      "require": [r"xor r9d, r9d \| mov r8b, 1 \| mov rdx, rbx \| mov rcx, r14 \| call ",
                                  r"xor r9d, r9d \| xor r8d, r8d \| mov rcx, r14 \| call "]},
    },
    "Research_Completed": {
        "linux": "DoResearchTechnologyCompleted",
        "signature": "completion that marks default designs dirty before upgrading",
        "caller_of": {"of": "Research_Nation", "calls": {"Research_Nation": 1},
                      "require": [r"or dword ptr \[rcx \+ 0x[0-9a-f]+\], 0x1000 \| mov rcx, qword ptr \[r15 \+ 0x[0-9a-f]+\] \| call "]},
        "emit": False,
    },
    "Research_Dry": {
        "linux": "UpgradeShipComponents: check original stage", "signature": "call UpgradeComponents",
        "site": {"in": "Research_Nation", "target": "Research_Upgrade", "index": 0, "count": 2},
    },
    "Research_Apply": {
        "linux": "UpgradeShipComponents: apply to copy", "signature": "call UpgradeComponents",
        "site": {"in": "Research_Nation", "target": "Research_Upgrade", "index": 1, "count": 2},
    },
    "Research_Scan": {
        "linux": "UpgradeComponents: empty weapon slot", "signature": "call Auto_Candidates",
        "site": {"in": "Research_Upgrade", "target": "Auto_Candidates", "index": 0, "count": 1},
    },
    "Gate_CountryRows": {
        "linux": 'Gate_CountryRows',
        "signature": 'call Gate_Collect',
        "site": {'in': 'CountryBypass_Search', 'target': 'Gate_Collect', 'index': 0, 'count': 1},
    },
    "Gate_CopyRow": {
        "linux": 'Gate_CopyRow',
        "signature": 'call Gate_Append',
        "site": {'in': 'Gate_Collect', 'target': 'Gate_Append', 'index': 0, 'count': 1},
    },
    "CountryBypass_Cost": {
        "linux": "SAStarHyperlaneWithBypassCostFuncBase::Eval (country policy only)",
        "signature": "int64_t* (*)(int64_t*, void*, void*, int)",
        "callee_of": {"from": "CountryBypass_Search", "min_instr": 75,
                      "require": [r"movsxd rbx, r9d .*idiv .*add ecx, dword ptr .*inc rax .*imul rax, rax, 0x186a0"]},
    },
    "CountryBypass_Emplace": {
        "linux": "CPdxRobinHoodTable<distance>::EmplaceWithHash",
        "signature": "void* (*)(void*, void*, uint32_t, const uint64_t*, const void*)",
        "callee_of": {"from": "CCountry_BypassDistance", "min_instr": 100,
                      "require": [r"movsxd r14, r8d .*mov rsi, r9 .*shl r10, 5 .*cmp byte ptr \[r10 \+ 4\], r9b"]},
    },
    "BorderBypass_Query": {
        "linux": "CCountryBorderManager::CalcBorderDistance country bypass query",
        "signature": "call CCountry_BypassDistance",
        "site": {"in": "CCountryBorderManager_CalcBorderDistance", "target": "CCountry_BypassDistance", "index": 0, "count": 1},
    },
    "BorderBypass_Miss": {
        "linux": "CCountry::GetBypassPathInfoInternal cache miss",
        "signature": "call CountryBypass_Search",
        "site": {"in": "CCountry_BypassDistance", "target": "CountryBypass_Search", "index": 0, "count": 1},
    },
    "BorderBypass_Insert": {
        "linux": "CBypassPathResultPolicy::BuildResult subpath insertion",
        "signature": "call CountryBypass_Emplace",
        "site": {"in": "CountryBypass_Finish", "target": "CountryBypass_Emplace", "index": 0, "count": 1},
    },
    "BorderBypass_NoPath": {
        "linux": "CCountry::GetBypassPathInfoInternal negative result insertion",
        "signature": "call CountryBypass_Emplace",
        "site": {"in": "CCountry_BypassDistance", "target": "CountryBypass_Emplace", "index": 0, "count": 1},
    },
    "CountryBypass_Materialize": {
        "linux": "distance A* builds the path and commits subpath costs (argument slots six and seven)",
        "signature": "call CountryBypass_Finish",
        "site": {"in": "CountryBypass_Search", "target": "CountryBypass_Finish", "index": 0, "count": 1},
    },
    "FleetBypass_Materialize": {
        "linux": "fleet A* prepends the chosen path and reads the cost",
        "signature": "call FleetBypass_Finish",
        "site": {"in": "FleetBypass_Search", "target": "FleetBypass_Finish", "index": 0, "count": 1},
    },
    "CountryBypass_Connected": {
        "linux": "source's active connections contain the destination",
        "signature": "call BypassIds_Contains",
        "site": {"in": "CountryBypass_ValidateEdge", "target": "BypassIds_Contains", "index": 0, "count": 3},
    },
    "CountryBypass_SourceUsable": {
        "linux": "country can use the source",
        "signature": "call BypassIds_Contains",
        "site": {"in": "CountryBypass_ValidateEdge", "target": "BypassIds_Contains", "index": 1, "count": 3},
    },
    "CountryBypass_TargetUsable": {
        "linux": "country can use the destination",
        "signature": "call BypassIds_Contains",
        "site": {"in": "CountryBypass_ValidateEdge", "target": "BypassIds_Contains", "index": 2, "count": 3},
    },
    "FleetBypass_Connected": {
        "linux": "connection check only; fleet restrictions are evaluated separately",
        "signature": "call BypassIds_Contains",
        "site": {"in": "FleetBypass_ValidateEdge", "target": "BypassIds_Contains", "index": 0, "count": 1},
    },
    "CGui_PerFrameUpdate": {
        "linux": "CGui::PerFrameUpdate(float)",
        # The last part of SubsystemUpdate: clear the pending reference, update animations,
        # then walk the GUI lists. Separate from mouse/keyboard input and 2D drawing.
        "signature": "void (*)(void* gui, float delta)",
        "callee_of": {"from": "Application_Update", "calls_total": 1, "require": [
            r"movaps xmm1, xmm6 \| mov rcx, rbx \| call 0x[0-9a-f]+ \| mov byte ptr \[rbx \+ 0x[0-9a-f]+\], 1"]},
    },
    # Particle batches (perf plugin particle_batch): the record test holds both limits of a batch (50 matrices,
    # 0x20000 bytes per layer); its caller draws one list, and the other steps are that caller's callees.
    "Particle_Check": {
        "linux": "particle batch: do these records still fit",
        "signature": "void (*)(const void* records, int count, bool* flush, bool* fallback)",
        "pattern": [(r"^mov r10d, 0x32$", ""), (r"^cmp edx, 0x20000$", ""), (r"^cmp eax, 0x20000$", "")],
        "prefilter": [0x20000],
        "window": 60,
        "filters": {"max_callers": 1},
    },
    "Particle_DrawList": {
        "linux": "particle renderer: draw one emitter list",
        "signature": "void (*)(void* renderer, void* camera, int list)",
        "caller_of": {"of": "Particle_Check"},
    },
    "Particle_Flush": {
        "linux": "particle batch: submit every staged layer",
        "signature": "void (*)(void* batch, void* renderer, const void* definition)",
        "callee_of": {"from": "Particle_DrawList", "require": [
            r"imul rcx, rdx, 0x68 .*add rsi, rcx", r"mov r8d, dword ptr \[r14 \+ rbp \+ 0x10\] \| xor edx, edx"]},
    },
    "Particle_Append": {
        "linux": "particle batch: stage records",
        "signature": "void (*)(const void* records, int count)",
        "callee_of": {"from": "Particle_DrawList", "require": [
            r"dec dl .*mov byte ptr \[rax \+ rdi \+ 0x[0-9a-f]+\], dl"]},
    },
    "Particle_Collect": {
        "linux": "particle instance: visible records",
        "signature": "void (*)(void* instance, void* records, int* count, void* backup, int* backup_count, int max)",
        "callee_of": {"from": "Particle_DrawList", "require": [
            r"mov dword ptr \[r15\], 0xffffffff .*mov rax, qword ptr \[rcx \+ .*add rsi, 0x88 .*add rbx, 0x900"]},
    },
    "Particle_MatrixScale": {
        "linux": "largest axis scale of a matrix",
        "signature": "float (*)(const float* matrix)",
        "pattern": [(r"^sub rsp, 0x38$", ""), (r"^call ", ""), (r"^comiss xmm0", ""), (r"^cmovbe rax, rcx$", ""),
                    (r"^cmova rcx, rax$", ""), (r"^sqrtss xmm0, xmm1$", "")],
        "prefilter_bytes": [b"\x48\x0f\x46\xc1", b"\xf3\x0f\x51\xc1"],
        "window": 24,
        "filters": {"min_callers": 6},
    },
    "Particle_EntityUpdate": {
        "linux": "entity update: attachments (root)",
        "signature": "Win64 / 9 arguments",
        "caller_of": {"of": "Particle_MatrixScale", "calls": {"Particle_MatrixScale": 2}, "require": [
            r"inc ecx \| mov dword ptr \[rsp \+ .*\], ecx \| add r14, 8"]},
    },
    "Particle_SubEntityUpdate": {
        "linux": "entity update: attachments (sub-entity)",
        "signature": "Win64 / 8 arguments",
        "caller_of": {"of": "Particle_MatrixScale", "calls": {"Particle_MatrixScale": 2}, "require": [
            r"inc r13d \| cmp r13d, dword ptr \[r15 \+ "]},
    },
    # Leaving and entering a system (perf plugin system_exit_batch / craft_trail_pool). Every removal below searches an
    # unsorted array and closes the gap; the callers do that once per particle, mesh or strike craft.
    "View_InstanceKill": {
        "linux": "particle renderer: destroy one instance and take it out of the instance array",
        "signature": "void (*)(void* instance)",
        "pattern": [(r"^test rcx, rcx$", ""), (r"^mov r8, qword ptr \[rip ", ""), (r"^cmp qword ptr \[rcx\], rbx$", ""),
                    (r"^mov r9, qword ptr \[rcx \+ rax\]$", ""), (r"^mov qword ptr \[r11 \+ rax\], r9$", ""),
                    (r"^sub eax, r10d$", ""), (r"^mov edx, 0x[0-9a-f]+$", ""), (r"^mov rcx, rbx$", "")],
        "prefilter_bytes": [b"\x48\x39\x19"],
        "window": 80,
    },
    "View_CraftCtor": {
        "linux": "strike craft graphics constructor",
        "signature": "void* (*)(void* self, ...)",
        "pattern": [(r"^mov qword ptr \[rbx \+ 0x14\], 0x3f800000$", ""), (r"^lea r9d, \[rdx \+ 0x14\]$", ""),
                    (r"^lea r8d, \[r9 \+ 0x6c\]$", ""), (r"^call rax$", "")],
        "prefilter_bytes": [b"\x48\xc7\x43\x14\x00\x00\x80\x3f"],
        "window": 160,
    },
    "View_CraftAdd": {
        "linux": "strike craft graphics: add one craft", "signature": "void (*)(void* self, const unsigned* id, bool)",
        "caller_of": {"of": "View_CraftCtor"},
    },
    "View_CraftUpdate": {
        "linux": "strike craft graphics: per-frame update of the shown system",
        "signature": "void (*)(void* self, float dt)",
        "caller_of": {"of": "View_CraftAdd", "require": [r"movaps xmm6, xmm1 \| cmp byte ptr \[rax \+ 0x[0-9a-f]+\], 0"]},
    },
    "View_CraftDtor": {
        "linux": "strike craft graphics deleting destructor", "signature": "void* (*)(void* self, unsigned flags)",
        "pattern": [(r"^mov esi, edx$", ""), (r"^mov rdi, rcx$", ""), (r"^add rcx, 0x[0-9a-f]+$", ""),
                    (r"^mov rax, qword ptr \[rip ", ""), (r"^mov rcx, qword ptr \[rax \+ 0x[0-9a-f]+\]$", ""),
                    (r"^add rcx, 0x[0-9a-f]+$", ""), (r"^lea rdx, \[rsp \+ 0x30\]$", ""), (r"^call 0x", ""),
                    (r"^mov rcx, qword ptr \[rbx \+ 0x[0-9a-f]+\]$", ""), (r"^call qword ptr \[rip ", ""), (r"^mov edx, 0xb50$", "")],
        "prefilter": [0xB50],
        "window": 45,
    },
    "View_ArrayRemove": {
        "linux": "CPdxArray<T*>::Remove (order preserving)", "signature": "bool (*)(void* array, void* const* value)",
        "callee_of": {"from": "View_CraftDtor", "calls_total": 0, "require": [
            r"mov rdx, qword ptr \[rcx \+ rax\] \| cmp rdx, qword ptr \[rbx\] .*mov dword ptr \[r10 \+ "]},
    },
    "View_MeshDrop": {
        "linux": "mesh asset: remove an object's reload callbacks", "signature": "bool (*)(void* list, void* const* const* key)",
        "pattern": [(r"^mov r15, rdx$", ""), (r"^mov rcx, qword ptr \[rax\]$", ""), (r"^cmp qword ptr \[rax\], rcx$", ""),
                    (r"^add rax, 0x48$", ""), (r"^lea r14, \[rsi \+ rsi\*8\]$", ""), (r"^cmp rdx, qword ptr \[rax\]$", ""),
                    (r"^add r14, 0x48$", ""), (r"^call qword ptr \[rax \+ 0x20\]$", "")],
        "prefilter_bytes": [b"\x49\x83\xc6\x48", b"\x48\x3b\x10"],
        "window": 90,
    },
    "View_MeshAssetDtor": {
        "linux": "mesh asset deleting destructor", "signature": "void* (*)(void* self, unsigned flags)",
        "pattern": [(r"^mov esi, edx$", ""), (r"^lea rcx, \[rbx \+ 0x180\]$", ""), (r"^lea rcx, \[rbx \+ 0x160\]$", ""), (r"^mov edx, 0x198$", "")],
        "prefilter": [0x198],
        "prefilter_bytes": [b"\x48\x8d\x8b\x60\x01\x00\x00"],
        "window": 95,
    },
    "View_ShipsClear": {
        "linux": "ship graphics: drop every ship of the shown system", "signature": "void (*)(void* self)",
        "pattern": [(r"^movsxd r14, dword ptr \[rcx \+ 0x14\]$", ""), (r"^mov dword ptr \[rbx \+ 0x[0-9a-f]+\], 0xffffffff$", ""),
                    (r"^add rsi, 0x2e0$", ""), (r"^mov edx, 0x18$", "")],
        "prefilter": [0x2E0],
        "window": 90,
    },
    "View_MapTeardown": {
        "linux": "graphics map destructor", "signature": "void (*)(void* self)",
        "pattern": [(r"^sub rsp, 0x38$", ""), (r"^mov rcx, qword ptr \[rcx \+ 0x248\]$", ""), (r"^lea r12, \[rdi \+ 0x180\]$", ""),
                    (r"^lea r13, \[rdi \+ 0x1a8\]$", "")],
        "prefilter": [0x248, 0x180, 0x1A8],
        "window": 40,
    },
    "View_MakeVertexBuffer": {
        "linux": "DX11 renderer: create a vertex buffer (three copies when dynamic)",
        "signature": "void* (*)(void* context, const void* data, int count, int stride, char dynamic, const char* name)",
        "pattern": [(r"^movzx r15d, byte ptr \[rsp ", ""), (r"^imul ebp, r9d$", ""), (r"^mov ecx, 0x70$", ""), (r"^lea r8d, \[rdx - 0x15\]$", "")],
        "prefilter": [0x70],
        "prefilter_bytes": [b"\x41\x0f\xaf\xe9"],
        "window": 50,
    },
    "View_FreeVertexBuffer": {
        "linux": "DX11 renderer: release a vertex buffer", "signature": "void (*)(void* buffer)",
        "pattern": [(r"^test rcx, rcx$", ""), (r"^lea rdi, \[rcx \+ 0x14\]$", ""), (r"^mov ebp, 3$", ""), (r"^add rdi, 0x18$", ""), (r"^lea edx, \[rbp \+ 0x70\]$", "")],
        "prefilter_bytes": [b"\xbd\x03\x00\x00\x00\x45\x33\xff"],
        "window": 60,
    },
    "View_BufferUpload": {
        "linux": "DX11 renderer: write a vertex buffer (discards, adds a copy where one is missing)",
        "signature": "void (*)(void* context, void* buffer, const void* data, int count, bool same, int)",
        "pattern": [(r"^imul edi, dword ptr \[rdx \+ 0x[0-9a-f]+\]$", ""), (r"^cmp qword ptr \[rbx \+ 0x[0-9a-f]+\], rcx$", ""),
                    (r"^lea rbp, \[rbx \+ rdx\*8\]$", ""), (r"^mov rdx, qword ptr \[rax \+ rcx\*8 - 8\]$", ""), (r"^mov r9d, 5$", "")],
        "prefilter_bytes": [b"\x48\x8d\x2c\xd3"],
        "window": 100,
    },
    "View_ParticleDtor": {
        "linux": "particle emitter deleting destructor", "signature": "void* (*)(void* self, unsigned flags)",
        "caller_of": {"of": "View_InstanceKill", "require": [r"mov qword ptr \[rdi \+ 0x[0-9a-f]+\], 0 .*test bl, 1"]},
    },
    "View_ParticleDtor_Kill": {
        "linux": "the emitter's instance goes", "signature": "call View_InstanceKill",
        "site": {"in": "View_ParticleDtor", "target": "View_InstanceKill", "index": 0, "count": 1},
    },
    # The strike crafts' trails (perf plugin craft_trail_batch): one small strip, one buffer and one draw call per craft.
    "View_TrailUpdate": {
        "linux": "CStrikeCraftTrail::Update", "signature": "void (*)(void* trail, const float* position, float dt)",
        "pattern": [(r"^cmp eax, 0x7e$", ""), (r"^cmp eax, -1$", ""), (r"^mov dword ptr \[rsi \+ 0x[0-9a-f]+\], 0$", ""),
                    (r"^add dword ptr \[rsi \+ 0x[0-9a-f]+\], 2$", ""), (r"^add dword ptr \[rsi \+ 0x[0-9a-f]+\], 2$", ""),
                    (r"^call qword ptr \[rip ", "")],
        "prefilter": [0xA14, 0xA18],
        "window": 160,
    },
    "View_CraftFrame": {
        "linux": "CStrikeCraftGraphics::Update", "signature": "void (*)(void* self, float dt, void* garbage)",
        "caller_of": {"of": "View_TrailUpdate"},
    },
    "View_TrailDraw": {
        "linux": "CStrikeCraftGraphicsManager::Render", "signature": "void (*)(void* self)",
        "pattern": [(r"^cmp byte ptr \[rip ", ""), (r"^cmp dword ptr \[rsi \+ 0xb24\], r15d$", ""), (r"^lea r8, \[rsi \+ 0xb30\]$", ""),
                    (r"^mov edx, 4$", ""), (r"^mov edx, dword ptr \[rsi \+ 0xb24\]$", "")],
        "prefilter": [0xB24, 0xB30],
        "window": 100,
    },
    "View_SetVertexBuffers": {
        "linux": "DX11 renderer: bind vertex buffers",
        "signature": "void (*)(void* context, int n, void* const* buffers, int slot, const int* strides, const int* offsets)",
        "pattern": [(r"^sub rsp, 0x230$", ""), (r"^mov r8, qword ptr \[r14 \+ r11\]$", ""), (r"^mov rax, qword ptr \[r8 \+ 0x[0-9a-f]+\]$", ""),
                    (r"^inc r10d$", ""), (r"^call qword ptr \[rax \+ 0x90\]$", "")],
        "prefilter": [0x230],
        "prefilter_bytes": [b"\xff\x90\x90\x00\x00\x00"],
        "window": 75,
    },
    "View_SetTopology": {
        "linux": "DX11 renderer: primitive type", "signature": "void (*)(void* context, int type)",
        "pattern": [(r"^movsxd rbx, edx$", ""), (r"^mov edx, dword ptr \[rcx \+ rbx\*4\]$", ""), (r"^call qword ptr \[r8 \+ 0xc0\]$", ""),
                    (r"^mov dword ptr \[rdi \+ 0x[0-9a-f]+\], eax$", "")],
        "prefilter_bytes": [b"\x41\xff\x90\xc0\x00\x00\x00"],
        "window": 24,
    },
    # The graphic of a strike craft (perf plugin craft_lookup): a search over every craft on screen for each shot.
    "View_CraftFind": {
        "linux": "CStrikeCraftGraphicsManager::AccessGraphicsForStrikeCraft / GetGraphicsForStrikeCraft",
        "signature": "void* (*)(void* self, const void* craft)",
        "callee_of": {"from": "View_CraftUpdate", "require": [
            r"call qword ptr \[rax \+ 8\] \| test al, al .*mov r9d, dword ptr \[rcx \+ 0x[0-9a-f]+\] .*cmp rax, rbx \| je "]},
    },
    "View_CraftReturned": {
        "linux": "CStrikeCraftGraphicsManager::NotifyCraftReturnedToCarrier", "signature": "void (*)(void* self, const void* craft)",
        "pattern": [(r"^mov rdi, qword ptr \[rax\]$", ""), (r"^cmp dword ptr \[rdi \+ 0x[0-9a-f]+\], r8d$", ""), (r"^add rax, 8$", ""),
                    (r"^lea rdx, \[rsi \+ 0x38\]$", ""), (r"^mov rax, qword ptr \[rdx \+ rax\*8 - 8\]$", ""), (r"^dec eax$", "")],
        "prefilter_bytes": [b"\x48\x8b\x44\xc2\xf8"],
        "window": 90,
    },
    # The mesh pass (perf plugin mesh_instances): one small constant buffer and one draw call per object. The pass calls the
    # DX11 renderer through its dispatch table; the renderer's functions are told apart by the D3D11 slots they call.
    "Mesh_Pass": {
        "linux": "mesh renderer: draw one pass of one list",
        "signature": "void (*)(void* self, void* camera, int pass, char, char alpha)",
        "pattern": [(r"^mov r8d, 0xe0$", ""), (r"^mov rdx, qword ptr \[r13 \+ 0x[0-9a-f]+\]$", ""), (r"^imul rcx, rax, 0x68$", ""),
                    (r"^mov dword ptr \[rsp \+ 0x20\], 0x1c$", ""), (r"^add rcx, 0x180$", ""), (r"^add r14, 0x38$", ""), (r"^add rsi, 0x50$", "")],
        "prefilter": [0xE0, 0x180],
        "prefilter_bytes": [b"\x48\x6b\xc8\x68", b"\x49\x83\xc6\x38"],
        "window": 470,
    },
    "Mesh_MakeVertexShader": {
        "linux": "DX11 renderer: compile a vertex shader from text", "signature": "bool (*)(void* device, void* program, const char* text, void*)",
        "pattern": [(r"^cmp eax, 0xa000$", ""), (r"^cmp eax, 0xb100$", ""), (r"^mov r8d, dword ptr \[rip ", ""), (r"^lea r9, \[rbx \+ 0x18\]$", ""),
                    (r"^call 0x", ""), (r"^call qword ptr \[rax \+ 0x60\]$", "")],
        "prefilter": [0xA000, 0xB100],
        "window": 60,
    },
    "Mesh_MakePixelShader": {
        "linux": "DX11 renderer: compile a pixel shader from text", "signature": "bool (*)(void* device, void* program, const char* text, void*)",
        "pattern": [(r"^cmp eax, 0xa000$", ""), (r"^cmp eax, 0xb100$", ""), (r"^mov r8d, dword ptr \[rip ", ""), (r"^call 0x", ""),
                    (r"^add rbx, 0x10$", ""), (r"^call qword ptr \[rax \+ 0x78\]$", "")],
        "prefilter": [0xA000, 0xB100],
        "window": 60,
    },
    # The console's `reloadfx`: every effect made anew from its text (perf plugin, when it came after the first shaders).
    "Mesh_ReloadCommand": {
        "emit": False,
        "linux": "ReloadFxCommand", "signature": "void* (*)(void* out, void* arguments)",
        "strings": [" reloaded! ", "Reload failed", "all"], "require": [r"\| cmp rdx, 4 \| jne "],
    },
    "Mesh_ReloadEffects": {
        "linux": "CEffectHandler::ReloadGfxEffectAll(GfxMasterContextGFX*)", "signature": "void (*)(void* self, void* master)",
        # after the comparison with "all"
        "call_in": {"from": "Mesh_ReloadCommand", "anchor": r"^cmp rdx, 4$", "pick": "first_call_after"},
    },
    "Mesh_Context": {
        "linux": "DX11 renderer: a context's D3D11 device context (sets the defaults once)", "signature": "void* (*)(void* context)",
        "pattern": [(r"^cmp byte ptr \[rcx \+ 0x[0-9a-f]+\], 0$", ""), (r"^mov r8d, 0x200$", ""), (r"^call qword ptr \[rax \+ 0x168\]$", ""),
                    (r"^call qword ptr \[rax \+ 0x108\]$", ""), (r"^ret $", "")],
        "prefilter": [0x168, 0x108],
        "window": 80,
    },
    "Mesh_Upload": {
        "linux": "DX11 renderer: write a constant buffer", "signature": "void (*)(void* context, void* buffer, const void* data, int count)",
        "pattern": [(r"^cmp r9d, -1$", ""), (r"^mov r9d, dword ptr \[rdx \+ 0x[0-9a-f]+\]$", ""), (r"^lea r14d, \[r9\*4\]$", ""),
                    (r"^mov r9d, 4$", ""), (r"^mov r10, qword ptr \[rcx \+ 0x70\]$", ""), (r"^call r10$", "")],
        "prefilter_bytes": [b"\x46\x8d\x34\x8d\x00\x00\x00\x00"],
        "window": 90,
    },
    "Mesh_BindConstants": {
        "linux": "DX11 renderer: bind a constant buffer", "signature": "void (*)(void* context, void* buffer, int stages, int slot, int, int)",
        "pattern": [(r"^test bl, 1$", ""), (r"^call qword ptr \[r10 \+ 0x80\]$", ""), (r"^test bl, 2$", ""), (r"^call qword ptr \[r10 \+ 0x38\]$", "")],
        "prefilter_bytes": [b"\x41\xff\x92\x80\x00\x00\x00", b"\x41\xff\x52\x38"],
        "window": 40,
    },
    "Mesh_SetBlend": {
        "linux": "DX11 renderer: blend state", "signature": "void (*)(void* context, void* state)",
        "pattern": [(r"^mov rbx, rdx$", ""), (r"^cmp rbx, qword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^mov r9d, 0xffffffff$", ""), (r"^call qword ptr \[r10 \+ 0x118\]$", "")],
        "prefilter_bytes": [b"\x41\xff\x92\x18\x01\x00\x00"],
        "window": 24,
    },
    "Mesh_SetDepth": {
        "linux": "DX11 renderer: depth state", "signature": "void (*)(void* context, void* state)",
        "pattern": [(r"^mov rbx, rdx$", ""), (r"^cmp rbx, qword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^call qword ptr \[r9 \+ 0x120\]$", "")],
        "prefilter_bytes": [b"\x41\xff\x91\x20\x01\x00\x00"],
        "window": 24,
    },
    "Mesh_SetRaster": {
        "linux": "DX11 renderer: rasterizer state", "signature": "void (*)(void* context, void* state)",
        "pattern": [(r"^mov rbx, rdx$", ""), (r"^cmp rbx, qword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^call qword ptr \[r8 \+ 0x158\]$", "")],
        "prefilter_bytes": [b"\x41\xff\x90\x58\x01\x00\x00"],
        "window": 24,
    },
    "Mesh_SetProgram": {
        "linux": "DX11 renderer: vertex shader, pixel shader, input layout", "signature": "void (*)(void* context, void* program)",
        "pattern": [(r"^cmp rdx, qword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""), (r"^call qword ptr \[r10 \+ 0x58\]$", ""), (r"^call qword ptr \[r10 \+ 0x48\]$", ""),
                    (r"^call qword ptr \[r8 \+ 0x88\]$", "")],
        "prefilter_bytes": [b"\x41\xff\x52\x58", b"\x41\xff\x52\x48", b"\x41\xff\x90\x88\x00\x00\x00"],
        "window": 40,
    },
    "Mesh_SetIndexBuffer": {
        "linux": "DX11 renderer: index buffer", "signature": "void (*)(void* context, void* buffer)",
        "pattern": [(r"^lea r8d, \[r9 \+ 0x39\]$", ""), (r"^call qword ptr \[r10 \+ 0x98\]$", ""), (r"^mov dword ptr \[rdi \+ 4\], eax$", "")],
        "prefilter_bytes": [b"\x41\xff\x92\x98\x00\x00\x00", b"\x45\x8d\x41\x39"],
        "window": 24,
    },
    "Mesh_SetTextures": {
        "linux": "DX11 renderer: textures and samplers", "signature": "void (*)(void* context, int n, void* const* textures, int stages, int slot, void* const* samplers)",
        "pattern": [(r"^test r9b, 1$", ""), (r"^call qword ptr \[rax \+ 0x50\]$", ""), (r"^call qword ptr \[rax \+ 0x40\]$", ""), (r"^test dil, 2$", "")],
        "prefilter_bytes": [b"\x41\xf6\xc1\x01", b"\x40\xf6\xc7\x02"],
        "window": 90,
    },
    # The graphics of strike craft (perf plugin craft_display): only what cannot be reached from a function that is already
    # located; the rest is followed from these and the View_ rules in anchors.py (craft_display).
    "Flight_DrawMesh": {
        "linux": "mesh object: into the lists of a camera", "signature": "void (*)(void* self, int view, const void* camera)",
        "pattern": [(r"^test byte ptr \[rcx \+ 0x[0-9a-f]+\], 1$", ""), (r"^comiss xmm2, dword ptr \[r8\]$", ""), (r"^sub r8, 4$", ""),
                    (r"^cmp byte ptr \[rdi \+ 0x[0-9a-f]+\], 0$", ""), (r"^lea rcx, \[r14 \+ 0x[0-9a-f]+\]$", ""), (r"^call 0x", "")],
        "prefilter_bytes": [b"\x41\x0f\x2f\x10", b"\x49\x83\xe8\x04"],
        "window": 95,
    },
    "Flight_DrawFlame": {
        "linux": "particle emitter: into the lists of a camera", "signature": "void (*)(void* self, int view, const void* camera)",
        "pattern": [(r"^movsx r12, word ptr \[rax \+ 0x[0-9a-f]+\]$", ""), (r"^shl rdx, 5$", ""), (r"^cmp dword ptr \[r14 \+ 0x[0-9a-f]+\], 0$", ""),
                    (r"^mov byte ptr \[rax \+ 0x[0-9a-f]+\], 1$", "")],
        "prefilter_bytes": [b"\x48\xc1\xe2\x05"],
        "window": 150,
    },
    "Flight_TreeAdd": {
        "linux": "entity tree: append an entity to its node", "signature": "void (*)(void* tree, void* entity, float low, float high)",
        "pattern": [(r"^shl rbp, 4$", ""), (r"^movsxd rbx, dword ptr \[rbp \+ 0x[0-9a-f]+\]$", ""), (r"^comiss xmm6, dword ptr \[rbp \+ 0x10\]$", ""),
                    (r"^shr edx, 2$", ""), (r"^call 0x", "")],
        "prefilter_bytes": [b"\xc1\xea\x02", b"\x48\xc1\xe5\x04"],
        "window": 110,
    },
    "Flight_Join": {
        "linux": "entity: attach to another one, or into the trees of its scene", "signature": "void (*)(void* self, void* parent, char, void*)",
        "caller_of": {"of": "Flight_TreeAdd", "calls": {"Flight_TreeAdd": 2}, "require": [r"mov esi, dword ptr \[rbx \+ 0x[0-9a-f]+\] \| test esi, esi .*test sil, 1"]},
    },
    "Flight_SetRate": {
        "linux": "entity: speed of its animation and flames", "signature": "void (*)(void* self, double rate)",
        "pattern": [(r"^movsd qword ptr \[rcx \+ 0x[0-9a-f]+\], xmm1$", ""), (r"^mulsd xmm0, qword ptr \[rax \+ 8\]$", ""), (r"^cvtsd2ss xmm0, xmm6$", ""),
                    (r"^movss dword ptr \[rax \+ 0x[0-9a-f]+\], xmm0$", "")],
        "prefilter_bytes": [b"\xf2\x0f\x59\x40\x08"],
        "window": 45,
    },
    "Flight_PictureRate": {
        "linux": "CInGameIdler: how fast the picture runs", "signature": "float (*)(const void* idler)",
        "pattern": [(r"^cmp byte ptr \[rcx \+ 0x[0-9a-f]+\], 0$", ""), (r"^xorps xmm0, xmm0$", ""), (r"^ret $", ""), (r"^movsxd rax, dword ptr \[rcx \+ 0x[0-9a-f]+\]$", ""),
                    (r"^cmp eax, 5$", ""), (r"^movss xmm0, dword ptr \[rcx \+ rax\*4\]$", "")],
        "prefilter_bytes": [b"\xf3\x0f\x10\x04\x81", b"\x83\xf8\x05"],
        "window": 14,
    },
    # The turrets of a ship's section (perf plugin turret_store): the walks over a section and over the children of an
    # entity; the rest is followed from these in anchors.py (turret_store).
    "Turret_Aim": {
        "linux": "section graphics: turn and fire its turrets", "signature": "void (*)(void* section, float dt, float rotation, void* graphics)",
        "pattern": [(r"^movsxd rax, dword ptr \[rbx \+ r8 \+ 0x[0-9a-f]+\]$", ""), (r"^imul rcx, rax, 0xa8$", ""), (r"^movss xmm2, dword ptr \[r12 \+ rdx\*4\]$", ""),
                    (r"^add rcx, r8$", ""), (r"^call 0x", ""), (r"^add rbx, 0xa8$", "")],
        "prefilter_bytes": [b"\x48\x69\xc8\xa8\x00\x00\x00", b"\x48\x81\xc3\xa8\x00\x00\x00"],
        "window": 105,
    },
    "Turret_MakeEntity": {
        "linux": "section graphics: the entity of the section and of its turrets", "signature": "void* (*)(void* section, int index, int view)",
        "pattern": [(r"^cmp qword ptr \[rbx \+ rax\], rsi$", ""), (r"^mov r9d, r15d$", ""), (r"^mov edx, r14d$", ""), (r"^add rcx, rsi$", ""),
                    (r"^call 0x", ""), (r"^add rsi, 0xa8$", ""), (r"^sub rbp, 1$", "")],
        "prefilter_bytes": [b"\x48\x81\xc6\xa8\x00\x00\x00"],
        "window": 105,
    },
    "Turret_SetActive": {
        "linux": "entity: active or not, with everything attached", "signature": "void (*)(void* entity, bool active)",
        "pattern": [(r"^mov byte ptr \[rcx \+ 0x[0-9a-f]+\], dl$", ""), (r"^movzx ebp, dl$", ""), (r"^cmp al, bpl$", ""), (r"^and dl, 0xfe$", ""), (r"^or dl, bpl$", ""),
                    (r"^call qword ptr \[rax \+ 0x38\]$", ""), (r"^call 0x", ""), (r"^call 0x", "")],
        "prefilter_bytes": [b"\x80\xe2\xfe"],
        "window": 65,
    },
    "Turret_SetTextureSlot": {
        "linux": "entity: texture slot, with everything attached", "signature": "void (*)(void* entity, int slot)",
        "pattern": [(r"^mov ebp, edx$", ""), (r"^cmp dword ptr \[rax \+ 0x[0-9a-f]+\], 0x180$", ""), (r"^mov dword ptr \[rcx \+ 0x[0-9a-f]+\], edx$", ""),
                    (r"^mov edx, ebp$", ""), (r"^call 0x", ""), (r"^ret $", "")],
        "prefilter": [0x180],
        "window": 32,
    },
    "Turret_SetTextures": {
        "linux": "entity: textures, with everything attached", "signature": "void (*)(void* entity, void* const* textures, int count, int)",
        "pattern": [(r"^movsxd r14, r8d$", ""), (r"^cmp dword ptr \[rax \+ 0x[0-9a-f]+\], 0x180$", ""), (r"^mov rax, qword ptr \[r9\]$", ""),
                    (r"^mov qword ptr \[rcx \+ r9 \+ 0x[0-9a-f]+\], rax$", ""), (r"^mov r8d, r14d$", ""), (r"^call 0x", "")],
        "prefilter": [0x180],
        "window": 46,
    },
    "Turret_Pick": {
        "linux": "entity: where a line meets it or anything attached", "signature": "bool (*)(void* entity, const float* from, const float* to, int how, float* where)",
        "pattern": [(r"^xor sil, sil$", ""), (r"^cmp r9d, 2$", ""), (r"^cmp dword ptr \[rax \+ 0x[0-9a-f]+\], 0x180$", ""), (r"^call qword ptr \[rax \+ 0x18\]$", ""),
                    (r"^call qword ptr \[rax \+ 0x28\]$", ""), (r"^call qword ptr \[rax \+ 0x10\]$", "")],
        "prefilter": [0x180],
        "window": 90,
    },
    "Turret_SetState": {
        "linux": "entity: change to the state of this name", "signature": "void* (*)(void* entity, uint64_t name, void*, void*)",
        "pattern": [(r"^mov r9, qword ptr \[rcx\]$", ""), (r"^mov rbx, rdx$", ""), (r"^movsxd rax, dword ptr \[r9 \+ 0x[0-9a-f]+\]$", ""), (r"^cmp rax, rbx$", ""),
                    (r"^add r9, 0x100$", ""), (r"^mov edx, 0xffffffff$", ""), (r"^jmp 0x", "")],
        "prefilter": [0x100],
        "prefilter_bytes": [b"\x49\x81\xc1\x00\x01\x00\x00"],
        "window": 24,
    },
    # The particle flames of strike craft (perf plugin craft_exhaust): an entity's event starts them, one function makes the
    # particle object of a kind, one moves a single layer on.
    "Flame_Event": {
        "linux": "entity: an event of its state (flame, sound, attached entity)", "signature": "void (*)(void* entity, const void* event)",
        "pattern": [(r"^mov ecx, 0x[0-9a-f]+$", ""), (r"^call 0x", ""), (r"^mov dword ptr \[rax \+ 0x[0-9a-f]+\], 0xffffffff$", ""),
                    (r"^call qword ptr \[rax \+ 0x[0-9a-f]+\]$", ""), (r"^cvtpd2ps xmm0, xmm0$", ""), (r"^movss dword ptr \[rax \+ 0x[0-9a-f]+\], xmm0$", "")],
        "prefilter_bytes": [b"\x66\x0f\x5a\xc0", b"\xc7\x40\x28\xff\xff\xff\xff"],
        "window": 240,
    },
    "Flame_New": {
        "linux": "particle kind: a new object of it", "signature": "void* (*)(const void* kind)",
        "pattern": [(r"^mov dword ptr \[rbx \+ 0x[0-9a-f]+\], 0x3f800000$", ""), (r"^mov rbp, qword ptr \[rsi \+ 0x[0-9a-f]+\]$", ""),
                    (r"^mov r14, qword ptr \[rip ", ""), (r"^mov dword ptr \[rdi \+ 0x[0-9a-f]+\], 0xe5f10afa$", ""), (r"^movss xmm0, dword ptr \[rsi \+ 0x[0-9a-f]+\]$", "")],
        "prefilter_bytes": [b"\xfa\x0a\xf1\xe5"],
        "window": 72,
    },
    "Flame_Step": {
        "linux": "particle instance: one layer moves on", "signature": "void (*)(void* instance, const float* matrix, float dt, int room, bool emit, const void* layer, void* state)",
        "pattern": [(r"^addss xmm0, dword ptr \[rdi\]$", ""), (r"^imul rdx, rax, 0x[0-9a-f]+$", ""), (r"^movss dword ptr \[rsi \+ 0x[0-9a-f]+\], xmm9$", ""),
                    (r"^mulss xmm0, xmm9$", ""), (r"^cvttss2si edx, xmm0$", "")],
        "prefilter_bytes": [b"\xf3\x41\x0f\x59\xc1", b"\xf3\x44\x0f\x11\x4e"],
        "window": 500,
    },
    "Flame_StepSome": {
        "linux": "particle manager: moves some instances on", "signature": "void (*)(void* job, const int* range)",
        "caller_of": {"of": "Flame_Step", "require": [r"mulss xmm6, dword ptr \[r12 \+ 8\]"]},
    },
    "Flame_StepAll": {
        "linux": "particle manager: moves every instance on", "signature": "void (*)(void* self, float dt)",
        "caller_of": {"of": "Flame_StepSome"},
    },
}


# Galaxy capture is read-only. Identify the wrappers used by the game rather
# than the OS COM dispatchers (shared with other D3D clients in this process).
# Windows below are instruction runs, not RVAs; '.' consumes one byte. The
# .pdata check and the independent operand/layout checks in perf_layouts are
# both required. A site stores the return PC, never a patchable call address.
_GALAXY_ENTRIES = {
    "present": ("DX11 renderer Present after command-list drain", "bool (*)(void*)",
                "4053 57 4883ec28 488b41. 488bd9 48896c2448 bd01000000 4c897c2420 4533ff c680....00"),
    "draw": ("DX11 renderer Draw", "void (*)(void*, int, unsigned)",
             "48895c2408 57 4883ec20 418bf8 8bda 85d2 7f03 8b59. e8.... 448bc7 8bd3"),
    "drawIndexed": ("DX11 renderer DrawIndexed", "void (*)(void*, int, unsigned, int)",
                    "48895c2408 57 4883ec20 418bf9 8bda 85d2 7f03 8b59. e8.... 448bcf 4533c0"),
    "drawInstanced": ("DX11 renderer DrawIndexedInstanced", "void (*)(void*, int, unsigned)",
                      "48895c2408 57 4883ec30 418bf8 8bda 85d2 7f03 8b59. e8.... 33c9 4533c9"),
    "instancedDispatch": ("indexed instance dispatch before renderer vcall", "void (*)(void*, int, unsigned)",
                          "488bc4 57 4157 4883ec58 48895808 8bfa 48896810 33db 488b29 4c8968e0 458be8"),
    "postCameraIp": ("CMapIconManager::PostCameraUpdate", "void (*)(void*, float)",
                     "48895c2408 4889742410 48897c2418 55 4154 4155 4156 4157 488dac2410ffffff 4881ecf0010000 488bf9 488b05.... 83b8....02 0f84.... e8.... 488bcf e8...."),
    "updateRva": ("map camera update with clamped frame delta", "void (*)(void*, void*, void*, void*, void*, float)",
                  "4c89442418 4889542410 55 53 4156 488d6c24c9 4881ecd0000000 488b05.... 4d8bf1 488bd9"),
    "rootUpdate": ("galactic object map icon update", "vtable identity only",
                   "48895c2420 55 56 57 4154 4155 4156 4157 4883ec30 488bf1 488b15.... 4885d2 74. 448b81.... 418bc0 25ffffff00"),
    "fleetUpdate": ("fleet map icon update", "vtable identity only",
                    "48894c2408 55 53 56 57 4154 4155 4156 4157 488dac24c8feffff 4881ec38020000 0f29b42420020000 4c8bf1"),
    "stormUpdate": ("cosmic storm map icon update", "vtable identity only",
                    "4053 4883ec20 488b15.... 488bd9 4885d2 74. 448b81.... 418bc0 25ffffff00 3b4220 73. 8bc8 488b4218 4803c9 488b4cc808 4885c9 74. 44394120 74. 488b0d.... 488b4118 4883c118 ff5008 488b13 488bcb 84c0 75. 4883c420 5b 48ff6258"),
    "stackPlace": ("CMapIconManager final sorted stack placement", "void (*)(void*)",
                   "48895c2410 48896c2418 4889742420 57 4156 4157 b8.... e8.... 482be0 488bf9 486301 85c0 0f84.... 4c8d71. 83f801 75. 498b06 c680....00"),
    "planetUpdate": ("CPlanetMapIcon::Update", "vtable identity only",
                     "4057 4157 4881ec98000000 488b15.... 488bf9 4885d2 74. 448b81.... 418bc0 25ffffff00 3b4220 73."),
    "megaUpdate": ("CMegaStructureMapIcon::Update", "vtable identity only",
                   "4055 53 488bec 4883ec68 488b15.... 488bd9 4885d2 74. 448b81.... 418bc0 25ffffff00 3b4220"),
    "wormholeUpdate": ("CNaturalWormholeMapIcon::Update", "vtable identity only",
                       "48895c2408 48896c2418 56 57 4156 4883ec40 488bf1 488b15.... 4885d2 74. 448b81.... 418bc0 25ffffff00"),
    "ambientUpdate": ("CAmbientObjectMapIcon::Update", "vtable identity only",
                      "4053 4883ec20 488b15.... 488bd9 4885d2 74. 448b81.... 418bc0 25ffffff00 3b4220 73. 8bc8 488b4218 4803c9 488b4cc808 4885c9 74. 44394108 74. 488b0d.... 488b01 ff5008 488b13"),
    "debrisUpdate": ("CDebrisMapIcon::Update", "vtable identity only",
                     "4053 4883ec20 488b15.... 488bd9 4885d2 74. 448b81.... 418bc0 25ffffff00 3b4220 73. 8bc8 488b4218 4803c9 488b4cc808 4885c9 74. 44394120 74. 488b0d.... 488b4108"),
    "riftUpdate": ("CAstralRiftMapIcon::Update", "vtable identity only",
                   "48895c2420 57 4883ec40 488b15.... 488bd9 4885d2 74. 448b81.... 418bc0 25ffffff00 3b4220 73."),
    "progressIp": ("CProgressbarSprite::Render", "Win64 / 7 arguments",
                   "488bc4 48895808 57 4881ec00010000 410f104130 498bd8 488bf9 0f2970e8 f30f10b1.... 0f2978d8 410f1039"),
    "frameIp": ("CFrameAnimatedSprite::Render", "Win64 / 7 arguments",
                "488bc4 48895810 48896818 56 57 4156 4881eca0000000 0f2970d8 498bf1 0f2978c8 498be8 488b01 4c8bf2 488bf9 ff90...."),
    "primIp": ("graphical sprite primitive", "Win64 / 7 arguments",
               "488bc4 48897018 48897820 4156 4881ecb0000000 80b9....00 4d8bf0 0f2970e8 488bf2"),
    "textPrimIp": ("graphical text primitive", "Win64 / 7 arguments",
                   "488bc4 4c894820 4c894018 48895010 55 56 4154 4155 4156 4157 488d6c2488 4881ec78010000 660f6e81...."),
    # The two portrait classes use different animation dirty flags.
    "portraitAIp": ("portrait primitive A", "Win64 / 7 arguments",
                    "488bc4 48895808 48896810 48897018 57 4156 4157 4881eca0000000 80b90a04000000 498bf9"),
    "portraitBIp": ("portrait primitive B", "Win64 / 7 arguments",
                    "488bc4 48895808 48896810 48897018 57 4156 4157 4881eca0000000 80b9e203000000 498bf9"),
    "panelIp": ("graphical panel primitive", "Win64 / 7 arguments",
                "48895c2408 48896c2410 4889742418 57 4156 4157 4883ec60 0fb7b424a8000000 4d8bf1 4d8bf8"),
    "GuiGet": ("GUI position setter exposing graphical object", "vtable identity only",
               "4056 4156 4883ec48 80b9....00 4c8bf2 488bf1 75. 8b02 8b4a04 3986.... 75. 398e...."),
}
# '@' denotes the first instruction after the CALL. The common dispatcher
# pointers are checked independently; register setup and successor identify
# the pass even for callers sharing the same dispatch slot.
_GALAXY_RETURNS = {
    "updateSite": "4d8bcb 4c8b86.... 488b96.... 488d8e.... e8.... @ 488b8e.... 4885c9 74.",
    "skySite": "ff15.... 4533c0 33d2 488bcf ff15.... @ 4c8d9c24b0000000 498b5b20 498b6b28",
    "restoreSite": "ff15.... 4533c0 33d2 498bcf ff15.... @ 4881c440020000 415f 415d",
    "regionSite": "ff15.... 4533c0 33d2 498bce ff15.... @ ffc7 4883c328 4983ec01",
    "pinSite": "ff15.... 4533c0 33d2 498bce ff15.... @ 4883c330 4883ef01 75.",
    "waySite": "ff15.... 8b57. 4533c0 488bcd ff15.... @ 488b5c2460 488b6c2468 488b742470",
    "textSite": "ff15.... 8b13 448bc5 488bcf ff15.... @ 032b 4883c310 4983ee01",
    "nebulaSite": "ff15.... 448b83.... 33d2 488bcf ff15.... @ eb. 33f6 833d....00",
    "lowRestoreSite": "ff15.... 4533c0 33d2 488bce ff15.... @ 803d....00 0f29b424.... 0f84....",
    "dustSite": "ff15.... 448b83.... 33d2 488bcf ff15.... @ 803d....00 0f84.... 4883bb....00",
    "stormSite": "ff15.... 448b43. 33d2 488bce ff15.... @ 4c8bac2400010000 488bb424f8000000",
    "instancedReturn": "4489442420 4533c0 41ff92.... @ 4883c458 415f 5f c3",
}
for _key, (_name, _abi, _window) in _GALAXY_ENTRIES.items():
    FUNCTIONS["Galaxy_" + _key] = dict(linux=_name, signature=_abi, galaxy=_window)
for _key in ("showFn", "branchFn"):
    FUNCTIONS["Galaxy_" + _key] = dict(linux="GUI visibility predicate", signature="vtable identity only",
                                      galaxy=_key)
for _key, _window in _GALAXY_RETURNS.items():
    FUNCTIONS["Galaxy_" + _key] = dict(linux="galaxy " + _key, signature="return PC (not patchable)",
                                      galaxy=_window, site={})


# The gameplay ImGui wrapper is inlined into CGameIdler::RenderImGui.
# Reuse the render mask matcher for its four primary .pdata entries.
_IMGUI_ENTRIES = {
    "init": ("NImGuiWrapper::ImGuiInit", "void (*)()",
             "4055 488bec 4881ec80000000 ff15.... 83f805 0f87.... 488d15.... 4898 8b8c82.... 4803ca ffe1"),
    "shutdown": ("NImGuiWrapper::ImGuiShutdown", "void (*)()",
                 "4883ec28 ff15.... 83f805 0f87.... 488d15.... 4898 8b8c82.... 4803ca ffe1 e8.... 4885c0 0f84...."),
    "render": ("CGameIdler::RenderImGui", "void (*)(void* idler)",
               "4056 4883ec20 488bf1 e8.... 4885c0 0f84.... 48895c2430 48897c2438 e8.... 33ff 4885c0 0f84...."),
    "draw": ("ImGui_ImplDX11_RenderDrawData", "void (*)(void* data)",
             "48894c2408 55 56 488dac24.... b8.... e8.... 482be0 0f57c0 488bf1 0f2f4120 0f83.... 0f2f4124 0f83...."),
}
for _key, (_name, _abi, _window) in _IMGUI_ENTRIES.items():
    FUNCTIONS["ImGui_" + _key] = dict(linux=_name, signature=_abi, galaxy=_window)
# Leaf getters have no .pdata. The corresponding data loads, common
# context global and DX11 backend stores are verified separately by anchors.
FUNCTIONS["ImGui_current"] = dict(linux="ImGui::GetCurrentContext", signature="void* (*)()",
                                  call_in={"from": "ImGui_render", "call_index": 0})
FUNCTIONS["ImGui_io"] = dict(linux="ImGui::GetIO", signature="void* (*)() only with a current context",
                             call_in={"from": "ImGui_draw", "call_index": 2})

# Scope-sensitive species iterator, not the all-species variant (no scope
# passed to the enumerator), nor the tooltip variant (no r14b short circuit).
FUNCTIONS.update({
    "SpeciesScratch_Eval": {
        "linux": "scope species iterator: ActualEvaluate",
        "signature": "uint32_t (*)(void*, void*)",
        "prefilter_bytes": [bytes.fromhex("48634b14488b430833d2891488ff4314")],
        "pattern": [(r"^mov edi, dword ptr \[rax", "0x204]"),
                    (r"^inc dword ptr \[rbx", "0x14]"),
                    (r"^mov rdx, r15$", ""), (r"^mov rcx, qword ptr \[rbx", "8]"),
                    (r"^call 0x", ""), (r"^mov r14d, eax$", ""),
                    (r"^call qword ptr \[rax", "0xf8]"), (r"^xor r14b, r14b$", "")],
        "window": 120,
    },
    "SpeciesScratch_Borrow": {
        "linux": "TLS species reference array: take",
        "signature": "void* (*)(void*)",
        "call_in": {"from": "SpeciesScratch_Eval", "call_index": 0},
    },
    "SpeciesScratch_Reserve": {
        "linux": "reserve species reference array",
        "signature": "void (*)(void*, int)",
        "call_in": {"from": "SpeciesScratch_Eval", "call_index": 1},
    },
    "SpeciesScratch_Enumerate": {
        "linux": "enumerate species for scope",
        "signature": "int (*)(void*, void*)",
        "call_in": {"from": "SpeciesScratch_Eval", "call_index": 2},
    },
    "SpeciesScratch_Return": {
        "linux": "return array to TLS pointer stack",
        "signature": "void* (*)(void*, int, void*)",
        "call_in": {"from": "SpeciesScratch_Eval", "anchor": r"^movzx eax, r14b$",
                    "pick": "last_call_before", "occurrence": 0},
    },
    "SpeciesScratch_GrowCall": {
        "linux": "reserve in species iterator", "signature": "call",
        "site": {"in": "SpeciesScratch_Eval", "target": "SpeciesScratch_Reserve", "index": 0, "count": 1},
    },
    "SpeciesScratch_FillCall": {
        "linux": "enumerate in species iterator", "signature": "call",
        "site": {"in": "SpeciesScratch_Eval", "target": "SpeciesScratch_Enumerate", "index": 0, "count": 1},
    },
    "SpeciesScratch_ChildCall": {
        "linux": "predicate in species iterator", "signature": "call",
        "site": {"in": "SpeciesScratch_Eval", "before": 1, "after": 2, "min_size": 6,
                 "indirect": r"mov rcx, rsi @ call qword ptr \[rax \+ .*\] \| test al, al \| jne "},
    },
})

FUNCTIONS.update({
    "ModifierIdLookup_PairedValue": {
        "linux": "Modifier: sum of the first values for a requested ID and a mapped ID (Windows shape)",
        "signature": "int64_t* (*)(void* self, int64_t* out, const void* modifier, int id)",
        # Two linear first-match scans, in order; an intervening remap call and
        # the two found branches are checked again by perf_layouts.
        "prefilter_bytes": [bytes.fromhex("48 63 c8 44 39 0c 8a"), bytes.fromhex("48 63 c8 41 39 14 88")],
        "pattern": [(r"^mov esi, dword ptr \[r8 \+ ", ""),
                    (r"^mov r10, rcx$", ""),
                    (r"^cmp dword ptr \[rdx \+ rcx\*4\], r9d$", ""),
                    (r"^mov rcx, r10$", ""), (r"^call 0x", ""),
                    (r"^cmp dword ptr \[r8 \+ rcx\*4\], edx$", ""),
                    (r"^mov rdi, qword ptr \[rdi \+ rcx\*8\]$", ""),
                    (r"^mov rax, qword ptr \[rax \+ rcx\*8\]$", ""),
                    (r"^lea rax, \[rbx \+ rdi\]$", "")],
        "window": 96,
    },
})

# Alternate utility-slot selection. Only the private DB home in this exact
# function is ever substituted, never the engine DB object or caller's list.
FUNCTIONS.update({
    "SlotAux_Pick": dict(linux="auxiliary slot component selection", signature="Win64, eight integer arguments",
        callee_of={"from":"Auto_AltSlots","min_instr":900,
                   "calls":{"Auto_Filter":1,"Auto_Weight":1,"Auto_Available":1,"Auto_Possible":1}}),
    "SlotAux_Call": dict(linux="auxiliary selection inside the alternate slot pass", signature="call",
        site={"in":"Auto_AltSlots","target":"SlotAux_Pick","index":0,"count":1}),
    "SlotAux_Head": dict(linux="save candidate count before the sweep", signature="R13D count, RAX db, R8B branch, DL slot", site={}, aux_slot="head"),
    "SlotAux_Keep": dict(linux="accepted static gate; verify only", signature="RSI template, R15D index", site={}, aux_slot="keep"),
})

# SFleetAuraUpdater is the first parallel loop inside CShipAura::MicroUpdateAuras.
# The subsequent SShipAuraUpdater also divides by three and is never hooked.
FUNCTIONS.update({
    "AuraFleet_Update": dict(linux="CShipAura::MicroUpdateAuras()", signature="void (*)()",
        callee_of={"from": "CGameState_MicroUpdate", "calls": ["CRandomLog_Get"],
                   "require": [r"idiv ecx \| mov ecx, 1 \| cmp eax, ecx \| cmovg ecx, eax",
                               r"idiv ecx \| mov ecx, eax \| mov eax, 0x55555556 \| imul ecx"]}),
    "AuraFleet_Run": dict(linux="NParallelForImpl::PdxParallelForImpl<SFleetAuraUpdater const&>",
        signature="void (*)(const void*, const void*, void*, void*)",
        call_in={"from": "AuraFleet_Update", "anchor": r"^cmovg ecx, eax$", "pick": "first_call_after",
                 "preceded_by": r", r12d \| lea rdx, \[rbp - \w+\] \| lea rcx, \[rbp - \w+\]$"}),
    "AuraFleet_Body": dict(linux="UpdateFleetAura(CFleet*, SAuraCollection&)", signature="void (*)(void*, void*)",
        callee_of={"from": "AuraFleet_Run",
                   "require": [r"mov r13, rdx \| movsxd r8, dword ptr \[rcx \+ \w+\]",
                               r"add dword ptr \[r13 \+ \w+\], ecx \| inc r14"]}),
    "AuraFleet_Worker": dict(linux="SPdxParallelFor<SFleetAuraUpdater const&>::operator()",
        signature="void (*)(void*)",
        caller_of={"of": "AuraFleet_Body", "require": [r"lock xadd dword ptr \[rcx\], ebx",
                                                 r"lock xadd dword ptr \[r14\], ebx"]}),
    "AuraFleet_Controller": dict(linux="CShip::GetController() const", signature="void* (*)(void*)",
        call_in={"from": "AuraFleet_Body", "anchor": r"^cmp eax, -1$", "pick": "first_call_after",
                 "preceded_by": r"mov rcx, r12$"}),
    "AuraFleet_Hostile": dict(linux="CCountry::IsHostile(CCountry const*) const", signature="bool (*)(void*, void*)",
        call_in={"from": "AuraFleet_Body", "anchor": r"^call ${AuraFleet_Controller}$", "pick": "first_call_after"}),
    "AuraFleet_Allied": dict(linux="CCountry::IsAllied(CCountry const*, bool) const",
        signature="bool (*)(void*, void*, bool)",
        call_in={"from": "AuraFleet_Body", "anchor": r"^mov r8b, 1$", "pick": "first_call_after"}),
})
for _target in ("Run", "Controller", "Hostile", "Allied"):
    FUNCTIONS["AuraFleet_" + _target + "Call"] = dict(
        linux="SFleetAuraUpdater " + _target, signature="direct call",
        site={"in": "AuraFleet_Update" if _target == "Run" else "AuraFleet_Body",
              "target": "AuraFleet_" + _target, "index": 0, "count": 1})

def galaxy_visibility(im, name, ctx):
    """Resolve both byte getters through the list dispatch and tree gates."""
    def need(key):
        v = resolve(key, ctx)
        if v is None:
            raise KeyError(key)
        return v

    # The draw vcall in RenderGfx2dList follows the two graphical state queries.
    calls = [i for i in fn_body(im, need("CGuiGraphics_RenderGfx2dList"))
             if i.mnemonic == "call" and i.op_str.startswith("qword ptr [rdi + ")]
    if len(calls) != 2:
        return []
    draw_slot = calls[-1].disp
    site = need("CGuiGraphics_Render2dTree_Visible")
    gates = [i for i in fn_body(im, need("CGuiGraphics_Render2dTree"))
             if i.mnemonic == "call" and site <= i.address - im.ib < site + 32]
    if len(gates) != 2 or any(not i.op_str.startswith("qword ptr [") for i in gates):
        return []
    slot = gates[name == "branchFn"].disp
    values = set()
    for tag in ("primIp", "textPrimIp", "panelIp", "portraitAIp", "portraitBIp"):
        entries = rdata_slots(im, need("Galaxy_" + tag))
        if not entries:
            return []
        values.update(im.q(p - draw_slot + slot) - im.ib for p in entries)
    # Both leaves are a single movzx plus ret, without their own .pdata.
    return sorted(v for v in values if im.img[v:v+3] == b"\x0f\xb6\x81" and im.img[v+7:v+8] == b"\xc3")


def match_galaxy(im, spec, ctx):
    mask = spec["galaxy"]
    if mask in ("showFn", "branchFn"):
        return galaxy_visibility(im, mask, ctx)
    pat, position, size = [], None, 0
    for token in re.findall(r"[0-9a-f]{2}|[.@]", mask):
        if token == "@":
            position = size
        else:
            pat.append(b"." if token == "." else re.escape(bytes.fromhex(token)))
            size += 1
    matches = []
    for m in re.compile(b"".join(pat), re.DOTALL).finditer(im.img, im.text0, im.text1):
        if position is None:
            if m.start() in im.fend and im.primary(m.start()) == m.start():
                matches.append(m.start())
        else:
            pc = m.start() + position
            f = im.primary(im.fn_of(pc - 1))
            if any(i.mnemonic == "call" and i.address + i.size == im.ib + pc for i in fn_body(im, f)):
                matches.append(pc)
    return matches


def match_by_mnemonics(im, spec):
    """Functions referenced from .rdata at least min_rdata_refs times whose first
    instructions have exactly the given mnemonics."""
    counts = {}
    rd = im.img[im.rdata0:im.rdata1]
    for off in range(0, len(rd) - 8, 8):
        v = struct.unpack_from("<Q", rd, off)[0] - im.ib
        if im.text0 <= v < im.text1:
            counts[v] = counts.get(v, 0) + 1
    out = []
    want = spec["mnemonics"]
    for f, n in counts.items():
        if n < spec["min_rdata_refs"] or f % 16:
            continue
        ins = im.disasm_fn(f, 0x40)[:len(want)]
        if [i.mnemonic for i in ins] == want:
            out.append(f)
    return out


# CRT free: test rcx,rcx; je; push rbx; sub rsp,20h; mov r8,rcx; xor edx,edx; mov rcx,[rip+heap]; call [rip+HeapFree]
CRT_FREE = re.compile(rb"\x48\x85\xc9\x74.\x53\x48\x83\xec\x20\x4c\x8b\xc1\x33\xd2\x48\x8b\x0d....\xff\x15", re.S)
# the stub the linker puts in front of free: mov [rsp+10h],0; mov eax,[rsp+10h]; jmp rel32
FREE_STUB = bytes([0xC7, 0x44, 0x24, 0x10, 0, 0, 0, 0, 0x8B, 0x44, 0x24, 0x10, 0xE9])


def match_free_thunk(im):
    text = im.img[im.text0:im.text1]
    frees = {im.text0 + m.start() for m in CRT_FREE.finditer(text)}

    def end_of_chain(f):
        for _ in range(6):
            if not im.text0 <= f < im.text1 - 17:
                break
            if im.img[f] == 0xE9:
                f += 5 + struct.unpack_from("<i", im.img, f + 1)[0]
            elif im.img[f:f + 13] == FREE_STUB:
                f += 17 + struct.unpack_from("<i", im.img, f + 13)[0]
            else:
                break
        return f

    calls, _ = call_index(im)
    thunks = [(len(sites), t) for t, sites in calls.items() if im.img[t] == 0xE9 and end_of_chain(t) in frees]
    return [max(thunks)[1]] if thunks else []


def match_by_strings(im, spec):
    """Functions that reference every given C string through a rip-relative operand."""
    import numpy as np
    t = np.frombuffer(im.img[im.text0:im.text1], dtype=np.uint8)
    n = len(t) - 4
    disp = (t[:n].astype(np.int64) | (t[1:n + 1].astype(np.int64) << 8) |
            (t[2:n + 2].astype(np.int64) << 16) | (t[3:n + 3].astype(np.int64) << 24))
    disp = np.where(disp >= 2 ** 31, disp - 2 ** 32, disp)
    # a disp32 at the end of the instruction (lea/mov reg, [rip+x]) points at insn_end + disp
    target = np.arange(n, dtype=np.int64) + im.text0 + 4 + disp
    sets = []
    for s in spec["strings"]:
        rvas = [m.start() for m in re.finditer(re.escape(s.encode() + b"\x00"), im.img)
                if im.rdata0 <= m.start() < im.rdata1]
        hits = np.nonzero(np.isin(target, rvas))[0]
        # the byte before a rip-relative disp32 is its ModRM (mod 00, r/m 101); without this check a
        # coincidental 4-byte run elsewhere in the code also "references" the string (4.6.1: three rules)
        hits = hits[(hits > 0) & ((t[np.maximum(hits - 1, 0)] & 0xC7) == 0x05)]
        sets.append({im.fn_of(im.text0 + int(h)) for h in hits} - {None})
    found = set()
    for f in set.intersection(*sets):
        entry = aligned_entry(im, f)
        if entry is None:
            continue
        entry = im.primary(entry)  # a reference inside a chained chunk belongs to the parent function
        if spec.get("require"):
            text = " | ".join(f"{i.mnemonic} {i.op_str}" for i in im.disasm_fn(entry, 0x800))
            if not all(re.search(rx, text) for rx in spec["require"]):
                continue
        found.add(entry)
    return sorted(found)


def entry_of(im, rva):
    """The function containing rva. Leaf functions have no .pdata entry, so a hit past the end
    of the preceding function belongs to the last 16-byte-aligned start after int3 padding."""
    f = im.fn_of(rva)
    if f is None:
        return None
    end = im.fend.get(f, 0)
    if rva < end:
        return f
    g = (end + 15) & ~15
    best = None
    while g <= rva:
        if g == ((end + 15) & ~15) or im.img[g - 1] == 0xCC:
            best = g
        g += 16
    return best


def aligned_entry(im, f, reach=0x400):
    """MSVC splits functions into chunks; a string reference can land in a chunk that directly
    follows its 16-byte-aligned entry. Walk back to the nearest known aligned function start
    whose straight-line instructions reach `f`."""
    if f % 16 == 0:
        return f
    starts = im.fstarts if not callable(im.fstarts) else im.fstarts()
    for g in sorted((g for g in starts if f - reach < g < f and g % 16 == 0), reverse=True):
        addrs = [(i.address - im.ib if i.address > im.ib else i.address) for i in im.disasm_fn(g, f - g + 16)]
        if f in addrs:
            return g
    return None


def match_call_near(im, spec):
    """The direct call target nearest to an anchor inside the one function that references the
    given strings. The anchor is a regex over 'mnemonic op_str' plus a '; "string"' annotation
    for rip-relative loads of C strings."""
    cn = spec["call_near"]
    fns = match_by_strings(im, {"strings": cn["strings"]})
    # several functions may share the strings; they count if they all lead to one target
    targets = {t for f in fns for t in call_near_in(im, f, cn)}
    if cn.get("require"):
        # regexes over the target's opening instructions ("mnemonic op_str" joined by " | ")
        def head(t):
            return " | ".join(f"{i.mnemonic} {i.op_str}" for i in im.disasm_fn(t, 0x200)[:40])
        targets = {t for t in targets if all(re.search(rx, head(t)) for rx in cn["require"])}
    return sorted(targets)


def command_slot(im, token_name, slot):
    """A command's virtual function: its vtable (out/sdk.json, from emit_sdk) at `slot`."""
    sdk = json.loads((OUT / "sdk.json").read_text(encoding="utf-8"))
    vts = {c["vtable"] for c in sdk["commands"] if c["token_name"] == token_name}
    if len(vts) != 1:
        return None
    return im.q(vts.pop() + slot * 8) - im.ib


def call_near_in(im, fn, cn, ctx=None):
    """The call picked relative to an anchor (or by index) inside fn. "call_index": the n-th direct
    call of the function (every chunk, address order). Otherwise "anchor" is a regex over
    'mnemonic op_str' lines (plus a '; "string"' annotation for rip-relative C strings; ${Name} in
    it is a located function's absolute address) and "pick" walks from it to the first direct call
    after / the last one before, skipping "skip" calls and, with "preceded_by", every call whose
    previous three instructions (joined by " | ", so `$` anchors right before the call) do not
    match that regex."""
    if "call_index" in cn:
        calls = fn_calls(im, fn)
        return [calls[cn["call_index"]][1]] if cn["call_index"] < len(calls) else []
    anchor = subst(cn["anchor"], ctx) if ctx else cn["anchor"]
    lines = []
    for i in im.disasm_fn(fn, 0x4000):
        text = f"{i.mnemonic} {i.op_str}"
        m = re.search(r"rip \+ (0x[0-9a-f]+)\]", i.op_str)
        if m:
            addr = (i.address - im.ib if i.address > im.ib else i.address) + i.size + int(m.group(1), 16)
            if im.rdata0 <= addr < im.rdata1:
                text += f' ; "{im.cstr(addr, 80)}"'
        lines.append((i, text))
    idx = [k for k, (_, t) in enumerate(lines) if re.search(anchor, t)]
    # The linear sweep can run past the function into its neighbours; "occurrence" picks the
    # n-th hit (the function's own one comes first), otherwise the anchor must be unique.
    if "occurrence" in cn:
        if len(idx) <= cn["occurrence"]:
            return []
        k = idx[cn["occurrence"]]
    elif len(idx) != 1:
        return []
    else:
        k = idx[0]
    order = range(k + 1, len(lines)) if cn["pick"] == "first_call_after" else range(k - 1, -1, -1)
    skip = cn.get("skip", 0)
    pre = cn.get("preceded_by")
    for j in order:
        i, _ = lines[j]
        if i.mnemonic == "call" and i.op_str.startswith("0x"):
            if pre and not re.search(pre, " | ".join(t for _, t in lines[max(0, j - 3):j])):
                continue
            if skip:
                skip -= 1
                continue
            t = int(i.op_str, 16)
            return [t - im.ib if t > im.ib else t]
    return []


def match_vtable_call(im, spec):
    """The call_index-th direct call in the given vtable slot of a command (vtables from sdk.json)."""
    vc = spec["vtable_call"]
    sdk = json.loads((OUT / "sdk.json").read_text(encoding="utf-8"))
    cmd = next((c for c in sdk["commands"] if c["token_name"] == vc["command"]), None)
    if not cmd:
        return []
    fn = im.q(cmd["vtable"] + vc["slot"] * 8) - im.ib
    calls = [int(i.op_str, 16) for i in im.disasm_fn(fn, 0x400) if i.mnemonic == "call" and i.op_str.startswith("0x")]
    if len(calls) <= vc["call_index"]:
        return []
    t = calls[vc["call_index"]]
    return [t - im.ib if t > im.ib else t]


def match_vtable_ref(im, spec):
    """Functions that store one of a class's vtables (`lea reg, [rip + vtable]`; vtables of the
    class's serializer from win_layouts.json) and whose first `window` instructions contain the
    pattern in order. With "pick" (an anchor regex and first_call_after / last_call_before), the
    answer is that call's target instead of the function."""
    vr = spec["vtable_ref"]
    layouts = json.loads((OUT / "win_layouts.json").read_text(encoding="utf-8"))["layouts"]
    vts = [a for a, _ in layouts.get(vr["layout"], {}).get("vtables", [])]
    lea = im.lea_index()
    cands = sorted({im.fn_of(r) for v in vts for r in lea.get(v, [])} - {None})
    out = []
    for f in cands:
        ins = im.disasm_fn(f, 0x800)[:vr.get("window", 60)]
        ops = [f"{i.mnemonic} {i.op_str}" for i in ins]
        k = 0
        for o in ops:
            if k < len(vr["pattern"]) and re.search(vr["pattern"][k], o):
                k += 1
        if k < len(vr["pattern"]):
            continue
        if "anchor" not in vr:
            out.append(f)
            continue
        hit = next((n for n, o in enumerate(ops) if re.search(vr["anchor"], o)), None)
        if hit is None:
            continue
        order = range(hit + 1, len(ins)) if vr.get("pick") == "first_call_after" else range(hit - 1, -1, -1)
        for n in order:
            if ins[n].mnemonic == "call" and ins[n].op_str.startswith("0x"):
                out.append(int(ins[n].op_str, 16) - im.ib)
                break
    return sorted(set(out))


# ---------------------------------------------------------------- relations between functions
# Indexes over the image, built once and cached on it: every `call rel32` / `jmp rel32` by target,
# the chunks (.pdata entries) of each function, and function bodies.

def call_index(im):
    """target -> [rva of each `call rel32` (E8) / `jmp rel32` (E9) to it] over .text. An E8 byte inside
    another instruction yields a false site; call_sites_to filters those."""
    if not hasattr(im, "_calls"):
        calls, jmps = collections.defaultdict(list), collections.defaultdict(list)
        text = im.img[im.text0:im.text1]
        for m in re.finditer(rb"[\xe8\xe9]", text):
            i = m.start()
            if i + 5 > len(text):
                break
            t = im.text0 + i + 5 + struct.unpack_from("<i", text, i + 1)[0]
            if im.text0 <= t < im.text1:
                (calls if text[i] == 0xE8 else jmps)[t].append(im.text0 + i)
        im._calls, im._jmps = calls, jmps
    return im._calls, im._jmps


def chunk_map(im):
    """primary function -> its .pdata entries (MSVC splits a function into chained chunks)."""
    if not hasattr(im, "_chunks"):
        m = collections.defaultdict(list)
        for g in im.fstarts:
            m[im.primary(g)].append(g)
        im._chunks = m
    return im._chunks


def fn_body(im, f):
    """Every instruction of f: its own .pdata range and the chunks chained to it, in address order
    (the sweep restarts after a `ret` so a switch's later blocks are included)."""
    cache = im.__dict__.setdefault("_bodies", {})
    if f not in cache:
        out = []
        for g in sorted(chunk_map(im).get(f) or [f]):
            end = im.fend.get(g)
            if end is None:
                out.extend(im.disasm_fn(g, 0x400))
                continue
            pos = g
            while pos < end:
                ins = [i for i in im.disasm_fn(pos, end - pos + 16) if i.address - im.ib < end]
                if not ins:
                    break
                out.extend(ins)
                pos = ins[-1].address - im.ib + ins[-1].size
                while pos < end and im.img[pos] == 0xCC:
                    pos += 1
        cache[f] = out
    return cache[f]


def fn_calls(im, f):
    """[(site rva, target rva)] of the direct calls in f, in address order."""
    return [(i.address - im.ib, int(i.op_str, 16) - im.ib) for i in fn_body(im, f)
            if i.mnemonic == "call" and i.op_str.startswith("0x")]


def fn_tail_targets(im, f):
    """The functions f tail-jumps to (`jmp rel32` to another function's start)."""
    own = set(chunk_map(im).get(f) or [f])
    out = []
    for i in fn_body(im, f):
        if i.mnemonic == "jmp" and i.op_str.startswith("0x"):
            t = int(i.op_str, 16) - im.ib
            if t in im.fend and im.primary(t) not in own:
                out.append(t)
    return out


def call_sites_to(im, target, via_jmp=False):
    """[(site, caller)]: the real `call rel32` (or `jmp rel32`) instructions targeting `target`, each
    with the (primary) function it sits in."""
    idx = call_index(im)[1 if via_jmp else 0]
    out = []
    for s in idx.get(target, []):
        g = im.fn_of(s)
        if g is None:
            continue
        p = im.primary(g)
        if any(i.address - im.ib == s for i in fn_body(im, p)):
            out.append((s, p))
    return out


def rdata_slots(im, f):
    """The .rdata offsets holding f's absolute address (its vtable slots)."""
    import numpy as np
    arr = im.__dict__.get("_rdata_q")
    if arr is None:
        rd = im.img[im.rdata0:im.rdata1]
        arr = im._rdata_q = np.frombuffer(rd[:len(rd) & ~7], dtype="<u8")
    return [im.rdata0 + int(k) * 8 for k in np.nonzero(arr == im.ib + f)[0]]


def resolve(name, ctx):
    """A located rule's RVA, or 'helper:<name>' from sdk.json (e.g. helper:write_token)."""
    if isinstance(name, int):
        return name
    if name.startswith("helper:"):
        return ctx["sdk"]["helpers"].get(name[7:])
    return ctx["result"].get(name, {}).get("rva")


def subst(text, ctx):
    """${Name} -> a located function's absolute address as capstone prints it; ${ent:Class::field} ->
    that entity field's offset (sdk.json); ${helper:x} -> that helper's absolute address. An unknown
    or not yet located name raises KeyError (the rule fails)."""
    def one(m):
        key = m.group(1)
        if key.startswith("ent:"):
            cls, field = key[4:].split("::")
            rows = ctx["sdk"]["entities"].get(cls, {}).get("fields", [])
            off = next((r["abs"] for r in rows if r["name"] == field), None)
            if off is None:
                raise KeyError(key)
            return hex(off)
        rva = resolve(key, ctx)
        if rva is None:
            raise KeyError(key)
        return hex(ctx["im"].ib + rva)
    return re.sub(r"\$\{([^}]+)\}", one, text)


def passes(im, f, filt, ctx):
    """Whether candidate f satisfies the rule's structural filters (module docstring)."""
    if f in {resolve(n, ctx) for n in filt.get("exclude", [])}:
        return False
    body = fn_body(im, f)
    if "min_instr" in filt and len(body) < filt["min_instr"]:
        return False
    if "max_instr" in filt and len(body) > filt["max_instr"]:
        return False
    calls = [t for _, t in fn_calls(im, f)]
    want = filt.get("calls", {})
    if isinstance(want, list):
        want = {n: None for n in want}
    for n, cnt in want.items():
        t = resolve(n, ctx)
        if t is None:
            raise KeyError(n)
        c = calls.count(t)
        if (cnt is None and c == 0) or (cnt is not None and c != cnt):
            return False
    if "calls_total" in filt and len(calls) != filt["calls_total"]:
        return False
    if "calls_distinct" in filt and len(set(calls)) != filt["calls_distinct"]:
        return False
    if "called_from" in filt:
        src = resolve(filt["called_from"], ctx)
        if src is None:
            raise KeyError(filt["called_from"])
        if f not in {t for _, t in fn_calls(im, src)}:
            return False
    raw = len(call_index(im)[0].get(f, []))
    if "min_callers" in filt and raw < filt["min_callers"]:
        return False
    if "max_callers" in filt and (raw if raw > 16 else len(call_sites_to(im, f))) > filt["max_callers"]:
        return False
    if "min_lea_refs" in filt and len(im.lea_index().get(f, [])) < filt["min_lea_refs"]:
        return False
    if "min_rdata_refs" in filt and len(rdata_slots(im, f)) < filt["min_rdata_refs"]:
        return False
    if "tail_call" in filt and bool(fn_tail_targets(im, f)) != filt["tail_call"]:
        return False
    if filt.get("require"):
        text = " | ".join(f"{i.mnemonic} {i.op_str}" for i in body)
        if not all(re.search(subst(rx, ctx), text) for rx in filt["require"]):
            return False
    return True


def pick(im, cands, spec):
    """`pick`: lowest / highest address or the largest body among several candidates."""
    how = spec.get("pick")
    if not how or len(cands) <= 1:
        return cands
    if how == "lowest":
        return [min(cands)]
    if how == "highest":
        return [max(cands)]
    if how == "largest":
        sizes = sorted((len(fn_body(im, f)), f) for f in cands)
        return [sizes[-1][1]] if sizes[-1][0] > sizes[-2][0] else cands
    raise ValueError(how)


def match_caller_of(im, spec, ctx):
    """The one function calling (or, with via_jmp, tail-jumping to) a located one, after filters."""
    co = spec["caller_of"]
    if isinstance(co, str):
        co = {"of": co}
    target = resolve(co["of"], ctx)
    if target is None:
        raise KeyError(co["of"])
    cands = sorted({p for _, p in call_sites_to(im, target, co.get("via_jmp", False))})
    return pick(im, [f for f in cands if passes(im, f, co, ctx)], co)


def match_callee_of(im, spec, ctx):
    """The one direct callee of a located function that passes the filters."""
    ce = spec["callee_of"]
    src = resolve(ce["from"], ctx)
    if src is None:
        raise KeyError(ce["from"])
    cands = sorted({t for _, t in fn_calls(im, src)} & set(im.fend))
    return pick(im, [f for f in cands if passes(im, f, ce, ctx)], ce)


def match_common_callee(im, spec, ctx):
    """The one function every listed function calls, after filters."""
    cc = spec["common_callee"]
    sets = []
    for n in cc["of"]:
        src = resolve(n, ctx)
        if src is None:
            raise KeyError(n)
        sets.append({t for _, t in fn_calls(im, src)})
    cands = sorted(set.intersection(*sets) & set(im.fend))
    return pick(im, [f for f in cands if passes(im, f, cc, ctx)], cc)


def match_tail_target(im, spec, ctx):
    src = resolve(spec["tail_target"]["from"], ctx)
    if src is None:
        raise KeyError(spec["tail_target"]["from"])
    return sorted(set(fn_tail_targets(im, src)))


def match_vtable_sibling(im, spec, ctx):
    """The function `delta` slots away from a located one in every vtable (.rdata slot) holding it;
    the vtables must agree."""
    vs = spec["vtable_sibling"]
    f = resolve(vs["of"], ctx)
    if f is None:
        raise KeyError(vs["of"])
    out = set()
    for slot in rdata_slots(im, f):
        p = slot + vs["delta"] * 8
        if im.rdata0 <= p <= im.rdata1 - 8:
            v = im.q(p) - im.ib
            if im.text0 <= v < im.text1:
                out.add(v)
    return pick(im, [v for v in sorted(out) if passes(im, v, vs, ctx)], vs)


def match_call_seq(im, spec, ctx):
    """After every call to seq[0], the next calls (within `within` instructions) must be seq[1:] in
    order (None = any target); the target at `capture` must be the same everywhere."""
    cs = spec["call_seq"]
    first = resolve(cs["seq"][0], ctx)
    if first is None:
        raise KeyError(cs["seq"][0])
    rest = [None if n is None else resolve(n, ctx) for n in cs["seq"][1:]]
    if any(n is not None and r is None for n, r in zip(cs["seq"][1:], rest)):
        raise KeyError([n for n, r in zip(cs["seq"][1:], rest) if n is not None and r is None][0])
    caps = set()
    for site, _ in call_sites_to(im, first):
        ins = list(im.md.disasm(im.img[site:site + 16 * (cs["within"] + 1)], im.ib + site))[1:cs["within"] + 1]
        calls = [int(i.op_str, 16) - im.ib for i in ins if i.mnemonic == "call" and i.op_str.startswith("0x")]
        if len(calls) >= len(rest) and all(w is None or w == g for w, g in zip(rest, calls)):
            caps.add(calls[cs["capture"] - 1])
    return sorted(caps)


def match_site(im, spec, ctx):
    """The index-th call to a located target inside a located function (optionally exactly `count`
    such calls); with `indirect`, the virtual call whose surroundings match that regex."""
    st = spec["site"]
    fn = resolve(st["in"], ctx)
    if fn is None:
        raise KeyError(st["in"])
    if "indirect" in st:
        body = fn_body(im, fn)
        text = [f"{i.mnemonic} {i.op_str}" for i in body]
        rx = re.compile(subst(st["indirect"], ctx))
        before, after = st.get("before", 0), st.get("after", 12)
        return [i.address - im.ib for n, i in enumerate(body)
                if i.mnemonic == "call" and i.op_str.startswith("qword ptr [") and i.size >= st.get("min_size", 0)
                and rx.search(" | ".join(text[max(n - before, 0):n]) + " @ " + " | ".join(text[n:n + 1 + after]))]
    target = resolve(st["target"], ctx)
    if target is None:
        raise KeyError(st["target"])
    sites = [s for s, t in fn_calls(im, fn) if t == target]
    if "count" in st and len(sites) != st["count"]:
        return []
    return [sites[st["index"]]] if st["index"] < len(sites) else []


def match_node_invalidator(im, spec, ctx):
    """The small function `lea rbx, [rcx + X]; ...; call InvalidateChildren; ... AddInvalid` working on
    the node at offset X, where X is the lea before the located function's own (last) call to
    `before_call`."""
    ni = spec["node_invalidator"]
    src, inv = resolve(ni["offset_from"], ctx), resolve(ni["before_call"], ctx)
    if src is None or inv is None:
        raise KeyError(ni["offset_from"] if src is None else ni["before_call"])
    body = fn_body(im, src)
    off = None
    for k, i in enumerate(body):
        if i.mnemonic == "call" and i.op_str.startswith("0x") and int(i.op_str, 16) - im.ib == inv:
            for j in range(k - 1, max(k - 12, -1), -1):
                m = re.match(r"^r\w+, \[r\w+ \+ (0x[0-9a-f]+)\]$", body[j].op_str) if body[j].mnemonic == "lea" else None
                if m:
                    off = int(m.group(1), 16)
                    break
    if off is None:
        return []
    out = set()
    for _, f in call_sites_to(im, inv):
        b = fn_body(im, f)
        if len(b) <= ni.get("max_instr", 40) and any(i.mnemonic == "lea" and re.match(rf"^r\w+, \[rcx \+ {off:#x}\]$", i.op_str) for i in b):
            out.add(f)
    return sorted(out)


def match_pattern(im, spec, ctx):
    """Functions containing every prefilter constant / byte string as an immediate whose first `window`
    instructions match the pattern in order (module docstring)."""
    text = im.img[im.text0:im.text1]
    needles = []
    for x in spec.get("prefilter", []):
        needles.append(struct.pack("<I", int(subst(x, ctx), 16) if isinstance(x, str) else x))
    needles += spec.get("prefilter_bytes", [])
    sets = []
    for needle in needles:
        fns = {entry_of(im, im.text0 + m.start()) for m in re.finditer(re.escape(needle), text)}
        sets.append({im.primary(f) for f in fns - {None}})  # a hit inside a chained chunk belongs to the parent
    cands = set.intersection(*sets)
    pattern = [(subst(rx, ctx) if "${" in rx else rx, subst(needle, ctx) if "${" in needle else needle) for rx, needle in spec["pattern"]]
    matches = []
    for f in sorted(cands):
        if f % 16:
            continue  # MSVC function entries are 16-byte aligned; others are split fragments
        if "max_len" in spec:
            body = im.disasm_fn(f, 0x800)
            ret = next((n for n, i in enumerate(body) if i.mnemonic in ("ret", "jmp")), len(body))
            if ret > spec["max_len"]:
                continue
        ins = [f"{i.mnemonic} {i.op_str}" for i in im.disasm_fn(f, 0x800)[:spec["window"]]]
        if any(re.match(rx, s) for rx in spec.get("reject", []) for s in ins):
            continue  # a sibling with the same shape plus this instruction
        k = 0
        for s in ins:
            rx, needle = pattern[k]
            if re.match(rx, s) and s.endswith(needle):
                k += 1
                if k == len(pattern):
                    matches.append(f)
                    break
    if spec.get("filters"):
        matches = [f for f in matches if passes(im, f, spec["filters"], ctx)]
    if spec.get("identical_ok") and len(matches) > 1:
        # the linker kept byte-identical copies (same instructions, same call targets): any one is it
        def body(f):
            out = []
            for i in im.disasm_fn(f, 0x200):
                op = i.op_str
                if i.mnemonic.startswith("j") and op.startswith("0x") and 0 <= int(op, 16) - im.ib - f < 0x200:
                    op = f"+{int(op, 16) - im.ib - f:#x}"  # branch inside the function
                out.append(f"{i.mnemonic} {op}")
            return tuple(out)
        bodies = {body(f) for f in matches}
        if len(bodies) == 1:
            matches = [min(matches)]
    if spec.get("follow_call"):
        # the fingerprint matched a thin wrapper; the function wanted is what it calls (the first direct
        # call, however far in; "last" for the last one)
        targets = set()
        for f in matches:
            calls = [int(i.op_str, 16) for i in im.disasm_fn(f, 0x200) if i.mnemonic == "call" and i.op_str.startswith("0x")]
            if calls:
                t = calls[-1] if spec["follow_call"] == "last" else calls[0]
                targets.add(t - im.ib if t > im.ib else t)
        matches = sorted(targets)
    return matches


def locate(im, spec, ctx):
    """The candidate RVAs of one rule (exactly one means located)."""
    if "default_target" in spec:
        return _default_target(im, ctx, spec["default_target"])
    if "wide_flags" in spec:
        return _wide_flag_address(im, spec["wide_flags"], ctx)
    if "name_narrow" in spec:
        return _name_narrow(im, spec, ctx)
    if "name_guard" in spec:
        return _checked_name_helper(im, spec, ctx)
    if "scripted_rule_lookup" in spec:
        return _scripted_rule_lookup(im, ctx)
    if "market_rule" in spec:
        return market_rule_match(im, spec["market_rule"], ctx)
    if "aux_slot" in spec:
        ins=fn_body(im, resolve("SlotAux_Pick", ctx))
        lines=[i.mnemonic+" "+i.op_str for i in ins]
        if spec["aux_slot"]=="head":
            return [i.address-im.ib for n,i in enumerate(ins) if 1<=n<len(ins)-1 and i.size==5
                    and lines[n-1].startswith("mov r13d, dword ptr [rax + ")
                    and lines[n].startswith("mov dword ptr [rsp + ") and lines[n].endswith("], r13d")
                    and lines[n+1]=="test r13d, r13d"]
        return [i.address-im.ib for n,i in enumerate(ins) if 6<=n<len(ins)-1 and i.size>=5
                and lines[n].startswith("mov rbx, qword ptr [rsp + ") and lines[n+1].startswith("mov rax, qword ptr [rbx + ")
                and lines[n-2].startswith("cmp dl, ") and lines[n-4].startswith("cmp dl, byte ptr [rsi + ")
                and lines[n-6].startswith("cmp byte ptr [rax + ")]

    if "galaxy" in spec:
        return match_galaxy(im, spec, ctx)
    if "micro_virtual" in spec:
        # Leaf functions without .pdata. Derive the slot from the actual indirect
        # call and use the corresponding ctor's vptr, never a function ordinal.
        ship = spec["micro_virtual"] == "ship"
        caller = fn_body(im, resolve("Micro_Craft" if ship else "Micro_Move", ctx))
        slots = [i.disp for i in caller if i.mnemonic == "call" and i.op_str.startswith("qword ptr [rax + ")]
        if len(slots) != (1 if ship else 7) or len(set(slots)) != 1:
            return []
        if ship:
            sub = [i.disp for i in caller if i.mnemonic == "mov" and i.op_str.startswith("rax, qword ptr [rcx + ")]
            ctor = fn_body(im, resolve("Micro_ShipCtor", ctx))
            tables = {im.rip_target(i) for i, j in zip(ctor, ctor[1:]) if i.mnemonic == "lea" and
                      j.mnemonic == "mov" and j.op_str.startswith("qword ptr [rdi + ") and
                      j.op_str.endswith(", rax") and j.disp in sub}
        else:
            tables = {im.rip_target(i) for i in caller if i.mnemonic == "lea" and i.op_str.startswith(("rsi, [rip", "rax, [rip"))}
        if len(tables) != (1 if ship else 3) or None in tables:
            return []
        return sorted({im.q(v + slots[0]) - im.ib for v in tables})
    if "caller_of" in spec:
        return match_caller_of(im, spec, ctx)
    if "callee_of" in spec:
        return match_callee_of(im, spec, ctx)
    if "common_callee" in spec:
        return match_common_callee(im, spec, ctx)
    if "tail_target" in spec:
        return match_tail_target(im, spec, ctx)
    if "vtable_sibling" in spec:
        return match_vtable_sibling(im, spec, ctx)
    if "call_seq" in spec:
        return match_call_seq(im, spec, ctx)
    if "site" in spec:
        return match_site(im, spec, ctx)
    if "node_invalidator" in spec:
        return match_node_invalidator(im, spec, ctx)
    if "call_in" in spec:
        # the call next to an anchor inside a function located earlier in this table (or a helper from
        # sdk.json), or inside a command's vtable slot ({"command": token name, "slot": 8 IsValid / 9 Execute})
        ci = spec["call_in"]
        if "from" in ci:
            src = resolve(ci["from"], ctx)
            if src is None:
                raise KeyError(ci["from"])
        else:
            src = command_slot(im, ci["command"], ci["slot"])
        return call_near_in(im, src, ci, ctx) if src is not None else []
    if "vtable_ref" in spec:
        return match_vtable_ref(im, spec)
    if "mnemonics" in spec:
        return match_by_mnemonics(im, spec)
    if "strings" in spec:
        found = match_by_strings(im, spec)
        return [f for f in found if passes(im, f, spec["filters"], ctx)] if spec.get("filters") else found
    if "vtable_call" in spec:
        return match_vtable_call(im, spec)
    if "call_near" in spec:
        return match_call_near(im, spec)
    if "free_thunk" in spec:
        return match_free_thunk(im)
    return match_pattern(im, spec, ctx)



# The getter is a leaf without a .pdata entry. Recover it at the actual rel32
# calls preceding CScriptedRule::Evaluate rather than rounding to a function.
def _scripted_rule_lookup(im, ctx):
    vote = collections.Counter()
    for site, caller in call_sites_to(im, resolve("CScriptedRule_Evaluate",ctx)):
        sequence = [(pc,callee) for pc,callee in fn_calls(im, caller) if pc < site]
        if sequence and site-sequence[-1][0] <= 64:
            vote[sequence[-1][1]] += 1
    result = []
    for candidate,count in vote.items():
        if count < 32:
            continue
        body = fn_body(im,candidate)
        first = [(x.mnemonic,x.op_str) for x in body[:4]]
        if len(first)!=4 or first[0][0]!="cmp" or not first[0][1].startswith("qword ptr [rip "):
            continue
        if first[1:3]!=[("mov","r11, rcx"),("movsxd","r10, edx")] or first[3][0]!="je":
            continue
        # Rule override hash table with a fallback to an array indexed by EDX.
        plain = int(first[3][1],0)-im.ib
        direct = im.disasm_fn(plain,0x20)[:3]
        if (len(direct)==3 and direct[0].mnemonic=="imul" and direct[0].op_str.startswith("rax, r10, ") and
                direct[1].mnemonic=="add" and direct[1].op_str=="rax, r11" and direct[2].mnemonic=="ret" and
                not any(i.mnemonic=="call" for i in body) and
                sum(i.mnemonic=="imul" and i.op_str.endswith(", 0x1000193") for i in body)>=3):
            result.append(candidate)
    return result


FUNCTIONS.update({
    "CGameRules_Lookup": {
        "linux": "CGameRules active scripted rule (override or built-in)",
        "signature": "const void* (*)(const void* table, int index)",
        "scripted_rule_lookup": True,
    },
    "CScriptedRule_Ctor": {
        "linux": "CScriptedRule::CScriptedRule()",
        "signature": "locator only",
        "emit": False,
        "prefilter_bytes": [bytes.fromhex("48 8b f9 c7 01")],
        "window": 18,
        "max_len": 19,
        "pattern": [(s, "") for s in (
            r"mov dword ptr \[rcx\], 0x[0-9a-f]+$",r"add rcx, \w+$",r"call 0x",
            r"lea rax, \[rip ",r"mov qword ptr \[rdi \+ \w+\], rax",
            r"lea rax, \[rip ",r"mov qword ptr \[rdi \+ \w+\], rax",
            r"mov dword ptr \[rdi \+ \w+\], 0xffffffff$",r"mov byte ptr \[rdi \+ \w+\], 1$")],
        "filters": {"calls_total": 1,"min_lea_refs":1},
    },
})



# ---- Daily fleet visibility. Identify the two galactic-object scopes and the
# unreasoned lookup/evaluate call chain, not a particular game-rule ordinal.
FUNCTIONS.update({
    "CGameRules_CanForceSeeFleetsInSystem": {
        "linux": "CGameRules::CanForceSeeFleetsInSystem(CGalacticObject const*, CString*) const",
        # Windows uses RCX and RDX only. R8 still holds the loop's system ID.
        "signature": "bool (*)(const void* rules, const void* system)",
        "caller_of": {"of": "CScriptedRule_Evaluate", "calls": {"CScriptedRule_Evaluate": 1, "CGameRules_Lookup": 1},
                      "require": [
                          r"mov edx, 0x[0-9a-f]+ \| call ${CGameRules_Lookup} \| mov byte ptr \[rsp \+ 0x20\], 0 \| xor r9d, r9d \| xor r8d, r8d \| lea rdx, \[rsp \+ 0x[0-9a-f]+\] \| mov rcx, rax \| call ${CScriptedRule_Evaluate}",
                          r"mov qword ptr \[rbp [+-] 0x[0-9a-f]+\], 0x80 \| .*mov qword ptr \[rsp \+ 0x[0-9a-f]+\], 0x80 \|",
                      ]},
    },
    "CCountry_UpdateFleetsInSensorRange": {
        "linux": "CCountry::UpdateFleetsInSensorRange()",
        "signature": "void (*)(void* country)",
        "caller_of": {"of": "CGameRules_CanForceSeeFleetsInSystem", "calls": {"CGameRules_CanForceSeeFleetsInSystem": 1},
                      "require": [
                          r"mov r8d, dword ptr \[rbx\] .* and eax, 0xffffff .* cmp dword ptr \[rdx \+ 8\], r8d",
                          r"call ${CGameRules_CanForceSeeFleetsInSystem} \| test al, al",
                          r"add rbx, 4 \| cmp rbx, rdi \| jne",
                      ]},
    },
    "Sensor_Run": {
        "linux": "Daily sensor parallel-for Run with serial fallback",
        "signature": "internal", "emit": False,
        "caller_of": {"of": "CCountry_UpdateFleetsInSensorRange", "calls": {"CCountry_UpdateFleetsInSensorRange": 1},
                      "require": [r"idiv dword ptr \[rcx \+ 0x[0-9a-f]+\]",
                                  r"call ${CCountry_UpdateFleetsInSensorRange} \| inc ebx \| cmp ebx, edi \| jne"]},
    },
    "Sensor_ParallelFor": {
        "linux": "CGameState::DailyUpdate sensor parallel-for wrapper",
        "signature": "void (*)(void* closure, uintptr_t unused, uint32_t count, uintptr_t unused2)",
        "caller_of": {"of": "Sensor_Run", "called_from": "CGameState_DailyUpdate",
                      "calls": {"CPdxParallelForDescriptor_Ctor": 1, "Sensor_Run": 1}, "max_callers": 1,
                      "require": [r"mov byte ptr \[rip [+-] 0x[0-9a-f]+\], 1 .*call ${CPdxParallelForDescriptor_Ctor} .*call ${Sensor_Run}"]},
    },
    "Sensor_Task": {
        "linux": "Daily sensor parallel-for Task::Run",
        "signature": "internal", "emit": False,
        "caller_of": {"of": "CCountry_UpdateFleetsInSensorRange", "calls": {"CCountry_UpdateFleetsInSensorRange": 1},
                      "min_rdata_refs": 1,
                      "require": [r"lock xadd dword ptr \[r15\], ebx",
                                  r"call ${CCountry_UpdateFleetsInSensorRange} \| inc ebx \| mov edi, 0 \| cmp ebx, esi \| jne"]},
    },
    "CIsInsideStormTrigger_ActualEvaluate": {
        "linux": "CIsInsideStormTrigger::ActualEvaluate(CEventScope&) const",
        "signature": "bool (*)(const void* trigger, void* scope)",
        # Resolve the system's storm twice; validate the requested type and
        # handle the two special database entries before comparing the type.
        "prefilter_bytes": [b"\x44\x8b\x80", b"\x44\x8b\x8f", b"\x4c\x39\x80"],
        "window": 60,
        "pattern": [(r"^mov rsi, rcx$", ""), (r"^mov rcx, rdx$", ""), (r"^call 0x", ""),
                    (r"^mov r8d, dword ptr \[rax \+ ", ""), (r"^and eax, 0xffffff$", ""),
                    (r"^mov rcx, qword ptr \[rsi \+ ", ""), (r"^call qword ptr \[rdx \+ ", ""),
                    (r"^mov r8, qword ptr \[rsi \+ ", ""), (r"^cmp r8, qword ptr \[rax \+ ", "")],
        "filters": {"min_rdata_refs": 1, "calls_total": 1,
                    "require": [r"mov r9d, dword ptr \[rdi \+ .*and eax, 0xffffff .*cmp qword ptr \[rax \+ 0x[0-9a-f]+\], r8"]},
    },
})
for _key, _caller, _target in (
    ("Sensor_Rule", "CCountry_UpdateFleetsInSensorRange", "CGameRules_CanForceSeeFleetsInSystem"),
    ("Sensor_Serial", "Sensor_Run", "CCountry_UpdateFleetsInSensorRange"),
    ("Sensor_Worker", "Sensor_Task", "CCountry_UpdateFleetsInSensorRange"),
    ("Sensor_Daily", "CGameState_DailyUpdate", "Sensor_ParallelFor"),
    ("Sensor_Lookup", "CGameRules_CanForceSeeFleetsInSystem", "CGameRules_Lookup"),
    ("Sensor_Evaluate", "CGameRules_CanForceSeeFleetsInSystem", "CScriptedRule_Evaluate"),
):
    FUNCTIONS[_key] = {"linux": _caller + " -> " + _target, "signature": "call rel32",
                       "site": {"in": _caller, "target": _target, "count": 1, "index": 0}}



# Country market eligibility. The trigger's help string names its registered factory.
# That factory's Create slot constructs a leaf and writes the leaf's vptr. Follow the
# actual-evaluation slot, derived from the base dispatch rather than an ordinal.
def market_rule_match(im, name, ctx):
    def addr(key):
        r = resolve(key, ctx)
        if r is None:
            raise KeyError(key)
        return r

    def virtuals(key):
        return [i.disp for i in fn_body(im, addr(key)) if i.mnemonic == "call" and
                i.op_str.startswith("qword ptr [rax + ")]

    def leaf(command):
        dispatcher = virtuals("CTrigger_Evaluate")
        outer = set(virtuals("CAndTrigger_ActualEvaluate"))
        if len(dispatcher) < 2 or len(outer) != 1:
            return []
        scope, actual = dispatcher[:2]
        evaluate = outer.pop()
        out = set()
        for m in re.finditer(re.escape(b"\n" + command.encode("ascii") + b" = "), im.img, re.ASCII):
            if not im.rdata0 <= m.start() < im.rdata1:
                continue
            doc = im.img.rfind(b"\0", im.rdata0, m.start()) + 1
            for p in im.lea_index().get(doc, []):
                fn = im.fn_of(p)
                if fn is None:
                    continue
                seq = fn_body(im, im.primary(fn))
                for n, ins in enumerate(seq):
                    if ins.address != im.ib + p or n + 6 >= len(seq):
                        continue
                    # lea rcx,help; ...; mov edx,token; mov [rax+8],rcx;
                    # lea rcx,factory; mov [rax],rcx. Slot after destructor = Create.
                    a = [f"{x.mnemonic} {x.op_str}" for x in seq[n:n+7]]
                    if (not a[3].startswith("mov edx, ") or a[4] != "mov qword ptr [rax + 8], rcx"
                            or not a[5].startswith("lea rcx, [rip") or a[6] != "mov qword ptr [rax], rcx"):
                        continue
                    factory = im.rip_target(seq[n + 5])
                    if not factory or not im.rdata0 <= factory < im.rdata1 - 16:
                        continue
                    ctor = im.q(factory + 8) - im.ib
                    if ctor not in im.fend:
                        continue
                    body = fn_body(im, ctor)
                    for load, store in zip(body, body[1:]):
                        vt = im.rip_target(load)
                        if (load.mnemonic == "lea" and vt and im.rdata0 <= vt < im.rdata1 - scope - 8 and
                                store.mnemonic == "mov" and store.op_str == "qword ptr [rbx], rax" and
                                im.q(vt + evaluate) == im.ib + addr("CTrigger_Evaluate") and
                                im.q(vt + scope) == im.ib + addr("CTrigger_IsScopeOk")):
                            f = im.q(vt + actual) - im.ib
                            if im.text0 <= f < im.text1:
                                out.add(f)
        return sorted(out)

    if name.startswith("leaf:"):
        return leaf(name.split(":")[1])
    if name == "civic":
        # The ordinary civic trigger tail-calls the leaf search that the
        # valid-civic trigger also calls before testing possible requirements.
        tails = {int(i.op_str, 16) - im.ib for i in fn_body(im, addr("CHasCivicTrigger_ActualEvaluate"))
                 if i.mnemonic == "jmp" and i.op_str.startswith("0x")}
        return sorted(tails & {f for _, f in fn_calls(im, addr("CHasValidCivicTrigger_ActualEvaluate"))})
    if name in ("perk", "tail"):
        # The country query is a leaf with no .pdata entry.
        seq = fn_body(im, addr("CHasCrisisPerkTrigger_ActualEvaluate"))
        return [i.address - im.ib if name == "tail" else int(i.op_str, 16) - im.ib for i in seq
                if i.mnemonic == "jmp" and i.size == 5 and i.op_str.startswith("0x") and i.bytes[0] == 0xe9]
    if name == "no_mask":
        supported = virtuals("CTrigger_IsScopeOk")[:1]
        body = virtuals("CTrigger_Evaluate")
        if not supported or len(body) < 2:
            return []
        slots = rdata_slots(im, addr("CScriptedTrigger_ActualEvaluate"))
        masks = {im.q(s - body[1] + supported[0]) - im.ib for s in slots}
        return sorted(f for f in masks if im.img[f:f+3] in (b"\x33\xc0\xc3", b"\x31\xc0\xc3"))
    if name in ("ordinary", "power", "upgrade"):
        # Three distinct passes consume the same direct ten-argument ABI. The
        # ordinary pass is called from MainSlots, the other two from Populate.
        sel = {"ordinary": ("Auto_MainSlots", 1), "power": ("Auto_Populate", 3),
               "upgrade": ("Auto_Populate", 1)}
        root, count = sel[name]
        callers = call_sites_to(im, addr("Auto_Candidates"))
        if len(callers) != 3 or len({f for _, f in callers}) != 3:
            return []
        refs = collections.Counter(f for _, f in fn_calls(im, addr(root)))
        return [f for _, f in callers if refs[f] == count]
    raise KeyError(name)


def _market_rule_entries():
    entries = {}

    def helper(name, key, linux, emit=True, tail=False):
        spec = dict(linux=linux, signature="market eligibility witness", market_rule=key)
        if tail:
            spec.update(site={}, signature="tail jump to the country's crisis-perk check")
        if not emit:
            spec["emit"] = False
        entries[name] = spec

    for token, trigger in (("can_buy_on_market", "CCanBuyOnMarketTrigger"),
                           ("is_country_type", "CIsCountryTypeTrigger"),
                           ("has_civic", "CHasCivicTrigger"),
                           ("has_valid_civic", "CHasValidCivicTrigger"),
                           ("has_crisis_perk", "CHasCrisisPerkTrigger")):
        helper(trigger + "_ActualEvaluate", "leaf:" + token, trigger + "::ActualEvaluate")
    helper("CGovernment_HasCivic", "civic", "CGovernment::HasCivic", emit=False)
    helper("CCountry_HasCrisisPerk", "perk", "CCountry::HasCrisisPerk")
    helper("Market_PerkTail", "tail", "CHasCrisisPerkTrigger::ActualEvaluate", tail=True)
    helper("Market_ZeroMask", "no_mask", "CScriptedTrigger::GetSupportedScopes")
    entries["CMarket_IsValidResource"] = dict(linux="CMarket::IsValidResource",
        signature="resource eligibility", callee_of={"from": "CCanBuyOnMarketTrigger_ActualEvaluate",
            "min_instr": 100, "require": [r"xor r9d, r9d \| mov r8, rdi \| lea edx, \[r9 \+ 0x[0-9a-f]+\]"]})
    entries["CGameRules_EvaluateWithCountryAsThis"] = dict(linux="CGameRules::EvaluateWithCountryAsThis",
        signature="uint32_t (*)(const void*, unsigned, const void*, void*)",
        callee_of={"from": "CMarket_IsValidResource", "calls": {"CGameRules_Lookup": 1, "CScriptedRule_Evaluate": 1}})

    def site(key, src, dst):
        entries["Market_" + key] = dict(linux=src + " -> " + dst,
            signature="call " + dst, site={"in": src, "target": dst, "index": 0, "count": 1})

    site("Resource", "CCanBuyOnMarketTrigger_ActualEvaluate", "CMarket_IsValidResource")
    site("Query", "CMarket_IsValidResource", "CGameRules_EvaluateWithCountryAsThis")
    site("Lookup", "CGameRules_EvaluateWithCountryAsThis", "CGameRules_Lookup")
    site("Evaluate", "CGameRules_EvaluateWithCountryAsThis", "CScriptedRule_Evaluate")
    for kind in ("ordinary", "power", "upgrade"):
        source = "Market_" + kind + "_source"
        helper(source, kind, "automatic candidate scan (" + kind + ")", emit=False)
        site(kind.capitalize(), source, "Auto_Candidates")
    return entries


FUNCTIONS.update(_market_rule_entries())


# Combat targeting: each temporary candidate row has one owner. The micro caller,
# the task descriptor division, the joined range and its publisher are a single path.
FUNCTIONS.update({
    "CombatTargets_Build": {
        "linux": "CFleetCombatManager::GetUpdatedCombatParticipants (includes target collection)",
        "signature": "Win64 (participants result, fleet)",
        "callee_of": {"from": "CGameState_MicroUpdate", "require": [
            r"or esi, 2 \| call ${CRandomLog_Get} \| mov dword ptr \[rax \+ [^]]+\], esi",
            r"idiv ecx \| mov ecx, eax \| mov eax, 0x55555556 \| imul ecx",
            r"cmovg eax, edx .*lea rdx, \[rbp .*lea rcx, \[rbp .*call 0x[0-9a-f]+ \| nop  \| call ${CRandomLog_Get}"]},
    },
    "CombatTargets_Run": {
        "linux": "CTargeting::BuildPotentialTargetsData / joined candidate ParallelFor",
        "signature": "Win64 (descriptor, closure)",
        "callee_of": {"from": "CombatTargets_Build", "calls": {"CPdxTask_Wait": 1}, "max_callers": 1,
                      "require": [r"idiv dword ptr \[rcx .*cmp r14d, 1 .*mov r9d, r14d",
                                  r"call ${CPdxTask_Wait} \| add rdi, 8 \| cmp rdi, rsi \| jne",
                                  r"call ${CRandomLog_Get} .*inc ebx \| cmp ebx, edi \| jne"]},
    },
    "CombatTargets_AddTasks": {
        "linux": "CPdxTaskScheduler::AddTasks (combat candidate rows)",
        "signature": "Win64 (scheduler, closure, ignored, n, handles, pool)",
        "callee_of": {"from": "CombatTargets_Run", "max_callers": 1, "require": [
            r"mov r14d, r9d .*test dil, dil .*sar eax, 1 .*cmovg edi, eax",
            r"mov edx, r12d \| mov rcx, rbx \| call 0x[0-9a-f]+ \| test edi, edi .*xor edx, edx \| mov rcx, rbx \| call 0x[0-9a-f]+ \| sub rdi, r12 \| jne",
            r"lock cmpxchg byte ptr .*call qword ptr .*xchg byte ptr"]},
    },
    "CPdxSignalQueue_Notify": {
        "linux": "CPdxSimpleSignalQueue::Notify (one or all)",
        "signature": "void (*)(void*,int)",
        "callee_of": {"from": "CombatTargets_AddTasks", "require": [
            r"test edx, edx .*cmp byte ptr \[rax\], 1 .*add rax, 0x[0-9a-f]+",
            r"mov byte ptr \[rbx .* 2 \| cmp al, 1 .*cmp edx, 1 .*mov byte ptr \[rbx .* 2 \| cmp al, 1"]},
    },
})
for _label, _source, _target, _count, _index in (
    ("Micro", "CGameState_MicroUpdate", "CombatTargets_Build", 1, 0),
    ("Parallel", "CombatTargets_Build", "CombatTargets_Run", 1, 0),
    ("Publish", "CombatTargets_Run", "CombatTargets_AddTasks", 1, 0),
    ("NotifyAll", "CombatTargets_AddTasks", "CPdxSignalQueue_Notify", 2, 0),
    ("NotifyOne", "CombatTargets_AddTasks", "CPdxSignalQueue_Notify", 2, 1),
    ("Wait", "CombatTargets_Run", "CPdxTask_Wait", 1, 0),
):
    FUNCTIONS["CombatTargets_" + _label] = {
        "linux": _source + " -> " + _target, "signature": "call rel32",
        "site": {"in": _source, "target": _target, "count": _count, "index": _index},
    }


FUNCTIONS.update({
    # T68: shared integer-ABI leaf, direct caller and its leader-class caller.
    "ShipOverride_GetDesign": {
        "linux": "CShipDesignImplementation: resolve current ship design (read-only virtual slot)",
        "signature": "const void* (*)(const void*)",
        "prefilter_bytes": [bytes.fromhex("44 8b 81 30 05 00 00 41 8b c0 25 ff ff ff 00")],
        "window": 25,
        "pattern": [(r"mov rdx, qword ptr \[rip .*", ""),
                    (r"mov r8d, dword ptr \[rcx \+ ", ""),
                    (r"and eax, 0xffffff$", ""),
                    (r"cmp dword ptr \[rax \+ .*", "r8d"),
                    (r"mov rax, qword ptr \[rip .*", "")],
    },
    "CShip_HasScriptedOverride": {
        "linux": "CShip::HasScriptedOverride(int) const",
        "signature": "bool (*)(const void*, int)",
        "prefilter_bytes": [bytes.fromhex("8b da 48 8b 07 48 8b cf ff 50 10 48 8b d0")],
        "window": 40,
        "pattern": [(r"lea rdi, \[rcx \+ ", "${ent:CShip::ship_design_implementation}]"),
                    (r"mov ebx, edx$", ""), (r"call qword ptr \[rax \+ ", ""),
                    (r"imul rax, rax, ", ""), (r"cmp dword ptr \[rax \+ ", "ebx"),
                    (r"mov r9d, dword ptr \[rdi \+ ", ""), (r"mov r8, qword ptr \[rdi \+ ", "")],
    },
    "CFleet_HasScriptedOverride": {
        "linux": "CFleet::HasScriptedOverride(int) const",
        "signature": "bool (*)(const void*, int)",
        "caller_of": {"of": "CShip_HasScriptedOverride",
                      "require": [r"mov ebp, edx", r"mov edx, ebp \| mov rcx, rbx \| call 0x.*? \| test al, al"]},
    },
    "CFleet_CalcLeaderClassAbilityRequired": {
        "linux": "CFleet::CalcLeaderClassAbilityRequired() const",
        "signature": "int (*)(const void*)",
        "caller_of": {"of": "CFleet_HasScriptedOverride",
                      "require": [r"mov eax, 0x80000", r"mov edx, 0x[0-9a-f]+ \| mov rcx, rsi \| call 0x.*? \| test al, al"]},
    },
    "ShipOverride_FromFleet": {
        "linux": "fleet checks one live ship for a scripted override",
        "signature": "call CShip_HasScriptedOverride",
        "site": {"in": "CFleet_HasScriptedOverride", "target": "CShip_HasScriptedOverride", "index": 0, "count": 1},
    },
    "ShipOverride_FromLeader": {
        "linux": "leader-class requirement checks scripted override",
        "signature": "call CFleet_HasScriptedOverride",
        "site": {"in": "CFleet_CalcLeaderClassAbilityRequired", "target": "CFleet_HasScriptedOverride", "index": 0, "count": 1},
    },
})

# Default-design preparation. Follow the original Add's edges, then enforce
# the complete call sequences and shared vptrs in anchors.perf_layouts().
def _default_target(im, ctx, rule):
    kind, owner, index, count = rule
    f = resolve(owner, ctx)
    if f is None:
        raise KeyError(owner)
    if kind == "call":
        calls = fn_calls(im, f)
        return [calls[index][1]] if len(calls) == count else []
    if kind == "jump":
        return sorted(set(fn_tail_targets(im, f))) if len(fn_tail_targets(im, f)) == count else []
    body = fn_body(im, f)
    if kind == "ticket":
        # Both variants build the exact same job. Its execute function
        # is the third slot of the only vtable referenced by both bodies.
        other = resolve("AutoDefault_BuildTaskB", ctx)
        if other is None:
            raise KeyError("AutoDefault_BuildTaskB")
        def tables(b):
            return {im.rip_target(i) for i in b if i.mnemonic == "lea" and "[rip" in i.op_str}
        vs = tables(body) & tables(fn_body(im, other))
    else:
        refs = [(im.rip_target(i), j) for i, j in zip(body, body[1:])
                if i.mnemonic == "lea" and i.op_str.startswith("rax, [rip") and j.mnemonic == "mov"]
        if kind == "dictionary":
            # Only the store into the lexer singleton itself, not a subobject.
            lexer = resolve("CStaticLexer_Get", ctx)
            if lexer is None:
                raise KeyError("CStaticLexer_Get")
            keys = {im.rip_target(i) for i in fn_body(im, lexer)
                    if i.mnemonic == "lea" and i.op_str.startswith("rax, [rip")}
            vs = {v for v, j in refs if j.op_str.startswith("qword ptr [rip") and im.rip_target(j) in keys}
        elif kind == "qword ptr [rcx], rax":
            # A second store through RCX is for the stage array subobject.
            vs = {v for (v, j), (_, after) in zip(refs, refs[1:])
                  if j.op_str == kind and after.op_str == "qword ptr [rcx + 8], rax"}
        else:
            vs = {v for v, j in refs if j.op_str == kind}
    return [im.q(v+index*8)-im.ib for v in vs if v is not None and im.rdata0 <= v < im.rdata1-8*index]


def _default_design_rules():
    def link(name, label, src, index, count, kind="call", emit=True):
        FUNCTIONS["AutoDefault_"+name] = dict(linux=label, signature="Win64",
            default_target=(kind, src, index, count), emit=emit)

    FUNCTIONS["AutoDefault_CountryDay"] = dict(linux="CCountry daily design refresh", signature="Win64", emit=False,
        caller_of={"of": "Auto_Defaults", "called_from": "CGameState_DailyUpdate", "calls": {"Auto_Defaults": 1},
                   "require": [r"shr ecx, 0xc .*imul ecx, edx, 0x1e .*call ${Auto_Defaults} [|] and dword ptr"]})
    FUNCTIONS["AutoDefault_ByOwner"] = dict(linux="CCountry::SetDefaultShipDesignsForOwnerType", signature="Win64",
        callee_of={"from":"Auto_Defaults", "calls":{"Auto_Add":1, "CCountry_GetLatestShipDesign":2},
                   "require":[r"mov r12d, r9d .*mov r9d, r12d .*call ${Auto_Add}"]})
    link("PickRole", "GetEffectiveRoleForShipSize", "Auto_Add", 3, 14)
    link("Clear", "Clear ship design sections", "Auto_Add", 5, 14)
    link("Roll", "CCountry::AddRandomSectionsToShipDesign", "Auto_Add", 6, 14)
    link("Ctor", "CShipDesign constructor", "Auto_Create", 3, 21)
    FUNCTIONS["AutoDefault_NullCtor"] = dict(linux="CShipDesign null initializer", signature="Win64", emit=False,
        caller_of={"of":"AutoDefault_Ctor", "calls_total":2,
                   "require":[r"mov r8d, 0x208 .*call ${AutoDefault_Ctor} .*lea rax, .*mov qword ptr \[rbx \+ 8\], rax"]})
    link("Delete", "CShipDesign scalar deleting destructor", "AutoDefault_Ctor", 0, 0, "qword ptr [rcx], rax")
    link("Destroy", "CShipDesign destructor", "AutoDefault_Delete", 0, 2)
    link("True", "CShipDesign validity predicate", "AutoDefault_Ctor", 1, 0, "qword ptr [rcx + 8], rax")
    link("False", "CShipDesign null validity predicate", "AutoDefault_NullCtor", 1, 0, "qword ptr [rbx + 8], rax")
    link("Dynamic", "CStaticLexer::AddDynamicToken", "Auto_Candidates", 0, 7)
    link("LexerCtor", "CStaticLexer initialization", "CStaticLexer_Get", 1, 4, emit=False)
    link("Lookup", "CStaticLexer dictionary lookup", "AutoDefault_LexerCtor", 2, 0, "dictionary")
    link("Insert", "CStaticLexer dictionary insert", "AutoDefault_LexerCtor", 6, 0, "dictionary")
    link("Tail", "CStaticLexer ternary tree: suffix", "AutoDefault_Lookup", 0, 2, "jump")
    link("Lower", "Dictionary character folding", "AutoDefault_Lookup", 0, 1)
    # This particular list loop does not render at join. Do not substitute
    # another template instantiation just because the descriptor looks alike.
    FUNCTIONS["AutoDefault_ListHost"] = dict(linux="Ordered indexed lists", signature="Win64", emit=False,
        prefilter_bytes=[bytes.fromhex("49 8d 4d 50 4d 8d 45 38 49 8d 55 68")],
        window=840, pattern=[(r"lea rcx, \[r13 \+ 0x50\]", ""), (r"lea r8, \[r13 \+ 0x38\]", ""),
                             (r"lea rdx, \[r13 \+ 0x68\]", ""), (r"call 0x", "")])
    FUNCTIONS["AutoDefault_ListOwner"] = dict(linux="Parallel work-list caller", signature="Win64",
        prefilter_bytes=[bytes.fromhex("89 4c 24 44 f7 f9 c7 44 24 4c 01 00 00 00 8b c8 b8 56 55 55 55")],
        filters={"called_from": "AutoDefault_ListHost"}, window=200, pattern=[(r"mov ecx, dword ptr \[r8 \+ ", ""), (r"idiv ecx$", ""),
                             (r"lea rdx, \[rsp \+ 0x80\]", ""), (r"call qword ptr \[rax \+ 0x18\]$", "")])
    link("Dispatch","Synchronous CPdxParallelFor over an indexed list", "AutoDefault_ListOwner", 1, 2)
    link("Queue","Work-list add tasks", "AutoDefault_Dispatch", 2, 8)
    link("Schedule","Work-list scheduler", "AutoDefault_Queue", 1, 5)
    link("BuildTaskA","Construct a list task (A)", "AutoDefault_Schedule", 1, 9)
    link("BuildTaskB","Construct a list task (B)", "AutoDefault_Schedule", 2, 9)
    link("Ticket","List task ticket consumer", "AutoDefault_BuildTaskA", 2, 0, "ticket")
    link("Assist","Work-list owner assistance", "AutoDefault_Dispatch", 3, 8)
    link("Try","Try a pending task", "AutoDefault_Dispatch", 4, 8)
    link("Release","Clear list of task handles", "AutoDefault_Dispatch", 6, 8)
    link("Drop","Drop a task handle", "AutoDefault_Release", 0, 1)
    for name, src, dst, ix, cnt in [
        ("Daily","AutoDefault_CountryDay","Auto_Defaults",0,1),
        ("Add","AutoDefault_ByOwner","Auto_Add",0,1),
        ("Create","Auto_Add","Auto_Create",0,1),
        ("Populate","Auto_Add","Auto_Populate",0,1),
        ("Commit","Auto_Add","Auto_Commit",0,1),
    ] + [(k, "Auto_Add", "Auto_Random", i, 4)
         for i, k in enumerate(("Seed", "RoleSeed", "SectionSeed", "SlotSeed"))]:
        FUNCTIONS["AutoDefault_"+name] = dict(linux=src+" -> "+dst, signature="call "+dst,
            site={"in":src, "target":dst, "index":ix, "count":cnt})


_default_design_rules()



# The weekly military dispatch path. Follow callers from the existing fleet
# kernel; unrelated selectors also call FindPath and must not qualify.
FUNCTIONS.update({
    "FleetSource_Lookup": {
        "linux": "AI path table: find or append, then run FindPath on a miss",
        "signature": "void* (*)(void*,void*,void*,void*,uint32_t,uint32_t)",
        "caller_of": {"of": "FleetBypass_FindPath", "calls": {"FleetBypass_FindPath": 1}, "require": [
            r"mov r11d, dword ptr \[r9 \+ \w+\] \| mov r10d, dword ptr \[r8 \+ \w+\]",
            r"mov rcx, rsi \| call 0x\w+ \| mov rdi, rax \| cmp byte ptr \[rsp \+ \w+\], 0 \| jne",
            r"imul rdi, rdi, \w+ \| add rdi, qword ptr \[rsi \+ \w+\].*mov r8, rdi .*mov rcx, r15 \| call ${FleetBypass_FindPath}"]}},
    "FleetSource_Select": {
        "linux": "CAIMilitaryMinister::SelectBestFleetsFor", "signature": "selector", "emit": False,
        "caller_of": {"of": "FleetSource_Lookup", "calls": {"FleetSource_Lookup": 1}, "require": [
            r"mov qword ptr \[rsp \+ \w+\], rbx \| movzx eax, bl \| xor eax, 0x811c9dc5",
            r"cmp rsi, r9 .*mov r8, rsi \| lea rdx, \[rbp - \w+\] \| mov rcx, qword ptr \[rsp \+ \w+\] \| call ${FleetSource_Lookup}"]}},
    "FleetSource_Calc": {
        "linux": "CAIMilitaryMinister::CalcBestFleetAssignment", "signature": "void (*)(void*,void*,void*)",
        "caller_of": {"of": "FleetSource_Select", "calls": {"FleetSource_Select": 2}, "require": [
            r"mov r9b, 1 .*call ${FleetSource_Select} \| test al, al \| jne .*xor r9d, r9d .*call ${FleetSource_Select} \| add r15, \w+ \| cmp r15, rbx \| jne"]}},
    "FleetSource_Assign": {
        "linux": "CAIMilitaryMinister::AssignFleetsToObjectives", "signature": "void (*)(void*,void*,void*,int64_t)",
        "caller_of": {"of": "FleetSource_Calc", "calls": {"FleetSource_Calc": 1}, "require": [
            r"lea r8, \[rbp - \w+\] \| mov rdx, r13 \| mov rcx, rbx \| call ${FleetSource_Calc} \| mov rcx, qword ptr \[rbx \+ \w+\]"]}},
    "FleetSource_Try": {
        "linux": "CAIMilitaryMinister::TryAssignFleetsToTargets", "signature": "assignment caller", "emit": False,
        "caller_of": {"of": "FleetSource_Assign", "require": [
            r"add r9, rax \| mov r8, r12 \| mov rdx, r13 \| mov rcx, rsi \| call ${FleetSource_Assign}"]}},
    "FleetSource_Attempt": {
        "linux": "CAIMilitaryMinister::CreateFleetGroupsFromStratagems worker", "signature": "try caller", "emit": False,
        "caller_of": {"of": "FleetSource_Try", "require": [
            r"mov r8, r10 \| lea rdx, \[rbp \+ \w+\] \| mov rcx, r13 \| call ${FleetSource_Try}"]}},
    "FleetSource_CreateGroups": {
        "linux": "CAIMilitaryMinister::CreateFleetGroupsFromStratagems", "signature": "fleet groups caller", "emit": False,
        "caller_of": {"of": "FleetSource_Attempt", "require": [
            r"movzx r9d, r12b \| mov r8d, esi \| lea rdx, \[rsp \+ \w+\] \| mov rcx, r13 \| call ${FleetSource_Attempt}"]}},
    "FleetSource_Minister": {
        "linux": "CAIMilitaryMinister weekly update", "signature": "bool (*)(void*)",
        "caller_of": {"of": "FleetSource_CreateGroups", "tail_call": True, "require": [
            r"movzx r8d, r12b \| mov edx, ebx \| mov rcx, rsi \| call ${FleetSource_CreateGroups}"]}},
    "FleetSource_CacheFind": {
        "linux": "AI path result table lookup", "signature": "read key, count attempts and hits", "emit": False,
        "callee_of": {"from": "FleetSource_Lookup", "calls_total": 0, "require": [
            r"inc dword ptr \[rcx \+ \w+\] .*imul rbx, rax, \w+ .*inc dword ptr \[r11 \+ \w+\]"]}},
    "FleetSource_BypassAccess": {
        "linux": "CCountry::CanUseBypassInPathfind", "signature": "cached endpoint",
        "callee_of": {"from": "FleetBypass_ValidateEdge", "tail_call": True, "require": [
            r"mov eax, dword ptr \[rbx \+ \w+\] \| and eax, 0xffffff \| cmp eax, dword ptr \[rdi \+ \w+\] \| jb",
            r"movzx eax, byte ptr \[rcx \+ rax\]"]}},
    "FleetSource_Slow": {
        "linux": "CBypass::CanUse (outside country table)", "signature": "bool (*)(void*,void*)",
        "tail_target": {"from": "FleetSource_BypassAccess"}},
    "FleetSource_Cost": {
        "linux": "SFindFleetPathCostFunc::Eval", "signature": "edge cost", "emit": False,
        "callee_of": {"from": "FleetBypass_Search", "calls_total": 2, "require": [
            r"shr eax, 2 \| test al, 1 .*mov r8d, dword ptr \[rcx \+ \w+\] \| mov rdx, rdi .*call 0x\w+ .*test al, al",
            r"cmovne rcx, qword ptr \[rip .*add rcx, rbx"]}},
    "FleetSource_HostileCached": {
        "linux": "CCountry::HasSystemHostilesCached", "signature": "cached system", "emit": False,
        "callee_of": {"from": "FleetSource_Cost", "tail_call": True, "require": [
            r"cmp eax, dword ptr \[rdi .*test esi, esi .*movzx eax, byte ptr \[rax \+ rcx\*2\] \| shr al, 1"]}},
    "FleetSource_Hostile": {
        "linux": "CGalacticObject::HasHostiles (uncached)", "signature": "bool (*)(void*,void*,bool,int)",
        "tail_target": {"from": "FleetSource_HostileCached"}},
})
for _site, _caller, _callee in (
    ("assign", "FleetSource_Try", "FleetSource_Assign"),
    ("calc", "FleetSource_Assign", "FleetSource_Calc"),
    ("lookup", "FleetSource_Select", "FleetSource_Lookup"),
    ("kernel", "FleetBypass_Hyperlane", "FleetBypass_Search"),
):
    FUNCTIONS["FleetSource_" + _site] = {
        "linux": _caller + " -> " + _callee, "signature": "call rel32",
        "site": {"in": _caller, "target": _callee, "count": 1, "index": 0}}

# A bypassed cache lookup is not necessarily pure. Track the path-specific
# relation query, and the uncached access test, without hooking hostility twice.
FUNCTIONS.update({
    "FleetSource_CanUseLane": {
        "linux": "CanUseHyperlanesFromSystem", "signature": "validator", "emit": False,
        "callee_of": {"from": "FleetBypass_ValidateEdge", "require": [
            r"cmp rdx, qword ptr \[r8 \+ \w+\] .*shr r9, \w+ .*shr eax, 5 .*shr eax, 4",
            r"mov rdx, rbp \| mov rcx, rbx \| call 0x\w+ \| test al, al"]}},
    "FleetSource_CachedRelation": {
        "linux": "CCountry::IsHostileCached", "signature": "bool (*)(void*,void*)",
        "callee_of": {"from": "FleetSource_CanUseLane", "tail_call": True, "require": [
            r"cmp eax, dword ptr \[rbx \+ \w+\] \| jb .*jmp ${AuraFleet_Hostile}",
            r"movzx eax, byte ptr \[rcx \+ rax\] \| shr al, 1"]}},
    "FleetSource_CheckSystem": {
        "linux": "Check ownership and access for a fleet edge", "signature": "validator", "emit": False,
        "callee_of": {"from": "FleetBypass_ValidateEdge", "tail_call": True, "require": [
            r"cmp rcx, rdx .*call 0x\w+ .*mov r8d, dword ptr \[rdi \+ \w+\] \| mov rdx, rbx .*call 0x\w+ .*mov eax, 2"]}},
    "FleetSource_Friendly": {
        "linux": "CCountry::IsFriendlyCached", "signature": "validator", "emit": False,
        "callee_of": {"from": "FleetSource_CheckSystem", "calls": {"AuraFleet_Hostile": 1}, "require": [
            r"cmp eax, dword ptr \[rbx \+ \w+\] \| jb .*movzx eax, byte ptr \[rcx \+ rax\] \| and al, 1"]}},
    "FleetSource_AccessCached": {
        "linux": "CCountry::HasAccessLevelCached", "signature": "validator", "emit": False,
        "callee_of": {"from": "FleetSource_CheckSystem", "tail_call": True, "require": [
            r"cmp eax, dword ptr \[rdi \+ \w+\] \| jb .*movzx edx, word ptr \[rax \+ rcx\*2\] .*bt edx, eax"]}},
    "FleetSource_AccessRaw": {
        "linux": "CCountry::HasAccessLevel (uncached)", "signature": "bool (*)(void*,int,void*,void*)",
        "tail_target": {"from": "FleetSource_AccessCached"}},
    "FleetSource_relation": {
        "linux": "CanUseHyperlanesFromSystem -> IsHostileCached", "signature": "call rel32",
        "site": {"in": "FleetSource_CanUseLane", "target": "FleetSource_CachedRelation", "count": 1, "index": 0}},
    "FleetSource_access": {
        "linux": "Fleet path system validation -> HasAccessLevelCached", "signature": "call rel32",
        "site": {"in": "FleetSource_CheckSystem", "target": "FleetSource_AccessCached", "count": 1, "index": 0}},
})


# The immediate military command sink is also called twice by the weekly entry.
FUNCTIONS["FleetSource_Command"] = {
    "linux": "CCountryAI::AddCommand", "signature": "locator", "emit": False,
    "callee_of": {"from": "FleetSource_Minister", "require": [
        r"mov byte ptr \[rbx \+ \w+\], 1 \| mov rax, qword ptr \[rbx\] \| xor edx, edx",
        r"lea rcx, \[rdi \+ \w+\] \| lea r8, \[rsp \+ \w+\] \| mov edx, dword ptr \[rcx \+ \w+\] \| call 0x\w+"]}}


# AI decision scan. The caller passes a packed colony carrier, not a game-object pointer.
FUNCTIONS.update({
    "Decision_Target": {
        "linux": "CAI interior minister decision scan lambda; one target",
        "signature": "void (*)(void* closure, uint64_t target)",
        "prefilter_bytes": [bytes.fromhex("48 8b 01 4c 8b 50 08 45 8b 8a")],
        "prefilter": [0x4ad685b3, 0x68e31da4],
        "window": 48, "pattern": [(r"mov rdi, rdx",""), (r"mov r13, rcx",""), (r"mov r10, qword ptr \[rax \+ 8\]",""),
                                  (r"imul eax, r9d, ","0x4ad685b3"), (r"add r8d, ","0x68e31da4")],
        "filters":{"min_callers":2,"max_callers":2,"require":[
            r"mov r15, qword ptr \[rcx\] \| xor r9d, r9d \| lea rdx, .*? \| mov rcx, r15 \| call 0x[0-9a-f]+ \| test al, al",
            r"mov qword ptr \[rax\], r15 .+?mov qword ptr \[rax\], rdi .+?add rcx, 8"]}},
    "Decision_Outer": {
        "linux":"CAI interior minister decision pass","signature":"void (*)(void*)",
        "caller_of":{"of":"Decision_Target","calls":{"Decision_Target":2},"require":[
            r"mov rdx, qword ptr \[rdx .+?lea rcx, \[rbp\] \| call .+?add rbx, 4",
            r"mov byte ptr \[rbp .+?r12b \| mov rdx, qword ptr \[rbp .+?lea rcx, \[rbp\] \| call .+?add rbx, 4"]}},
    "Decision_Allowed": {
        "linux":"CDecision::IsAllowed","signature":"bool (*)(void*,void*,bool,void*)",
        "callee_of":{"from":"Decision_Target","require":[
            r"mov r12, r9 \| mov r15, rdx \| mov rsi, rcx \| xor r13d, r13d",
            r"call 0x[0-9a-f]+ \| test al, al \| je .+?cmp dword ptr \[rsi .+?r13d .+?mov al, 1"]}},
    "Decision_Potential": {
        "linux":"CDecision::IsPotential","signature":"bool (*)(void*,void*,bool)",
        "callee_of":{"from":"Decision_Allowed","require":[
            r"mov r12, rdx \| mov rdi, rcx \| cmp byte ptr \[rcx .+?mov rcx, rdx \| call .+?mov r14, rax",
            r"call qword ptr \[r8 .+?test al, al .+?mov r8, r14 \| lea rdx, .+?call 0x[0-9a-f]+",
            r"cmp byte ptr \[rdi .+? \| je .+? \| mov rax, qword ptr \[r14\] .+?mov rcx, r14 \| call qword ptr \[rax .+?test al, al"]}},
    "Decision_Effective": {
        "linux":"CDecision effective country from carrier","signature":"void* (*)(void*,void*,void*)",
        "callee_of":{"from":"Decision_Potential","require":[
            r"mov rax, qword ptr \[r8\].*mov rcx, r8 \| mov rdi, r8 \| call qword ptr \[rax .+?call qword ptr \[rax .+?mov r8, qword ptr \[rdi\]",
            r"call qword ptr \[r8 .+?mov rax, rbx .+?ret  \| call qword ptr \[r8 .+?mov ecx, dword ptr \[rax .+?mov dword ptr \[rbx\], ecx"]}},
    "Decision_Carrier": {
        "linux":"NScriptUtil::GetCarrierFromScope","signature":"void* (*)(void*)",
        "callee_of":{"from":"Decision_Potential","require":[
            r"cmp rax, 2 .+?cmove rax, rdx .+?cmp rax, 8 .+?cmove rcx, rdx .+?movabs rdx, .+?jmp 0x"]}}
})
for _name,_src,_dst,_n,_idx in (
        ("Planet", "Outer", "Target", 2, 1), ("CarrierTarget", "Outer", "Target", 2, 0),
        ("Ask", "Target", "Allowed", 1, 0), ("Check", "Allowed", "Potential", 1, 0),
        ("Resolve", "Potential", "Effective", 1, 0), ("Get", "Potential", "Carrier", 1, 0)):
    FUNCTIONS["Decision_"+_name] = {"linux":_src+" -> "+_dst, "signature":"call rel32",
        "site":{"in":"Decision_"+_src, "target":"Decision_"+_dst, "count":_n, "index":_idx}}


# T66b: include only after the FleetSource rules. Locators also back the body checks.
FUNCTIONS.update({
    "BypassOnce_Tech": {
        "linux":"CBypassType::HasPrereqs", "signature":"validator",
        "callee_of":{"from":"FleetSource_Slow","require":[
            r"mov rcx, qword ptr \[rdx \+ \w+\].*call qword ptr \[rax \+ \w+\] \| test al, al",
            r"lea rdx, \[rsi \+ \w+\] \| mov r8, rdi .* jmp qword ptr \[rax \+ \w+\]"]}},
    "BypassOnce_Explore": {
        "linux":"CBypass exploration gate", "signature":"validator",
        "callee_of":{"from":"FleetSource_Slow","require":[
            r"movzx r11d, r8b .*mov rax, qword ptr \[rcx \+ \w+\] \| cmp byte ptr \[rax \+ \w+\], sil .* test r11b, r11b",
            r"mov rdx, rbx \| mov rcx, r8 \| call 0x\w+ \| test al, al"]}},
    "BypassOnce_Potential": {
        "linux":"CBypassType::CanPotentiallyBeUsedByCountry", "signature":"validator",
        "callee_of":{"from":"FleetSource_Slow","require":[
            r"mov r14, r9 \| mov rsi, r8 \| mov r15, rdx \| mov rdi, rcx",
            r"cmp dword ptr \[rcx \+ \w+\], r12d \| jne .*mov al, 1",
            r"lea rcx, \[rdi \+ \w+\] \| call qword ptr \[rax \+ \w+\] \| movzx esi, al"]}},
    "BypassOnce_Country": {
        "linux":"CBypassType::CanBeUsedByCountry", "signature":"validator",
        "callee_of":{"from":"FleetSource_Slow","calls":{"FleetSource_AccessCached":1,"FleetSource_CachedRelation":1},"require":[
            r"mov r13, r8 \| mov r14, rdx \| mov rsi, rcx",
            r"cmp dword ptr \[rsi \+ \w+\], 0 \| jne .* movzx eax, bl",
            r"lea rcx, \[rsi \+ \w+\] \| call qword ptr \[rax \+ \w+\] \| movzx r14d, al"]}},
    "BypassOnce_Lock": {
        "linux":"CBypass::CanPassThroughLock", "signature":"validator",
        "callee_of":{"from":"FleetSource_Slow","tail_call":True,"require":[
            r"mov edx, dword ptr \[rcx \+ \w+\].*cmp dword ptr \[rbx \+ \w+\], edx",
            r"mov edx, dword ptr \[rdi \+ \w+\].*cmp dword ptr \[rbx \+ \w+\], edx",
            r"mov rdx, rsi \| mov rcx, rbx .* jmp 0x\w+"]}},
    "BypassOnce_Locked": {
        "linux":"CBypass::CanPassThroughLock relation test","signature":"validator",
        "tail_target":{"from":"BypassOnce_Lock"}},
})
for _site,_parent,_target in (
    ("system","Country","FleetSource_AccessCached"),
    ("hostile","Country","FleetSource_CachedRelation"),
    ("other","Locked","FleetSource_CachedRelation")):
    FUNCTIONS["BypassOnce_"+_site]={"linux":"bypass fallback: "+_parent+" to "+_target,
            "signature":"call rel32","site":{"in":"BypassOnce_"+_parent,"target":_target,"count":1,"index":0}}


# Unweighted star-to-star jump search during the weekly interior pass.
FUNCTIONS.update({
    "StarRoute_Weekly": {
        "linux":"CAIInteriorMinister::WeeklyUpdate", "signature":"bool (*)(void*)",
        "caller_of":{"of":"Decision_Outer","calls":{"Decision_Outer":1},"require":[
            r"mov rsi, rcx .* mov r15, rax .* mov rcx, rsi \| call ${Decision_Outer} \| mov rcx, rsi"]}},
    "StarRoute_Loop": {
        "linux":"CAICore::WeeklyUpdate module loop", "signature":"validator",
        "prefilter_bytes":[bytes.fromhex("ff 50 38 84 c0 0f 85")],"window":96,
        "pattern":[(r"^movsxd r14, r15d$",""),(r"^mov rax, qword ptr \[rdi \+ ",""),
                   (r"^mov rcx, qword ptr \[rax \+ r14\*8\]$",""),(r"^mov rax, qword ptr \[rcx\]$",""),
                   (r"^call qword ptr \[rax \+ 0x38\]$",""),(r"^test al, al$","")]},
    "StarRoute_Edge": {
        "linux":"country jump-count bypass adjacency test", "signature":"int (*)(void*,void*,int,void*)",
        "caller_of":{"of":"BypassIds_Contains", "calls":{"BypassIds_Contains":3},"require":[
            r"mov r14, qword ptr \[rcx\].*cmp r14, rdx.*mov edi, dword ptr \[r14 \+ \w+\].*cmp ebx, edi",
            r"call ${BypassIds_Contains} .*mov rax, qword ptr \[rsp \+ \w+\] \| mov rbx, qword ptr \[rax\].*"
            r"call ${BypassIds_Contains}.*call ${BypassIds_Contains}"]}},
    "StarRoute_Search": {
        "linux":"CAStarAlgorithm country path distance in jumps",
        "signature":"void* (*)(void*,void*,void*,void*,void**,void*,void*)",
        "caller_of":{"of":"StarRoute_Edge","calls":{"StarRoute_Edge":1,"Gate_Collect":1,"CountryBypass_Finish":1},
                     "require":[r"mov rcx, r13 \| call ${StarRoute_Edge} .*add rax, 0x186a0.*mov rdx, r13.*mov rcx, rbx \| call ${CountryBypass_Finish}"]}},
    "StarRoute_Query": {
        "linux":"CCountry cached star-to-star jump lookup", "signature":"validator",
        "caller_of":{"of":"StarRoute_Search","calls":{"StarRoute_Search":1,"CountryBypass_Emplace":1},
                     "require":[r"mov r10, rcx \| cmp dword ptr \[rcx \+ .+?lea rbx, \[rcx \+ .+?lea r15, \[rcx \+ .+?lock xadd"]}},
    "StarRoute_Miss": {
        "linux":"country jump query: uncached request","signature":"call rel32",
        "site":{"in":"StarRoute_Query","target":"StarRoute_Search","count":1,"index":0}},
    "StarRoute_Materialize": {
        "linux":"country jump path and cache writer","signature":"call rel32",
        "site":{"in":"StarRoute_Search","target":"CountryBypass_Finish","count":1,"index":0}},
    "StarRoute_Failure": {
        "linux":"country jump negative cache write","signature":"call rel32",
        "site":{"in":"StarRoute_Query","target":"CountryBypass_Emplace","count":1,"index":0}},
})


# Permission readers used only to validate one paired natural wormhole. None
# is a hook point: the first two use privately preserved registers.
FUNCTIONS.update({
    "WormLock_Discovered": {
        "linux":"CCountry: discovered bypass type", "signature":"validator",
        "call_in":{"from":"FleetSource_Slow","anchor":r"call ${BypassOnce_Tech}$",
                   "occurrence":0,"pick":"last_call_before","preceded_by":r"mov rdx, r11 \| mov rcx, rsi$"}},
    "WormLock_Explored": {
        "linux":"CCountry: explored bypass ID", "signature":"validator",
        "call_in":{"from":"BypassOnce_Explore","anchor":r"cmp byte ptr \[rax \+ \w+\], sil$",
                   "pick":"first_call_after","preceded_by":r"mov rdx, rbx \| mov rcx, r8$"}},
    "WormLock_Controller": {
        "linux":"CGalacticObject: resolve controlling country", "signature":"validator",
        "call_in":{"from":"FleetSource_Slow","anchor":r"call ${BypassOnce_Explore}$",
                   "occurrence":0,"pick":"first_call_after","preceded_by":r"mov rcx, rdi$"}},
    "WormLock_Source": {
        "linux":"Bypass source: resolve tagged reference", "signature":"validator",
        "call_in":{"from":"FleetSource_Slow","anchor":r"call ${BypassOnce_Explore}$",
                   "occurrence":0,"pick":"first_call_after","preceded_by":r"mov edx, dword ptr \[rbx \+ \w+\] \| mov ecx, dword ptr \[rbx \+ \w+\]$"}},
    "WormLock_Diplomacy": {
        "linux":"CCountry::GetRelation", "signature":"validator",
        "callee_of":{"from":"BypassOnce_Locked","tail_call":True,"require":[
            r"mov rcx, qword ptr \[rcx \+ \w+\] \| mov rax, qword ptr \[rcx\] \| call qword ptr \[rax \+ \w+\]",
            r"mov rcx, qword ptr \[rcx \+ \w+\] \| mov rdx, rdi \| add rcx, \w+ .* jmp 0x\w+"]}},
    "WormLock_Find": {
        "linux":"Diplomacy: find existing country relation", "signature":"validator",
        "tail_target":{"from":"WormLock_Diplomacy"}},
})


# Follow the relationship call shared with the lock logic and both trigger leaves.
# Closed borders may enter another rule: require the extra WormClosed guards
# and the effective HasBorders tree before allowing that branch.
FUNCTIONS.update({
    "WormTree_Exists": dict(linux="CExistsTrigger::ActualEvaluate", signature="validator", market_rule="leaf:exists"),
    "WormTree_Validate": dict(linux="CEventTarget validation on false exists", signature="validator",
        callee_of={"from":"WormTree_Exists","require":[
            r"test rsi, rsi .* mov rcx, rbx \| call 0x\w+ \| test rax, rax .* test rsi, rax",
            r"mov rdi, qword ptr \[rbx \+ \w+\] \| test rdi, rdi"]}),
    "WormTree_Mask": dict(linux="CEventTarget supported scopes", signature="validator",
        callee_of={"from":"WormTree_Validate","require":[
            r"mov r8, rcx \| mov edx, dword ptr \[rcx \+ \w+\] \| cmp edx, \w+",
            r"movzx eax, byte ptr \[rdx \+ rax \+ \w+\] \| mov ecx, dword ptr \[rdx \+ rax\*4 \+ \w+\]"]}),
    "WormTree_Closed": dict(linux="has_closed_borders = country", signature="validator",
        prefilter_bytes=[b"\x49\x8b\xd2\x4d\x8d\x41", b"\xc1\xe9\x0f\xf6\xc1\x01"],window=48,
        pattern=[(r"^lea rcx, \[r9 \+ ",""),(r"^call 0x",""),(r"^call 0x","${WormLock_Diplomacy}"),
                 (r"^mov ecx, dword ptr \[rax \+ ",""),(r"^shr ecx, 0xf$",""),(r"^xor r8d, r8d$","")],
        filters={"min_rdata_refs":1,"calls_total":4}),
    "WormTree_War": dict(linux="is_at_war_with = country", signature="validator",
        prefilter_bytes=[b"\x49\x8b\xd2\x4d\x8d\x41",b"\x0f\x95\xc0"], window=40,
        pattern=[(r"^lea rcx, \[r9 \+ ",""),(r"^call 0x",""),(r"^call 0x","${WormLock_Diplomacy}"),
                 (r"^cmp dword ptr \[rax \+ \w+\], 0$",""),(r"^setne al$","")],
        filters={"min_rdata_refs":1,"calls_total":3}),
    "WormTree_Country": dict(linux="CEventTarget country argument", signature="validator",
        common_callee={"of":["WormTree_Closed","WormTree_War"],"calls":["CEventTarget_GetScope"]}),
})


# One native and one selected script path below has_closed_borders.
# These are additional witnesses, not detours.
FUNCTIONS.update({
    "WormClosed_MayClose": dict(linux="CCountry::CanControlAccessFor", signature="validator",
        callee_of={"from":"WormTree_Closed","calls":["WormLock_Diplomacy"],
                   "require":[r"shr eax, 8 .* call 0x\w+ \| test al, al .* shr eax, 5"]}),
    "WormClosed_HasBorders": dict(linux="CGameRules::HasBorders", signature="validator",
        callee_of={"from":"WormClosed_MayClose","calls":{"CGameRules_Lookup":1,"CScriptedRule_Evaluate":1}}),
    "WormClosed_Federation": dict(linux="CCountry federation (including overlord)",signature="validator",
        callee_of={"from":"WormClosed_MayClose","calls_total":0,"require":[
            r"call qword ptr \[rax \+ 8\] \| test al, al",
            r"mov r8d, dword ptr \[rax \+ \w+\] \| mov eax, r8d \| and eax, 0xffffff"]}),
    "WormClosed_Pact": dict(linux="Agreement border policy",signature="validator",
        callee_of={"from":"WormClosed_MayClose","calls_total":0,"require":[
            r"cmp dword ptr \[rdx \+ \w+\], 0 .* cmp eax, edi .* cmp dword ptr \[rdx \+ \w+\], ecx",
            r"movzx eax, byte ptr \[r8 \+ \w+\]"]}),
    "WormClosed_Nomad": dict(linux="is_nomadic country predicate",signature="validator",
        prefilter_bytes=[b"\xc1\xea\x0b\x80\xe2\x01\x41\x3a\x90"],window=14,
        pattern=[(r"^mov r8, rcx$",""),(r"^mov rcx, rdx$",""),(r"^call 0x",""),
                 (r"^mov edx, dword ptr \[rax \+ ",""),(r"^shr edx, 0xb$",""),
                 (r"^cmp dl, byte ptr \[r8 \+ ",""),(r"^sete al$","")],
        filters={"min_rdata_refs":1,"calls_total":1})
})


# Use the actual consumer of each call, not an occurrence index among all
# SetDefaultShipDesigns callers. Only the call sites are public.
def _birth_default_sites():
    def root(label, **rule):
        FUNCTIONS["Birth_"+label] = dict(linux=label, signature="Win64", emit=False, **rule)

    root("GiveTechnology", caller_of={
        "of": "Auto_Defaults", "calls": {"Auto_Defaults": 1, "Research_Completed": 1},
        "require": [r"inc ebx \| cmp ebx, 3 .*shr eax, 0xc \| test al, 1 .*"
                    r"mov rcx, rdi \| call ${Auto_Defaults} \| and dword ptr .*0xffffefff"]})
    root("TechModuleInit", caller_of={
        "of": "Auto_Defaults", "calls": {"Auto_Defaults": 1},
        "require": [r"inc r14d \| cmp r14d, 3 .*mov rcx, qword ptr \[rbx \+ \w+\] \| xor r8d, r8d .*"
                    r"call ${Auto_Defaults} \| mov rcx, qword ptr \[rbx \+ \w+\] .*jmp ${Research_Nation}"]})
    root("TechModuleThunk", caller_of={
        "of": "Birth_TechModuleInit", "via_jmp": True, "min_rdata_refs": 1,
        "require": [r"mov rdx, qword ptr \[rbx \+ \w+\] .*lea rcx, \[rdx \+ \w+\] .*"
                    r"xor edx, edx .*pop rbx \| jmp ${Birth_TechModuleInit}"]})
    root("ResearchEvent", default_target=("call", "Birth_TechModuleInit", 2, 10))
    root("CreateCountry", caller_of={
        "of": "Auto_Defaults", "calls": {"Auto_Defaults": 1}, "min_rdata_refs": 1,
        "require": [r"mov rcx, r13 \| call 0x\w+ \| cmp byte ptr \[r15 \+ \w+\], 0 \| jne 0x\w+ \| "
                    r"cmp byte ptr \[r15 \+ \w+\], 0 \| je 0x\w+ \| xor r8d, r8d \| lea edx, \[r8 \+ 1\] "
                    r"\| mov rcx, r13 \| call ${Auto_Defaults} \| mov rcx, r13"]})
    root("InitModules", callee_of={
        "from": "Birth_CreateCountry", "calls": {"CRandomLog_Get": 1},
        "require": [r"call qword ptr \[rax \+ \w+\] \| test al, al \| je 0x\w+ \| mov rax, qword ptr \[rdi\] "
                    r"\| mov rcx, rdi \| call qword ptr \[rax \+ \w+\] \| add rbx, 8 \| cmp rbx, rsi"]})

    # The constructor and failed deserialization must load the same null
    # personality. Reject any disagreement with the serializer's field.
    for name, reg, after in (("CountryCtor", "rax", r"lea rcx, \[r14 \+ \w+\] \| call "),
                             ("CountryLoad", "rbx", r"cmp rdi, 0x10")):
        root(name, prefilter=["${ent:CCountry::personality}"], window=2, pattern=[(r".+", "")],
             filters={"require": [r"mov " + reg + r", qword ptr \[rip \+ \w+\] \| mov qword ptr "
                                  r"\[r14 \+ ${ent:CCountry::personality}\], " + reg + r" \| " + after]})
    root("PersonalityCtor", prefilter_bytes=[bytes.fromhex("41 b8 13 00 00 00 48 8d 15")],
         window=240, pattern=[(r"mov ebp, edx$", ""), (r"mov dword ptr \[rdi \+ \w+\], ebp$", ""),
                              (r"mov r8d, 0x13$", ""), (r"lea rdx, \[rip", ""), (r"call ${CString_Assign}$", "")])
    root("NullPersonality", caller_of={
        "of": "Birth_PersonalityCtor", "min_rdata_refs": 1,
        "require": [r"mov edx, 0xffffffff \| mov rcx, rbx \| call ${Birth_PersonalityCtor} .*"
                    r"mov qword ptr \[rbx\], rax .*mov byte ptr \[rip \+ \w+\], 1"]})

    for label, parent, target, n in (
        ("Give", "GiveTechnology", "Auto_Defaults", 1),
        ("Tech", "TechModuleInit", "Auto_Defaults", 1),
        ("Final", "CreateCountry", "Auto_Defaults", 1),
        ("Modules", "CreateCountry", "Birth_InitModules", 1),
        ("TechEvent", "TechModuleInit", "Birth_ResearchEvent", 3),
    ):
        FUNCTIONS["AutoDefault_Birth"+label] = dict(linux=parent+" -> "+target, signature="call "+target,
            site={"in": "Birth_"+parent, "target": target, "index": 0, "count": n})
    FUNCTIONS["AutoDefault_BirthTechInit"] = dict(linux="InitModules: module initializer",
        signature="virtual call", site={"in": "Birth_InitModules", "before": 3, "after": 1,
            "indirect": r"mov rax, qword ptr \[rdi\] \| mov rcx, rdi @ call qword ptr \[rax \+ \w+\] \| add rbx, 8"})


_birth_default_sites()


# T78 opinion. Add after _market_rule_entries, before main(). These are
# locator entries: no opinion answer or game object is exported by them.
FUNCTIONS.update({
    "Opinion78_Priority": {
        "linux":"CCountryAI::RandomizePriority(CCountry const*)",
        "signature":"void (*)(void*, const void*)",
        "strings":["Changed %u priority to %u from %d to %d"],
        "filters":{"calls":{"CCountry_CalcOurOpinionOfOther":2}},
    },
    "Opinion78_Scan": {
        "linux":"military policy, directed relation-strategy scan",
        "signature":"void (*)(void*, const void*, void*)",
        "caller_of":{"of":"Opinion78_Priority","calls":{"Opinion78_Priority":1},
                     "require":[r"mov rdx, r13 \| mov rdi, qword ptr \[rbp .*?\] \| mov rcx, rdi \| call 0x",
                                r"mov rax, qword ptr \[r15 .*?\] \| mov rcx, qword ptr \[rax \+ rcx\*8\] \| mov edx, dword ptr \[rcx "]},
    },
    "Opinion78_Relation": {
        "linux":"CAIMilitaryMinister::CreateRelationStrategyData(bool)",
        "signature":"void (*)(void*, bool)",
        "prefilter_bytes":[bytes.fromhex("4d 8b c4 49 8b d5 ff 50 08 88 5e 50 84 db")],
        "window":58,
        "pattern":[(r"movzx ebx, dl$",""),(r"mov byte ptr \[rdx\], 1$",""),
                   (r"mov r8, r12$",""),(r"mov rdx, r13$",""),
                   (r"call qword ptr \[rax \+ 8\]$",""),(r"mov byte ptr \[rsi .*","bl")],
    },
    "Opinion78_Clause": {
        "linux":"opinion modifier: test the trigger on a country scope",
        "signature":"uint8_t (*)(const void*,void*)",
        "callee_of":{"from":"CCountry_CalcOurOpinionOfOtherNoScopeCopy",
                     "require":[r"mov rcx, qword ptr \[rsi .*?\] \| mov rax, qword ptr \[rcx\] \| mov rdx, r14 \| call qword ptr \[rax \+ 8\] \| movzx esi, al"]},
    },
    "Opinion78_ScopeValid": {
        "linux":"CEventScope::IsValid() const",
        "signature":"bool (*)(const void*)",
        "call_in":{"from":"CContextTrigger_Evaluate","call_index":1},
    },
    "Opinion78_GetCountry": {
        "linux":"scope country getter, preserves r8/r9 privately",
        "signature":"locator only, not hookable",
        "call_in":{"from":"CIsCountryTypeTrigger_ActualEvaluate","call_index":0},
    },
    "Opinion78_Nomad": {
        "linux":"is_nomadic ActualEvaluate",
        "signature":"boolean leaf; keeps the trigger in r8 across GetCountry",
        "prefilter_bytes":[bytes.fromhex("80 e2 01 41 3a 90 20 02 00 00 0f 94 c0")],
        "pattern":[(r"mov r8, rcx$",""), (r"mov rcx, rdx$",""), (r"call 0x",""),
                   (r"mov edx, dword ptr \[rax ",""), (r"shr edx, 0xb$",""),
                   (r"and dl, 1$",""), (r"cmp dl, byte ptr \[r8 ",""), (r"sete al$","")],
        "window":12, "filters":{"calls":{"Opinion78_GetCountry":1}},
    },
    "Opinion78_CountryMember": {
        "linux":"CCountry secondary interface following IsValid",
        "signature":"locator", "emit":False,
        "prefilter_bytes":[bytes.fromhex("55 41 54 41 55 41 56 41 57 48 8d 6c 24"),bytes.fromhex("4c 8b f9 48 83 3d")],
        "window":24,
        "pattern":[(r"^mov r15, rcx$",""),(r"^add rcx, -0x[0-9a-f]+$",""),(r"^call 0x",""),
                   (r"^lea rcx, \[r15 - 0x[0-9a-f]+\]$",""),(r"^call 0x",""),(r"^mov rcx, qword ptr \[r15 \+ ",""),
                   (r"^call qword ptr \[rax \+ ",""),(r"^test al, al$","")],
        "filters":{"min_rdata_refs":2},
    },
    "Opinion78_ScanCall": {
        "linux":"military relation strategy calls policy slot", "signature":"virtual call",
        "site":{"in":"Opinion78_Relation","before":2,"after":2,
                "indirect":r"mov r8, r12 \| mov rdx, r13 @ call qword ptr \[rax \+ 8\] \| mov byte ptr \[rsi .*?\], bl \| test bl, bl"},
    },
    "Opinion78_Run": {
        "linux":"opinion clause trigger evaluation", "signature":"virtual call",
        "site":{"in":"Opinion78_Clause","before":2,"after":1,
                "indirect":r"mov rax, qword ptr \[rcx\] \| mov rdx, r14 @ call qword ptr \[rax \+ 8\] \| movzx esi, al"},
    },
    "Opinion78_ClauseCall": {
        "linux":"triggered definitions (not the earlier special modifier)", "signature":"call rel32",
        "site":{"in":"CCountry_CalcOurOpinionOfOtherNoScopeCopy","target":"Opinion78_Clause","count":2,"index":1},
    },
})
for _op78key,_op78index in (("Cache",0),("Direct",1)):
    FUNCTIONS["Opinion78_"+_op78key]=dict(linux="priority to directed opinion ("+_op78key+")",
        signature="call rel32",site={"in":"Opinion78_Priority","target":"CCountry_CalcOurOpinionOfOther","count":2,"index":_op78index})
for _op78key,_op78token in (("Ethic","has_ethic"),("Personality","has_ai_personality")):
    FUNCTIONS["Opinion78_"+_op78key]=dict(linux=_op78token+" ActualEvaluate",
        signature="boolean trigger body; do not wrap private calls",market_rule="leaf:"+_op78token)

# Proof context only. Identify the joined fleet phase through its serial fallback.
# Its manager is a locator, not an exported entry. No interior worker site.
FUNCTIONS["FleetSource_CheckSystem"]["emit"] = True
FUNCTIONS.update({
    "Proof_Outer": {
        "linux": "Fleet movement before aura", "signature": "locator", "emit": False,
        "call_in": {"from": "CGameState_MicroUpdate", "anchor": r"^call ${AuraFleet_Update}$",
                    "pick": "last_call_before"}},
    "Proof_Dispatch": {
        "linux": "Fleet movement: joined parallel manager pass",
        "signature": "Win64 (descriptor, closure, scheduler, extra)",
        "callee_of": {"from": "Proof_Outer", "max_callers": 1,
                      "calls": {"CPdxTask_Wait": 1, "CRandomLog_Get": 1}, "require": [
                          r"idiv dword ptr \[rcx \+ \w+\] .*cmp ebp, 1 \| je",
                          r"call ${CPdxTask_Wait} \| add rdi, 8 \| cmp rdi, rsi \| jne",
                          r"movsxd rdx, ebx \| mov rax, qword ptr \[r14\] .*inc ebx \| cmp ebx, edi \| jne"]}},
    "Proof_Manager": {
        "linux": "CFleetMovementManager::UpdateFleetMovementDontReadOthers", "signature": "locator", "emit": False,
        "callee_of": {"from": "Proof_Dispatch", "min_callers": 2, "require": [
            r"mov rbx, rcx \| mov rcx, qword ptr \[rcx \+ \w+\] \| call 0x\w+ \| test al, al",
            r"shr eax, 9 \| test al, 1 .*shr ecx, 5 \| test cl, 1",
            r"movsxd rsi, dword ptr \[rbx \+ \w+\] .*lea eax, \[rsi - 2\] \| cmp eax, 1"]}},
    "Proof_Worker": {
        "linux": "Fleet movement: claim and run manager blocks", "signature": "Win64 (callable)",
        "caller_of": {"of": "Proof_Manager", "calls": {"Proof_Manager": 1}, "require": [
            r"lock xadd dword ptr \[r14\], ebx \| cmp ebx, ebp \| jge",
            r"lea eax, \[rbx \+ r12\] \| cmp eax, ebp \| mov edi, ebp \| cmovl edi, eax",
            r"movsxd rdx, ebx \| mov dword ptr \[rax \+ \w+\], ebx .*call ${Proof_Manager} \| inc ebx",
            r"cmp edi, ebp \| je .*mov ebx, r12d \| lock xadd dword ptr \[r14\], ebx \| cmp ebx, ebp \| jl"]}},
    "Proof_dispatch": {
        "linux": "Proof_Outer -> Proof_Dispatch", "signature": "call rel32",
        "site": {"in": "Proof_Outer", "target": "Proof_Dispatch", "count": 1, "index": 0}},
    "Proof_find": {
        "linux": "CFleetPath_Create -> FleetBypass_FindPath", "signature": "call rel32",
        "site": {"in": "CFleetPath_Create", "target": "FleetBypass_FindPath", "count": 1, "index": 0}},
    "Proof_edge": {
        "linux": "FleetBypass_Search -> FleetBypass_ValidateEdge", "signature": "call rel32",
        "site": {"in": "FleetBypass_Search", "target": "FleetBypass_ValidateEdge", "count": 1, "index": 0}},
})


def _name_ids():
    # Use the consumers, never the address order of the specializations.
    def body(linux, sig, head, *ops):
        return dict(linux=linux, signature=sig, prefilter_bytes=[bytes.fromhex(head)],
                    pattern=[("^" + re.escape(op) + "$", "") for op in ops], window=160)
    probe = ("mov rsi, r9", "movzx eax, word ptr [r9]", "cmp ax, word ptr [r11 + 8]", "add r11, 0x18")
    save = "void (*)(void*, uint16_t, const void*)"
    get_target = "const void* (*)(const void*, uint16_t)"
    # Has and Clear share the complete 16-bit hash/probe, then diverge.
    lookup = ("movsxd r11, dword ptr [rcx + 0x1c]", "mov rbx, qword ptr [rcx + 0x10]",
              "movzx eax, dl", "xor eax, 0x811c9dc5", "mov word ptr [rsp + 0x10], dx",
              "imul r8d, eax, 0x1000193", "movzx eax, byte ptr [rsp + 0x11]",
              "imul eax, eax, 0x1000193", "cmp dx, word ptr [rax + 8]",
              "add rax, 0x18", "cmp byte ptr [rax + 4], 0xff")
    def scope(tooltip, offset):
        return body("CEventScope::SaveEventTarget" + tooltip, save, "4d 6b c2 2e",
                    "mov rdi, r8", "movzx ebx, dx", "mov rax, qword ptr [rcx + 0x38]",
                    "mov rcx, qword ptr [rax + " + offset + "]", "imul r8, r10, 0x2e",
                    "cmp word ptr [rcx + 0x2c], bx", "add rcx, 0x2e")
    def scope_get(tooltip, data, count):
        return body("CEventScope::GetSavedEventTarget" + tooltip, get_target, "66 39 50 2c",
                    "mov rax, qword ptr [rcx + 0x38]", "mov rcx, qword ptr [rcx + 0x48]",
                    "mov rax, qword ptr [rcx + " + data + "]", "movsxd rcx, dword ptr [rcx + " + count + "]",
                    "imul r8, rcx, 0x2e", "cmp word ptr [rax + 0x2c], dx", "add rax, 0x2e")
    return {
        "NameId_Create": body("CPdxIntegerFlags::CreateFlagIndex", "uint16_t* (*)(uint16_t*, const void*)",
            "0f b7 43 38", "mov r9, qword ptr [rdx + 0x20]", "mov r8, qword ptr [rdx + 0x28]",
            "lea rdi, [rdx + 0x10]", "movzx eax, word ptr [rbx + 0x38]", "mov ecx, 0xffff"),
        "NameId_Variable": body("CVariables map: emplace from key and fixed point",
            "void* (*)(void*, void*, uint32_t, const uint16_t*, const int64_t*)", "66 41 3b 43 08",
            *probe, "mov word ptr [r11 + 8], ax", "mov rax, qword ptr [rbp + 0x30]",
            "mov qword ptr [r11 + 0x10], rcx", "mov byte ptr [rdx + 8], 1"),
        "NameId_VariableCopy": body("CVariables map: emplace from source pair",
            "void* (*)(void*, void*, uint32_t, const void*)", "66 41 3b 43 08",
            *probe, "movups xmm0, xmmword ptr [r9]", "movups xmmword ptr [r11 + 8], xmm0",
            "mov byte ptr [rdx + 8], 1"),
        "NameId_VarGet": body("CVariables::GetVariable", "int64_t* (*)(const void*, int64_t*, uint16_t)",
            "66 44 3b 40 08", "movsxd rbx, dword ptr [rcx + 0x1c]", "mov rdi, qword ptr [rcx + 0x10]",
            "movzx eax, r8b", "xor eax, 0x811c9dc5", "mov word ptr [rsp + 0x18], r8w",
            "imul r9d, eax, 0x1000193", "movzx eax, byte ptr [rsp + 0x19]",
            "imul eax, eax, 0x1000193", "cmp r8w, word ptr [rax + 8]", "add rax, 0x18",
            "cmp byte ptr [rax + 4], 0xff", "mov qword ptr [rdx], 0", "mov rax, rdx"),
        "NameId_VarHas": body("CVariables::HasVariable", "bool (*)(const void*, uint16_t)",
            "66 3b 50 08", *lookup, "setne al"),
        "NameId_VarClear": body("CVariables::ClearVariable", "void (*)(void*, uint16_t)",
            "66 3b 50 08", *lookup, "cmp byte ptr [rax + 0x1c], 1", "mov word ptr [rdx - 0x30], cx",
            "mov byte ptr [rax + 4], 0", "dec dword ptr [r10 + 0x18]"),
        "NameId_VarRead": body("CVariables::ReadMember(CReader&, int)", "void (*)(void*, void*, int)",
            "48 8b 92 88 02 00 00 48 8d 4d 58", "mov rbx, rdx", "lea rax, [rcx + 8]", "mov rdx, qword ptr [rdx + 0x288]",
            "cmp byte ptr [rdx + r8], 0", "movzx eax, word ptr [rbx + 0x38]", "mov ecx, 0xffff",
            "xor eax, 0x811c9dc5", "imul r8d, eax, 0x1000193", "mov qword ptr [rax + 0x10], rcx"),
        "NameId_Global": body("CGameState::SaveEventTargetToArray", save, "66 46 39 4c 11 2c",
            "mov r11, r8", "movzx r9d, dx", "imul rsi, rax, 0x2e",
            "cmp word ptr [rcx + r10 + 0x2c], r9w", "cmp word ptr [r10 + 0x2c], r9w"),
        "NameId_TargetGet": body("CGameState::GetSavedEventTargetFromArray", get_target,
            "66 42 39 54 10 2c", "movsxd rax, dword ptr [rcx + 0x14]", "mov r11, qword ptr [rcx + 8]",
            "imul r9, rax, 0x2e", "cmp word ptr [rax + r10 + 0x2c], dx", "cmovb r10, rcx",
            "cmp dx, word ptr [rcx + 0x2c]", "imul rax, rax, 0x2e", "add rax, r11"),
        "NameId_TargetClear": body("CGameState::ClearSavedEventTargetFromArray", "void (*)(void*, uint16_t)",
            "66 42 39 5c 09 2c", "movzx ebx, dx", "mov word ptr [rsp + 0x4c], bx",
            "movsxd r11, dword ptr [rcx + 0x14]", "imul r10, r11, 0x2e",
            "cmp word ptr [rcx + r9 + 0x2c], bx", "cmovb r9, rdx", "cmp bx, word ptr [r9 + 0x2c]",
            "lea eax, [r11 - 1]", "mov dword ptr [rbp + 0x14], eax"),
        "NameId_ScopeGet": scope_get("", "8", "0x14"),
        "NameId_ScopeTipGet": scope_get("Tooltip", "0x20", "0x2c"),
        "NameId_Local": scope("", "8"),
        "NameId_Tooltip": scope("Tooltip", "0x20"),
        "NameId_Insert": body("CPdxArray<CSavedEventTarget>::InsertAtEmplace",
            "void* (*)(void*, int, const void*)", "4d 6b f6 2e", "mov rbx, r8", "movsxd r14, edx",
            "imul r14, r14, 0x2e", "movzx eax, word ptr [rbx + 0x2c]", "mov word ptr [r14 + rbp + 0x2c], ax"),
        "NameId_Range": body("CEventScope::Copy target array insert",
            "void (*)(void*, int, const void*, int)", "48 6b f3 2e", "mov r14, rcx", "mov r12, r8",
            "movsxd r15, r9d", "movsxd rbx, edx", "imul rsi, rbx, 0x2e", "imul r8, r15, 0x2e"),
    }


FUNCTIONS.update(_name_ids())


def _checked_name_helper(im, spec, ctx):
    """Prove the return protocol on all variable writes. The other path
    never consumes the reference returned by InsertAtEmplace."""
    matches = match_pattern(im, spec, ctx)
    if len(matches) != 1:
        return matches
    f, key = matches[0], spec["name_guard"]
    calls, jumps = call_index(im)
    edges = calls.get(f, [])
    tails = jumps.get(f, [])
    if rdata_slots(im, f) or (len(edges), len(tails)) != {
        "Variable": (5, 0), "VariableCopy": (2, 0), "Range": (2, 0), "Insert": (38, 1)
    }[key]:
        return []
    for pc in edges:
        parent = im.primary(im.fn_of(pc))
        if parent == f:
            continue  # re-insertion after growth; same parameters
        after = list(im.md.disasm(im.img[pc+5:pc+37], im.ib+pc+5))
        if len(after) < 2:
            return []
        if key == "Variable":
            before = [i for i in fn_body(im, parent) if i.address < im.ib+pc][-5:]
            dst = [i for i in before if i.mnemonic == "lea" and i.op_str.startswith("rdx, [")]
            test, jump = after[:2]
            if (len(dst) != 1 or test.mnemonic != "cmp" or not test.op_str.startswith("byte ptr [") or
                    not test.op_str.endswith(", 0") or jump.mnemonic != "jne" or
                    test.operands[0].mem.base != dst[0].operands[1].mem.base or test.disp != dst[0].disp + 8):
                return []
            # Exactly the caller's store to the old bucket must be skipped.
            live = [i for i in after[2:] if i.address < jump.operands[0].imm]
            if not live or not any(i.mnemonic == "mov" and i.op_str.startswith("qword ptr [rax + ") for i in live):
                return []
        elif key == "VariableCopy":
            if after[0].mnemonic != "dec" or after[0].op_str != "edi":
                return []
        elif key == "Range":
            if parent != resolve("CEventScope_Copy", ctx) or after[0].mnemonic != "nop":
                return []
        elif key == "Insert":
            use = after[1] if after[0].mnemonic == "nop" else after[0]
            if not (use.mnemonic == "jmp" or (use.mnemonic == "mov" and use.op_str.startswith("rbx, qword ptr [rsp"))):
                return []
    return matches


for _key in ("Variable", "VariableCopy", "Range", "Insert"):
    FUNCTIONS["NameId_" + _key]["name_guard"] = _key


# For functions.py before main(): independent of the guard.
FUNCTIONS.update({
    "NameId_InitBase": {
        "linux": "CGameApplication::InitBase", "signature": "void (*)(void*)",
        "strings": ["gfx/cursors/normal.cur", "gfx/cursors/attack_move.ani", "maintheme"],
        "require": [r"mov r15, rcx .*xor r13d, r13d"],
    },
    "NameId_InitGame": {
        "linux": "CGameApplication::InitGame", "signature": "void (*)(void*)",
        "strings": ["common/scripted_variables", "common/achievements.txt", "gfx/FX/blit.shader"],
        "require": [r"mov r15, rcx .*xor r13d, r13d .*movups xmmword ptr \[rax\], xmm0"],
    },
})

# functions.py: insert before main(). The Assign and PostValidate bodies are
# shared with flags and event targets; these are NOT variable-only functions.
def _variable_class_functions():
    def body(name, sig, needle, *ops):
        return dict(linux=name, signature=sig, prefilter_bytes=[bytes.fromhex(needle)],
                    pattern=[("^" + re.escape(op) + "$", "") for op in ops], window=220)

    def assign(kind, needle, key, context, base, target):
        return body(kind + "::Assign(CToken const&, EScopeType)",
                    "bool (*)(void*, const void*, uint64_t)", needle,
                    "mov rsi, r8", "mov r15, rcx", "mov rdi, qword ptr [rdx + 0x10]",
                    "lea r14, [rcx + " + context + "]",
                    "lea r8, [r15 + " + target + "]", "lea rdx, [r15 + " + base + "]",
                    "mov qword ptr [rsp + 0x20], r14", "mov r9, rsi", "test al, al",
                    "movzx eax, word ptr [rbx + 0x38]", "mov ecx, 0xffff",
                    "mov rcx, qword ptr [rbp + 0x40]", "mov word ptr [rcx + " + key + "], ax", "mov al, 1")

    def validate(kind, needle, key, length):
        return body(kind + "::PostValidate() const", "bool (*)(const void*)", needle,
                    "cmp qword ptr [rcx + " + length + "], 0", "movzx eax, word ptr [rcx + " + key + "]",
                    "lea rdx, [rax + rax*2]", "shl rdx, 4", "cmp qword ptr [rdx + 0x20], 0",
                    "call qword ptr [rax + 0xf0]", "xor al, al", "mov al, 1")

    return {
        "NameClass_AssignEffect": assign("Flag effect", "4d 8d 87 f8 00 00 00 49 8d 97 c8 00 00 00",
                                         "0xc0", "0x28", "0xc8", "0xf8"),
        "NameClass_AssignTrigger": assign("CFlagTrigger", "4d 8d 87 58 02 00 00 49 8d 97 28 02 00 00",
                                          "0x220", "0x40", "0x228", "0x258"),
        "NameClass_ValidateEffect": validate("Flag effect", "48 83 b9 e8 00 00 00 00 75 3e 0f b7 81",
                                              "0xc0", "0xe8"),
        "NameClass_ValidateTrigger": validate("CFlagTrigger", "48 83 b9 48 02 00 00 00 75 3e 0f b7 81",
                                               "0x220", "0x248"),
        "NameClass_Parse": body("ReadAsDynamicFlag(CString const&, CString&, CEventTarget&, EScopeType, CString const&)",
                                "bool (*)(const void*, void*, void*, uint64_t, const void*)",
                                "4d 8b e1 4d 8b e8 4c 8b fa 48 8b f1",
                                "mov r12, r9", "mov r13, r8", "mov r15, rdx", "mov rsi, rcx",
                                "mov r8, qword ptr [rcx + 0x20]", "lea r14, [rcx + 0x10]",
                                "mov edx, 0x40", "sub rbx, rdi", "cmp ebx, -1",
                                "lea r8d, [rbx + 1]", "mov r8, r12"),
    }


FUNCTIONS.update(_variable_class_functions())

# Insert before functions.py main(), after the 77a rules.
def _variable_map_rules():
    def body(label, sig, head, *ops):
        return dict(linux=label, signature=sig, prefilter_bytes=[bytes.fromhex(head)],
                    pattern=[("^" + re.escape(op) + "$", "") for op in ops], window=320)

    def at(label, sig, parent, index, emit=True):
        return dict(linux=label, signature=sig, call_in={"from": "VMap_" + parent,
                                                          "call_index": index}, emit=emit)

    var = "CVariables::"
    d = "movsxd r11, dword ptr [rcx + 0x1c]"
    eq = "cmp dx, word ptr [rax + 8]"
    op = "48 89 5c 24 08 4c 63 59 1c 4c 8b d1 48 8b 59 10"
    result = {
        "Read": body(var + "ReadMember", "void (*)(void*, void*, int)", "48 8b 92 88 02 00 00",
                     "lea rax, [rcx + 8]", "mov rdx, qword ptr [rdx + 0x288]",
                     "mov rdx, qword ptr [rbx + 0x48]", "movzx eax, word ptr [rbx + 0x38]",
                     "mov ecx, 0xffff", "imul r8d, eax, 0x1000193"),
        "Write": body(var + "WriteMembers", "void (*)(const void*, void*)",
                      "48 89 54 24 10 55 56 57 41 54 41 55 41 56 41 57 b8 90 10 00 00",
                      "movsxd rcx, dword ptr [rcx + 0x18]", "mov rdx, qword ptr [r9 + 0x10]",
                      "movzx eax, word ptr [rbx + 8]", "mov r8, qword ptr [rbx + 8]",
                      "mov rdx, qword ptr [rbx]", "mov rcx, r13"),
        "Get": body(var + "GetVariable", "int64_t* (*)(const void*, int64_t*, uint16_t)",
                    "48 63 59 1c 4c 8b d9 48 8b 79 10 4c 8b d3",
                    "movzx eax, r8b", "cmp r8w, word ptr [rax + 8]", "mov qword ptr [rdx], 0",
                    "mov rcx, qword ptr [rax + 0x10]", "mov qword ptr [rdx], rcx"),
        "Has": body(var + "HasVariable", "bool (*)(const void*, uint16_t)", op,
                    d, eq, "cmp byte ptr [rax + 4], 0xff", "setne al"),
        "Set": body(var + "SetVariable", "void (*)(void*, uint16_t, int64_t)",
                    "4c 89 44 24 18 66 89 54 24 10 48 83 ec 48",
                    "mov word ptr [rsp + 0x10], dx", "add rcx, 8",
                    "imul r8d, eax, 0x1000193", "mov qword ptr [rax + 0x10], rcx"),
        "Clear": body(var + "ClearVariable", "void (*)(void*, uint16_t)", op, d, eq,
                      "cmp byte ptr [rax + 4], 0xff", "mov word ptr [rdx - 0x30], cx",
                      "dec dword ptr [r10 + 0x18]"),
        "Print": body(var + "PrintValues", "void (*)(const void*, void*, bool)",
                      "45 0f b6 e8 4c 8b e2 4c 8b c9",
                      "movzx r13d, r8b", "mov r10, qword ptr [rcx + 0x10]",
                      "mov rdx, qword ptr [rsi + 0x10]", "movzx ecx, word ptr [rsi + 8]",
                      "mov r8d, 2", "add rbx, 0x18"),
        "EraseMatching": body("Clear variables by name fragment", "void (*)(const void*, void*)",
                              "48 8b 5a 10 48 89 7c 24 50", "mov rbx, qword ptr [rdx + 0x10]",
                              "lea rsi, [rcx + 0xd0]", "movzx eax, word ptr [rbx + 8]",
                              "cmp eax, -1", "mov word ptr [rax - 0x30], cx",
                              "dec dword ptr [rbp + 0x18]"),
        "Copy": body("CVariables map copy", "void (*)(void*, const void*)",
                     "8b 7a 10 48 8b da 48 8b f1", "mov edi, dword ptr [rdx + 0x10]",
                     "divss xmm2, dword ptr [rcx + 0x1c]", "mov r8d, dword ptr [rbx]",
                     "lea r9, [rbx + 8]", "dec edi", "add rbx, 0x18"),
        "Grow": at("CVariables map allocation", "void (*)(void*, int)", "Copy", 2, False),
        "Alloc": at("CVariables map ::operator new[]", "void* (*)(size_t)", "Grow", 0),
        "Free": at("CVariables map ::operator delete[]", "void (*)(void*)", "Grow", 3),
        "Empty": at("CVariables shared empty storage", "void* (*)()", "Grow", 1),
        "Parse": at("Fixed point token parse", "int64_t* (*)(int64_t*, const char*)", "Read", 0),
        "WriteFixed": at("CWriter::Write variable", "void (*)(void*, const void*, int64_t)",
                         "Write", 11),
        "NewLine": at("Append missing newlines", "void (*)(void*, int)", "Print", 0),
        "Format": at("Fixed point to CString", "void* (*)(void*, int64_t)", "Print", 2),
        "Contains": at("CString substring search", "size_t (*)(const char*, size_t, size_t, const char*, size_t)",
                       "EraseMatching", 0),
    }
    return {"VMap_" + key: spec for key, spec in result.items()}


FUNCTIONS.update(_variable_map_rules())

# Append to functions.py before main, after NameId and NameClass rules.
def _name_width_functions():
    def rule(label, signature, needle, *ops):
        pattern = [("^" + (s if s.startswith("call $") else re.escape(s)) + "$", "") for s in ops]
        return dict(linux=label, signature=signature, prefilter_bytes=[bytes.fromhex(needle)],
                    window=230, pattern=pattern)

    def container(suffix, *ops):
        return rule("CEventScope variable lookup (" + suffix + ")", "key use only",
                    "0F B7 C2 3B 05", "mov rbx, rcx", "movzx eax, dx", "lea rdx, [rax + rax*2]",
                    "shl rdx, 4", "mov qword ptr [rsp + 0x50], 6", *ops, "lea rbx, [rax + 0x30]")

    return {
        "NameWidth_CreateDynamic": rule("CreateDynamicFlag", "uint16_t* (*)(uint16_t*, void*, const void*, const void*, const void*)",
            "B8 FF FF 00 00 66 89 01 4D 8B C8", "mov r15, r9", "mov r14, r8", "mov rsi, rdx",
            "mov rbx, rcx", "mov eax, 0xffff", "mov word ptr [rcx], ax", "cmp qword ptr [rsp + 0x60], 0",
            "call ${NameId_Create}", "movzx ecx, word ptr [rax]", "mov word ptr [rbx], cx"),
        "NameWidth_GetFlag": rule("CPdxIntegerFlags::GetFlagIndex", "uint16_t* (*)(uint16_t*, const void* view)",
            "0F B7 43 38 66 41 89 06", "movups xmm1, xmmword ptr [rdx]", "mov r14, rcx",
            "psrldq xmm0, 8", "movq rdx, xmm1", "movd r8d, xmm0", "cmp esi, dword ptr [rbx + 0x28]",
            "movzx eax, word ptr [rbx + 0x38]", "mov word ptr [r14], ax"),
        "NameWidth_ValueGet": rule("CVariableValue::GetVariableValue", "key use only",
            "48 8D 81 C0 01 00 00 EB", "cmp qword ptr [rcx + 0x1e8], 0", "lea rax, [rcx + 0x1c0]",
            "lea r9, [rcx + 0x1c8]", "call ${GetDynamicFlag}", "movzx esi, word ptr [rax]",
            "movzx edx, si", "call ${NameId_VarHas}", "call ${NameId_VarGet}"),
        "NameWidth_ValueRead": rule("CVariableValue::ReadVariable", "key use only",
            "0F B7 08 66 89 8F C0 01 00 00", "lea r8, [rdi + 0x1f8]", "lea rdx, [rdi + 0x1c8]",
            "call ${NameClass_Parse}", "call ${NameId_Create}", "movzx ecx, word ptr [rax]",
            "mov word ptr [rdi + 0x1c0], cx", "movzx eax, word ptr [rdi + 0x1c0]"),
        "NameWidth_Copy": rule("CCopyFlagsAndVariablesEffect variable copy", "key use only",
            "0F B7 53 08 66 89 94 24", "cmp byte ptr [rbx + 4], 0xff", "mov rax, qword ptr [rbx + 0x10]",
            "movzx edx, word ptr [rbx + 8]", "movzx eax, dl", "shr edx, 8", "imul r8d, edx, 0x1000193",
            "call ${NameId_Variable}", "mov qword ptr [rax + 0x10], rcx", "add rbx, 0x18"),
        "NameWidth_ContainerWrite": container("mutable", "cmp rcx, rbx", "mov rcx, rbx"),
        "NameWidth_ContainerRead": container("const", "cmp rax, rcx"),
    }


FUNCTIONS.update(_name_width_functions())

# Insert before functions.py main. Internal anchors for the value ID edits.
def _name_value_functions():
    def body(label, needle, *operations):
        return dict(linux=label, signature="variable value key only", emit=False,
                    prefilter_bytes=[bytes.fromhex(needle)], window=110,
                    pattern=[("^" + (s if s.startswith("call $") else re.escape(s)) + "$", "")
                             for s in operations])
    return {
        "NameValue_Move": body("CVariableValue ownership transfer",
            "0F B7 87 C0 01 00 00 66 89 83 C0 01 00 00",
            "mov rdi, rdx", "mov rbx, rcx", "add rdx, 8", "add rcx, 8",
            "lea rdx, [rdi + 0x1c8]", "lea rcx, [rbx + 0x1c8]",
            "lea rdx, [rdi + 0x1f8]", "lea rcx, [rbx + 0x1f8]",
            "lea rdx, [rdi + 0x398]", "lea rcx, [rbx + 0x398]",
            "mov dword ptr [rbx + 0x1a8], eax", "movzx eax, word ptr [rdi + 0x1c0]",
            "mov word ptr [rbx + 0x1c0], ax", "mov qword ptr [rdi + 0x1b0], rcx",
            "mov qword ptr [rdi + 0x1b8], rcx"),
        "NameValue_Init": body("CVariableValue default initialization",
            "B8 FF FF 00 00 66 89 83 C0 01 00 00 89 BB C8 01 00 00",
            "mov rbx, rcx", "mov qword ptr [rcx], rax", "add rcx, 8",
            "mov dword ptr [rbx + 0x1a8], 0x7fffffff", "mov qword ptr [rbx + 0x1b8], rdi",
            "mov eax, 0xffff", "mov word ptr [rbx + 0x1c0], ax", "mov dword ptr [rbx + 0x1c8], edi",
            "lea rcx, [rbx + 0x1f8]", "mov dword ptr [rbx + 0x398], edi"),
        "NameValue_Copy": body("CFixedPointVariableValue transferring constructor",
            "B8 FF FF 00 00 66 89 87 C0 01 00 00 89 B7 C8 01 00 00",
            "mov rdi, rcx", "mov qword ptr [rcx], rax", "add rcx, 8",
            "mov dword ptr [rdi + 0x1a8], 0x7fffffff", "mov qword ptr [rdi + 0x1b8], rsi",
            "mov eax, 0xffff", "mov word ptr [rdi + 0x1c0], ax", "mov dword ptr [rdi + 0x1c8], esi",
            "lea rcx, [rdi + 0x1f8]", "mov dword ptr [rdi + 0x398], esi",
            "mov rcx, rdi", "call $" "{NameValue_Move}", "mov qword ptr [rdi + 0x3c8], rax"),
        "NameValue_Range": body("CFixedPointVariableValue array range transfer",
            "4C 89 63 C8 66 89 7B D0 44 89 63 D8",
            "lea rbx, [r9 + 0x1f0]", "mov edi, 0xffff", "mov qword ptr [rbx - 0x1f0], r13",
            "mov qword ptr [rbx - 0x38], r12", "mov word ptr [rbx - 0x30], di",
            "mov dword ptr [rbx - 0x28], r12d", "lea rcx, [rbx + 8]",
            "lea rcx, [rbx - 0x1f0]", "call $" "{NameValue_Move}",
            "mov qword ptr [rbx + 0x1d8], rax", "lea rbx, [rbx + 0x3d0]", "mov edi, 0xffff"),
    }


FUNCTIONS.update(_name_value_functions())


# Verification-only exceptions. Do not whitelist a caller simply because it
# currently happened to pass a small key. Require the original narrow producer.
def _name_narrow(im, spec, ctx):
    if "_name_narrow" not in ctx:
        create = resolve("NameId_Create", ctx)
        st = resolve("VMap_Set", ctx)
        insert = resolve("NameId_Variable", ctx)
        slots = {}
        wide = 0
        legacy = []
        def recent(site, parent, count):
            ins = fn_body(im, parent)
            j = next(i for i, v in enumerate(ins) if v.address == im.ib + site)
            return ins[max(0, j-count):j]
        def called(i):
            return i.mnemonic == "call" and i.op_str == hex(im.ib+create)
        for site, parent in call_sites_to(im, st):
            seq = recent(site, parent, 4)
            if (len(seq) == 4 and called(seq[0]) and
                    all(i.mnemonic in ("mov", "movzx", "lea") for i in seq[1:]) and
                    [i.op_str for i in seq[1:] if i.op_str.startswith("edx,")] == ["edx, word ptr [rax]"]):
                legacy.append(site+5)
            elif any(i.mnemonic == "movzx" and i.op_str in ("edx, bx","edx, si") for i in seq):
                wide += 1
        if len(set(legacy)) == 20 and len(legacy) == 20 and wide == 20:
            slots.update({f"Set{n:02}": pc for n, pc in enumerate(sorted(legacy))})
        direct = []
        for site, parent in call_sites_to(im, insert):
            seq = recent(site, parent, 14)
            if (len(seq) == 14 and called(seq[0]) and seq[1].op_str == "r8d, word ptr [rax]" and
                    seq[2].op_str.startswith("word ptr [rbp + ") and seq[2].op_str.endswith(", r8w") and
                    seq[-2].op_str.startswith("r9, [rbp + ") and seq[-2].disp == seq[2].disp and
                    sum(i.mnemonic == "imul" and i.op_str.endswith(", 0x1000193") for i in seq) == 2):
                direct.append(site+5)
        if len(direct) == 1:
            slots["Local"] = direct[0]
        ctx["_name_narrow"] = slots
    pc = ctx["_name_narrow"].get(spec["name_narrow"])
    return [] if pc is None else [pc]


for _name in [f"Set{n:02}" for n in range(20)] + ["Local"]:
    FUNCTIONS["NameNarrow_" + _name] = dict(name_narrow=_name, site={},
        linux="CVariables legacy key: " + _name, signature="return PC of checked u16 write")



# Win 4.6.2 only. These sites depend on exact register and branch liveness.
# Locate by a unique byte string, verify the WHOLE parent (including branches
# to split tails); changing only an offset is not enough to re-enable a port.
_FLAG_BODIES = {
    "Dlc": ("5641574883ec38488bd9c74108ff", 14, 477, 0xA917248B),
    "Hash": ("40534883ec20418bd8894c243045", 0, 134, 0x1E9973B1),
    "Insert": ("458be04c8bf28b0d966672018bc1", 42, 914, 0xEA8DE8D4),
    "Reverse": ("5bc0f30f59055e616302f30f2cc0", 56, 465, 0x0B0C7B29),
    "Set": ("48895c240844894c242066895424", 0, 226, 0x9914B59A),
    "Clear": ("4863411c4533c94c8bd185c00f8e", 0, 164, 0xA5AE229B),
    "AppendKey": ("244848897c2450f30f59054029b6", 49, 292, 0x318D0943),
    "AppendDate": ("244848897c2450f30f5905206146", 49, 290, 0x940D1CF5),
    "AppendDays": ("89742438f30f59058ca04402f30f", 56, 303, 0xE8B87959),
    "PopDays": ("c1448bda4e8d0c8d00000000488d", 49, 125, 0x9D9DBE99),
    "SSet": ("81f8000000488d4c2440e8904729", 49, 148, 0x7F84B23E),
    "SClear": ("81f8000000488d4c2440e8104429", 49, 119, 0xF75D8622),
    "RSet": ("20574883ec40488d6928488bd94c", 14, 285, 0xCA80AD72),
    "RClear": ("20574883ec30488d7128488bd94c", 14, 195, 0x488B2E99),
    "RTimed": ("405556574881eca0010000488bf2", 0, 366, 0x9FC9328D),
    "STimed": ("6c2418565741564883ec30488b01", 7, 159, 0xF5AB0311),
    "SDate": ("405355565741564883ec304883b9", 0, 296, 0xCF183B8C),
    "Days": ("40534883ec304883b97804000000", 0, 236, 0x8C6EC90F),
    "Rel": ("20574883ec304883b94002000000", 14, 265, 0x3696983D),
    "RelBack": ("742418574883ec304883b9400200", 7, 271, 0x19A488D5),
    "ReadTimed": ("564157488bec4883ec704d8bf948", 21, 988, 0x6A9B0F0E),
    "ReadDate": ("564157488bec4883ec704d8bd14c", 21, 637, 0x07466BBE),
    "ReadDays": ("564157488bec4883ec70498bf148", 21, 749, 0xD4F945D9),
    "ReadRelation": ("300300004d8bf1488bfa4c8be941", 35, 970, 0x6DA24C9A),
    "ReadRelationCond": ("d0fdffff4881ec30030000498bf1", 28, 842, 0x048F75EE),
    "Load": ("0000488bfa4c8bf1488b524833c0", 28, 969, 0x3E1256ED),
    "Write": ("ec70010000488bf2488bd9486341", 28, 817, 0x72015E3D),
    "Copy": ("4881ecb0010000488bda4881c1c0", 21, 660, 0x25AF1224),
    "Equal": ("4056574883ec28488bf1488bfa8b", 0, 536, 0xFD9EBEF1),
    "Has": ("40534883ec304883b94802000000", 0, 164, 0xF54B11A9),
    "Text00": ("20498d53b8498d4b18e8331a5c01", 63, 379, 0x344791D6),
    "Text01": ("20498d53b8498d4b18e8b3185c01", 63, 379, 0x33139A14),
    "Text02": ("20498d53b8498d4b18e833175c01", 63, 379, 0x73BA26CC),
    "Text03": ("20498d53b8498d4b18e8b3155c01", 63, 379, 0x7CE53B30),
    "Text04": ("20498d53b8498d4b18e833145c01", 63, 379, 0x9E362676),
    "Text05": ("20498d53b8498d4b18e8b3125c01", 63, 379, 0x1FE8B282),
    "Text06": ("20498d53b8498d4b18e833115c01", 63, 379, 0x8C4C81EA),
    "Text07": ("20498d53b8498d4b18e8b30f5c01", 63, 379, 0xD2F39D7A),
    "Text08": ("20498d53b8498d4b18e8330e5c01", 63, 379, 0x565F30AC),
    "Text09": ("20498d53b8498d4b18e8b30c5c01", 63, 379, 0xD0A704DB),
    "Text10": ("20498d53b8498d4b18e8330b5c01", 63, 379, 0x150180EF),
    "Text11": ("ec60498bd8488bf14d85c00f84c5", 14, 381, 0x0D411395),
    "Text12": ("20498d53b8498d4b18e833085c01", 63, 379, 0x1672E766),
    "Text13": ("20498d53b8498d4b18e8b3065c01", 63, 379, 0x8AC3A107),
    "Text14": ("20498d53b8498d4b18e833055c01", 63, 379, 0x037FE6D4),
    "Text15": ("20498d53b8498d4b18e8b3035c01", 63, 379, 0x00BC7E36),
    "Text16": ("20498d53b8498d4b18e833025c01", 63, 379, 0xCB1C6996),
    "Text17": ("20498d53b8498d4b18e8b3005c01", 63, 379, 0xAB67F4E7),
    "Text18": ("20498d53b8498d4b18e833ff5b01", 63, 379, 0xABC2375E),
    "Text19": ("20498d53b8498d4b18e8b3fd5b01", 63, 379, 0xB485AC2E),
    "Text20": ("20498d53b8498d4b18e833fc5b01", 63, 379, 0x4BBE4825),
    "Text21": ("20498d53b8498d4b18e8b3fa5b01", 63, 379, 0xDDB094FF),
    "Text22": ("20498d53b8498d4b18e833f95b01", 63, 379, 0x8555B10C),
    "Text23": ("20498d53b8498d4b18e8b3f75b01", 63, 379, 0xF35441C4),
    "Text24": ("20498d53b8498d4b18e833f65b01", 63, 379, 0x5EFB4B38),
}
_FLAG_SITES = {
    "DlcRowSite": ("Dlc", 266),
    "LoadKeySite": ("Load", 101),
    "LoadRowSite": ("Load", 870),
    "WriteNameSite": ("Write", 80),
    "WriteValueSite": ("Write", 181),
    "CopyRowsSite": ("Copy", 79),
    "EqualRowsSite": ("Equal", 315),
    "EqualRowsMiss": ("Equal", 507),
    "DatePutSite": ("SDate", 146),
    "RelTestSite": ("Rel", 195),
    "BackTestSite": ("RelBack", 206),
    "DaysTestSite": ("Days", 92),
    "HasTestSite": ("Has", 99),
    "Text00Site": ("Text00", 156),
    "Text00Date": ("Text00", 297),
    "Text01Site": ("Text01", 156),
    "Text01Date": ("Text01", 297),
    "Text02Site": ("Text02", 156),
    "Text02Date": ("Text02", 297),
    "Text03Site": ("Text03", 156),
    "Text03Date": ("Text03", 297),
    "Text04Site": ("Text04", 156),
    "Text04Date": ("Text04", 297),
    "Text05Site": ("Text05", 156),
    "Text05Date": ("Text05", 297),
    "Text06Site": ("Text06", 156),
    "Text06Date": ("Text06", 297),
    "Text07Site": ("Text07", 156),
    "Text07Date": ("Text07", 297),
    "Text08Site": ("Text08", 156),
    "Text08Date": ("Text08", 297),
    "Text09Site": ("Text09", 156),
    "Text09Date": ("Text09", 297),
    "Text10Site": ("Text10", 156),
    "Text10Date": ("Text10", 297),
    "Text11Site": ("Text11", 163),
    "Text11Date": ("Text11", 299),
    "Text12Site": ("Text12", 156),
    "Text12Date": ("Text12", 297),
    "Text13Site": ("Text13", 156),
    "Text13Date": ("Text13", 297),
    "Text14Site": ("Text14", 156),
    "Text14Date": ("Text14", 297),
    "Text15Site": ("Text15", 156),
    "Text15Date": ("Text15", 297),
    "Text16Site": ("Text16", 156),
    "Text16Date": ("Text16", 297),
    "Text17Site": ("Text17", 156),
    "Text17Date": ("Text17", 297),
    "Text18Site": ("Text18", 156),
    "Text18Date": ("Text18", 297),
    "Text19Site": ("Text19", 156),
    "Text19Date": ("Text19", 297),
    "Text20Site": ("Text20", 156),
    "Text20Date": ("Text20", 297),
    "Text21Site": ("Text21", 156),
    "Text21Date": ("Text21", 297),
    "Text22Site": ("Text22", 156),
    "Text22Date": ("Text22", 297),
    "Text23Site": ("Text23", 156),
    "Text23Date": ("Text23", 297),
    "Text24Site": ("Text24", 156),
    "Text24Date": ("Text24", 297),
    "SSetReturn": ("SSet", 132),
    "STimedReturn": ("STimed", 140),
    "RSetReturn": ("RSet", 203),
    "RTimedReturn": ("RTimed", 339),
    "RClearReturn": ("RClear", 174),
    "SSetResolve": ("SSet", 64),
    "SClearResolve": ("SClear", 64),
    "RSetResolve": ("RSet", 152),
    "RClearResolve": ("RClear", 113),
    "RTimedResolve": ("RTimed", 228),
    "STimedResolve": ("STimed", 102),
    "SDateResolve": ("SDate", 60),
    "DaysResolve": ("Days", 70),
    "RelResolve": ("Rel", 74),
    "RelBackResolve": ("RelBack", 69),
    "HasResolve": ("Has", 70),
}


def _wide_flag_address(im, label, ctx):
    if label in _FLAG_SITES:
        owner, offset = _FLAG_SITES[label]
        entry = resolve("WideFlag_" + owner, ctx)
        return [entry+offset] if entry and offset < _FLAG_BODIES[owner][2] else []
    needle, offset, size, fingerprint = _FLAG_BODIES[label]
    needle = bytes.fromhex(needle)
    pos = im.img.find(needle, im.text0, im.text1)
    if pos < im.text0+offset or im.img.find(needle, pos+1, im.text1) != -1:
        return []
    start = pos-offset
    h = 2166136261
    for byte in im.img[start:start+size]:
        h = (h ^ byte) * 16777619 & 0xffffffff
    return [start] if h == fingerprint else []


for _label in _FLAG_BODIES:
    FUNCTIONS["WideFlag_" + _label] = dict(wide_flags=_label, linux="flag consumer " + _label,
                                      signature="exact 4.6.2 body; private ABI")
for _label in _FLAG_SITES:
    FUNCTIONS["WideFlag_" + _label] = dict(wide_flags=_label, linux="flag boundary " + _label,
                                      signature="internal boundary, not a callable entry", site={})


def main():
    im = Image(EXE)
    sdk = json.loads((OUT / "sdk.json").read_text(encoding="utf-8"))
    result, failures = {}, []
    ctx = {"im": im, "result": result, "sdk": sdk}
    for name, spec in FUNCTIONS.items():
        try:
            matches = locate(im, spec, ctx)
            why = "fingerprint needs updating"
        except KeyError as e:
            matches, why = [], f"unresolved reference {e}"
        if len(matches) == 1:
            entry = {"rva": matches[0], "linux": spec["linux"], "signature": spec["signature"]}
            if "site" in spec:
                entry["kind"] = "site"
            if spec.get("emit") is False:
                entry["emit"] = False
            result[name] = entry
            print(f"{name}: 0x{matches[0]:X}" + (" (call site)" if "site" in spec else ""))
        else:
            failures.append(name)
            print(f"{name}: {len(matches)} matches {[hex(m) for m in matches[:8]]} -- {why}")
    (OUT / "functions.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
