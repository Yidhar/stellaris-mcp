#include "event_manager.hpp"
#include "game_state.hpp"
#include "command_builder.hpp"
#include "sdk/stellaris_sdk.hpp"

namespace bridge {

#pragma pack(push, 1)
struct RawPdxString {
    union {
        char buf[16];
        char* heap_ptr;
    };
    uint64_t size;
    uint64_t capacity;
};

struct OptionNode {
    void* button;
    void* unk_8;
    OptionNode* next;
};
#pragma pack(pop)

// Safe wrappers to avoid C2712 SEH unwind conflicts
static bool SafeReadPtr(const void* addr, void** out) {
    __try {
        *out = *(void**)addr;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool SafeReadU32(const void* addr, uint32_t* out) {
    __try {
        *out = *(const uint32_t*)addr;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool SafeReadInt(const void* addr, int* out) {
    __try {
        *out = *(const int*)addr;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool SafeReadU8(const void* addr, uint8_t* out) {
    __try {
        *out = *(const uint8_t*)addr;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool SafeCopyChars(char* dest, const char* src, size_t count) {
    __try {
        memcpy(dest, src, count);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static void* SafeFindChild(EventManager::FnFindChild fn, void* container, void* pdx_str) {
    __try {
        return fn(container, pdx_str);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return nullptr;
    }
}

static bool SafeSelectOption(EventManager::FnSelectOption fn, void* win, int option_index) {
    __try {
        fn(win, option_index);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

using FnViewCall = void (*)(void* view);
static bool SafeViewCall(FnViewCall fn, void* view) {
    __try {
        fn(view);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

EventManager& EventManager::Get() {
    static EventManager instance;
    return instance;
}

bool EventManager::Init(uintptr_t base_address) {
    base_address_ = base_address;

    fn_find_child_ = nullptr;
    fn_select_option_ = SdkMatchesImage(base_address_)
        ? (FnSelectOption)(base_address_ + sdk::fn::CEventWindow_PostEventOptionSelection) : nullptr;

    return true;
}

static std::string CleanPdxString(const std::string& input) {
    return RenderPdxMarkup(input);
}

std::string EventManager::ExtractPdxString(void* ptr) {
    if (!ptr) return "";

    RawPdxString raw{};
    if (!SafeCopyChars((char*)&raw, (const char*)ptr, sizeof(RawPdxString))) {
        return "";
    }

    if (raw.size == 0) return "";

    if (raw.capacity < 16) {
        size_t len = raw.size < 16 ? (size_t)raw.size : 15;
        char temp[16]{ 0 };
        if (SafeCopyChars(temp, raw.buf, len)) {
            temp[len] = '\0';
            return CleanPdxString(std::string(temp, len));
        }
    } else if (raw.heap_ptr) {
        uintptr_t addr = (uintptr_t)raw.heap_ptr;
        if (addr > 0x10000 && addr < 0x7FFFFFFFFFFF) {
            size_t len = raw.size < 4096 ? (size_t)raw.size : 4096;
            std::string result(len, '\0');
            if (SafeCopyChars(&result[0], raw.heap_ptr, len)) {
                return CleanPdxString(result);
            }
        }
    }
    return "";
}

void* EventManager::FindChildByName(void* container, const char* name) {
    if (!container || !name) return nullptr;

    void* keys_arr = nullptr;
    uint32_t cnt = 0;
    void* vals_arr = nullptr;

    if (SafeReadPtr((const void*)((uintptr_t)container + 0x710), &keys_arr) &&
        SafeReadU32((const void*)((uintptr_t)container + 0x71C), &cnt) &&
        SafeReadPtr((const void*)((uintptr_t)container + 0x6F8), &vals_arr) &&
        keys_arr && vals_arr && cnt > 0 && cnt < 200) {

        for (uint32_t i = 0; i < cnt; ++i) {
            std::string k_name = ExtractPdxString((void*)((uintptr_t)keys_arr + i * 48 + 16));
            if (_stricmp(k_name.c_str(), name) == 0) {
                void* ctrl = nullptr;
                if (SafeReadPtr((const void*)((uintptr_t)vals_arr + i * 8), &ctrl) && ctrl) {
                    return ctrl;
                }
            }
        }
    }

    // Recurse into child containers in [container + 0x878]
    void* c_arr = nullptr;
    uint32_t c_cnt = 0;
    if (SafeReadPtr((const void*)((uintptr_t)container + 0x878), &c_arr) &&
        SafeReadU32((const void*)((uintptr_t)container + 0x884), &c_cnt) &&
        c_arr && c_cnt > 0 && c_cnt < 50) {

        for (uint32_t j = 0; j < c_cnt; ++j) {
            void* child = nullptr;
            if (SafeReadPtr((const void*)((uintptr_t)c_arr + j * 8), &child) && child) {
                void* found = FindChildByName(child, name);
                if (found) return found;
            }
        }
    }

    return nullptr;
}

// ---- data behind a standard event window -------------------------------------------------
// CEventWindow (as listed at [idler + 0x170]): +0xA1C id of its COpenPlayerEvent (Setup reads it
// for CGameState::GetOpenPlayerEvent). CGameState: +0x180 COpenPlayerEvent* array, +0x18C count.
// COpenPlayerEvent: +0x8 CEventHandle* (-> CEvent*), +0x10 CEventScope (sdk::ent).
// CEvent: +0x10 CString script id, +0x5E0 CPdxArray of options, +0x590 pointer whose CEffect at
// +0x60 is passed with the option (both as CEventWindow::GetToolTip passes them).
constexpr std::ptrdiff_t kWinOpenEventId = 0xA1C;
constexpr std::ptrdiff_t kGsOpenEvents = 0x180;
constexpr std::ptrdiff_t kGsOpenEventCount = 0x18C;
constexpr std::ptrdiff_t kEventKey = 0x10 + 0x10;  // CString header, then its std::string
// CPdxArray of 0x10-byte entries {CEventOption*, ..}: data +8, size +0x14
constexpr std::ptrdiff_t kArrayData = 0x8, kArraySize = 0x14, kOptionEntry = 0x10;
constexpr std::ptrdiff_t kEventOptionEffectOwner = 0x590;
// 4.6.2 archaeology panel uses the event's after-effect owner and flag=false.
constexpr std::ptrdiff_t kSiteEffectOwner = 0x5D0;
constexpr std::ptrdiff_t kEffectInOwner = 0x60;

struct EventTextCtx {
    uintptr_t fn;
    void* event;
    void* scope;
    void* options;
    int index;
    void* effect;
};

static void CallEventTitle(void* c, void* out) {
    auto* x = (EventTextCtx*)c;
    ((void* (*)(void*, void*, void*))x->fn)(x->event, out, x->scope);
}

static void CallEventDesc(void* c, void* out) {
    auto* x = (EventTextCtx*)c;
    ((void* (*)(void*, void*, void*))x->fn)(out, x->event, x->scope);
}

static void CallOptionEffects(void* c, void* out) {
    auto* x = (EventTextCtx*)c;
    ((void* (*)(void*, void*, bool, void*, int, void*, bool))x->fn)(out, x->scope, false, x->options, x->index,
                                                                    x->effect, true);
}

struct OptionCall {
    uintptr_t fn;
    const void* a;
    const void* b;
    const void* c;
    bool flag;
    int result;
};
static void CallFindExclusive(void* p, void*) {
    auto* x = (OptionCall*)p;
    x->result = ((int (*)(const void*, bool, const void*))x->fn)(x->a, x->flag, x->b);
}
static void CallIsPotential(void* p, void*) {
    auto* x = (OptionCall*)p;
    x->result = ((bool (*)(const void*, const void*, bool, bool))x->fn)(x->a, x->b, x->flag, true);
}
static void CallIsAllowed(void* p, void*) {
    auto* x = (OptionCall*)p;
    x->result = ((bool (*)(const void*, const void*))x->fn)(x->a, x->b);
}
static void CallOptionName(void* p, void* out) {
    auto* x = (OptionCall*)p;
    ((void* (*)(const void*, void*, const void*))x->fn)(x->a, out, x->b);
}

static void* FindOpenPlayerEvent(uintptr_t base, uint32_t id) {
    void* gs = nullptr;
    void** arr = nullptr;
    int count = 0;
    if (!SafeReadPtr((const void*)(base + sdk::glob::g_CurrentGameState), &gs) || !gs ||
        !SafeReadPtr((const void*)((uintptr_t)gs + kGsOpenEvents), (void**)&arr) || !arr ||
        !SafeReadInt((const void*)((uintptr_t)gs + kGsOpenEventCount), &count) || count <= 0 || count > 512) {
        return nullptr;
    }
    for (int i = 0; i < count; ++i) {
        void* ope = nullptr;
        uint32_t ope_id = 0xFFFFFFFF;
        if (SafeReadPtr(&arr[i], &ope) && ope &&
            SafeReadU32((const void*)((uintptr_t)ope + sdk::ent::COpenPlayerEvent::id), &ope_id) && ope_id == id) {
            return ope;
        }
    }
    return nullptr;
}

// Fills title, description, script id and per-option effects of a standard event window from the
// event and scope it was opened with, through the engine functions the window itself uses.
void EventManager::ReadEventData(void* win, EventInfo& info) {
    uint32_t open_id = 0xFFFFFFFF;
    if (!SafeReadU32((const void*)((uintptr_t)win + kWinOpenEventId), &open_id)) {
        return;
    }
    void* ope = FindOpenPlayerEvent(base_address_, open_id);
    void* handle = nullptr;
    void* event = nullptr;
    if (!ope || !SafeReadPtr((const void*)((uintptr_t)ope + sdk::ent::COpenPlayerEvent::event), &handle) || !handle ||
        !SafeReadPtr(handle, &event) || !event) {
        return;
    }
    info.open_event_id = open_id;
    ReadOpenEvent(win, ope, event, info);
}

void EventManager::ReadOpenEvent(void* win, void* ope, void* event, EventInfo& info) {
    info.event_key = ExtractPdxString((void*)((uintptr_t)event + kEventKey));

    auto& cb = CommandBuilder::Get();
    EventTextCtx ctx{};
    ctx.event = event;
    ctx.scope = (void*)((uintptr_t)ope + sdk::ent::COpenPlayerEvent::scope);
    std::string text;
    ctx.fn = base_address_ + sdk::fn::CEvent_GetTitle;
    if (cb.CallForText(&CallEventTitle, &ctx, &text) && !text.empty()) {
        info.title = CleanPdxString(text);
    }
    text.clear();
    ctx.fn = base_address_ + sdk::fn::NEventWindowUtil_GetEventWindowDesc;
    if (cb.CallForText(&CallEventDesc, &ctx, &text) && !text.empty()) {
        info.description = CleanPdxString(text);
    }

    ReadShownOptions(win, event, info, ctx.scope);

    void* effect_owner = nullptr;
    SafeReadPtr((const void*)((uintptr_t)event + (win ? kEventOptionEffectOwner : kSiteEffectOwner)), &effect_owner);
    ctx.fn = base_address_ + sdk::fn::CEventOption_GetDescForOptionAtIndex;
    ctx.options = (void*)((uintptr_t)event + sdk::rt::CEvent_options);
    ctx.effect = effect_owner ? (void*)((uintptr_t)effect_owner + kEffectInOwner) : nullptr;
    for (auto& opt : info.options) {
        text.clear();
        ctx.index = opt.index;
        if (cb.CallForText(&CallOptionEffects, &ctx, &text)) {
            // Preserve native formatting in the archaeology log. Clean it only for JSON.
            opt.effects = win ? CleanPdxString(text) : text;
        }
    }
}

// The options the window shows, as CEventWindow::Setup picks them (the matching exclusive option,
// else every potential one), with their text and whether they can be chosen. Works for every event
// window type (standard, leader story ...), unlike the window's own button list. The index is the
// option's place in the event, what the button carries and PostEventOptionSelection takes.
void EventManager::ReadShownOptions(void* win, void* event, EventInfo& info, const void* site_scope) {
    auto& cb = CommandBuilder::Get();
    const void* scope = win ? (const void*)((uintptr_t)win + sdk::rt::CEventWindow_scope) : site_scope;
    uint8_t flag = 0;
    if (win) SafeReadU8((const void*)((uintptr_t)win + sdk::rt::CEventWindow_option_flag), &flag);
    const uintptr_t options = (uintptr_t)event + sdk::rt::CEvent_options;
    void* data = nullptr;
    uint32_t count = 0;
    if (!SafeReadPtr((const void*)(options + kArrayData), &data) || !data ||
        !SafeReadU32((const void*)(options + kArraySize), &count) || count == 0 || count > 64) {
        return;
    }
    auto option_at = [&](uint32_t i) {
        void* opt = nullptr;
        SafeReadPtr((const void*)((uintptr_t)data + i * kOptionEntry), &opt);
        return opt;
    };

    std::vector<uint32_t> shown;
    OptionCall find{ base_address_ + sdk::fn::CEventOption_FindMatchingPotentialExclusiveOptionIndex, scope,
                     (const void*)options, nullptr, flag != 0, -1 };
    if (!cb.CallGuarded(&CallFindExclusive, &find)) return;
    if (find.result >= 0 && (uint32_t)find.result < count) {
        shown.push_back((uint32_t)find.result);
    } else {
        for (uint32_t i = 0; i < count; ++i) {
            OptionCall pot{ base_address_ + sdk::fn::CEventOption_IsPotentialIgnoreExclusive, option_at(i), scope,
                            nullptr, flag != 0, 0 };
            if (pot.a && cb.CallGuarded(&CallIsPotential, &pot) && pot.result) shown.push_back(i);
        }
    }

    std::vector<EventOptionInfo> out;
    for (uint32_t i : shown) {
        void* opt = option_at(i);
        if (!opt) continue;
        EventOptionInfo o;
        o.index = (int)i;
        OptionCall name{ base_address_ + sdk::fn::CEventOption_GetName,
                         (const void*)((uintptr_t)opt + sdk::rt::CEventOption_name), scope, nullptr, false, 0 };
        std::string text;
        if (cb.CallForText(&CallOptionName, &name, &text)) o.text = CleanPdxString(text);
        OptionCall allowed{ base_address_ + sdk::fn::CEventOption_IsAllowedSkipPotential, opt, scope, nullptr, false, 0 };
        o.is_valid = cb.CallGuarded(&CallIsAllowed, &allowed) && allowed.result;
        // the window's own button text when the name call gave none
        for (const auto& b : info.options) {
            if (b.index == o.index && o.text.empty()) o.text = b.text;
        }
        out.push_back(o);
    }
    if (!out.empty()) info.options = std::move(out);
}

// Site choices live outside CEventWindow. Keep a separate id range keyed by the
// open player event, not the site: the same site can offer successive chapters.
constexpr uint32_t kSiteTag = 0xE0000000u, kSiteMask = 0xF0000000u;
constexpr uint32_t kNoId = 0xFFFFFFFFu;

struct SiteChoice {
    uint32_t site, id;
    void *ope, *handle, *event;
};

// CArchaeologicalSite::events is a compact array of inline SSiteEventData,
// not a CPdxArray of pointers. Never expose other players' or historical choices.
template<class F>
static void EachSiteChoice(uintptr_t base, F visit) {
    namespace se = sdk::ent::SSiteEventData;
    namespace op = sdk::ent::COpenPlayerEvent;
    if (!CommandBuilder::Get().SdkMatchesExe()) return;
    auto ptr = [](uintptr_t a) {
        void* p = nullptr;
        return SafeReadPtr((void*)a, &p) ? (uintptr_t)p : uintptr_t{0};
    };
    auto u32 = [](uintptr_t a) {
        uint32_t n = kNoId;
        return SafeReadU32((void*)a, &n) ? n : kNoId;
    };
    auto gs = ptr(base + sdk::glob::g_CurrentGameState);
    if (!gs) return;
    auto count = u32(gs + kGsOpenEventCount);
    if (!count || count > 512) return;
    auto player = (uintptr_t)GameState::Get().GetPlayerCountry();
    if (!player) return;
    auto owner = u32(player + sdk::rt::CCountry_id);
    auto db = ptr(base + sdk::db::CArchaeologicalSite);
    if (!db || owner == kNoId) return;
    auto slots = ptr(db + 0x18);
    auto cap = u32(db + 0x20);
    if (!slots || cap > 1000000) return;
    for (uint32_t i = 0; i < cap; ++i) {
        auto site = ptr(slots + i * 16 + 8);
        if (!site) continue;
        auto sid = u32(site + sdk::rt::CArchaeologicalSite_id);
        if (sid == kNoId || (sid & 0xffffff) != i) continue;
        auto arr = site + sdk::ent::CArchaeologicalSite::events;
        auto data = ptr(arr);
        auto n = u32(arr + 12);
        if (!data || n > 1024) continue;
        for (uint32_t j = 0; j < n; ++j) {
            auto row = data + j * (se::player_event + sizeof(uint32_t));
            uint8_t expired = 1;
            if (u32(row + se::owner) != owner || !SafeReadU8((void*)(row + se::expired), &expired) || expired) continue;
            auto id = u32(row + se::player_event);
            if (id & kSiteMask) continue;
            auto ope = (uintptr_t)FindOpenPlayerEvent(base, id);
            if (!ope || u32(ope + op::country) != owner) continue;
            auto handle = ptr(ope + op::event);
            if (!handle || handle != ptr(row + se::event_id)) continue;
            auto event = ptr(handle);
            if (event) visit(SiteChoice{sid, id, (void*)ope, (void*)handle, (void*)event});
        }
    }
}

void EventManager::AppendSiteEvents(std::vector<EventInfo>& events, bool compact) {
    EachSiteChoice(base_address_, [&](const SiteChoice& c) {
        EventInfo info;
        info.window_id = kSiteTag | c.id;
        info.open_event_id = c.id;
        info.site_id = c.site;
        if (!compact) ReadOpenEvent(nullptr, c.ope, c.event, info);
        else info.event_key = ExtractPdxString((void*)((uintptr_t)c.event + kEventKey));
        events.push_back(std::move(info));
    });
}

struct SiteCommandContext {
    uintptr_t base;
    void *scope, *source;
    uint32_t machine = kNoId;
};

static void PrepareSiteCommand(void* arg, void*) {
    auto& x = *(SiteCommandContext*)arg;
    auto gs = *(void**)(x.base + sdk::glob::g_CurrentGameState);
    auto human = ((void* (*)(void*))(x.base + sdk::fn::CGameState_AccessLocalHuman))(gs);
    if (!human) return;
    x.machine = *(uint32_t*)((uintptr_t)human + sdk::ent::CHuman::machine);
    ((void (*)(void*, const void*))(x.base + sdk::fn::CEventScope_Copy))(x.scope, x.source);
}

nlohmann::json EventManager::ResolveSiteEvent(uint32_t window_id, int option_index) {
    namespace expire = sdk::cmd::set_site_event_expired_command;
    namespace select = sdk::cmd::select_event_option;
    auto fail = [](const std::string& why) {
        return nlohmann::json{ {"error", { {"code", -32015}, {"message", why} }} };
    };
    SiteChoice c{};
    EachSiteChoice(base_address_, [&](const SiteChoice& item) {
        if ((kSiteTag | item.id) == window_id) c = item;
    });
    if (!c.ope) return fail("Archaeological choice is no longer pending for this player");
    EventInfo info;
    ReadOpenEvent(nullptr, c.ope, c.event, info);
    auto it = std::find_if(info.options.begin(), info.options.end(), [&](const EventOptionInfo& o) {
        return o.index == option_index && o.is_valid;
    });
    if (it == info.options.end()) return fail("Unknown, hidden or disabled archaeological option");

    // Match the site panel: archive the response, then select the player event
    // (which applies scripted effects and after blocks). Preflight BOTH first.
    auto& cb = CommandBuilder::Get();
    auto answer = cb.Create(select::kSpec);
    auto archive = cb.Create(expire::kSpec);
    if (!answer || !archive) return fail(answer.error() + archive.error());
    SiteCommandContext ctx{base_address_, (void*)((uintptr_t)answer.get() + select::scope),
        (void*)((uintptr_t)c.ope + sdk::ent::COpenPlayerEvent::scope)};
    if (!cb.CallGuarded(&PrepareSiteCommand, &ctx)) {
        answer.Abandon("Could not copy event scope");
        return fail("Could not copy event scope");
    }
    uint32_t key = kNoId;
    if (ctx.machine == kNoId || !SafeReadU32((void*)((uintptr_t)c.event + 8), &key) || key == kNoId)
        return fail("Missing local player or event key");
    answer.Set<uint32_t>(select::event, key).Set<int>(select::option, option_index)
        .Set<uint32_t>(select::id, c.id).Set<uint32_t>(select::human, ctx.machine);
    archive.Set<uint32_t>(expire::archaeological_site, c.site).Set<void*>(expire::event, c.handle)
        .SetString(expire::event_effects, it->effects);
    if (!archive || !answer) return fail(archive.error() + answer.error());
    std::string reason;
    if (!answer.IsValid(&reason)) return fail("Selection rejected: " + reason);
    if (!archive.IsValid(&reason)) return fail("Site update rejected: " + reason);
    if (!archive.Post()) return fail(archive.error());
    if (!answer.Post()) return fail("Site update posted but selection failed: " + answer.error());
    return {{"success", true}, {"site_id", c.site}, {"resolved_window_id", window_id},
            {"selected_option", option_index}, {"message", "Site response posted"}};
}

// A CInGameIdler window view (start screen / anomaly / first contact) when it is the class the SDK
// names and its gui window is shown.
void* EventManager::ShownView(void* idler, std::ptrdiff_t member, uintptr_t vtable_rva) {
    void* view = nullptr;
    void* vt = nullptr;
    void* ui_window = nullptr;
    uint8_t shown = 0;
    if (!SafeReadPtr((const void*)((uintptr_t)idler + member), &view) || !view) return nullptr;
    if (!SafeReadPtr(view, &vt) || (uintptr_t)vt != base_address_ + vtable_rva) return nullptr;
    if (!SafeReadPtr((const void*)((uintptr_t)view + 0x78), &ui_window) || !ui_window) return nullptr;
    if (!SafeReadU8((const void*)((uintptr_t)ui_window + 0x41), &shown) || !shown) return nullptr;
    return view;
}

// The view's CGuiView::Hide override (slot from the SDK, read from its own vtable)
bool EventManager::HideView(void* view) {
    void* vt = nullptr;
    void* fn = nullptr;
    if (!SafeReadPtr(view, &vt) || !vt) return false;
    if (!SafeReadPtr((const void*)((uintptr_t)vt + sdk::vt::CGuiView_Hide * sizeof(void*)), &fn) || !fn) return false;
    return SafeViewCall((FnViewCall)fn, view);
}

std::vector<EventInfo> EventManager::GetActiveEvents() {
    std::vector<EventInfo> events;

    void* idler = GameState::Get().GetInGameIdler();
    if (!idler) {
        return events;
    }

    // 1. Check Opening Start Screen ("开局背景特殊事件") at [idler + 0xBE8]
    void* start_screen = ShownView(idler, sdk::rt::CInGameIdler_CStartScreenWindow, sdk::vt::CStartScreenWindow);
    if (start_screen) {
        void* ui_window = nullptr;
        if (SafeReadPtr((const void*)((uintptr_t)start_screen + 0x78), &ui_window) && ui_window) {
            {
                EventInfo start_ev;
                start_ev.window_id = START_SCREEN_EVENT_ID;

                // Title: empire_name - origin_name
                void* emp_ctrl = FindChildByName(ui_window, "empire_name");
                std::string emp_name = emp_ctrl ? ExtractPdxString((void*)((uintptr_t)emp_ctrl + 0x168)) : "";

                void* orig_ctrl = FindChildByName(ui_window, "origin_name");
                std::string orig_name = orig_ctrl ? ExtractPdxString((void*)((uintptr_t)orig_ctrl + 0x168)) : "";

                if (!emp_name.empty() && !orig_name.empty()) {
                    start_ev.title = emp_name + " - " + orig_name;
                } else if (!emp_name.empty()) {
                    start_ev.title = emp_name;
                } else {
                    start_ev.title = "开局帝国背景";
                }

                // Description: starting_description
                void* desc_ctrl = FindChildByName(ui_window, "starting_description");
                if (desc_ctrl) {
                    start_ev.description = ExtractPdxString((void*)((uintptr_t)desc_ctrl + 0x168));
                }

                // Close Button Option
                void* close_btn = FindChildByName(ui_window, "close");
                std::string btn_text = close_btn ? ExtractPdxString((void*)((uintptr_t)close_btn + 0x168)) : "";
                if (btn_text.empty()) {
                    btn_text = "我们的征途是星辰大海！";
                }

                start_ev.options.push_back({ 0, btn_text, true });
                events.push_back(start_ev);
            }
        }
    }

    // 2. Check Anomaly Window ("异常现象发现窗口") at [idler + 0xB08]
    void* anomaly_view = ShownView(idler, sdk::rt::CInGameIdler_CAnomalyWindow, sdk::vt::CAnomalyWindow);
    if (anomaly_view) {
        void* ui_window = nullptr;
        if (SafeReadPtr((const void*)((uintptr_t)anomaly_view + 0x78), &ui_window) && ui_window) {
            {
                EventInfo anom_ev;
                anom_ev.window_id = ANOMALY_EVENT_ID;

                // Anomaly title & description from header_win at [anomaly_view + 0xD0]
                void* header_win = nullptr;
                SafeReadPtr((const void*)((uintptr_t)anomaly_view + 0xD0), &header_win);

                std::string header_str;
                std::string desc_str;
                if (header_win) {
                    header_str = ExtractPdxString((void*)((uintptr_t)header_win + 0x168));
                    desc_str = ExtractPdxString((void*)((uintptr_t)header_win + 0x12E8));
                }

                if (!header_str.empty()) {
                    anom_ev.title = header_str;
                } else {
                    void* title_ctrl = FindChildByName(ui_window, "title");
                    std::string title_str = title_ctrl ? ExtractPdxString((void*)((uintptr_t)title_ctrl + 0x168)) : "";
                    anom_ev.title = !title_str.empty() ? title_str : "异常现象";
                }

                if (!desc_str.empty()) {
                    anom_ev.description = desc_str;
                } else {
                    void* anom_sub_win = FindChildByName(ui_window, "anomaly_window");
                    if (anom_sub_win) {
                        void* desc_ctrl = FindChildByName(anom_sub_win, "desc");
                        if (desc_ctrl) anom_ev.description = ExtractPdxString((void*)((uintptr_t)desc_ctrl + 0x168));
                    }
                }

                // Option 0: ok ("暂时离开")
                void* ok_btn = FindChildByName(ui_window, "ok");
                std::string ok_text = ok_btn ? ExtractPdxString((void*)((uintptr_t)ok_btn + 0x168)) : "";
                if (ok_text.empty()) ok_text = "暂时离开";
                anom_ev.options.push_back({ 0, ok_text, true });

                // Option 1: research ("调查")
                void* res_btn = FindChildByName(ui_window, "research");
                std::string res_text = res_btn ? ExtractPdxString((void*)((uintptr_t)res_btn + 0x168)) : "";
                if (res_text.empty()) res_text = "调查";
                anom_ev.options.push_back({ 1, res_text, true });

                events.push_back(anom_ev);
            }
        }
    }

    // 3. Check First Contact View ("第一次接触事件/阶段窗口") at [idler + 0xC90]
    void* fc_view = ShownView(idler, sdk::rt::CInGameIdler_CFirstContactView, sdk::vt::CFirstContactView);
    if (fc_view) {
        void* ui_window = nullptr;
        if (SafeReadPtr((const void*)((uintptr_t)fc_view + 0x78), &ui_window) && ui_window) {
            {
                EventInfo fc_ev;
                fc_ev.window_id = FIRST_CONTACT_EVENT_ID;

                // Title: site_name + " - " + chapter_subtitle
                void* site_ctrl = FindChildByName(ui_window, "site_name");
                std::string site_name = site_ctrl ? ExtractPdxString((void*)((uintptr_t)site_ctrl + 0x168)) : "";

                void* sub_ctrl = FindChildByName(ui_window, "chapter_subtitle");
                std::string subtitle = sub_ctrl ? ExtractPdxString((void*)((uintptr_t)sub_ctrl + 0x168)) : "";

                void* stage_ctrl = FindChildByName(ui_window, "title_text");
                std::string stage_name = stage_ctrl ? ExtractPdxString((void*)((uintptr_t)stage_ctrl + 0x168)) : "";

                if (!site_name.empty() && !subtitle.empty()) {
                    fc_ev.title = site_name + " - " + subtitle;
                } else if (!site_name.empty()) {
                    fc_ev.title = site_name;
                } else {
                    fc_ev.title = "第一次接触事件";
                }
                if (!stage_name.empty()) {
                    fc_ev.title += " (" + stage_name + ")";
                }

                // Description: check description control, or locked status text
                void* desc_ctrl = FindChildByName(ui_window, "description");
                std::string desc_str = desc_ctrl ? ExtractPdxString((void*)((uintptr_t)desc_ctrl + 0x168)) : "";
                if (desc_str.empty() && desc_ctrl) {
                    desc_str = ExtractPdxString((void*)((uintptr_t)desc_ctrl + 0x268));
                }

                if (desc_str.empty()) {
                    void* status_text_ctrl = FindChildByName(ui_window, "text");
                    if (status_text_ctrl) {
                        desc_str = ExtractPdxString((void*)((uintptr_t)status_text_ctrl + 0x168));
                    }
                }
                if (desc_str.empty()) {
                    void* no_rep_ctrl = FindChildByName(ui_window, "no_report_text");
                    if (no_rep_ctrl) {
                        desc_str = ExtractPdxString((void*)((uintptr_t)no_rep_ctrl + 0x168));
                    }
                }
                fc_ev.description = desc_str;

                // Options: check options_box
                void* opt_box = nullptr;
                SafeReadPtr((const void*)((uintptr_t)fc_view + 0xE0), &opt_box);
                if (opt_box) {
                    void* c_arr = nullptr;
                    uint32_t c_cnt = 0;
                    if (SafeReadPtr((const void*)((uintptr_t)opt_box + 0x878), &c_arr) &&
                        SafeReadU32((const void*)((uintptr_t)opt_box + 0x884), &c_cnt) &&
                        c_arr && c_cnt > 0 && c_cnt < 20) {

                        for (uint32_t j = 0; j < c_cnt; ++j) {
                            void* child_opt = nullptr;
                            if (SafeReadPtr((const void*)((uintptr_t)c_arr + j * 8), &child_opt) && child_opt) {
                                void* text_ctrl = FindChildByName(child_opt, "text");
                                std::string opt_text = text_ctrl ? ExtractPdxString((void*)((uintptr_t)text_ctrl + 0x168)) : "";
                                if (opt_text.empty()) {
                                    opt_text = "选项 " + std::to_string(j);
                                }
                                fc_ev.options.push_back({ (int)j, opt_text, true });
                            }
                        }
                    }
                }

                if (fc_ev.options.empty()) {
                    fc_ev.options.push_back({ 0, "关闭", true });
                }

                events.push_back(fc_ev);
            }
        }
    }

    AppendSiteEvents(events, false);

    // 4. Check Standard Modal Event Windows at [idler + 0x170]
    void** windows = nullptr;
    uint32_t count = 0;

    if (!SafeReadPtr((const void*)((uintptr_t)idler + 0x170), (void**)&windows) ||
        !SafeReadU32((const void*)((uintptr_t)idler + 0x17c), &count)) {
        return events;
    }

    if (!windows || count == 0 || count > 200) {
        return events;
    }

    for (uint32_t i = 0; i < count; ++i) {
        void* win = nullptr;
        if (!SafeReadPtr((const void*)&windows[i], &win) || !win) {
            continue;
        }

        EventInfo info;
        SafeReadU32((const void*)((uintptr_t)win + 0x98), &info.window_id);

        void* ui_window = nullptr;
        SafeReadPtr((const void*)((uintptr_t)win + 0x78), &ui_window);

        if (ui_window) {
            // Extract Title
            void* title_ctrl = FindChildByName(ui_window, "title");
            if (!title_ctrl) title_ctrl = FindChildByName(win, "title");
            if (title_ctrl) {
                info.title = ExtractPdxString((void*)((uintptr_t)title_ctrl + 0x168));
                if (info.title.empty()) {
                    info.title = ExtractPdxString((void*)((uintptr_t)title_ctrl + 0x268));
                }
            }

            // Extract Description (search container tree for description)
            void* desc_ctrl = FindChildByName(ui_window, "description");
            if (!desc_ctrl) desc_ctrl = FindChildByName(win, "description");
            if (desc_ctrl) {
                info.description = ExtractPdxString((void*)((uintptr_t)desc_ctrl + 0x168));
                if (info.description.empty()) {
                    info.description = ExtractPdxString((void*)((uintptr_t)desc_ctrl + 0x268));
                }
            }
        }

        // Extract Options list from linked list at +0x9d8
        void* node = nullptr;
        SafeReadPtr((const void*)((uintptr_t)win + 0x9d8), &node);

        uint32_t opt_count = 0;
        SafeReadU32((const void*)((uintptr_t)win + 0x9e8), &opt_count);

        for (uint32_t o = 0; o < opt_count && node != nullptr; ++o) {
            void* button = nullptr;
            SafeReadPtr((const void*)((uintptr_t)node + 0), &button);

            if (button) {
                int opt_idx = 0;
                SafeReadInt((const void*)((uintptr_t)button + 0x20), &opt_idx);

                std::string opt_text = ExtractPdxString((void*)((uintptr_t)button + 0x268));
                if (opt_text.empty()) {
                    opt_text = ExtractPdxString((void*)((uintptr_t)button + 0x168));
                }

                info.options.push_back({ opt_idx, opt_text, true });
            }

            void* next_node = nullptr;
            SafeReadPtr((const void*)((uintptr_t)node + 16), &next_node);
            node = next_node;
        }

        ReadEventData(win, info);
        events.push_back(info);
    }

    return events;
}

nlohmann::json EventManager::GetPendingJson() {
    // the windows waiting for the player, compact: what GetActiveEvents shows, without
    // descriptions, options and effects
    nlohmann::json out = nlohmann::json::array();
    void* idler = GameState::Get().GetInGameIdler();
    if (!idler) return out;
    const std::pair<std::ptrdiff_t, uintptr_t> views[] = {
        { sdk::rt::CInGameIdler_CStartScreenWindow, sdk::vt::CStartScreenWindow },
        { sdk::rt::CInGameIdler_CAnomalyWindow, sdk::vt::CAnomalyWindow },
        { sdk::rt::CInGameIdler_CFirstContactView, sdk::vt::CFirstContactView },
    };
    const uint32_t ids[] = { START_SCREEN_EVENT_ID, ANOMALY_EVENT_ID, FIRST_CONTACT_EVENT_ID };
    const char* kinds[] = { "start_screen", "anomaly", "first_contact" };
    for (int k = 0; k < 3; ++k) {
        if (ShownView(idler, views[k].first, views[k].second)) out.push_back({ {"window_id", ids[k]}, {"kind", kinds[k]} });
    }

    std::vector<EventInfo> sites;
    AppendSiteEvents(sites, true);
    for (const auto& e : sites) out.push_back({{"kind", "archaeology"}, {"window_id", e.window_id},
        {"site_id", e.site_id}, {"event_key", e.event_key}});
    void** windows = nullptr;
    uint32_t count = 0;
    if (!SafeReadPtr((const void*)((uintptr_t)idler + 0x170), (void**)&windows) ||
        !SafeReadU32((const void*)((uintptr_t)idler + 0x17c), &count) || !windows || count == 0 || count > 200) {
        return out;
    }
    for (uint32_t i = 0; i < count; ++i) {
        void* win = nullptr;
        if (!SafeReadPtr((const void*)&windows[i], &win) || !win) continue;
        nlohmann::json e = { {"kind", "event"} };
        uint32_t window_id = 0;
        SafeReadU32((const void*)((uintptr_t)win + 0x98), &window_id);
        e["window_id"] = window_id;
        uint32_t open_id = 0xFFFFFFFF;
        void* ope = SafeReadU32((const void*)((uintptr_t)win + kWinOpenEventId), &open_id) ? FindOpenPlayerEvent(base_address_, open_id) : nullptr;
        void* handle = nullptr;
        void* event = nullptr;
        if (ope && SafeReadPtr((const void*)((uintptr_t)ope + sdk::ent::COpenPlayerEvent::event), &handle) && handle &&
            SafeReadPtr(handle, &event) && event) {
            e["event_key"] = ExtractPdxString((void*)((uintptr_t)event + kEventKey));
            EventTextCtx ctx{};
            ctx.event = event;
            ctx.scope = (void*)((uintptr_t)ope + sdk::ent::COpenPlayerEvent::scope);
            ctx.fn = base_address_ + sdk::fn::CEvent_GetTitle;
            std::string text;
            if (CommandBuilder::Get().CallForText(&CallEventTitle, &ctx, &text) && !text.empty()) e["title"] = CleanPdxString(text);
        }
        out.push_back(e);
    }
    return out;
}

nlohmann::json EventManager::GetActiveEventsJson() {
    auto events = GetActiveEvents();
    nlohmann::json arr = nlohmann::json::array();

    for (const auto& ev : events) {
        nlohmann::json opt_arr = nlohmann::json::array();
        for (const auto& opt : ev.options) {
            nlohmann::json o = {
                {"index", opt.index},
                {"text", opt.text},
                {"is_valid", opt.is_valid}
            };
            if (!opt.effects.empty()) o["effects"] = ev.site_id == kNoId ? opt.effects : CleanPdxString(opt.effects);
            opt_arr.push_back(o);
        }

        nlohmann::json e = {
            {"window_id", ev.window_id},
            {"title", ev.title},
            {"description", ev.description},
            {"options", opt_arr}
        };
        if (ev.site_id != kNoId) {
            e["kind"] = "archaeology";
            e["site_id"] = ev.site_id;
        }
        if (!ev.event_key.empty()) e["event_key"] = ev.event_key;
        arr.push_back(e);
    }

    return arr;
}

nlohmann::json EventManager::ResolveEvent(uint32_t window_id, int option_index) {
    void* idler = GameState::Get().GetInGameIdler();
    if (!idler) {
        return {
            {"error", {
                {"code", -32001},
                {"message", "InGameIdler is null"}
            }}
        };
    }

    auto fail = [](int code, const std::string& message) {
        return nlohmann::json{ {"error", { {"code", code}, {"message", message} }} };
    };
    auto done = [&](const char* message) {
        return nlohmann::json{
            {"success", true},
            {"resolved_window_id", window_id},
            {"selected_option", option_index},
            {"message", message}
        };
    };
    if ((window_id & kSiteMask) == kSiteTag) return ResolveSiteEvent(window_id, option_index);
    bool pseudo = window_id == START_SCREEN_EVENT_ID || window_id == ANOMALY_EVENT_ID ||
                  window_id == FIRST_CONTACT_EVENT_ID;
    if (pseudo && !CommandBuilder::Get().SdkMatchesExe()) {
        return fail(-32003, "SDK does not match this stellaris.exe; regenerate it with tools/sdk_dumper/dump.py");
    }

    // Start screen: CStartScreenWindow::Close, what its button runs (hide, focus the capital,
    // fire on_press_begin)
    if (window_id == START_SCREEN_EVENT_ID) {
        void* view = ShownView(idler, sdk::rt::CInGameIdler_CStartScreenWindow, sdk::vt::CStartScreenWindow);
        if (!view) return fail(-32002, "Start screen is not shown");
        LOG("[EVENT_MGR] Resolving start screen: CStartScreenWindow::Close");
        if (!SafeViewCall((FnViewCall)(base_address_ + sdk::fn::CStartScreenWindow_Close), view)) {
            return fail(-32004, "CStartScreenWindow::Close raised an exception");
        }
        return done("Start screen closed");
    }

    // Anomaly window: "leave be" hides it (the window's CGuiView::Hide override is OnLeaveBe);
    // research is a fleet order, stellaris_research_anomalies
    if (window_id == ANOMALY_EVENT_ID) {
        void* view = ShownView(idler, sdk::rt::CInGameIdler_CAnomalyWindow, sdk::vt::CAnomalyWindow);
        if (!view) return fail(-32010, "Anomaly window is not shown");
        if (option_index == 1) {
            return fail(-32013, "Research the anomaly with stellaris_research_anomalies (fleet_id of the science ship)");
        }
        if (option_index != 0) {
            return fail(-32015, "Invalid option_index for the anomaly window. Legal options: 0 (暂时离开), 1 (调查)");
        }
        if (!HideView(view)) return fail(-32012, "CAnomalyWindow::OnLeaveBe raised an exception");
        return done("Anomaly left be (暂时离开)");
    }

    // First contact view: closing it (CFirstContactView::Hide); the contact itself goes on
    if (window_id == FIRST_CONTACT_EVENT_ID) {
        void* view = ShownView(idler, sdk::rt::CInGameIdler_CFirstContactView, sdk::vt::CFirstContactView);
        if (!view) return fail(-32016, "First contact view is not shown");
        if (!HideView(view)) return fail(-32020, "CFirstContactView::Hide raised an exception");
        return done("First contact view closed");
    }

    // Handle Standard Modal Event Window
    void** windows = nullptr;
    uint32_t count = 0;

    if (!SafeReadPtr((const void*)((uintptr_t)idler + 0x170), (void**)&windows) ||
        !SafeReadU32((const void*)((uintptr_t)idler + 0x17c), &count)) {
        return {
            {"error", {
                {"code", -32005},
                {"message", "Failed to read active event windows array"}
            }}
        };
    }

    void* target_win = nullptr;
    for (uint32_t i = 0; i < count; ++i) {
        void* win = nullptr;
        if (SafeReadPtr((const void*)&windows[i], &win) && win) {
            uint32_t cur_id = 0;
            if (SafeReadU32((const void*)((uintptr_t)win + 0x98), &cur_id) && cur_id == window_id) {
                target_win = win;
                break;
            }
        }
    }

    if (!target_win) {
        return {
            {"error", {
                {"code", -32006},
                {"message", "Event window_id not found among active events"}
            }}
        };
    }

    if (!fn_select_option_) {
        return {
            {"error", {
                {"code", -32007},
                {"message", "SDK does not match this stellaris.exe; regenerate it with tools/sdk_dumper/dump.py"}
            }}
        };
    }

    // PostEventOptionSelection does not check the index, so only accept an option the window shows
    // (hidden options fail their potential trigger and must not be picked).
    bool option_shown = false;
    bool option_valid = false;
    std::string shown;
    for (const auto& ev : GetActiveEvents()) {
        if (ev.window_id != window_id) continue;
        for (const auto& opt : ev.options) {
            if (opt.index == option_index) {
                option_shown = true;
                option_valid = opt.is_valid;
            }
            shown += (shown.empty() ? "" : ", ") + std::to_string(opt.index);
        }
    }
    if (!option_shown) {
        return {
            {"error", {
                {"code", -32009},
                {"message", "Option " + std::to_string(option_index) + " is not shown in event window " +
                                std::to_string(window_id) + " (available: " + shown + ")"}
            }}
        };
    }

    if (!option_valid) {
        return {
            {"error", {
                {"code", -32011},
                {"message", "Option " + std::to_string(option_index) + " is disabled in event window " +
                                std::to_string(window_id) + " (its allow conditions are not met)"}
            }}
        };
    }

    LOGF("[EVENT_MGR] Resolving standard event window_id %u with option %d...", window_id, option_index);
    if (!SafeSelectOption(fn_select_option_, target_win, option_index)) {
        LOGF("[EVENT_MGR] Exception in SelectOption for window_id %u", window_id);
        return {
            {"error", {
                {"code", -32008},
                {"message", "Exception occurred executing CEventWindow::SelectOption"}
            }}
        };
    }

    LOGF("[EVENT_MGR] Event window %u successfully resolved with option %d.", window_id, option_index);
    return {
        {"success", true},
        {"resolved_window_id", window_id},
        {"selected_option", option_index}
    };
}

} // namespace bridge
