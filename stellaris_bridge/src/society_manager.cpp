#include "society_manager.hpp"
#include "game_state.hpp"
#include "sdk/stellaris_sdk.hpp"
#include "alert_manager.hpp"
#include "command_builder.hpp"
#include <cstring>
#include <cmath>

namespace bridge {

// Safe memory access helpers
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

static bool SafeReadU8(const void* addr, uint8_t* out) {
    __try {
        *out = *(const uint8_t*)addr;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool SafeReadU64(const void* addr, uint64_t* out) {
    __try {
        *out = *(const uint64_t*)addr;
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

struct RawPdxString {
    union {
        char buf[16];
        char* heap_ptr;
    };
    uint64_t size;
    uint64_t capacity;
};

static bool SafeReadPdxString(const void* pdx_str_addr, std::string& out) {
    out.clear();
    if (!pdx_str_addr) return false;

    RawPdxString raw{};
    if (!SafeCopyChars((char*)&raw, (const char*)pdx_str_addr, sizeof(RawPdxString))) {
        return false;
    }

    if (raw.size == 0 || raw.size > 1024) return false;

    if (raw.capacity < 16) {
        size_t len = raw.size < 16 ? (size_t)raw.size : 15;
        char temp[16]{ 0 };
        if (SafeCopyChars(temp, raw.buf, len)) {
            out = std::string(temp, len);
            return true;
        }
    } else if (raw.heap_ptr) {
        uintptr_t addr = (uintptr_t)raw.heap_ptr;
        if (addr > 0x10000 && addr < 0x7FFFFFFFFFFF) {
            size_t len = raw.size < 512 ? (size_t)raw.size : 512;
            std::string temp(len, '\0');
            if (SafeCopyChars(&temp[0], raw.heap_ptr, len)) {
                out = temp;
                return true;
            }
        }
    }
    return false;
}

SocietyManager& SocietyManager::Get() {
    static SocietyManager instance;
    return instance;
}

bool SocietyManager::Init(uintptr_t base_address) {
    base_address_ = base_address;


    LOGF("[SOCIETY] Initialized (Base: 0x%llX)", (unsigned long long)base_address_);

    RefreshTraditionCache();

    return true;
}

void* SocietyManager::GetPlayerCountry() {
    return GameState::Get().GetPlayerCountry();  // the local player's country (not country 0)
}

uint32_t SocietyManager::GetPlayerCountryId() {
    void* country = GetPlayerCountry();
    if (!country) return 0;

    uint32_t cid = 0;
    SafeReadU32((const void*)((uintptr_t)country + 0x20), &cid);
    return cid;
}

std::string SocietyManager::LocalizeKey(const std::string& key) {
    return SafeLocalize(base_address_, key);
}

void SocietyManager::RefreshTraditionCache() {
    if (!base_address_) return;

    // First principles: read native global CTraditionDatabase directly at base + sdk::glob::TGameDatabase_CTraditionTypeDatabase_pInstance
    void* tr_db = nullptr;
    if (!SafeReadPtr((const void*)(base_address_ + sdk::glob::TGameDatabase_CTraditionTypeDatabase_pInstance), &tr_db) || !tr_db) {
        return;
    }

    void* tr_arr = nullptr;
    uint32_t tr_cnt = 0;
    if (!SafeReadPtr((const void*)((uintptr_t)tr_db + sdk::rt::TGameDatabase_items), &tr_arr) || !tr_arr ||
        !SafeReadU32((const void*)((uintptr_t)tr_db + sdk::rt::TGameDatabase_count), &tr_cnt) || tr_cnt == 0) {
        return;
    }

    tradition_cache_.clear();
    category_cache_.clear();

    for (uint32_t i = 0; i < tr_cnt && i < 512; ++i) {
        void* tr_p = nullptr;
        if (!SafeReadPtr((const void*)((uintptr_t)tr_arr + i * 8), &tr_p) || !tr_p) {
            continue;
        }

        std::string k;
        if (SafeReadPdxString((const void*)((uintptr_t)tr_p + 0x20), k) && !k.empty()) {
            tradition_cache_[k] = tr_p;

            // Extract category if available
            void* cat_p = nullptr;
            if (SafeReadPtr((const void*)((uintptr_t)tr_p + 0x88), &cat_p) && cat_p) {
                std::string cat_k;
                if (SafeReadPdxString((const void*)((uintptr_t)cat_p + 0x20), cat_k) && !cat_k.empty()) {
                    category_cache_[cat_k] = cat_p;
                }
            }
        }
    }

    LOGF("[SOCIETY] Tradition cache loaded from CTraditionDatabase: %zu traditions, %zu categories indexed",
        tradition_cache_.size(), category_cache_.size());
}

void* SocietyManager::FindTraditionPtr(const std::string& key) {
    if (tradition_cache_.empty()) {
        RefreshTraditionCache();
    }
    auto it = tradition_cache_.find(key);
    if (it != tradition_cache_.end()) {
        return it->second;
    }
    // Try refreshing once more if not found
    RefreshTraditionCache();
    it = tradition_cache_.find(key);
    return it != tradition_cache_.end() ? it->second : nullptr;
}

SocietySummary SocietyManager::GetSummary() {
    SocietySummary summary{};
    void* country = GetPlayerCountry();
    if (!country) return summary;

    SafeReadU32((const void*)((uintptr_t)country + sdk::ent::CCountry::last_picked_tradition + 0x1C), &summary.adopted_trees_count);
    SafeReadU32((const void*)((uintptr_t)country + sdk::ent::CCountry::last_picked_tradition + 0x34), &summary.unlocked_traditions_count);
    // CCountry::edicts is a CPdxArray<SCountryActiveEdict>: data at +0, count at +0xC.
    SafeReadU32((const void*)((uintptr_t)country + sdk::ent::CCountry::edicts + 0xC), &summary.active_edicts_count);

    // Tradition cost: standard Stellaris defines formula
    // Base 300.0, scaling with unlocked count
    if (summary.unlocked_traditions_count == 0) {
        summary.next_tradition_cost = 300.0;
    } else {
        double exp_factor = std::pow((double)summary.unlocked_traditions_count * 8.0, 1.8);
        summary.next_tradition_cost = std::round((300.0 + exp_factor) * 100.0) / 100.0;
    }

    // Check can_unlock_tradition:
    // 1. Check if Alert 17 (alert_unlock_tradition) is currently active
    auto alerts = AlertManager::Get().GetAlerts();
    for (const auto& a : alerts) {
        if (a.alert_id == 17) {
            summary.can_unlock_tradition = true;
            break;
        }
    }

    return summary;
}

nlohmann::json SocietyManager::GetSummaryJson() {
    SocietySummary s = GetSummary();
    return {
        {"can_unlock_tradition", s.can_unlock_tradition},
        {"next_tradition_cost", s.next_tradition_cost},
        {"adopted_trees_count", s.adopted_trees_count},
        {"unlocked_traditions_count", s.unlocked_traditions_count},
        {"active_edicts_count", s.active_edicts_count},
        {"edict_fund", s.edict_fund}
    };
}

nlohmann::json SocietyManager::GetTraditionsJson() {
    SocietySummary summary = GetSummary();
    void* country = GetPlayerCountry();
    if (!country) {
        return {
            {"error", {
                {"code", -32071},
                {"message", "Player country not found"}
            }}
        };
    }

    RefreshTraditionCache();

    // 1. Adopted Trees from +0x30A8
    nlohmann::json adopted_trees_json = nlohmann::json::array();
    std::unordered_map<std::string, bool> adopted_tree_keys;

    void* cat_arr = nullptr;
    uint32_t cat_cnt = 0;
    if (SafeReadPtr((const void*)((uintptr_t)country + sdk::ent::CCountry::last_picked_tradition + 0x10), &cat_arr) && cat_arr &&
        SafeReadU32((const void*)((uintptr_t)country + sdk::ent::CCountry::last_picked_tradition + 0x1C), &cat_cnt)) {
        for (uint32_t i = 0; i < cat_cnt && i < 16; ++i) {
            void* cat_p = nullptr;
            if (!SafeReadPtr((const void*)((uintptr_t)cat_arr + i * 8), &cat_p) || !cat_p) {
                continue;
            }

            std::string cat_k;
            SafeReadPdxString((const void*)((uintptr_t)cat_p + 0x20), cat_k);
            if (!cat_k.empty()) {
                adopted_tree_keys[cat_k] = true;
                adopted_trees_json.push_back({
                    {"key", cat_k},
                    {"name", LocalizeKey(cat_k)}
                });
            }
        }
    }

    // 2. Unlocked Traditions from +0x30C0
    nlohmann::json unlocked_trads_json = nlohmann::json::array();
    std::unordered_map<std::string, uint32_t> tree_unlocked_counts;

    void* tr_arr = nullptr;
    uint32_t tr_cnt = 0;
    if (SafeReadPtr((const void*)((uintptr_t)country + sdk::ent::CCountry::last_picked_tradition + 0x28), &tr_arr) && tr_arr &&
        SafeReadU32((const void*)((uintptr_t)country + sdk::ent::CCountry::last_picked_tradition + 0x34), &tr_cnt)) {
        for (uint32_t i = 0; i < tr_cnt && i < 128; ++i) {
            void* tr_p = nullptr;
            if (!SafeReadPtr((const void*)((uintptr_t)tr_arr + i * 8), &tr_p) || !tr_p) {
                continue;
            }

            std::string tr_k;
            SafeReadPdxString((const void*)((uintptr_t)tr_p + 0x20), tr_k);

            void* cat_p = nullptr;
            std::string cat_k;
            if (SafeReadPtr((const void*)((uintptr_t)tr_p + 0x88), &cat_p) && cat_p) {
                SafeReadPdxString((const void*)((uintptr_t)cat_p + 0x20), cat_k);
            }

            if (!cat_k.empty()) {
                tree_unlocked_counts[cat_k]++;
            }

            unlocked_trads_json.push_back({
                {"key", tr_k},
                {"name", LocalizeKey(tr_k)},
                {"tree_key", cat_k},
                {"tree_name", LocalizeKey(cat_k)}
            });
        }
    }

    // Attach tree unlocked count & finish status to adopted trees
    for (auto& t : adopted_trees_json) {
        std::string k = t["key"].get<std::string>();
        uint32_t c = tree_unlocked_counts[k];
        t["unlocked_count"] = c;
        t["is_finished"] = (c >= 6); // adopt + 5 traditions = 6 items
    }

    // 3. Available Tree Catalog: dynamically built from engine-discovered categories
    nlohmann::json available_trees_json = nlohmann::json::array();
    for (const auto& [cat_k, cat_p] : category_cache_) {
        if (cat_k == "tradition_dummy" || cat_k.empty()) continue;
        if (adopted_tree_keys.find(cat_k) == adopted_tree_keys.end()) {
            std::string stem = (cat_k.rfind("tradition_", 0) == 0 ? cat_k.substr(10) : cat_k);
            std::string candidate_perk = "tr_" + stem + "_adopt";
            if (tradition_cache_.find(candidate_perk) != tradition_cache_.end()) {
                available_trees_json.push_back({
                    {"key", cat_k},
                    {"name", LocalizeKey(cat_k)},
                    {"adopt_tradition_key", candidate_perk},
                    {"adopt_tradition_name", LocalizeKey(candidate_perk)}
                });
            }
        }
    }

    // 4. Ascension Perks
    nlohmann::json perks_json = nlohmann::json::array();
    void* ap_arr = nullptr;
    uint32_t ap_cnt = 0;
    if (SafeReadPtr((const void*)((uintptr_t)country + sdk::ent::CCountry::last_picked_tradition + 0x40), &ap_arr) && ap_arr &&
        SafeReadU32((const void*)((uintptr_t)country + sdk::ent::CCountry::last_picked_tradition + 0x4C), &ap_cnt)) {
        for (uint32_t i = 0; i < ap_cnt && i < 16; ++i) {
            void* ap_p = nullptr;
            if (!SafeReadPtr((const void*)((uintptr_t)ap_arr + i * 8), &ap_p) || !ap_p) {
                continue;
            }
            std::string ap_k;
            SafeReadPdxString((const void*)((uintptr_t)ap_p + 0x20), ap_k);
            perks_json.push_back({
                {"key", ap_k},
                {"name", LocalizeKey(ap_k)}
            });
        }
    }

    uint32_t finished_trees_count = 0;
    for (const auto& t : adopted_trees_json) {
        if (t["is_finished"].get<bool>()) {
            finished_trees_count++;
        }
    }
    uint32_t available_perk_slots = finished_trees_count > perks_json.size()
        ? (finished_trees_count - (uint32_t)perks_json.size()) : 0;

    return {
        {"summary", {
            {"can_unlock_tradition", summary.can_unlock_tradition},
            {"next_tradition_cost", summary.next_tradition_cost},
            {"adopted_trees_count", summary.adopted_trees_count},
            {"max_trees_count", 7},
            {"unlocked_traditions_count", summary.unlocked_traditions_count},
            {"ascension_perk_slots_available", available_perk_slots}
        }},
        {"adopted_trees", adopted_trees_json},
        {"unlocked_traditions", unlocked_trads_json},
        {"available_trees", available_trees_json},
        {"ascension_perks", {
            {"adopted", perks_json},
            {"total_slots", 8},
            {"available_slots", available_perk_slots}
        }}
    };
}

nlohmann::json SocietyManager::GetEdictsJson() {
    SocietySummary summary = GetSummary();
    void* country = GetPlayerCountry();
    if (!country) {
        return {
            {"error", {
                {"code", -32072},
                {"message", "Player country not found"}
            }}
        };
    }

    // 1. Active edicts: CCountry::edicts (CPdxArray<SCountryActiveEdict>, 0x20-byte entries)
    nlohmann::json active_edicts_json = nlohmann::json::array();
    std::unordered_map<std::string, bool> active_map;

    auto localize_edict = [&](const std::string& ek) -> std::string {
        std::string loc = LocalizeKey("edict_" + ek);
        if (loc.empty() || loc == "edict_" + ek) loc = LocalizeKey(ek);
        return loc;
    };

    void* edict_entries = nullptr;
    uint32_t edict_cnt = 0;
    constexpr std::ptrdiff_t kEdicts = sdk::ent::CCountry::edicts;
    if (SafeReadPtr((const void*)((uintptr_t)country + kEdicts), &edict_entries) && edict_entries &&
        SafeReadU32((const void*)((uintptr_t)country + kEdicts + 0xC), &edict_cnt)) {
        for (uint32_t i = 0; i < edict_cnt && i < 64; ++i) {
            void* edict_p = nullptr;
            if (!SafeReadPtr((const void*)((uintptr_t)edict_entries + i * 0x20 + sdk::ent::SCountryActiveEdict::edict),
                             &edict_p) || !edict_p) {
                continue;
            }

            std::string edict_k;
            SafeReadPdxString((const void*)((uintptr_t)edict_p + 0x20), edict_k);
            if (!edict_k.empty()) {
                active_map[edict_k] = true;
                active_edicts_json.push_back({
                    {"key", edict_k},
                    {"name", localize_edict(edict_k)}
                });
            }
        }
    }

    // 2. Live Edicts Catalog from TGameDatabase<CEdictsDatabase>
    // Filter with CEdictsView's exact visibility predicates (4.6.2: CScope init 0x429770,
    // CEdict::IsPotential 0x4E3A30, CEdict::IsShown 0x4E3DC0) so only edicts genuinely shown
    // to this empire (plus any already active) are returned.
    struct EdictVisCtx {
        uintptr_t base;
        void* edict;
        uint32_t country_id;
        uint8_t visible;
    };
    auto check_edict_visible = [&](void* edict_p, uint32_t cid) -> bool {
        EdictVisCtx ctx{ base_address_, edict_p, cid, 0 };
        auto fn = [](void* p, void*) {
            auto* x = (EdictVisCtx*)p;
            alignas(16) uint8_t scope[0x180]{};
            ((void (*)(void*))(x->base + 0x429770))(scope);
            *(uint64_t*)(scope + 0x08) = 4;            // Country scope type
            *(uint32_t*)(scope + 0x10) = x->country_id;
            uint8_t ok1 = ((uint8_t (*)(void*, void*))(x->base + 0x4E3A30))(x->edict, scope);
            if (!ok1) { x->visible = 0; return; }
            uint8_t ok2 = ((uint8_t (*)(void*, void*))(x->base + 0x4E3DC0))(x->edict, scope);
            x->visible = ok2;
        };
        if (!CommandBuilder::Get().CallGuarded(fn, &ctx)) return false;
        return ctx.visible != 0;
    };

    nlohmann::json all_edicts_json = nlohmann::json::array();
    uint32_t country_id = GetPlayerCountryId();
    void* edicts_db = nullptr;
    void* db_items = nullptr;
    uint32_t db_count = 0;
    if (SafeReadPtr((const void*)(base_address_ + sdk::glob::TGameDatabase_CEdictsDatabase_pInstance), &edicts_db) &&
        edicts_db &&
        SafeReadPtr((const void*)((uintptr_t)edicts_db + 0x58), &db_items) && db_items &&
        SafeReadU32((const void*)((uintptr_t)edicts_db + 0x64), &db_count) && db_count <= 2048) {
        namespace add = sdk::cmd::add_edict_command;
        for (uint32_t i = 0; i < db_count; ++i) {
            void* edict_p = nullptr;
            if (!SafeReadPtr((const void*)((uintptr_t)db_items + i * 8), &edict_p) || !edict_p) {
                continue;
            }
            uint8_t disabled_flag = 0;
            SafeCopyChars((char*)&disabled_flag, (const char*)((uintptr_t)edict_p + 0x71), 1);
            if (disabled_flag != 0) continue;

            std::string ek;
            SafeReadPdxString((const void*)((uintptr_t)edict_p + 0x20), ek);
            if (ek.empty()) continue;

            bool active = (active_map.find(ek) != active_map.end());
            if (active) {
                all_edicts_json.push_back({
                    {"key", ek},
                    {"name", localize_edict(ek)},
                    {"is_active", true},
                    {"can_enable", false}
                });
                continue;
            }

            if (!check_edict_visible(edict_p, country_id)) continue;

            bool can_enable = false;
            auto cmd = CommandBuilder::Get().Create(add::kSpec);
            if (cmd) {
                cmd.SetString(add::name, ek).Set<uint32_t>(add::country, country_id);
                can_enable = cmd.IsValid();
            }
            all_edicts_json.push_back({
                {"key", ek},
                {"name", localize_edict(ek)},
                {"is_active", false},
                {"can_enable", can_enable}
            });
        }
    }

    return {
        {"summary", {
            {"active_edicts_count", summary.active_edicts_count},
            {"edict_fund", summary.edict_fund}
        }},
        {"active_edicts", active_edicts_json},
        {"available_edicts", all_edicts_json}
    };
}

nlohmann::json SocietyManager::AdoptTradition(const std::string& tradition_key) {
    if (tradition_key.empty()) {
        return {
            {"error", {
                {"code", -32073},
                {"message", "tradition_key must not be empty"}
            }}
        };
    }

    void* country = GetPlayerCountry();
    if (!country) {
        return {
            {"error", {
                {"code", -32074},
                {"message", "Player country not found"}
            }}
        };
    }

    void* tr_ptr = FindTraditionPtr(tradition_key);
    if (!tr_ptr) {
        return {
            {"error", {
                {"code", -32075},
                {"message", "Tradition definition '" + tradition_key + "' not found in game engine"}
            }}
        };
    }

    uint32_t country_id = GetPlayerCountryId();

    uint32_t tick_timestamp = 0;
    void* date_mgr = nullptr;
    if (SafeReadPtr((const void*)(base_address_ + sdk::glob::g_CurrentGameState), &date_mgr) && date_mgr && (uintptr_t)date_mgr >= 0x10000) {
        SafeReadU32((const void*)((uintptr_t)date_mgr + 0xC0), &tick_timestamp);
    }

    LOGF("[SOCIETY] Posting CActivateTraditionCommand for tradition '%s' (0x%llX), tick %u...",
        tradition_key.c_str(), (unsigned long long)tr_ptr, tick_timestamp);

    namespace trad = sdk::cmd::activate_tradition_command;
    auto cmd = CommandBuilder::Get().Create(trad::kSpec);
    cmd.Set<uint32_t>(trad::country, country_id)
       .Set<void*>(trad::object, tr_ptr);
    if (!cmd.Post()) {
        return {
            {"error", {
                {"code", -32078},
                {"message", cmd.error()}
            }}
        };
    }

    LOGF("[SOCIETY] CActivateTraditionCommand successfully posted.");
    return {
        {"success", true},
        {"tradition_key", tradition_key},
        {"tradition_name", LocalizeKey(tradition_key)},
        {"country_id", country_id},
        {"message", "Tradition adopted successfully"}
    };
}

nlohmann::json SocietyManager::ToggleEdict(const std::string& edict_key, bool enabled) {
    if (edict_key.empty()) {
        return {
            {"error", {
                {"code", -32080},
                {"message", "edict_key must not be empty"}
            }}
        };
    }

    void* country = GetPlayerCountry();
    if (!country) {
        return {
            {"error", {
                {"code", -32081},
                {"message", "Player country not found"}
            }}
        };
    }

    uint32_t country_id = GetPlayerCountryId();

    uint32_t tick_timestamp = 0;
    void* date_mgr = nullptr;
    if (SafeReadPtr((const void*)(base_address_ + sdk::glob::g_CurrentGameState), &date_mgr) && date_mgr && (uintptr_t)date_mgr >= 0x10000) {
        SafeReadU32((const void*)((uintptr_t)date_mgr + 0xC0), &tick_timestamp);
    }

    LOGF("[SOCIETY] Posting %s for edict '%s', tick %u...",
        enabled ? "CAddEdictCommand" : "CRemoveEdictCommand", edict_key.c_str(), tick_timestamp);

    namespace add = sdk::cmd::add_edict_command;
    namespace remove = sdk::cmd::remove_edict_command;
    static_assert(add::name == remove::name && add::country == remove::country,
                  "add/remove edict commands are expected to share one payload layout");
    auto cmd = CommandBuilder::Get().Create(enabled ? add::kSpec : remove::kSpec);
    cmd.SetString(add::name, edict_key)
       .Set<uint32_t>(add::country, country_id);
    if (!cmd.Post()) {
        return {
            {"error", {
                {"code", -32084},
                {"message", cmd.error()}
            }}
        };
    }

    LOGF("[SOCIETY] Edict command successfully posted.");
    std::string loc_name = LocalizeKey("edict_" + edict_key);
    if (loc_name.empty() || loc_name == "edict_" + edict_key) loc_name = LocalizeKey(edict_key);
    return {
        {"success", true},
        {"edict_key", edict_key},
        {"edict_name", loc_name},
        {"enabled", enabled},
        {"country_id", country_id},
        {"message", enabled ? "Edict enabled successfully" : "Edict disabled successfully"}
    };
}

namespace {

// 4.6.2 verified from CSetPolicyCommand::IsValid (0x7904C0) & ReadCommandMember (0x7906DC)
constexpr uintptr_t kPolicyDbInstance = 0x33574E8;  // TGameDatabase<CPolicyDatabase>::_pInstance
constexpr std::ptrdiff_t kPolicyOptionsArr = 0x320; // CPdxArray<CPolicyOption*> (count at +0xC)
constexpr std::ptrdiff_t kCountryActivePolicies = 0x2038; // CPdxArray<SPolicyData> (count at +0xC, stride 0x20)
constexpr uintptr_t kFnPolicyIsPotential = 0x560D30;       // bool(CPolicy*, CCountry*)
constexpr uintptr_t kFnPolicyOptionIsPotential = 0x55DBA0; // bool(CPolicyOption*, CCountry*)
constexpr uintptr_t kFnPolicyOptionIsValid = 0x55DE00;     // bool(CPolicyOption*, CCountry*, CString* reason)
constexpr uintptr_t kFnCountryCanChangePolicy = 0x808110;  // bool(CCountry*, CPolicy*, CString* reason)

struct PolicyCall2Ctx {
    uintptr_t fn;
    void* a;
    void* b;
    uint8_t result;
};

void CallPolicyBool2(void* c, void*) {
    auto* x = (PolicyCall2Ctx*)c;
    x->result = ((uint8_t(*)(void*, void*))x->fn)(x->a, x->b);
}

struct PolicyCall3Ctx {
    uintptr_t fn;
    void* a;
    void* b;
    void* c;
    uint8_t result;
};

void CallPolicyBool3(void* p, void*) {
    auto* x = (PolicyCall3Ctx*)p;
    x->result = ((uint8_t(*)(void*, void*, void*))x->fn)(x->a, x->b, x->c);
}

bool PolicyPred2(uintptr_t fn, void* a, void* b) {
    PolicyCall2Ctx ctx{ fn, a, b, 0 };
    if (!CommandBuilder::Get().CallGuarded(&CallPolicyBool2, &ctx)) return false;
    return ctx.result != 0;
}

bool PolicyPred3(uintptr_t fn, void* a, void* b) {
    PolicyCall3Ctx ctx{ fn, a, b, nullptr, 0 };
    if (!CommandBuilder::Get().CallGuarded(&CallPolicyBool3, &ctx)) return false;
    return ctx.result != 0;
}

} // namespace

nlohmann::json SocietyManager::GetPoliciesJson() {
    void* country = GetPlayerCountry();
    if (!country) {
        return {
            {"error", {
                {"code", -32085},
                {"message", "Player country not found"}
            }}
        };
    }

    // 1. Read active policies from CCountry + 0x2038 (CPdxArray<SPolicyData>, stride 0x20)
    //    SPolicyData: +0x08 CPolicy*, +0x10 CPolicyOption*, +0x18 uint32_t last_changed_date
    struct ActivePolicyEntry {
        void* option_ptr{ nullptr };
        std::string option_key;
        uint32_t last_changed{ 0 };
    };
    std::unordered_map<void*, ActivePolicyEntry> active_by_policy;
    void* act_data = nullptr;
    uint32_t act_cnt = 0;
    if (SafeReadPtr((const void*)((uintptr_t)country + kCountryActivePolicies), &act_data) && act_data &&
        SafeReadU32((const void*)((uintptr_t)country + kCountryActivePolicies + 0xC), &act_cnt) && act_cnt <= 256) {
        for (uint32_t i = 0; i < act_cnt; ++i) {
            uintptr_t item = (uintptr_t)act_data + i * 0x20;
            void* pol_p = nullptr;
            void* opt_p = nullptr;
            uint32_t dt = 0;
            SafeReadPtr((const void*)(item + 0x08), &pol_p);
            SafeReadPtr((const void*)(item + 0x10), &opt_p);
            SafeReadU32((const void*)(item + 0x18), &dt);
            if (!pol_p) continue;
            ActivePolicyEntry e;
            e.option_ptr = opt_p;
            e.last_changed = dt;
            if (opt_p) SafeReadPdxString((const void*)((uintptr_t)opt_p + 0x20), e.option_key);
            active_by_policy[pol_p] = std::move(e);
        }
    }

    // 2. Enumerate TGameDatabase<CPolicyDatabase>
    nlohmann::json policies_json = nlohmann::json::array();
    void* pol_db = nullptr;
    void* pol_items = nullptr;
    uint32_t pol_cnt = 0;
    if (!SafeReadPtr((const void*)(base_address_ + kPolicyDbInstance), &pol_db) || !pol_db ||
        !SafeReadPtr((const void*)((uintptr_t)pol_db + 0x58), &pol_items) || !pol_items ||
        !SafeReadU32((const void*)((uintptr_t)pol_db + 0x64), &pol_cnt) || pol_cnt > 512) {
        return {
            {"error", {
                {"code", -32086},
                {"message", "CPolicyDatabase not available"}
            }}
        };
    }

    for (uint32_t i = 0; i < pol_cnt; ++i) {
        void* pol_p = nullptr;
        if (!SafeReadPtr((const void*)((uintptr_t)pol_items + i * 8), &pol_p) || !pol_p) continue;

        std::string pol_key;
        if (!SafeReadPdxString((const void*)((uintptr_t)pol_p + 0x20), pol_key) || pol_key.empty()) continue;

        if (!PolicyPred2(base_address_ + kFnPolicyIsPotential, pol_p, country)) continue;

        bool can_change = PolicyPred3(base_address_ + kFnCountryCanChangePolicy, country, pol_p);
        auto it_act = active_by_policy.find(pol_p);
        void* active_opt_ptr = (it_act != active_by_policy.end()) ? it_act->second.option_ptr : nullptr;
        std::string active_opt_key = (it_act != active_by_policy.end()) ? it_act->second.option_key : "";

        nlohmann::json opts_json = nlohmann::json::array();
        void* opt_items = nullptr;
        uint32_t opt_cnt = 0;
        if (SafeReadPtr((const void*)((uintptr_t)pol_p + kPolicyOptionsArr), &opt_items) && opt_items &&
            SafeReadU32((const void*)((uintptr_t)pol_p + kPolicyOptionsArr + 0xC), &opt_cnt) && opt_cnt <= 64) {
            for (uint32_t j = 0; j < opt_cnt; ++j) {
                void* opt_p = nullptr;
                if (!SafeReadPtr((const void*)((uintptr_t)opt_items + j * 8), &opt_p) || !opt_p) continue;

                std::string opt_key;
                if (!SafeReadPdxString((const void*)((uintptr_t)opt_p + 0x20), opt_key) || opt_key.empty()) continue;

                bool is_active = (opt_p == active_opt_ptr);
                if (!is_active && !PolicyPred2(base_address_ + kFnPolicyOptionIsPotential, opt_p, country)) {
                    continue;
                }
                bool is_valid = PolicyPred3(base_address_ + kFnPolicyOptionIsValid, opt_p, country);
                std::string opt_loc = LocalizeKey(pol_key + "_" + opt_key);
                if (opt_loc.empty() || opt_loc == pol_key + "_" + opt_key) {
                    opt_loc = LocalizeKey(opt_key);
                }
                opts_json.push_back({
                    {"key", opt_key},
                    {"name", opt_loc},
                    {"is_active", is_active},
                    {"can_select", !is_active && can_change && is_valid}
                });
            }
        }

        std::string pol_loc = LocalizeKey("policy_" + pol_key);
        if (pol_loc.empty() || pol_loc == "policy_" + pol_key) pol_loc = LocalizeKey(pol_key);

        policies_json.push_back({
            {"key", pol_key},
            {"name", pol_loc},
            {"active_option", active_opt_key},
            {"can_change", can_change},
            {"options", opts_json}
        });
    }

    return {
        {"policies_count", policies_json.size()},
        {"policies", policies_json}
    };
}

nlohmann::json SocietyManager::SetPolicy(const std::string& policy_key, const std::string& option_key) {
    if (policy_key.empty() || option_key.empty()) {
        return {
            {"error", {
                {"code", -32087},
                {"message", "policy_key and option_key must not be empty"}
            }}
        };
    }

    void* country = GetPlayerCountry();
    if (!country) {
        return {
            {"error", {
                {"code", -32088},
                {"message", "Player country not found"}
            }}
        };
    }
    uint32_t country_id = GetPlayerCountryId();

    void* pol_db = nullptr;
    void* pol_items = nullptr;
    uint32_t pol_cnt = 0;
    if (!SafeReadPtr((const void*)(base_address_ + kPolicyDbInstance), &pol_db) || !pol_db ||
        !SafeReadPtr((const void*)((uintptr_t)pol_db + 0x58), &pol_items) || !pol_items ||
        !SafeReadU32((const void*)((uintptr_t)pol_db + 0x64), &pol_cnt) || pol_cnt > 512) {
        return {
            {"error", {
                {"code", -32086},
                {"message", "CPolicyDatabase not available"}
            }}
        };
    }

    void* pol_ptr = nullptr;
    for (uint32_t i = 0; i < pol_cnt; ++i) {
        void* p = nullptr;
        std::string k;
        if (SafeReadPtr((const void*)((uintptr_t)pol_items + i * 8), &p) && p &&
            SafeReadPdxString((const void*)((uintptr_t)p + 0x20), k) && k == policy_key) {
            pol_ptr = p;
            break;
        }
    }
    if (!pol_ptr) {
        return {
            {"error", {
                {"code", -32089},
                {"message", "Policy '" + policy_key + "' not found (use stellaris_get_policies)"}
            }}
        };
    }

    void* opt_ptr = nullptr;
    void* opt_items = nullptr;
    uint32_t opt_cnt = 0;
    if (SafeReadPtr((const void*)((uintptr_t)pol_ptr + kPolicyOptionsArr), &opt_items) && opt_items &&
        SafeReadU32((const void*)((uintptr_t)pol_ptr + kPolicyOptionsArr + 0xC), &opt_cnt) && opt_cnt <= 64) {
        for (uint32_t j = 0; j < opt_cnt; ++j) {
            void* o = nullptr;
            std::string k;
            if (SafeReadPtr((const void*)((uintptr_t)opt_items + j * 8), &o) && o &&
                SafeReadPdxString((const void*)((uintptr_t)o + 0x20), k) && k == option_key) {
                opt_ptr = o;
                break;
            }
        }
    }
    if (!opt_ptr) {
        return {
            {"error", {
                {"code", -32090},
                {"message", "Option '" + option_key + "' not found in policy '" + policy_key + "'"}
            }}
        };
    }

    if (!PolicyPred2(base_address_ + kFnPolicyIsPotential, pol_ptr, country)) {
        return {
            {"error", {
                {"code", -32091},
                {"message", "Policy '" + policy_key + "' is not available to this empire"}
            }}
        };
    }
    if (!PolicyPred3(base_address_ + kFnCountryCanChangePolicy, country, pol_ptr)) {
        return {
            {"error", {
                {"code", -32092},
                {"message", "Policy '" + policy_key + "' cannot currently be changed (likely on 10-year cooldown)"}
            }}
        };
    }
    if (!PolicyPred2(base_address_ + kFnPolicyOptionIsPotential, opt_ptr, country) ||
        !PolicyPred3(base_address_ + kFnPolicyOptionIsValid, opt_ptr, country)) {
        return {
            {"error", {
                {"code", -32093},
                {"message", "Option '" + option_key + "' is not currently valid for policy '" + policy_key + "'"}
            }}
        };
    }

    // CSetPolicyCommand (4.6.2, verified from 0x7904C0):
    //   +0x20: CPolicy*
    //   +0x28: CPolicyOption*
    //   +0x30: uint32_t country_id
    namespace pol = sdk::cmd::add_policy_command;
    auto cmd = CommandBuilder::Get().Create(pol::kSpec);
    if (!cmd) {
        return {
            {"error", {
                {"code", -32094},
                {"message", cmd.error()}
            }}
        };
    }
    cmd.Set<void*>(0x20, pol_ptr)
       .Set<void*>(0x28, opt_ptr)
       .Set<uint32_t>(0x30, country_id);

    if (!cmd.Post()) {
        return {
            {"error", {
                {"code", -32095},
                {"message", cmd.error()}
            }}
        };
    }

    LOGF("[SOCIETY] Posted CSetPolicyCommand: %s -> %s (country %u)", policy_key.c_str(), option_key.c_str(), country_id);
    return {
        {"success", true},
        {"policy_key", policy_key},
        {"option_key", option_key},
        {"country_id", country_id},
        {"message", "Policy '" + policy_key + "' changed to '" + option_key + "'"}
    };
}

} // namespace bridge
