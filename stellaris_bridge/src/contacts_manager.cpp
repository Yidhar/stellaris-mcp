#include "contacts_manager.hpp"
#include "game_state.hpp"
#include "fleet_access.hpp"
#include "sdk/stellaris_sdk.hpp"
#include "command_builder.hpp"
#include "alert_manager.hpp"
#include <windows.h>
#include <cstring>
#include <cmath>
#include <algorithm>
#include <unordered_set>

namespace bridge {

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

static bool SafeReadI32(const void* addr, int32_t* out) {
    __try {
        *out = *(const int32_t*)addr;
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

ContactsManager& ContactsManager::Get() {
    static ContactsManager instance;
    return instance;
}

bool ContactsManager::Init(uintptr_t base_address) {
    base_address_ = base_address;


    return true;
}

namespace {

// a script database (TGameDatabase<T>): its types (data at +0x50, count at +0x5C), key at +0x20
std::vector<void*> ScriptTypes(uintptr_t db_global) {
    std::vector<void*> out;
    void* db = nullptr;
    void* arr = nullptr;
    uint32_t n = 0;
    if (!SafeReadPtr((const void*)db_global, &db) || !db || !SafeReadPtr((const void*)((uintptr_t)db + sdk::rt::TGameDatabase_items), &arr) || !arr ||
        !SafeReadU32((const void*)((uintptr_t)db + sdk::rt::TGameDatabase_count), &n) || n > 4096) {
        return out;
    }
    for (uint32_t i = 0; i < n; ++i) {
        void* t = nullptr;
        if (SafeReadPtr((const void*)((uintptr_t)arr + i * 8), &t) && t) out.push_back(t);
    }
    return out;
}
constexpr std::ptrdiff_t kTypeKey = 0x20;

struct NewActionCtx {
    uintptr_t create;
    void* type;
    void* actor;
    void* recipient;
    void* action;
    uint8_t shown;
};

void CallNewAction(void* p, void*) {
    auto* x = (NewActionCtx*)p;
    x->action = ((void* (*)(void*, void*, void*))x->create)(x->type, x->actor, x->recipient);
    if (x->action) {
        void** vt = *(void***)x->action;
        x->shown = ((uint8_t(*)(void*, bool))vt[sdk::vt::CDiplomaticAction_IsPotential])(x->action, false);
    }
}

void CallDeleteAction(void* action, void*) {
    void** vt = *(void***)action;
    ((void (*)(void*, int))vt[sdk::vt::CDiplomaticAction_Delete])(action, 1);
}

}  // namespace

void* ContactsManager::NewAction(void* type, uint32_t country_id, bool* shown) {
    void* cdb = nullptr;
    void* slots = nullptr;
    void* recipient = nullptr;
    uint32_t cap = 0, check = 0xFFFFFFFF;
    if (!SafeReadPtr((const void*)(base_address_ + sdk::db::CCountry), &cdb) || !cdb ||
        !SafeReadPtr((const void*)((uintptr_t)cdb + 0x18), &slots) || !slots || !SafeReadU32((const void*)((uintptr_t)cdb + 0x20), &cap) ||
        (country_id & 0xFFFFFF) >= cap || !SafeReadPtr((const void*)((uintptr_t)slots + (country_id & 0xFFFFFF) * 16 + 8), &recipient) ||
        !recipient || !SafeReadU32((const void*)((uintptr_t)recipient + sdk::rt::CCountry_id), &check) || check != country_id) {
        return nullptr;
    }
    NewActionCtx ctx{ base_address_ + sdk::fn::NDiplomacyUtil_CreateDiplomaticAction, type, GetPlayerCountry(), recipient, nullptr, 0 };
    if (!ctx.actor || !CommandBuilder::Get().CallGuarded(&CallNewAction, &ctx)) return nullptr;
    *shown = ctx.shown != 0;
    return ctx.action;
}

nlohmann::json ContactsManager::GetDiplomaticActionsJson(uint32_t country_id) {
    if (!GetPlayerCountry()) return { {"error", "No player country (not in game?)"} };
    nlohmann::json out = nlohmann::json::array();
    namespace pr = sdk::cmd::diplo_action_propose_command;
    constexpr std::ptrdiff_t kAction = 0x20;  // CPdxScopedPtr<CDiplomaticAction>: the command owns it
    bool any = false;
    for (void* type : ScriptTypes(base_address_ + sdk::glob::TGameDatabase_CDiplomaticActionTypeDatabase_pInstance)) {
        bool shown = false;
        void* action = NewAction(type, country_id, &shown);
        if (!action) continue;
        any = true;
        if (!shown) {
            CommandBuilder::Get().CallGuarded(&CallDeleteAction, action);
            continue;
        }
        std::string key;
        SafeReadPdxString((const void*)((uintptr_t)type + kTypeKey), key);
        auto cmd = CommandBuilder::Get().Create(pr::kSpec);
        cmd.Set<uint64_t>(kAction, (uint64_t)(uintptr_t)action);  // freed with the unposted command
        std::string why;
        const bool can = cmd.IsValid(&why);
        nlohmann::json row = { {"action", key}, {"can_propose", can} };
        if (!can) row["reason"] = AlertManager::Get().CleanPdxString(why);
        out.push_back(row);
    }
    if (!any && out.empty()) return { {"error", "No empire with country id " + std::to_string(country_id)} };
    return { {"country_id", country_id}, {"actions", out} };
}

nlohmann::json ContactsManager::ProposeDiplomaticAction(uint32_t country_id, const std::string& action_key) {
    if (!GetPlayerCountry()) return { {"error", "No player country (not in game?)"} };
    void* type = nullptr;
    for (void* t : ScriptTypes(base_address_ + sdk::glob::TGameDatabase_CDiplomaticActionTypeDatabase_pInstance)) {
        std::string key;
        if (SafeReadPdxString((const void*)((uintptr_t)t + kTypeKey), key) && key == action_key) type = t;
    }
    if (!type) return { {"success", false}, {"error", "Unknown diplomatic action " + action_key + " (stellaris_get_diplomatic_actions)"} };
    bool shown = false;
    void* action = NewAction(type, country_id, &shown);
    if (!action) return { {"success", false}, {"error", "No empire with country id " + std::to_string(country_id) + ", or the game makes no such action toward it"} };
    if (!shown) {
        CommandBuilder::Get().CallGuarded(&CallDeleteAction, action);
        return { {"success", false}, {"error", action_key + " is not offered toward this empire"} };
    }
    namespace pr = sdk::cmd::diplo_action_propose_command;
    auto cmd = CommandBuilder::Get().Create(pr::kSpec);
    cmd.Set<uint64_t>(0x20, (uint64_t)(uintptr_t)action);
    // Post runs CDiploActionProposeCommand::IsValid first: refused with the game's reason
    if (!cmd.Post()) {
        return { {"success", false}, {"error", AlertManager::Get().CleanPdxString(cmd.error())} };
    }
    LOGF("[CONTACTS] proposed %s to country %u", action_key.c_str(), country_id);
    return { {"success", true}, {"country_id", country_id}, {"action", action_key},
             {"message", "Proposed; the empire answers on its own time (stellaris_get_contacts)"} };
}

void* ContactsManager::GetPlayerCountry() {
    return GameState::Get().GetPlayerCountry();  // the local player's country (not country 0)
}

std::string ContactsManager::LocalizeKey(const std::string& key) {
    return SafeLocalize(base_address_, key);
}

nlohmann::json ContactsManager::GetContactsInfo(const std::string& mode) {
    if (!base_address_) return { {"error", "Bridge base address not set"} };

    void* country = GetPlayerCountry();
    if (!country) return { {"error", "Player country not found"} };

    void* cmgr = nullptr;
    if (!SafeReadPtr((const void*)(base_address_ + sdk::db::CCountry), &cmgr) || !cmgr || (uintptr_t)cmgr < 0x10000) {
        return { {"error", "Country manager not found"} };
    }

    void* carr = nullptr;
    uint32_t c_cap = 0;
    SafeReadPtr((const void*)((uintptr_t)cmgr + 0x18), &carr);
    SafeReadU32((const void*)((uintptr_t)cmgr + 0x20), &c_cap);

    void* rel_arr = nullptr;
    uint32_t rel_cnt = 0;
    SafeReadPtr((const void*)((uintptr_t)country + sdk::ent::CCountry::relations_manager + 0x18), &rel_arr);
    SafeReadU32((const void*)((uintptr_t)country + sdk::ent::CCountry::relations_manager + 0x20), &rel_cnt);
    uint32_t own_id = 0xFFFFFFFF;
    SafeReadU32((const void*)((uintptr_t)country + sdk::rt::CCountry_id), &own_id);

    std::string q_mode = mode;
    std::transform(q_mode.begin(), q_mode.end(), q_mode.begin(), ::tolower);
    if (q_mode.empty()) q_mode = "all";

    nlohmann::json empires = nlohmann::json::array();
    nlohmann::json first_contacts = nlohmann::json::array();
    std::unordered_set<uint32_t> known_country_ids;
    std::unordered_set<uint32_t> seen_fc_country_ids;

    uint32_t known_count = 0;

    for (uint32_t i = 0; i < rel_cnt && rel_arr; ++i) {
        void* rel = nullptr;
        if (!SafeReadPtr((const void*)((uintptr_t)rel_arr + i * 8), &rel) || !rel) continue;

        // a relation of this country (the array also holds unused, zeroed slots)
        uint32_t rel_owner = 0xFFFFFFFF;
        if (!SafeReadU32((const void*)((uintptr_t)rel + sdk::ent::CRelation::owner), &rel_owner) || rel_owner != own_id) continue;
        uint32_t other_ref = 0;
        SafeReadU32((const void*)((uintptr_t)rel + sdk::ent::CRelation::country), &other_ref);
        uint32_t other_id = other_ref & 0xFFFFFF;

        // skip the player's own relation (any country id is valid, 0 included)
        if (other_ref == own_id || other_id >= c_cap) continue;

        void* other_ptr = nullptr;
        if (!SafeReadPtr((const void*)((uintptr_t)carr + other_id * 16 + 8), &other_ptr) || !other_ptr) continue;

        uint8_t f0 = 0, f1 = 0, f2 = 0;
        // the relation's state bits (contact, communications, pacts ...) start at CRelation::contact
        SafeReadU8((const void*)((uintptr_t)rel + sdk::ent::CRelation::contact), &f0);
        SafeReadU8((const void*)((uintptr_t)rel + sdk::ent::CRelation::contact + 1), &f1);
        SafeReadU8((const void*)((uintptr_t)rel + sdk::ent::CRelation::contact + 2), &f2);

        bool has_comm = (f0 & 0x08) != 0;
        bool has_contact = (f2 & 0x01) != 0;
        bool comm_pact = (f1 & 0x08) != 0;
        bool res_pact = (f1 & 0x10) != 0;
        bool mig_pact = (f1 & 0x20) != 0;

        // the empire's name as the game shows it (a generated name's key is a template such as
        // %ADJECTIVE%, filled from its variables); name_key is that key
        std::string name_key;
        SafeReadPdxString((const void*)((uintptr_t)other_ptr + sdk::ent::CCountry::name + 0x18), name_key);
        std::string loc_name = PersistentNameText((const void*)((uintptr_t)other_ptr + sdk::ent::CCountry::name));
        if (loc_name.empty()) loc_name = LocalizeKey(name_key);

        // Country type
        std::string country_type = "default";
        void* ct_ptr = nullptr;
        if (SafeReadPtr((const void*)((uintptr_t)other_ptr + sdk::ent::CCountry::type), &ct_ptr) && ct_ptr) {
            std::string ct_key;
            SafeReadPdxString((const void*)((uintptr_t)ct_ptr + 0x20), ct_key);
            if (!ct_key.empty()) country_type = ct_key;
        }

        if (has_comm) {
            known_count++;
            known_country_ids.insert(other_id);
            empires.push_back({
                {"country_id", other_id},
                {"name", loc_name},
                {"name_key", name_key},
                {"country_type", country_type},
                {"has_communications", true},
                {"treaties", {
                    {"commercial_pact", comm_pact},
                    {"research_agreement", res_pact},
                    {"migration_pact", mig_pact}
                }}
            });
        } else if (has_contact && seen_fc_country_ids.insert(other_id).second) {
            // First contact in progress (deduplicated per target country)
            first_contacts.push_back({
                {"country_id", other_id},
                {"name", loc_name},
                {"country_type", country_type},
                {"status", "first_contact_in_progress"}
            });
        }
    }

    // Read live CFirstContact entities owned by the player (provides first_contact_id for envoy assignment)
    struct FirstContactData {
        uint32_t id{ 0xFFFFFFFF };
        uint32_t country_id{ 0xFFFFFFFF };
        uint32_t system_id{ 0xFFFFFFFF };
        uint32_t leader_id{ 0xFFFFFFFF };
        std::string stage_key;
        std::string name;
        int32_t clues{ 0 };
        int32_t difficulty{ 0 };
        uint64_t days_left{ 0 };
        bool matched{ false };
    };
    std::vector<FirstContactData> fc_list;
    {
        void* fcdb = nullptr;
        void* fcslots = nullptr;
        uint32_t fccap = 0;
        if (SafeReadPtr((const void*)(base_address_ + sdk::db::CFirstContact), &fcdb) && fcdb &&
            SafeReadPtr((const void*)((uintptr_t)fcdb + 0x18), &fcslots) && fcslots &&
            SafeReadU32((const void*)((uintptr_t)fcdb + 0x20), &fccap)) {
            namespace fc_ent = sdk::ent::CFirstContact;
            for (uint32_t i = 0; i < fccap && i < 65536; ++i) {
                void* fc = nullptr;
                uint32_t fc_owner = 0xFFFFFFFF, fc_id = 0xFFFFFFFF;
                if (!SafeReadPtr((const void*)((uintptr_t)fcslots + i * 16 + 8), &fc) || !fc ||
                    !SafeReadU32((const void*)((uintptr_t)fc + fc_ent::owner), &fc_owner) || fc_owner != own_id ||
                    !SafeReadU32((const void*)((uintptr_t)fc + sdk::rt::CFirstContact_id), &fc_id) || fc_id == 0xFFFFFFFF) {
                    continue;
                }
                FirstContactData d;
                d.id = fc_id;
                uint32_t target_ref = 0xFFFFFFFF;
                if (SafeReadU32((const void*)((uintptr_t)fc + fc_ent::country), &target_ref) && target_ref != 0xFFFFFFFF) {
                    d.country_id = target_ref & 0xFFFFFF;
                }
                SafeReadU32((const void*)((uintptr_t)fc + fc_ent::location), &d.system_id);
                SafeReadU32((const void*)((uintptr_t)fc + fc_ent::leader), &d.leader_id);
                void* stage_p = nullptr;
                if (SafeReadPtr((const void*)((uintptr_t)fc + fc_ent::stage), &stage_p) && stage_p) {
                    SafeReadPdxString((const void*)((uintptr_t)stage_p + 0x20), d.stage_key);
                }
                SafeReadI32((const void*)((uintptr_t)fc + fc_ent::clues), &d.clues);
                SafeReadI32((const void*)((uintptr_t)fc + fc_ent::difficulty), &d.difficulty);
                SafeReadU64((const void*)((uintptr_t)fc + fc_ent::days_left), &d.days_left);
                d.name = PersistentNameText((const void*)((uintptr_t)fc + fc_ent::name));
                fc_list.push_back(std::move(d));
            }
        }
    }

    auto attach_fc = [](nlohmann::json& row, const FirstContactData& d) {
        row["first_contact_id"] = d.id;
        if (d.system_id != 0xFFFFFFFF) row["system_id"] = d.system_id;
        if (d.leader_id != 0xFFFFFFFF) row["assigned_envoy_id"] = d.leader_id;
        else row["assigned_envoy_id"] = nullptr;
        if (!d.stage_key.empty()) row["stage"] = d.stage_key;
        if (!d.name.empty()) row["first_contact_name"] = d.name;
        row["clues"] = d.clues;
        row["difficulty"] = d.difficulty;
        // CFirstContact::days_left is a CFixedPoint (scaled by 100000)
        double days = (d.days_left >= 1000ULL) ? (std::round((double)d.days_left / 1000.0) / 100.0) : (double)d.days_left;
        row["days_left"] = days;
    };

    for (auto& row : first_contacts) {
        uint32_t cid = row.value("country_id", 0xFFFFFFFFu);
        for (auto& d : fc_list) {
            if (!d.matched && d.country_id == cid) {
                attach_fc(row, d);
                d.matched = true;
                break;
            }
        }
    }
    for (const auto& d : fc_list) {
        if (d.matched) continue;
        // Skip stale CFirstContact entries for empires we already have communications with
        if (d.country_id != 0xFFFFFFFF && known_country_ids.count(d.country_id)) continue;
        nlohmann::json row = {
            {"country_id", d.country_id},
            {"name", d.name},
            {"status", "first_contact_in_progress"}
        };
        attach_fc(row, d);
        first_contacts.push_back(std::move(row));
    }

    nlohmann::json resp = {
        {"total_known_empires", known_count},
        {"pending_first_contacts_count", first_contacts.size()}
    };

    if (q_mode == "all" || q_mode == "empires") {
        resp["empires"] = empires;
    }
    if (q_mode == "all" || q_mode == "first_contacts") {
        resp["first_contacts"] = first_contacts;
    }

    return resp;
}

nlohmann::json ContactsManager::GetSummaryJson() {
    void* country = GetPlayerCountry();
    if (!country) return { {"known_empires_count", 0}, {"pending_first_contacts_count", 0} };

    void* cmgr = nullptr;
    if (!SafeReadPtr((const void*)(base_address_ + sdk::db::CCountry), &cmgr) || !cmgr || (uintptr_t)cmgr < 0x10000) {
        return { {"known_empires_count", 0}, {"pending_first_contacts_count", 0} };
    }
    uint32_t c_cap = 0;
    SafeReadU32((const void*)((uintptr_t)cmgr + 0x20), &c_cap);

    void* rel_arr = nullptr;
    uint32_t rel_cnt = 0;
    SafeReadPtr((const void*)((uintptr_t)country + sdk::ent::CCountry::relations_manager + 0x18), &rel_arr);
    SafeReadU32((const void*)((uintptr_t)country + sdk::ent::CCountry::relations_manager + 0x20), &rel_cnt);
    uint32_t own_id = 0xFFFFFFFF;
    SafeReadU32((const void*)((uintptr_t)country + sdk::rt::CCountry_id), &own_id);

    uint32_t known = 0;
    uint32_t pending = 0;
    for (uint32_t i = 0; i < rel_cnt && rel_arr; ++i) {
        void* rel = nullptr;
        if (!SafeReadPtr((const void*)((uintptr_t)rel_arr + i * 8), &rel) || !rel) continue;

        // a relation of this country (the array also holds unused, zeroed slots)
        uint32_t rel_owner = 0xFFFFFFFF;
        if (!SafeReadU32((const void*)((uintptr_t)rel + sdk::ent::CRelation::owner), &rel_owner) || rel_owner != own_id) continue;
        uint32_t other_ref = 0;
        SafeReadU32((const void*)((uintptr_t)rel + sdk::ent::CRelation::country), &other_ref);
        uint32_t other_id = other_ref & 0xFFFFFF;
        if (other_ref == own_id || other_id >= c_cap) continue;

        uint8_t f0 = 0, f2 = 0;
        SafeReadU8((const void*)((uintptr_t)rel + sdk::ent::CRelation::contact), &f0);
        SafeReadU8((const void*)((uintptr_t)rel + sdk::ent::CRelation::contact + 2), &f2);

        if (f0 & 0x08) {
            known++;
        } else if (f2 & 0x01) {
            pending++;
        }
    }

    return {
        {"known_empires_count", known},
        {"pending_first_contacts_count", pending}
    };
}

} // namespace bridge
