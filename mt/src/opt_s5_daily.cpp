#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s5_daily.h"
#include "s5_pass4_layout.h"
#include "s5_pass4_delta.h"

#include <immintrin.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <utility>
#include <vector>

namespace mts {

namespace {

// ============================================================================
// Audited Hook & Patch Verification Table (29 clean sites, 0 collisions)
// ============================================================================
constexpr uint32_t kFleetDailyUpdateSerial       = 0x00d7f150u; // S5A8 detour: CFleet::DailyUpdateSerial(CFleet*)
constexpr uint32_t kTryMidTickRender             = 0x002e8540u; // TryMidTickRender(CGameState*, uint8_t force)
constexpr uint32_t kInGameIdlerPtr               = 0x0335a3d8u; // CInGameIdler* (+0x5d0 uint8_t in_midtick)
constexpr size_t   kIdlerInMidTickOff            = 0x5d0u;
constexpr size_t   kGameStatePerfActiveOff       = 0x95cu;

constexpr uint8_t kSigDelayedEventsDaily[12]      = { 0x48,0x89,0x5c,0x24,0x18,0x55,0x56,0x57,0x41,0x54,0x41,0x55 };
constexpr uint8_t kSigDeadCodeShipArr[12]         = { 0x40,0x55,0x48,0x83,0xec,0x20,0x48,0x8d,0x6c,0x24,0x20,0x48 };
constexpr uint8_t kSigDeadCodeGetLeader[12]       = { 0x48,0x8b,0x15,0x88,0xb0,0x5d,0x02,0x48,0x85,0xd2,0x74,0x2d };
constexpr uint8_t kSigFleetSetShipsCloakVis[12]   = { 0x48,0x89,0x6c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x57,0x48 };
constexpr uint8_t kSigCloakDetectCompUpdate[12]   = { 0x48,0x89,0x5c,0x24,0x18,0x48,0x89,0x74,0x24,0x20,0x57,0x48 };
constexpr uint8_t kSigShipDailyRegen[12]          = { 0x48,0x89,0x5c,0x24,0x08,0x55,0x56,0x57,0x41,0x54,0x41,0x55 };
constexpr uint8_t kSigShouldRenderMidTickQpc[12]  = { 0x40,0x53,0x48,0x83,0xec,0x30,0x48,0x8b,0xd9,0x0f,0x29,0x74 };
constexpr uint8_t kSigFleetDailyUpdateSerial[12]  = { 0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x18,0x57,0x48 };

constexpr uint8_t kSigShipCalcRegenAll[12]        = { 0x48,0x89,0x5c,0x24,0x10,0x55,0x48,0x8b,0xec,0x48,0x81,0xec };
constexpr uint8_t kSigShipCalcPower[12]           = { 0x48,0x89,0x5c,0x24,0x18,0x48,0x89,0x6c,0x24,0x20,0x56,0x57 };
constexpr uint8_t kSigShipDesignCalcMaxHull[12]   = { 0x48,0x89,0x5c,0x24,0x18,0x4c,0x89,0x4c,0x24,0x20,0x55,0x56 };
constexpr uint8_t kSigShipDesignCalcMaxShield[12] = { 0x48,0x89,0x5c,0x24,0x18,0x4c,0x89,0x4c,0x24,0x20,0x55,0x56 };
constexpr uint8_t kSigShipDesignCalcMaxArmor[12]  = { 0x48,0x89,0x5c,0x24,0x18,0x4c,0x89,0x4c,0x24,0x20,0x55,0x56 };

constexpr uint8_t kSigModNodeMgrUpdate[12]        = { 0x40,0x53,0x55,0x56,0x57,0x41,0x56,0x48,0x83,0xec,0x70,0x48 };
constexpr uint8_t kSigFleetDailyParWrapper[12]    = { 0x4c,0x8b,0xdc,0x49,0x89,0x5b,0x10,0x49,0x89,0x6b,0x20,0x49 };
constexpr uint8_t kSigFleetUpdateShipStats[12]    = { 0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x56,0x41 };

constexpr uint8_t kSigModAddModifier[12]          = { 0x48,0x89,0x5c,0x24,0x08,0x4c,0x89,0x44,0x24,0x18,0x55,0x56 };
constexpr uint8_t kSigModAddEntryUnscaled[12]     = { 0x48,0x89,0x5c,0x24,0x18,0x57,0x48,0x83,0xec,0x20,0x4c,0x63 };
constexpr uint8_t kSigModAddEntryScaled[12]       = { 0x48,0x89,0x5c,0x24,0x18,0x48,0x89,0x74,0x24,0x20,0x57,0x48 };
constexpr uint8_t kSigModCopyScaled[12]           = { 0x48,0x89,0x54,0x24,0x10,0x53,0x55,0x56,0x57,0x41,0x54,0x41 };
constexpr uint8_t kSigModCloneChildren[12]        = { 0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x18,0x56,0x57 };
constexpr uint8_t kSigModNodeMarkDirtyEntry[12]   = { 0x40,0x53,0x48,0x83,0xec,0x20,0x83,0x79,0x08,0xff,0x48,0x8b };

constexpr uint8_t kSigPass1Wrapper[12]            = { 0x48,0x8b,0xc4,0x48,0x89,0x58,0x08,0x48,0x89,0x68,0x18,0x44 };
constexpr uint8_t kSigCloakDetectUpdate[12]       = { 0x40,0x55,0x56,0x57,0x41,0x54,0x41,0x56,0x48,0x83,0xec,0x70 };
constexpr uint8_t kSigCloakDetectInitOwn[12]      = { 0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x55,0x57 };
constexpr uint8_t kSigCloakDetectUpdateOwnBFS[12] = { 0x44,0x89,0x44,0x24,0x18,0x89,0x54,0x24,0x10,0x53,0x57,0x41 };
constexpr uint8_t kSigPass2Dispatch[12]           = { 0x4c,0x8b,0xdc,0x49,0x89,0x5b,0x08,0x49,0x89,0x6b,0x10,0x4d };
constexpr uint8_t kSigCountryUpdateVisFleets[12]  = { 0x40,0x55,0x57,0x41,0x54,0x41,0x56,0x41,0x57,0xb8,0x50,0x10 };
constexpr uint8_t kSigPass4Dispatch[12]           = { 0x4c,0x8b,0xdc,0x49,0x89,0x5b,0x08,0x49,0x89,0x6b,0x10,0x4d };

constexpr S5DailyVerifyEntry kS5DailyVerifyTable[] = {
    { "S5A1_DelayedEventsDaily",     s5_daily_rva::kDelayedEventsDaily,         kSigDelayedEventsDaily,      sizeof(kSigDelayedEventsDaily),      false },
    { "S5A2_DeadCodeShipArr",        s5_daily_rva::kDeadCodeShipArr,            kSigDeadCodeShipArr,         sizeof(kSigDeadCodeShipArr),         false },
    { "S5A3_DeadCodeGetLeaderPatch", s5_daily_rva::kDeadCodeGetLeaderPatch,     kSigDeadCodeGetLeader,       sizeof(kSigDeadCodeGetLeader),       true  },
    { "S5A4_SetShipsCloakVisible",   s5_daily_rva::kFleetSetShipsCloakVis,      kSigFleetSetShipsCloakVis,   sizeof(kSigFleetSetShipsCloakVis),   false },
    { "S5A5_CloakDetectCompUpdate",  s5_daily_rva::kCloakDetectCompUpdate,      kSigCloakDetectCompUpdate,   sizeof(kSigCloakDetectCompUpdate),   false },
    { "S5A6_ShipDailyRegen",         s5_daily_rva::kShipDailyRegen,             kSigShipDailyRegen,          sizeof(kSigShipDailyRegen),          false },
    { "S5A7_ShouldRenderMidTickQpc", s5_daily_rva::kShouldRenderMidTickQpc,     kSigShouldRenderMidTickQpc,  sizeof(kSigShouldRenderMidTickQpc),  false },

    { "S5B1_ShipCalcRegenAll",       s5_daily_rva::kShipCalcRegenAll,           kSigShipCalcRegenAll,        sizeof(kSigShipCalcRegenAll),        false },
    { "S5B2_ShipCalcPower",          s5_daily_rva::kShipCalcPower,              kSigShipCalcPower,           sizeof(kSigShipCalcPower),           false },
    { "S5B3_CalcMaxHull",            s5_daily_rva::kShipDesignCalcMaxHull,      kSigShipDesignCalcMaxHull,   sizeof(kSigShipDesignCalcMaxHull),   false },
    { "S5B4_CalcMaxShield",          s5_daily_rva::kShipDesignCalcMaxShield,    kSigShipDesignCalcMaxShield, sizeof(kSigShipDesignCalcMaxShield), false },
    { "S5B5_CalcMaxArmor",           s5_daily_rva::kShipDesignCalcMaxArmor,     kSigShipDesignCalcMaxArmor,  sizeof(kSigShipDesignCalcMaxArmor),  false },

    { "S5C1_ModNodeMgrUpdate",       s5_daily_rva::kModNodeMgrUpdate,           kSigModNodeMgrUpdate,        sizeof(kSigModNodeMgrUpdate),        false },
    { "S5C2_FleetDailyParWrapper",   s5_daily_rva::kFleetDailyParWrapper,       kSigFleetDailyParWrapper,    sizeof(kSigFleetDailyParWrapper),    false },
    { "S5C3_FleetUpdateShipStats",   s5_daily_rva::kFleetUpdateShipStats,       kSigFleetUpdateShipStats,    sizeof(kSigFleetUpdateShipStats),    false },

    { "S5D1_ModAddModifier",         s5_daily_rva::kModAddModifier,             kSigModAddModifier,          sizeof(kSigModAddModifier),          false },
    { "S5D2_ModAddEntryUnscaled",    s5_daily_rva::kModAddEntryUnscaled,        kSigModAddEntryUnscaled,     sizeof(kSigModAddEntryUnscaled),     false },
    { "S5D3_ModAddEntryScaled",      s5_daily_rva::kModAddEntryScaled,          kSigModAddEntryScaled,       sizeof(kSigModAddEntryScaled),       false },
    { "S5D4_ModCopyScaled",          s5_daily_rva::kModCopyScaled,              kSigModCopyScaled,           sizeof(kSigModCopyScaled),           false },
    { "S5D5_ModCloneChildren",       s5_daily_rva::kModCloneChildren,           kSigModCloneChildren,        sizeof(kSigModCloneChildren),        false },
    { "S5D6_ModNodeMarkDirtyEntry",  s5_daily_rva::kModNodeMarkDirtyEntry,      kSigModNodeMarkDirtyEntry,   sizeof(kSigModNodeMarkDirtyEntry),   false },

    { "S5E1a_Pass1Wrapper",          s5_daily_rva::kPass1Wrapper,               kSigPass1Wrapper,            sizeof(kSigPass1Wrapper),            false },
    { "S5E1b_CloakDetectUpdate",     s5_daily_rva::kCloakDetectUpdate,          kSigCloakDetectUpdate,       sizeof(kSigCloakDetectUpdate),       false },
    { "S5E1c_CloakDetectInitOwn",    s5_daily_rva::kCloakDetectInitOwn,         kSigCloakDetectInitOwn,      sizeof(kSigCloakDetectInitOwn),      false },
    { "S5E1d_CloakDetectUpdateBFS",  s5_daily_rva::kCloakDetectUpdateOwnBFS,    kSigCloakDetectUpdateOwnBFS, sizeof(kSigCloakDetectUpdateOwnBFS), false },
    { "S5E2a_Pass2Dispatch",         s5_daily_rva::kPass2Dispatch,              kSigPass2Dispatch,           sizeof(kSigPass2Dispatch),           false },
    { "S5E2b_UpdateVisibleFleets",   s5_daily_rva::kCountryUpdateVisibleFleets, kSigCountryUpdateVisFleets,  sizeof(kSigCountryUpdateVisFleets),  false },
    { "S5E3_Pass4Dispatch",          s5_daily_rva::kPass4Dispatch,              kSigPass4Dispatch,           sizeof(kSigPass4Dispatch),           false },
    { "S5A8_FleetDailyUpdateSerial", kFleetDailyUpdateSerial,                   kSigFleetDailyUpdateSerial,  sizeof(kSigFleetDailyUpdateSerial),  false },
};

// ============================================================================
// Game Function Typedefs (Windows x64 __fastcall)
// ============================================================================
using DelayedEventsDailyFn   = void     (__fastcall*)(void* self);
using DeadShipArrFn          = void     (__fastcall*)(void* fleet);
using FleetSetCloakVisFn     = void     (__fastcall*)(void* fleet, uint8_t vis);
using CloakCompUpdateFn      = void     (__fastcall*)(void* comp, int32_t mode);
using ShipDailyRegenFn       = void     (__fastcall*)(void* ship);
using ShouldRenderMidTickFn  = uint8_t  (__fastcall*)(void* app, double arg1);
using FleetDailySerialFn     = void     (__fastcall*)(void* fleet);
using TryMidTickRenderFn     = void     (__fastcall*)(void* game_state, uint8_t force_flag);

using ShipCalcRegenAllFn     = void     (__fastcall*)(void* ship);
using ShipCalcPowerFn        = int64_t* (__fastcall*)(int64_t* out, void* ship);
using ShipDesignMaxStatFn    = int64_t* (__fastcall*)(int64_t* out, void* design, const void* mod, void* fleet, void* tooltip);

using ModNodeMgrUpdateFn     = void     (__fastcall*)(void* mgr);
using FleetDailyParWrapFn    = void     (__fastcall*)(void* rcx, void* rdx, uint8_t is_serial, void* ctx_ptr,
                                                      void* arg5_unused, int32_t* p_begin, int32_t* p_end, int32_t* p_grain);
using FleetUpdateShipStatsFn = void     (__fastcall*)(void* fleet, uint8_t skip_recalc, uint8_t r8b);

using ModAddModifierFn       = void     (__fastcall*)(void* dst, const void* src, void* freelist, int64_t scale,
                                                      uint32_t inc_mask, uint32_t exc_mask, void* const* label_override);
using ModAddEntryUnscaledFn  = void     (__fastcall*)(void* dst, const void* entry);
using ModAddEntryScaledFn    = void     (__fastcall*)(void* dst, const void* entry, int64_t scale);
using ModCopyScaledFn        = void     (__fastcall*)(void* dst, const void* src, int64_t scale);
using ModCloneChildrenFn     = void     (__fastcall*)(void* dst_arr, const void* src_arr, void* freelist);
using ModNodeMarkDirtyEntFn  = uint8_t  (__fastcall*)(void* node, uint32_t cat_mask);

using Pass1WrapperFn         = void     (__fastcall*)(void* ctx, uint32_t edx_val, uint32_t count, uint32_t r9_val);
using CloakDetectUpdateFn    = void     (__fastcall*)(void* cloak_det);
using CloakDetectInitOwnFn   = void     (__fastcall*)(void* cloak_det);
using CloakDetectUpdBfsFn    = void     (__fastcall*)(void* cloak_det, uint32_t sys_h, int32_t val, void* arg4, void* arg5);
using Pass24DispatchFn       = void     (__fastcall*)(void* range_ctx, void* ctx_ptr, void* task_pool, void* r9);
using CountryUpdVisFleetsFn  = void     (__fastcall*)(void* country);

// Internal helpers
using LoggerSingletonFn      = uint8_t* (__fastcall*)();
using TlsSlotGetterFn        = uint8_t* (__fastcall*)(void* singleton);
using CrtFreeFn              = void     (__fastcall*)(void* ptr);
using ShipRecalcStatsFn      = void     (__fastcall*)(void* ship, uint8_t full_design);
using FleetDailyParOneFn     = void     (__fastcall*)(void* fleet);
using ShipDesignGetSizeFn    = void*    (__fastcall*)(void* design);
using FleetGetHomeDistFn     = uint32_t (__fastcall*)(void* fleet);
using ShipCalcDpsFn          = int64_t* (__fastcall*)(int64_t* out, void* design, const void* mod, void* ship, uint8_t flag, void* tooltip);
using ShipSizePowerFlagFn    = uint8_t  (__fastcall*)(const void* size_entry);
using ShipCombinePowerFn     = int64_t* (__fastcall*)(int64_t* out, const int64_t* q7_vals, uint8_t flag);
using MapShipSizeModIdFn     = int32_t  (__fastcall*)(void* ship_size, int32_t mod_id);
using ShipRegenCombineFn     = void     (__fastcall*)(int64_t* out_val, int64_t base_val, int64_t v1, int64_t v2);
using ModReserveFn           = void     (__fastcall*)(void* arr, int32_t cap);
using ModInsertChildFn       = void     (__fastcall*)(void* arr, int32_t idx, void* child_mod, const int64_t* scale,
                                                      const uint32_t* mask, void** label, const uint8_t* flag);
using ModNodeMarkDirtyFn     = void     (__fastcall*)(void* node, uint32_t cat_mask);
using ModNodeRegDirtyFn      = void     (__fastcall*)(void* mgr, uint32_t node_id, uint32_t type_id);
using CountryGetAlliesFn     = void     (__fastcall*)(void* country, void* out_allies_arr);
using CloakEffInsGetFn       = void*    (__fastcall*)(void* eff_map, void* out_pair, uint32_t hash, const uint32_t* key, const int32_t* val);
using SysBlocksSensorsFn     = uint8_t  (__fastcall*)(void* rule_mgr, void* sys);
using RevealSysInsertFn      = void*    (__fastcall*)(void* set_ptr, void* out_pair, uint32_t hash, const uint32_t* key);
using PdxArrayU32InsertFn    = void     (__fastcall*)(void* arr, int32_t idx, const uint32_t* val);
using CountryRelFlagsFn      = uint32_t*(__fastcall*)(void* country_a, uint32_t* out_flags, void* country_b);
using CountryCanSeeSysFn     = uint8_t  (__fastcall*)(void* country, void* fleet, uint8_t flag);
using FleetGetSysHandleFn    = uint32_t*(__fastcall*)(uint32_t* out_h, void* fleet);
using CountryCloakDetFn      = int32_t  (__fastcall*)(void* cloak_mgr, uint32_t sys_handle);
using FleetIsCloakedDetFn    = uint8_t  (__fastcall*)(void* fleet, void* country, int32_t detect_str);
using FleetIsCloakedToFn     = uint8_t  (__fastcall*)(void* fleet, void* country);
using CountryReserveU16Fn    = void     (__fastcall*)(void* arr, int32_t cap);
using CountryGetSysVisFn     = uint8_t  (__fastcall*)(void* country, void* sys);
using CountryIsHostileFn     = uint8_t  (__fastcall*)(void* a, void* b);
using CountryIsAllyFn        = uint8_t  (__fastcall*)(void* a, void* b);
using CountryRelTypeFn       = int32_t  (__fastcall*)(void* a, void* b);
using CountryGetIntelFn      = void*    (__fastcall*)(void* country, void* sys);
using CountryHasAccessFn     = uint8_t  (__fastcall*)(void* country, int32_t access_type, void* owner, void* extra);
using CountryBypassAccessFn  = void     (__fastcall*)(void* country);
using CountrySysAccessFn     = void     (__fastcall*)(void* country);

using BoolVfn0Fn             = uint8_t  (__fastcall*)(void* obj);
using PtrVfn0Fn              = void*    (__fastcall*)(void* obj);
using VoidVfn0Fn             = void     (__fastcall*)(void* obj);
using ModCloneVfnFn          = void*    (__fastcall*)(const void* mod, void* freelist);
using ShipEvasionVfnFn       = int64_t* (__fastcall*)(void* ship_iface20, int64_t* out, void* tooltip);

// ============================================================================
// Zero-Contention Per-Thread Sharded Telemetry
// ============================================================================
#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) S5ThreadStats {
    uint64_t delayed_ev_fast_skips     = 0;
    uint64_t delayed_ev_slow_runs      = 0;
    uint64_t dead_ship_arr_skips       = 0;
    uint64_t cloak_vis_writes_skipped  = 0;
    uint64_t cloak_vis_writes_done     = 0;
    uint64_t cloak_comp_fast_skips     = 0;
    uint64_t ship_regen_idle_skips     = 0;
    uint64_t ship_regen_active_runs    = 0;
    uint64_t qpc_render_skips          = 0;
    uint64_t qpc_render_calls          = 0;
    uint64_t fleet_serial_midtick_checks = 0;

    uint64_t regen_all_fast            = 0;
    uint64_t regen_all_fallback        = 0;
    uint64_t calc_power_fast           = 0;
    uint64_t calc_power_fallback       = 0;
    uint64_t hsa_carry_hits            = 0;
    uint64_t hsa_carry_misses          = 0;

    uint64_t fleet_par_lpt_batches     = 0;
    uint64_t fleet_par_fleets_run      = 0;
    uint64_t ship_recalc_dedup_skips   = 0;
    uint64_t ship_recalc_dedup_runs    = 0;

    uint64_t mod_add_calls             = 0;
    uint64_t mod_entry_calls           = 0;
    uint64_t mod_copy_scaled_calls     = 0;
    uint64_t mod_clone_children_calls  = 0;
    uint64_t mod_mark_dirty_leaf_skips = 0;
    uint64_t mod_mark_dirty_full_runs  = 0;

    uint64_t cloak_upd_unchanged_skips = 0;
    uint64_t cloak_upd_sparse_merges   = 0;
    uint64_t cloak_upd_fallbacks       = 0;
    uint64_t pass2_batches             = 0;
    uint64_t pass2_vis_fleets_fast     = 0;
    uint64_t pass4_indexed_batches     = 0;
    uint64_t pass4_index_fallbacks     = 0;
    uint64_t pass4_delta_plans         = 0;
    uint64_t pass4_delta_rejected      = 0;
    uint64_t pass4_delta_cold          = 0;
    uint64_t pass4_delta_warm          = 0;
    uint64_t pass4_delta_fallbacks     = 0;
    uint64_t pass4_delta_reused        = 0;
    uint64_t pass4_delta_patched       = 0;
    uint64_t pass4_delta_checks        = 0;
    uint64_t pass4_delta_mismatches    = 0;
    uint64_t pass4_batches             = 0;
    uint64_t pass4_countries_fast      = 0;
    uint64_t pass4_cloak_probes_saved  = 0;

    uint64_t verify_checks             = 0;
    uint64_t verify_mismatches         = 0;
};
#pragma warning(pop)

constexpr size_t kMaxS5StatThreads = 256u;
S5ThreadStats g_s5_tls_slots[kMaxS5StatThreads]{};
std::atomic<uint32_t> g_s5_tls_count{0};

inline S5ThreadStats* get_s5_stats() noexcept {
    static thread_local S5ThreadStats* t_slot = nullptr;
    if (!t_slot) {
        const uint32_t idx = g_s5_tls_count.fetch_add(1u, std::memory_order_relaxed);
        t_slot = &g_s5_tls_slots[idx < kMaxS5StatThreads ? idx : (kMaxS5StatThreads - 1u)];
    }
    return t_slot;
}

// ============================================================================
// Persistent CCD0-Pinned CreateThread Pool (Race-Free Full-Worker Generation Barrier)
// ============================================================================
class S5DailyWorkerPool {
public:
    using TaskFn = void (*)(void* ctx, uint32_t worker_idx, uint32_t num_workers);

    void configure(uint32_t total_threads, uint64_t affinity_mask, bool is_amd) noexcept {
        total_threads_ = (total_threads < 1u) ? 1u : (total_threads > 16u ? 16u : total_threads);
        affinity_mask_ = affinity_mask;
        is_amd_        = is_amd;
    }

    uint32_t total_threads() const noexcept { return total_threads_; }

    bool try_acquire_dispatch() noexcept {
        bool expected = false;
        return dispatch_busy_.compare_exchange_strong(expected, true, std::memory_order_acquire, std::memory_order_relaxed);
    }

    void release_dispatch() noexcept {
        dispatch_busy_.store(false, std::memory_order_release);
    }

    void ensure_started() noexcept {
        if (started_.load(std::memory_order_acquire)) return;
        AcquireSRWLockExclusive(&lock_);
        if (!started_.load(std::memory_order_relaxed) && !stopping_.load(std::memory_order_acquire)) {
            const uint32_t bg_count = (total_threads_ > 1u) ? (total_threads_ - 1u) : 0u;
            workers_.reserve(bg_count);
            for (uint32_t i = 0; i < bg_count; ++i) {
                auto* arg = new (std::nothrow) WorkerArg{this, i + 1u};
                if (!arg) break;
                HANDLE h = CreateThread(nullptr, 0, &S5DailyWorkerPool::thread_proc, arg, 0, nullptr);
                if (!h) {
                    delete arg;
                    break;
                }
                if (affinity_mask_ != 0) {
                    SetThreadAffinityMask(h, static_cast<DWORD_PTR>(affinity_mask_));
                }
                workers_.push_back(h);
            }
            active_total_ = static_cast<uint32_t>(workers_.size()) + 1u;
            started_.store(true, std::memory_order_release);
        }
        ReleaseSRWLockExclusive(&lock_);
    }

    void run_parallel_locked(TaskFn fn, void* ctx, uint32_t max_workers) noexcept {
        if (max_workers <= 1u || total_threads_ <= 1u) {
            fn(ctx, 0u, 1u);
            return;
        }
        ensure_started();
        const uint32_t n = (active_total_ < max_workers) ? active_total_ : max_workers;
        if (n <= 1u) {
            fn(ctx, 0u, 1u);
            return;
        }

        const uint32_t bg = active_total_ - 1u;
        job_fn_          = fn;
        job_ctx_         = ctx;
        job_num_workers_ = n;
        remaining_.store(bg, std::memory_order_release);

        {
            AcquireSRWLockExclusive(&lock_);
            gen_.fetch_add(1u, std::memory_order_release);
            if (sleeping_count_.load(std::memory_order_acquire) > 0u) {
                WakeAllConditionVariable(&cv_);
            }
            ReleaseSRWLockExclusive(&lock_);
        }

        fn(ctx, 0u, n);

        uint32_t spins = 0;
        while (remaining_.load(std::memory_order_acquire) != 0u) {
            if (spins < 4096u) {
                _mm_pause();
                ++spins;
            } else {
                SwitchToThread();
            }
        }
    }

    void shutdown(bool process_terminating) noexcept {
        if (!started_.load(std::memory_order_acquire)) return;
        if (process_terminating) return;
        std::vector<HANDLE> to_join;
        {
            AcquireSRWLockExclusive(&lock_);
            stopping_.store(true, std::memory_order_release);
            gen_.fetch_add(1u, std::memory_order_release);
            WakeAllConditionVariable(&cv_);
            to_join.swap(workers_);
            ReleaseSRWLockExclusive(&lock_);
        }
        for (HANDLE h : to_join) {
            WaitForSingleObject(h, 5000);
            CloseHandle(h);
        }
        started_.store(false, std::memory_order_release);
    }

private:
    struct WorkerArg {
        S5DailyWorkerPool* pool;
        uint32_t           idx;
    };

    static DWORD WINAPI thread_proc(LPVOID param) {
        auto* arg = static_cast<WorkerArg*>(param);
        S5DailyWorkerPool* const pool = arg->pool;
        const uint32_t my_idx = arg->idx;
        delete arg;

        uint64_t seen_gen = 0;
        const uint32_t idle_spin_limit = pool->is_amd_ ? 2400u : 1200u;

        for (;;) {
            uint64_t cur_gen = pool->gen_.load(std::memory_order_acquire);
            if (cur_gen == seen_gen) {
                for (uint32_t s = 0; s < idle_spin_limit; ++s) {
                    _mm_pause();
                    cur_gen = pool->gen_.load(std::memory_order_acquire);
                    if (cur_gen != seen_gen) break;
                }
            }

            if (cur_gen == seen_gen) {
                AcquireSRWLockExclusive(&pool->lock_);
                pool->sleeping_count_.fetch_add(1u, std::memory_order_acq_rel);
                while ((cur_gen = pool->gen_.load(std::memory_order_acquire)) == seen_gen &&
                       !pool->stopping_.load(std::memory_order_acquire)) {
                    SleepConditionVariableSRW(&pool->cv_, &pool->lock_, INFINITE, 0);
                }
                pool->sleeping_count_.fetch_sub(1u, std::memory_order_acq_rel);
                const bool stop_now = pool->stopping_.load(std::memory_order_acquire);
                ReleaseSRWLockExclusive(&pool->lock_);
                if (stop_now) break;
            }

            if (pool->stopping_.load(std::memory_order_acquire)) break;
            seen_gen = cur_gen;

            const uint32_t n = pool->job_num_workers_;
            if (my_idx < n) {
                TaskFn fn = pool->job_fn_;
                void* ctx = pool->job_ctx_;
                if (fn) {
                    fn(ctx, my_idx, n);
                }
            }
            pool->remaining_.fetch_sub(1u, std::memory_order_release);
        }
        return 0;
    }

    SRWLOCK               lock_            = SRWLOCK_INIT;
    CONDITION_VARIABLE    cv_              = CONDITION_VARIABLE_INIT;
    std::atomic<bool>     started_{false};
    std::atomic<bool>     dispatch_busy_{false};
    std::atomic<bool>     stopping_{false};
    bool                  is_amd_          = false;
    uint32_t              total_threads_   = 1u;
    uint32_t              active_total_    = 1u;
    uint64_t              affinity_mask_   = 0;
    std::vector<HANDLE>   workers_;

    uint8_t               pad0_[64]        = {};
    std::atomic<uint64_t> gen_{0};
    uint8_t               pad1_[56]        = {};
    std::atomic<uint32_t> remaining_{0};
    uint8_t               pad2_[60]        = {};
    std::atomic<uint32_t> sleeping_count_{0};
    uint8_t               pad3_[60]        = {};
    TaskFn                job_fn_          = nullptr;
    void*                 job_ctx_         = nullptr;
    uint32_t              job_num_workers_ = 1u;
};

// ============================================================================
// Cloak Detection Shadow State (S5E1)
// ============================================================================
constexpr size_t kMaxCloakCountries = 2048u;

struct CloakCountryShadow {
    void*                     country_ptr     = nullptr;
    void*                     own_buckets_ptr = nullptr;
    int32_t                   own_count       = -1;
    std::atomic<bool>         dirty{true};
    bool                      synced          = false;
    bool                      eff_seeded      = false;
    uint64_t                  own_gen         = 0;
    uint64_t                  last_merge_sig  = 0;
    std::vector<S5CloakEntry> nonzero_own;
    std::vector<uint32_t>     prev_eff_nonzero;
};

// ============================================================================
// Pass2 Galaxy Fleet Pre-Index (S5E2)
// ============================================================================
struct S5VisFleetRec {
    uint32_t handle;
    uint32_t fleet_idx;
    uint32_t owner_idx;
    uint32_t sys_idx;
    uint8_t  is_cloaked;
    uint8_t  is_hyperjump;
    uint8_t  sys_valid;
    uint8_t  pad;
    void*    fleet_ptr;
    void*    owner_ptr;
};

struct S5Pass2Snapshot {
    std::atomic<bool>          active{false};
    int32_t                    max_fleet_id   = 0;
    int32_t                    max_sys_id     = 0;
    int32_t                    max_country_id = 0;
    std::vector<uint32_t>      revealed_sys;
    std::vector<uint32_t>      revealed_sys_gen;
    uint32_t                   revealed_gen   = 0;

    std::vector<S5VisFleetRec> fleets;
    std::vector<uint32_t>      owner_head;
    std::vector<uint32_t>      owner_idx_arr;
    std::vector<uint32_t>      sys_head;
    std::vector<uint32_t>      sys_idx_arr;
    std::vector<uint32_t>      hyperjump_indices;
    std::vector<uint32_t>      revealed_fleet_indices;
};

// ============================================================================
// Pass4 160 KB L2-Resident System Snapshot (S5E3)
// ============================================================================
struct S5Pass4FleetSnap {
    void*   fleet_ptr;
    void*   owner_ptr;
    int32_t cloak_strength;
    uint8_t is_cloaked;
    uint8_t pad[3];
};

using pass4::S5Pass4SysSnap;

// ============================================================================
// Module Global State
// ============================================================================
constexpr size_t kShipRecalcEpochCap = (1u << 20); // 1M slots = 4 MB

struct S5DailyState {
    bool      enabled           = false;
    bool      installed         = false;
    bool      enable_serial     = false;
    bool      enable_fleet_midtick = false;
    bool      enable_shipstats  = false;
    bool      enable_fleetpar   = false;
    bool      enable_modifier   = false;
    bool      enable_sensor     = false;
    bool      has_avx2          = false;
    bool      verify_enabled    = false;
    bool      in_fleet_midtick_render = false;
    DWORD     main_tid          = 0;
    uint32_t  fleet_serial_render_tick = 0;
    uint32_t  hooks_ok          = 0;
    uint32_t  hooks_failed      = 0;
    uintptr_t exe_base          = 0;
    MtLogFn   log_fn            = nullptr;

    S5DailyWorkerPool pool;

    // Trampolines
    DelayedEventsDailyFn   orig_delayed_ev       = nullptr;
    DeadShipArrFn          orig_dead_ship_arr    = nullptr;
    FleetSetCloakVisFn     orig_set_cloak_vis    = nullptr;
    CloakCompUpdateFn      orig_cloak_comp_upd   = nullptr;
    ShipDailyRegenFn       orig_ship_daily_regen = nullptr;
    ShouldRenderMidTickFn  orig_should_render    = nullptr;
    FleetDailySerialFn     orig_fleet_daily_serial = nullptr;

    ShipCalcRegenAllFn     orig_calc_regen_all   = nullptr;
    ShipCalcPowerFn        orig_calc_power       = nullptr;
    ShipDesignMaxStatFn    orig_calc_max_hull    = nullptr;
    ShipDesignMaxStatFn    orig_calc_max_shield  = nullptr;
    ShipDesignMaxStatFn    orig_calc_max_armor   = nullptr;

    ModNodeMgrUpdateFn     orig_modnode_mgr_upd  = nullptr;
    FleetDailyParWrapFn    orig_fleet_par_wrap   = nullptr;
    FleetUpdateShipStatsFn orig_fleet_upd_stats  = nullptr;

    ModAddModifierFn       orig_mod_add_mod      = nullptr;
    ModAddEntryUnscaledFn  orig_mod_add_unscaled = nullptr;
    ModAddEntryScaledFn    orig_mod_add_scaled   = nullptr;
    ModCopyScaledFn        orig_mod_copy_scaled  = nullptr;
    ModCloneChildrenFn     orig_mod_clone_child  = nullptr;
    ModNodeMarkDirtyEntFn  orig_mod_mark_dirty_e = nullptr;

    Pass1WrapperFn         orig_pass1_wrap       = nullptr;
    CloakDetectUpdateFn    orig_cloak_det_upd    = nullptr;
    CloakDetectInitOwnFn   orig_cloak_init_own   = nullptr;
    CloakDetectUpdBfsFn    orig_cloak_upd_bfs    = nullptr;
    Pass24DispatchFn       orig_pass2_dispatch   = nullptr;
    CountryUpdVisFleetsFn  orig_upd_vis_fleets   = nullptr;
    Pass24DispatchFn       orig_pass4_dispatch   = nullptr;

    // Direct game helpers
    LoggerSingletonFn      fn_logger_get         = nullptr;
    TlsSlotGetterFn        fn_tls_slot           = nullptr;
    CrtFreeFn              fn_crt_free           = nullptr;
    ShipRecalcStatsFn      fn_ship_recalc        = nullptr;
    FleetDailyParOneFn     fn_fleet_daily_par    = nullptr;
    ShipDesignGetSizeFn    fn_design_get_size    = nullptr;
    FleetGetHomeDistFn     fn_fleet_home_dist    = nullptr;
    ShipCalcDpsFn          fn_ship_calc_dps      = nullptr;
    ShipSizePowerFlagFn    fn_size_power_flag    = nullptr;
    ShipCombinePowerFn     fn_combine_power      = nullptr;
    MapShipSizeModIdFn     fn_map_ship_mod       = nullptr;
    ShipRegenCombineFn     fn_regen_combine      = nullptr;
    ModReserveFn           fn_mod_res_ids        = nullptr;
    ModReserveFn           fn_mod_res_vals       = nullptr;
    ModReserveFn           fn_mod_res_children   = nullptr;
    ModInsertChildFn       fn_mod_insert_child   = nullptr;
    ModNodeMarkDirtyFn     fn_mod_mark_dirty     = nullptr;
    ModNodeRegDirtyFn      fn_mod_reg_dirty      = nullptr;
    CountryGetAlliesFn     fn_get_allies         = nullptr;
    CloakEffInsGetFn       fn_cloak_eff_ins      = nullptr;
    SysBlocksSensorsFn     fn_sys_blocks         = nullptr;
    RevealSysInsertFn      fn_reveal_ins         = nullptr;
    PdxArrayU32InsertFn    fn_u32_arr_ins        = nullptr;
    CountryRelFlagsFn      fn_rel_flags          = nullptr;
    CountryCanSeeSysFn     fn_cansee_sys         = nullptr;
    FleetGetSysHandleFn    fn_fleet_sys_h        = nullptr;
    CountryCloakDetFn      fn_cloak_det          = nullptr;
    FleetIsCloakedDetFn    fn_fleet_cloaked_det  = nullptr;
    FleetIsCloakedToFn     fn_fleet_cloaked_to   = nullptr;
    CountryReserveU16Fn    fn_reserve_u16        = nullptr;
    CountryGetSysVisFn     fn_get_sys_vis        = nullptr;
    CountryIsHostileFn     fn_is_hostile         = nullptr;
    CountryIsAllyFn        fn_is_ally            = nullptr;
    CountryRelTypeFn       fn_rel_type           = nullptr;
    CountryGetIntelFn      fn_get_intel          = nullptr;
    CountryHasAccessFn     fn_has_access         = nullptr;
    CountryBypassAccessFn  fn_bypass_access      = nullptr;
    CountrySysAccessFn     fn_sys_access         = nullptr;
    TryMidTickRenderFn     fn_try_midtick_render = nullptr;
    const void*            mock_idler_slot       = nullptr;
    const void*            mock_gamestate_slot   = nullptr;

    // S5A1: cached logger singleton init flag
    std::atomic<bool>      logger_inited{false};

    // S5A7: calibrated RDTSC ticks for ~1.0 ms throttle on ShouldRenderMidTick
    uint64_t               qpc_throttle_tsc      = 0;
    uint64_t               last_render_tsc       = 0;

    // S5C: mod-epoch & ship recalc-epoch deduplication
    std::atomic<uint32_t>  mod_epoch{1u};
    std::atomic<bool>      in_daily_fleet_par{false};
    std::atomic<uint32_t>* ship_recalc_epoch     = nullptr; // kShipRecalcEpochCap

    // S5E1: CloakDetection shadow array & Pass1 sync flag
    CloakCountryShadow*    cloak_shadows         = nullptr; // kMaxCloakCountries
    std::atomic<bool>      pass1_cloak_synced{false};

    // S5E2: Pass2 galaxy pre-index
    S5Pass2Snapshot        pass2_snap;

    // S5E3: Pass4 L2-resident snapshot
    bool enable_pass4_columns = false;
    pass4::Columns pass4_columns;
    bool enable_pass4_delta = false;
    std::unique_ptr<pass4::DeltaPlan> pass4_delta;
    std::atomic<bool> pass4_delta_disabled{false};
    std::vector<S5Pass4SysSnap>   pass4_sys;
    std::vector<S5Pass4FleetSnap> pass4_fleets;

    std::atomic<uint32_t>  verify_logs_emitted{0};
};

static S5DailyState g_s5{};

inline void s5_logf(const char* fmt, ...) {
    if (!g_s5.log_fn) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_s5.log_fn("%s", buf);
}

inline uint8_t* read_gptr(uint32_t rva) noexcept {
    return *reinterpret_cast<uint8_t* const*>(g_s5.exe_base + rva);
}

inline void* read_gvoidp(uint32_t rva) noexcept {
    return *reinterpret_cast<void* const*>(g_s5.exe_base + rva);
}

inline uint32_t count_bits64(uint64_t v) noexcept {
    uint32_t c = 0;
    while (v) {
        v &= (v - 1u);
        ++c;
    }
    return c;
}

inline uint32_t s5_fnv1a_u32(uint32_t key) noexcept {
    uint32_t h = 0x811c9dc5u;
    h = (h ^ (key & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 8) & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 16) & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 24) & 0xFFu)) * 0x01000193u;
    return h;
}

template <size_t HandleOffset>
inline void* resolve_pool_obj(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept {
    if (pool) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + s5_daily_rva::kPoolCapOff);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + s5_daily_rva::kPoolSlotsOff);
            if (slots) {
                void* obj = *reinterpret_cast<void* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (obj) {
                    const uint32_t obj_h = *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(obj) + HandleOffset);
                    if (obj_h == handle) {
                        return obj;
                    }
                }
            }
        }
    }
    return null_obj;
}

inline bool galobj_is_valid(void* sys) noexcept {
    void** vt = *reinterpret_cast<void***>(sys);
    return reinterpret_cast<BoolVfn0Fn>(vt[1])(sys) != 0u;
}

inline bool fleet_is_valid(void* fleet) noexcept {
    uint8_t* iface = static_cast<uint8_t*>(fleet) + 0x18u;
    void** vt = *reinterpret_cast<void***>(iface);
    return reinterpret_cast<BoolVfn0Fn>(vt[4])(iface) != 0u;
}

inline bool country_is_valid(void* country) noexcept {
    uint8_t* iface = static_cast<uint8_t*>(country) + 0x18u;
    void** vt = *reinterpret_cast<void***>(iface);
    return reinterpret_cast<BoolVfn0Fn>(vt[1])(iface) != 0u;
}

// ============================================================================
// S5A: Serial Fast-Skips & Dead-Code Elimination (7 sites)
// ============================================================================

// S5A1: CDelayedEvents::DailyUpdate (0x00ba0990)
void __fastcall detour_delayed_events_daily(void* self) {
    S5ThreadStats* const st = get_s5_stats();
    if (self) {
        const auto* b = static_cast<const uint8_t*>(self);
        const int32_t c1 = *reinterpret_cast<const int32_t*>(b + 0x14u);
        const int32_t c2 = *reinterpret_cast<const int32_t*>(b + 0x2cu);
        const int32_t c3 = *reinterpret_cast<const int32_t*>(b + 0x144u);
        if ((c1 | c2 | c3) == 0) {
            if (!g_s5.logger_inited.load(std::memory_order_acquire)) {
                (void)g_s5.fn_logger_get();
                g_s5.logger_inited.store(true, std::memory_order_release);
            }
            const uint8_t log_flags = *reinterpret_cast<const uint8_t*>(
                g_s5.exe_base + s5_daily_rva::kLoggerSingletonObj + 0x38u);
            if ((log_flags & 1u) == 0u) {
                ++st->delayed_ev_fast_skips;
                return;
            }
        }
    }
    ++st->delayed_ev_slow_runs;
    g_s5.orig_delayed_ev(self);
}

// S5A2: DeadCode_ShipArr (0x00d85830) — 100% pure stack dead code
void __fastcall detour_dead_ship_arr(void* /*fleet*/) {
    ++get_s5_stats()->dead_ship_arr_skips;
}

// S5A4: CFleet::SetShipsCloakVisible (0x00da69c0) — read-before-write + prefetch
void __fastcall detour_fleet_set_ships_cloak_vis(void* fleet, uint8_t vis) {
    if (!fleet) {
        g_s5.orig_set_cloak_vis(fleet, vis);
        return;
    }
    const auto* fb = static_cast<const uint8_t*>(fleet);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(fb + s5_daily_rva::kFleetShipCountOff);
    if (cnt <= 0) return;

    const uint32_t* handles = *reinterpret_cast<const uint32_t* const*>(fb + s5_daily_rva::kFleetShipDataOff);
    if (!handles) return;

    const uint8_t* ship_pool = read_gptr(s5_daily_rva::kShipPoolPtr);
    void*          null_ship = read_gvoidp(s5_daily_rva::kNullShipPtr);
    const uint32_t target_bit = vis ? 0x800u : 0u;

    uint64_t skipped = 0;
    uint64_t written = 0;

    for (int32_t i = 0; i < cnt; ++i) {
        if (i + 4 < cnt && ship_pool) {
            void* pf = resolve_pool_obj<s5_daily_rva::kShipHandleOff>(ship_pool, null_ship, handles[i + 4]);
            if (pf) {
                _mm_prefetch(static_cast<const char*>(pf), _MM_HINT_T0);
                _mm_prefetch(static_cast<const char*>(pf) + 0x510, _MM_HINT_T0);
            }
        }
        void* ship = resolve_pool_obj<s5_daily_rva::kShipHandleOff>(ship_pool, null_ship, handles[i]);
        if (!ship) continue;
        void** svt = *reinterpret_cast<void***>(ship);
        if (reinterpret_cast<BoolVfn0Fn>(svt[4])(ship) == 0u) continue; // vfn + 0x20

        auto* flags_ptr = reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(ship) + s5_daily_rva::kShipFlagsOff);
        const uint32_t cur = *flags_ptr;
        if ((cur & 0x800u) == target_bit) {
            ++skipped;
        } else {
            *flags_ptr = (cur & ~0x800u) | target_bit;
            ++written;
        }
    }

    S5ThreadStats* const st = get_s5_stats();
    st->cloak_vis_writes_skipped += skipped;
    st->cloak_vis_writes_done    += written;
}

// S5A5: CCloakDetectComp::Update (0x00fba670) — fast-return for non-starbase non-detector fleets
void __fastcall detour_cloak_comp_update(void* comp, int32_t mode) {
    if (comp && mode != 1) {
        const auto* cb = static_cast<const uint8_t*>(comp);
        if (cb[0x08u] == 0u) {
            const uint8_t* fleet = *reinterpret_cast<const uint8_t* const*>(cb + 0x00u);
            if (fleet && fleet[s5_daily_rva::kFleetStateByteOff] != 0x0au) {
                ++get_s5_stats()->cloak_comp_fast_skips;
                return;
            }
        }
    }
    g_s5.orig_cloak_comp_upd(comp, mode);
}

// S5A6: CShip::DailyRegen (0x00dbacb0) — healthy/non-repairing/non-starving fast-skip
void __fastcall detour_ship_daily_regen(void* ship) {
    S5ThreadStats* const st = get_s5_stats();
    if (!ship) {
        g_s5.orig_ship_daily_regen(ship);
        return;
    }

    auto* const sb = static_cast<uint8_t*>(ship);
    const uint8_t* fpool = read_gptr(s5_daily_rva::kFleetPoolPtr);
    void*          nullf = read_gvoidp(s5_daily_rva::kNullFleetPtr);
    const uint32_t fh    = *reinterpret_cast<const uint32_t*>(sb + s5_daily_rva::kShipFleetHandleOff);
    const auto* fleet = static_cast<const uint8_t*>(
        resolve_pool_obj<s5_daily_rva::kFleetHandleOff>(fpool, nullf, fh));

    bool can_fast_skip = false;
    if (fleet) {
        const uint8_t fstate = fleet[s5_daily_rva::kFleetStateByteOff];
        // Starvation check @ 0x00dbad4f..0x00dbad65: only states 5, 6, 9 enter starvation
        const bool maybe_starving = (((static_cast<uint8_t>(fstate - 5u) & 0xFAu) == 0u) && fstate != 0x0Au);
        const int32_t repair_timer = *reinterpret_cast<const int32_t*>(sb + s5_daily_rva::kShipRepairTimerOff);

        if (!maybe_starving && repair_timer == 0) {
            const uint32_t sflags = *reinterpret_cast<const uint32_t*>(sb + s5_daily_rva::kShipFlagsOff);
            const bool blocked_bits = ((sflags & ((1u << 5) | (1u << 8))) != 0u);

            const int64_t hull_regen = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipHullRegenOff);
            const int64_t cur_hull   = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipCurHullOff);
            const int64_t max_hull   = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipMaxHullOff);
            const bool hull_idle = blocked_bits || (hull_regen == 0) || (hull_regen > 0 && cur_hull >= max_hull);

            const int64_t armor_regen = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipArmorRegenOff);
            const int64_t cur_armor   = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipCurArmorOff);
            const int64_t base_armor  = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipMaxArmorOff);
            const int64_t armor_ratio = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipArmorCapRatioOff);
            const int64_t eff_max_armor = (armor_ratio == s5_daily_rva::kFixedPointOne)
                                        ? base_armor
                                        : s5_fixed_mul_exact(base_armor, armor_ratio);
            const bool armor_idle = blocked_bits || (armor_regen == 0) || (eff_max_armor == 0) ||
                                    (armor_regen > 0 && cur_armor >= eff_max_armor);

            const int64_t cur_shield   = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipCurShieldOff);
            const int64_t max_shield   = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipMaxShieldOff);
            const int32_t shield_delay = *reinterpret_cast<const int32_t*>(sb + s5_daily_rva::kShipShieldDelayOff);
            const bool shield_idle = blocked_bits || (cur_shield >= max_shield) || (shield_delay > 0);

            if (hull_idle && armor_idle && shield_idle) {
                can_fast_skip = true;
            }
        }
    }

    if (can_fast_skip) {
        if (g_s5.verify_enabled) {
            const int64_t before_h = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipCurHullOff);
            const int64_t before_s = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipCurShieldOff);
            const int64_t before_a = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipCurArmorOff);
            const uint32_t before_f = *reinterpret_cast<const uint32_t*>(sb + s5_daily_rva::kShipFlagsOff);
            g_s5.orig_ship_daily_regen(ship);
            const int64_t after_h = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipCurHullOff);
            const int64_t after_s = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipCurShieldOff);
            const int64_t after_a = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipCurArmorOff);
            const uint32_t after_f = *reinterpret_cast<const uint32_t*>(sb + s5_daily_rva::kShipFlagsOff);
            ++st->verify_checks;
            if (before_h != after_h || before_s != after_s || before_a != after_a || (before_f & ~1u) != after_f) {
                ++st->verify_mismatches;
                if (g_s5.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                    s5_logf("OPT_S5_DAILY VERIFY MISMATCH [S5A6 ship_regen]: H=%lld->%lld S=%lld->%lld A=%lld->%lld F=0x%x->0x%x",
                            (long long)before_h, (long long)after_h, (long long)before_s, (long long)after_s,
                            (long long)before_a, (long long)after_a, before_f, after_f);
                }
            }
            ++st->ship_regen_idle_skips;
            return;
        }
        // Exact match to epilogue @ 0x00dbba3b: when sil == 0 (no regen), clear bit 0 of [ship+0x510]
        auto* flags_ptr = reinterpret_cast<uint32_t*>(sb + s5_daily_rva::kShipFlagsOff);
        const uint32_t f = *flags_ptr;
        if (f & 1u) {
            *flags_ptr = f & ~1u;
        }
        ++st->ship_regen_idle_skips;
        return;
    }

    // Active regen/repair/starvation: invalidate S5C3 ship recalc dedup entry for this ship
    if (g_s5.ship_recalc_epoch) {
        const uint32_t sh = *reinterpret_cast<const uint32_t*>(sb + s5_daily_rva::kShipHandleOff);
        g_s5.ship_recalc_epoch[sh & (kShipRecalcEpochCap - 1u)].store(0u, std::memory_order_relaxed);
    }
    ++st->ship_regen_active_runs;
    g_s5.orig_ship_daily_regen(ship);
}

// S5A7: ShouldRenderMidTickQpc (0x00a44970) — 64-bit double arg1 in XMM1 + outer-render bypass.
// Verified disassembly:
//   - 0x002e83ba, 0x002e8587, 0x00a3b18c pass 64-bit double 0.001 via `movsd xmm1, [0x027a31f8]`
//   - 0x00a449e4 executes `subsd xmm2, xmm6` (64-bit double)
//   - Called BOTH during mid-tick (`[app + 0x5d0] != 0`, set @ 0x002ee319 / cleared @ 0x002eedcd)
//     AND by outer `CInGameIdler::Render(1)` (`0x00a3b194`, where `[app + 0x5d0] == 0`).
uint8_t __fastcall detour_should_render_midtick_qpc(void* app, double arg1) {
    const bool in_midtick = (app != nullptr) && (static_cast<const uint8_t*>(app)[kIdlerInMidTickOff] != 0u);
    if (!in_midtick) {
        return g_s5.orig_should_render(app, arg1);
    }
    S5ThreadStats* const st = get_s5_stats();
    const uint64_t now = __rdtsc();
    if (g_s5.qpc_throttle_tsc > 0u && (now - g_s5.last_render_tsc) < g_s5.qpc_throttle_tsc) {
        ++st->qpc_render_skips;
        return 0u;
    }
    g_s5.last_render_tsc = now;
    if (!mts_check_midtick_pregate()) {
        ++st->qpc_render_skips;
        return 0u;
    }
    ++st->qpc_render_calls;
    return g_s5.orig_should_render(app, arg1);
}

// S5A8: CFleet::DailyUpdateSerial (0x00d7f150) — sub-16ms TryMidTickRender checkpoint every 64th fleet.
// Verified disassembly of DailyUpdate (0x002fc6bd..0x002fc78d) & 0x00d7f150..0x00d7f465:
//   - 0x00d7f150 prologue is `48 89 5c 24 08` (5B), zero byte overlap with S4D4a @ 0x00d7f180 (+0x30)
//     or S5A3 @ 0x00d7f309 (+0x1b9).
//   - All 3 parallel fleet passes (0x0034b2b0, 0x0034b3b0, 0x0034b4b0) join before 0x002fc6bd, so
//     0 background workers mutate game state during the serial loop, and `[rbp + 0x238]` is a
//     stack-local handle snapshot (zero iterator invalidation).
//   - Only runs on Main Thread when `in_midtick` (`[app + 0x5d0] != 0`) and `!perf_active`
//     (`[gs + 0x95c] == 0`), so `--one-year` pure perf benchmarks incur zero extra render checks.
void __fastcall detour_fleet_daily_update_serial(void* fleet) {
    g_s5.orig_fleet_daily_serial(fleet);

    if (g_s5.main_tid != 0u && GetCurrentThreadId() == g_s5.main_tid && !g_s5.in_fleet_midtick_render) {
        if ((++g_s5.fleet_serial_render_tick & 63u) == 0u) {
            const uint8_t* const app = g_s5.mock_idler_slot
                ? *reinterpret_cast<const uint8_t* const*>(g_s5.mock_idler_slot)
                : (g_s5.exe_base ? read_gptr(kInGameIdlerPtr) : nullptr);
            if (app != nullptr && app[kIdlerInMidTickOff] != 0u) {
                uint8_t* const gs = g_s5.mock_gamestate_slot
                    ? *reinterpret_cast<uint8_t* const*>(g_s5.mock_gamestate_slot)
                    : (g_s5.exe_base ? read_gptr(s5_daily_rva::kGameStatePtr) : nullptr);
                if (gs != nullptr && gs[kGameStatePerfActiveOff] == 0u && g_s5.fn_try_midtick_render != nullptr) {
                    g_s5.in_fleet_midtick_render = true;
                    ++get_s5_stats()->fleet_serial_midtick_checks;
                    g_s5.fn_try_midtick_render(gs, 0u);
                    g_s5.in_fleet_midtick_render = false;
                }
            }
        }
    }
}

// ============================================================================
// S5B: Fused Ship Regen (0x00dd8ee0) & Power/MaxHP Carry-Over (0x00bb4aa0 + 3x)
// ============================================================================

inline int64_t clamp_mod_val_s5(int64_t val, int32_t mod_id, const uint8_t* defs) noexcept {
    if (defs && mod_id >= 0) {
        const uint32_t flags = *reinterpret_cast<const uint32_t*>(
            defs + static_cast<size_t>(mod_id) * s5_daily_rva::kModDefStride + s5_daily_rva::kModDefFlagsOff);
        if ((flags >> 5) & 1u) {
            if (val < 0) return 0;
            if (val > s5_daily_rva::kFixedPointOne) return s5_daily_rva::kFixedPointOne;
        }
    }
    return val;
}

// Per-thread immutable CShipSize* -> mapped modifier IDs cache (static game data!)
struct S5ShipSizeMapEntry {
    void*   ship_size = nullptr;
    int32_t regen_mapped[12]{}; // mapped IDs for {0x22,0x24,0x1bb,0x23, 0x29,0x2b,0x1bc,0x2a, 0x33,0x35,0x1bd,0x34}
    int32_t hsa_mapped[10]{};   // mapped IDs for {0x20,0x21, 0x30,0x31,0x1d4,0x1d5, 0x26,0x27,0x1d2,0x1d3}
    bool    has_regen = false;
    bool    has_hsa   = false;
};

struct S5ShipSizeMapCache {
    static constexpr size_t kSlots = 64u;
    S5ShipSizeMapEntry entries[kSlots]{};

    S5ShipSizeMapEntry* get(void* ship_size) noexcept {
        const size_t h = (reinterpret_cast<uintptr_t>(ship_size) * 11400714819323198485ULL) >> (64 - 6);
        for (size_t p = 0; p < 8u; ++p) {
            auto& e = entries[(h + p) & (kSlots - 1u)];
            if (e.ship_size == ship_size) return &e;
            if (e.ship_size == nullptr) {
                e.ship_size = ship_size;
                e.has_regen = false;
                e.has_hsa   = false;
                return &e;
            }
        }
        auto& e = entries[h & (kSlots - 1u)];
        e.ship_size = ship_size;
        e.has_regen = false;
        e.has_hsa   = false;
        return &e;
    }
};

thread_local std::unique_ptr<S5ShipSizeMapCache> t_shipsize_cache_ptr;

inline S5ShipSizeMapCache& get_s5_shipsize_cache() {
    S5ShipSizeMapCache* p = t_shipsize_cache_ptr.get();
    if (!p) {
        t_shipsize_cache_ptr = std::make_unique<S5ShipSizeMapCache>();
        p = t_shipsize_cache_ptr.get();
    }
    return *p;
}

inline const int32_t* get_regen_mapped_ids(void* ship_size) noexcept {
    static constexpr int32_t kBaseRegenIds[12] = {
        0x22, 0x24, 0x1bb, 0x23,
        0x29, 0x2b, 0x1bc, 0x2a,
        0x33, 0x35, 0x1bd, 0x34
    };
    S5ShipSizeMapEntry* e = get_s5_shipsize_cache().get(ship_size);
    if (!e->has_regen) {
        for (int i = 0; i < 12; ++i) {
            e->regen_mapped[i] = g_s5.fn_map_ship_mod(ship_size, kBaseRegenIds[i]);
        }
        e->has_regen = true;
    }
    return e->regen_mapped;
}

inline const int32_t* get_hsa_mapped_ids(void* ship_size) noexcept {
    static constexpr int32_t kBaseHsaIds[10] = {
        0x20, 0x21,
        0x30, 0x31, 0x1d4, 0x1d5,
        0x26, 0x27, 0x1d2, 0x1d3
    };
    S5ShipSizeMapEntry* e = get_s5_shipsize_cache().get(ship_size);
    if (!e->has_hsa) {
        for (int i = 0; i < 10; ++i) {
            e->hsa_mapped[i] = g_s5.fn_map_ship_mod(ship_size, kBaseHsaIds[i]);
        }
        e->has_hsa = true;
    }
    return e->hsa_mapped;
}

// O(1)-clear generation-stamped thread-local lookup for single-pass multi-ID CModifier reads.
// Handles up to 32 target IDs in ONE pass over mod->ids[0..mod_cnt-1]!
struct S5TlsModLut {
    static constexpr uint32_t kLutSize = 16384u; // covers vanilla (<3000) + heavy modpacks (Gigastructures+NSC3+etc.)
    uint16_t gen[kLutSize]{};
    uint8_t  slot[kLutSize]{};
    uint16_t cur_gen = 0u;

    void lookup_multi(
        const int32_t* ids,
        const int64_t* vals_stride16,
        int32_t        mod_cnt,
        const int32_t* targets,
        int64_t*       out_vals,
        uint32_t       num_targets,
        const uint8_t* mod_defs) noexcept
    {
        for (uint32_t t = 0; t < num_targets; ++t) {
            out_vals[t] = 0;
        }
        if (mod_cnt <= 0 || !ids || !vals_stride16 || num_targets == 0u) return;

        ++cur_gen;
        if (cur_gen == 0u) {
            std::memset(gen, 0, sizeof(gen));
            cur_gen = 1u;
        }
        const uint16_t g = cur_gen;

        uint32_t overflow_mask = 0u;
        uint32_t dup_mask      = 0u;
        uint8_t  dup_parent[32]{};
        bool     any_valid     = false;

        for (uint32_t t = 0; t < num_targets; ++t) {
            const int32_t id = targets[t];
            if (id < 0) continue;
            any_valid = true;
            if (static_cast<uint32_t>(id) < kLutSize) {
                if (gen[id] == g) {
                    dup_mask |= (1u << t);
                    dup_parent[t] = slot[id];
                } else {
                    gen[id]  = g;
                    slot[id] = static_cast<uint8_t>(t);
                }
            } else {
                overflow_mask |= (1u << t);
            }
        }
        if (!any_valid) return;

        for (int32_t i = 0; i < mod_cnt; ++i) {
            const int32_t id = ids[i];
            if (static_cast<uint32_t>(id) < kLutSize) {
                if (gen[id] == g) {
                    const uint8_t s = slot[id];
                    const int64_t raw = vals_stride16[static_cast<size_t>(i) * 2u];
                    out_vals[s] = clamp_mod_val_s5(raw, id, mod_defs);
                    // Clear so duplicate entries in mod->ids (if any) keep first match like vanilla
                    gen[id] = 0u;
                }
            } else if (overflow_mask != 0u) {
                uint32_t om = overflow_mask;
                while (om != 0u) {
                    unsigned long t = 0;
                    _BitScanForward(&t, om);
                    om &= (om - 1u);
                    if (id == targets[t]) {
                        const int64_t raw = vals_stride16[static_cast<size_t>(i) * 2u];
                        out_vals[t] = clamp_mod_val_s5(raw, id, mod_defs);
                        overflow_mask &= ~(1u << t);
                    }
                }
            }
        }

        // Propagate any duplicate target slots (e.g. if mapped_id == base_id or shared targets)
        uint32_t dm = dup_mask;
        while (dm != 0u) {
            unsigned long t = 0;
            _BitScanForward(&t, dm);
            dm &= (dm - 1u);
            out_vals[t] = out_vals[dup_parent[t]];
        }
    }
};

thread_local std::unique_ptr<S5TlsModLut> t_s5_mod_lut_ptr;

inline S5TlsModLut& get_s5_mod_lut() {
    S5TlsModLut* p = t_s5_mod_lut_ptr.get();
    if (!p) {
        t_s5_mod_lut_ptr = std::make_unique<S5TlsModLut>();
        p = t_s5_mod_lut_ptr.get();
    }
    return *p;
}

// S5B1: Fused 3-in-1 CShip::CalcRegenAll (0x00dd8ee0)
void __fastcall detour_ship_calc_regen_all(void* ship) {
    S5ThreadStats* const st = get_s5_stats();
    if (!ship) {
        ++st->regen_all_fallback;
        g_s5.orig_calc_regen_all(ship);
        return;
    }

    auto* const sb = static_cast<uint8_t*>(ship);

    // Resolve mod, ship_size, fleet, system, starbase ONCE (instead of 3x!)
    uint8_t* mod_iface = sb + 0x40u;
    void** mvt = *reinterpret_cast<void***>(mod_iface);
    const auto* mod = static_cast<const uint8_t*>(reinterpret_cast<PtrVfn0Fn>(mvt[18])(mod_iface));

    uint8_t* des_iface = sb + s5_daily_rva::kShipDesignOff;
    void** dvt = *reinterpret_cast<void***>(des_iface);
    const auto* des_tbl = static_cast<const uint8_t*>(reinterpret_cast<PtrVfn0Fn>(dvt[2])(des_iface));
    const int32_t sz_idx = *reinterpret_cast<const int32_t*>(sb + s5_daily_rva::kShipDesignSizeIdxOff);
    const uint8_t* sz_arr = *reinterpret_cast<const uint8_t* const*>(des_tbl + 0x20u);
    const int32_t  sz_cnt = *reinterpret_cast<const int32_t*>(des_tbl + 0x2cu);
    const uint8_t* sz_entry = (sz_idx >= 0 && sz_idx < sz_cnt)
        ? (sz_arr + static_cast<size_t>(sz_idx) * 0x110u)
        : sz_arr;
    void* const ship_size = *reinterpret_cast<void* const*>(sz_entry + 8u);
    if (!ship_size) {
        ++st->regen_all_fallback;
        g_s5.orig_calc_regen_all(ship);
        return;
    }
    const auto* ship_size_b = static_cast<const uint8_t*>(ship_size);

    const uint8_t* fpool = read_gptr(s5_daily_rva::kFleetPoolPtr);
    void*          nullf = read_gvoidp(s5_daily_rva::kNullFleetPtr);
    const uint32_t fh    = *reinterpret_cast<const uint32_t*>(sb + s5_daily_rva::kShipFleetHandleOff);
    const auto* fleet = static_cast<const uint8_t*>(
        resolve_pool_obj<s5_daily_rva::kFleetHandleOff>(fpool, nullf, fh));
    if (!fleet) {
        ++st->regen_all_fallback;
        g_s5.orig_calc_regen_all(ship);
        return;
    }

    const uint8_t* combat_obj = *reinterpret_cast<const uint8_t* const*>(fleet + s5_daily_rva::kFleetCombatObjPtrOff);
    const bool in_combat = (combat_obj && *reinterpret_cast<const int32_t*>(combat_obj + 0x32cu) != 0) &&
                           (*reinterpret_cast<const int32_t*>(fleet + s5_daily_rva::kFleetCombatFlagOff) != 0);

    const bool has_extra_flag = (((*reinterpret_cast<const uint32_t*>(ship_size_b + 0x100u)) >> 14) & 1u) != 0u;
    const int64_t size_scale  = has_extra_flag ? *reinterpret_cast<const int64_t*>(ship_size_b + 0x6a8u) : 0;

    // Single system + starbase check for all 3 regen penalties (Hull=bit0, Shield=bit1, Armor=bit2)
    uint32_t pen_bits = 0u;
    {
        const uint8_t* gpool = read_gptr(s5_daily_rva::kGalObjPoolPtr);
        void*          nullg = read_gvoidp(s5_daily_rva::kNullGalObjPtr);
        const uint32_t sysh  = *reinterpret_cast<const uint32_t*>(fleet + s5_daily_rva::kFleetSysHandleOff);
        void* sys = resolve_pool_obj<s5_daily_rva::kGalObjHandleOff>(gpool, nullg, sysh);
        if (galobj_is_valid(sys)) {
            const uint8_t* sb_pool = read_gptr(s5_daily_rva::kStarbasePoolPtr);
            void*          null_sb = read_gvoidp(s5_daily_rva::kNullStarbasePtr);
            const uint32_t sb_h    = *reinterpret_cast<const uint32_t*>(
                static_cast<const uint8_t*>(sys) + s5_daily_rva::kGalObjStarbaseHandleOff);
            const auto* starbase = static_cast<const uint8_t*>(
                resolve_pool_obj<0x20u>(sb_pool, null_sb, sb_h));
            if (starbase) {
                const uint8_t* sb_type = *reinterpret_cast<const uint8_t* const*>(starbase + 0x338u);
                if (sb_type) {
                    pen_bits = (*reinterpret_cast<const uint32_t*>(sb_type + 0x80u)) & 7u;
                }
            }
        }
    }

    // 28 targets in ONE single O(N) pass:
    //   [0..7]:   Hull  (0x22, m0, 0x24, m1, 0x1bb, m2, 0x23, m3)
    //   [8..15]:  Armor (0x29, m4, 0x2b, m5, 0x1bc, m6, 0x2a, m7)
    //   [16..23]: Shield(0x33, m8, 0x35, m9, 0x1bd, m10,0x34, m11)
    //   [24..26]: extra (0x211, 0x212, 0x210) if has_extra_flag
    //   [27]:     0x1f7 if pen_bits != 0
    int64_t v[28] = {};
    const int32_t mod_cnt = mod ? *reinterpret_cast<const int32_t*>(mod + 0x1cu) : 0;
    if (mod_cnt > 0) {
        const int32_t* m = get_regen_mapped_ids(ship_size);
        const int32_t targets[28] = {
            0x22, m[0], 0x24, m[1], 0x1bb, m[2], 0x23, m[3],
            0x29, m[4], 0x2b, m[5], 0x1bc, m[6], 0x2a, m[7],
            0x33, m[8], 0x35, m[9], 0x1bd, m[10], 0x34, m[11],
            has_extra_flag ? 0x211 : -1,
            has_extra_flag ? 0x212 : -1,
            has_extra_flag ? 0x210 : -1,
            (pen_bits != 0u) ? 0x1f7 : -1
        };
        const int32_t* ids  = *reinterpret_cast<const int32_t* const*>(mod + 0x10u);
        const int64_t* mval = *reinterpret_cast<const int64_t* const*>(mod + 0x38u);
        const uint8_t* defs = read_gptr(s5_daily_rva::kModDefsTablePtr);
        get_s5_mod_lut().lookup_multi(ids, mval, mod_cnt, targets, v, 28u, defs);
    }

    const int64_t min_clamp = *reinterpret_cast<const int64_t*>(g_s5.exe_base + s5_daily_rva::kShipRegenClampMinGlobal);
    const int64_t pen_factor = s5_daily_rva::kFixedPointOne - v[27];

    auto calc_one = [&](int base_slot, int extra_slot, int64_t base_combine, int64_t base_flat,
                        int64_t base_pct, int64_t base_mult_ooc, bool apply_pen) -> int64_t {
        const int64_t flat_val = base_flat + v[base_slot + 0] + v[base_slot + 1];
        int64_t       pct_val  = base_pct  + v[base_slot + 2] + v[base_slot + 3];
        if (has_extra_flag) {
            pct_val += s5_fixed_mul_exact(size_scale, v[extra_slot]);
        }
        int64_t mult_mod = v[base_slot + 4] + v[base_slot + 5];
        if (mult_mod < min_clamp) mult_mod = min_clamp;
        const int64_t mult_total  = mult_mod + (in_combat ? s5_daily_rva::kFixedPointOne : base_mult_ooc);
        const int64_t scaled_flat = s5_fixed_mul_exact(mult_total, flat_val);
        const int64_t scaled_pct  = s5_fixed_mul_exact(mult_total, pct_val);

        int64_t result = 0;
        g_s5.fn_regen_combine(&result, base_combine, scaled_flat, scaled_pct);

        const int64_t post_mod = v[base_slot + 6] + v[base_slot + 7];
        if (post_mod != 0 && result > 0) {
            const int64_t prod = s5_fixed_mul_exact(result, post_mod + s5_daily_rva::kFixedPointOne);
            result = (prod < 0) ? 0 : prod;
        }
        if (apply_pen) {
            result = s5_fixed_mul_exact(result, pen_factor);
        }
        return result;
    };

    const int64_t ooc_hull   = *reinterpret_cast<const int64_t*>(g_s5.exe_base + s5_daily_rva::kShipHullRegenOocMult);
    const int64_t ooc_armor  = *reinterpret_cast<const int64_t*>(g_s5.exe_base + s5_daily_rva::kShipArmorRegenOocMult);
    const int64_t ooc_shield = *reinterpret_cast<const int64_t*>(g_s5.exe_base + s5_daily_rva::kShipShieldRegenOocMult);

    const int64_t hull_r = calc_one(
        0, 24,
        *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipMaxHullOff),
        *reinterpret_cast<const int64_t*>(sb + 0x548u),
        *reinterpret_cast<const int64_t*>(sb + 0x568u),
        ooc_hull,
        (pen_bits & 1u) != 0u);

    const int64_t armor_r = calc_one(
        8, 25,
        *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipMaxArmorOff),
        *reinterpret_cast<const int64_t*>(sb + 0x5a8u),
        *reinterpret_cast<const int64_t*>(sb + 0x5c8u),
        ooc_armor,
        (pen_bits & 4u) != 0u);

    const int64_t shield_r = calc_one(
        16, 26,
        *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipMaxShieldOff),
        *reinterpret_cast<const int64_t*>(sb + 0x668u),
        *reinterpret_cast<const int64_t*>(sb + 0x688u),
        ooc_shield,
        (pen_bits & 2u) != 0u);

    *reinterpret_cast<int64_t*>(sb + s5_daily_rva::kShipHullRegenOff)   = hull_r;
    *reinterpret_cast<int64_t*>(sb + s5_daily_rva::kShipArmorRegenOff)  = armor_r;
    *reinterpret_cast<int64_t*>(sb + s5_daily_rva::kShipShieldRegenOff) = shield_r;
    ++st->regen_all_fast;

    if (g_s5.verify_enabled) {
        g_s5.orig_calc_regen_all(ship);
        const int64_t vh = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipHullRegenOff);
        const int64_t va = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipArmorRegenOff);
        const int64_t vs = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipShieldRegenOff);
        ++st->verify_checks;
        if (vh != hull_r || va != armor_r || vs != shield_r) {
            ++st->verify_mismatches;
            if (g_s5.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s5_logf("OPT_S5_DAILY VERIFY MISMATCH [S5B1 CalcRegenAll]: H=%lld/%lld A=%lld/%lld S=%lld/%lld",
                        (long long)hull_r, (long long)vh, (long long)armor_r, (long long)va,
                        (long long)shield_r, (long long)vs);
            }
        }
    }
}

// 1-entry thread-local carry-over cache from CShip::CalcPower -> CShip::RecalculateStats
struct S5TlsHsaCarry {
    const void* design = nullptr;
    const void* mod    = nullptr;
    const void* fleet  = nullptr;
    int64_t     hull   = 0;
    int64_t     shield = 0;
    int64_t     armor  = 0;
    uint8_t     mask   = 0; // bit 0=hull, bit 1=shield, bit 2=armor
};

thread_local S5TlsHsaCarry t_s5_hsa_carry;

// S5B2: Fused CShip::CalcPower (0x00bb4aa0) + HSA carry-over + RecalcStats epoch stamp
int64_t* __fastcall detour_ship_calc_power(int64_t* out, void* ship) {
    S5ThreadStats* const st = get_s5_stats();
    if (!out || !ship) {
        ++st->calc_power_fallback;
        return g_s5.orig_calc_power(out, ship);
    }

    // Check if called directly from CShip::RecalculateStats (0x00dd90a7 -> ret 0x00dd90ac)
    const uintptr_t ret_addr = reinterpret_cast<uintptr_t>(_ReturnAddress());
    const bool from_recalc = (ret_addr == (g_s5.exe_base + s5_daily_rva::kShipRecalcCalcPowerRet));

    auto* const sb = static_cast<uint8_t*>(ship);
    uint8_t* const design = sb + s5_daily_rva::kShipDesignOff;

    // Resolve fleet ONCE (vanilla resolves 3x!)
    const uint8_t* fpool = read_gptr(s5_daily_rva::kFleetPoolPtr);
    void*          nullf = read_gvoidp(s5_daily_rva::kNullFleetPtr);
    const uint32_t fh    = *reinterpret_cast<const uint32_t*>(sb + s5_daily_rva::kShipFleetHandleOff);
    void* const fleet = resolve_pool_obj<s5_daily_rva::kFleetHandleOff>(fpool, nullf, fh);

    // Resolve CModifier* ONCE (vanilla calls vfn[18] 4x!)
    uint8_t* mod_iface = sb + 0x40u;
    void** mvt = *reinterpret_cast<void***>(mod_iface);
    const auto* mod = static_cast<const uint8_t*>(reinterpret_cast<PtrVfn0Fn>(mvt[18])(mod_iface));

    // Resolve ship_size & size_entry ONCE
    void** dvt = *reinterpret_cast<void***>(design);
    const auto* des_tbl = static_cast<const uint8_t*>(reinterpret_cast<PtrVfn0Fn>(dvt[2])(design));
    const int32_t sz_idx = *reinterpret_cast<const int32_t*>(sb + s5_daily_rva::kShipDesignSizeIdxOff);
    const uint8_t* sz_arr = *reinterpret_cast<const uint8_t* const*>(des_tbl + 0x20u);
    const int32_t  sz_cnt = *reinterpret_cast<const int32_t*>(des_tbl + 0x2cu);
    const uint8_t* sz_entry = (sz_idx >= 0 && sz_idx < sz_cnt)
        ? (sz_arr + static_cast<size_t>(sz_idx) * 0x110u)
        : sz_arr;
    void* const ship_size = *reinterpret_cast<void* const*>(sz_entry + 8u);
    if (!ship_size || !mod) {
        ++st->calc_power_fallback;
        return g_s5.orig_calc_power(out, ship);
    }
    const auto* ship_size_b = static_cast<const uint8_t*>(ship_size);

    const bool fleet_in_home = (fleet != nullptr && fleet_is_valid(fleet) && g_s5.fn_fleet_home_dist(fleet) <= 1u);
    const bool has_extra     = (((*reinterpret_cast<const uint32_t*>(ship_size_b + 0x100u)) >> 14) & 1u) != 0u;
    const int64_t size_val   = *reinterpret_cast<const int64_t*>(ship_size_b + 0x6a8u);
    const uint8_t role       = design[0x468u];

    const int32_t role_hull_id   = reinterpret_cast<const int32_t*>(g_s5.exe_base + s5_daily_rva::kRoleHullModTable)[role];
    const int32_t role_shield_id = reinterpret_cast<const int32_t*>(g_s5.exe_base + s5_daily_rva::kRoleShieldModTable)[role];
    const int32_t role_armor_id  = reinterpret_cast<const int32_t*>(g_s5.exe_base + s5_daily_rva::kRoleArmorModTable)[role];

    int32_t hull_tier_id = -1;
    if (has_extra) {
        if (size_val <= *reinterpret_cast<const int64_t*>(g_s5.exe_base + s5_daily_rva::kShipHullTier0Global)) {
            hull_tier_id = 0x1fb;
        } else if (size_val <= *reinterpret_cast<const int64_t*>(g_s5.exe_base + s5_daily_rva::kShipHullTier1Global)) {
            hull_tier_id = 0x1fc;
        } else if (size_val <= *reinterpret_cast<const int64_t*>(g_s5.exe_base + s5_daily_rva::kShipHullTier2Global)) {
            hull_tier_id = 0x1fd;
        } else if (size_val <= *reinterpret_cast<const int64_t*>(g_s5.exe_base + s5_daily_rva::kShipHullTier3Global)) {
            hull_tier_id = 0x1fe;
        } else {
            hull_tier_id = 0x1ff;
        }
    }

    // 32 targets in ONE single O(N) pass for Hull + Shield + Armor simultaneously!
    //   [0..3]:   Hull dual (0x20, m0, 0x21, m1)
    //   [4..6]:   Role mods (role_hull, role_shield, role_armor)
    //   [7..10]:  Shield dual (0x30, m2, 0x31, m3)
    //   [11..14]: Armor dual (0x26, m6, 0x27, m7)
    //   [15..24]: Home mods (0x1d6, 0x1d7, 0x1d4, m4, 0x1d5, m5, 0x1d2, m8, 0x1d3, m9) if fleet_in_home
    //   [25..31]: Extra mods (0x1f9, 0x1fa, tier, 0x20d, 0x20e, 0x20f, 0x20b) + [32->separate? wait 32 max!]
    //   Wait: count carefully: 4+3+4+4 + 10 + 8 = 33 -> only 33 when BOTH fleet_in_home && has_extra!
    //   Use a 2nd tiny pass ONLY if both are true (rare), OR handle 0x20c via a 1-slot check:
    //   Actually expand S5TlsModLut to support up to 40 targets using uint64_t bitmasks! Even cleaner:
    //   only 32 slots needed if we check `has_extra` and `fleet_in_home`: notice 0x20c is target #32 (0..32 = 33).
    //   Let's keep all 33 in one pass by scanning the 1 extra ID (0x20c) only when has_extra is true (has_extra is
    //   for orbital rings / starbases / megastructures only!). Even simpler: fold into 2 groups or allow 33 targets!
    //   Let's check: our lookup_multi takes uint32_t bitmasks (32 targets). Let's pack:
    //   [0..24] = 25 slots, [25..31] = 7 extra slots (0x1f9, 0x1fa, tier, 0x20d, 0x20e, 0x20f, 0x20b) + direct lookup for 0x20c when has_extra!
    int64_t v[32] = {};
    int64_t v_armor_extra_mult = 0; // 0x20c
    const int32_t mod_cnt = *reinterpret_cast<const int32_t*>(mod + 0x1cu);
    if (mod_cnt > 0) {
        const int32_t* m = get_hsa_mapped_ids(ship_size);
        const int32_t targets[32] = {
            0x20, m[0], 0x21, m[1],
            role_hull_id, role_shield_id, role_armor_id,
            0x30, m[2], 0x31, m[3],
            0x26, m[6], 0x27, m[7],
            fleet_in_home ? 0x1d6 : -1,
            fleet_in_home ? 0x1d7 : -1,
            fleet_in_home ? 0x1d4 : -1,
            fleet_in_home ? m[4]  : -1,
            fleet_in_home ? 0x1d5 : -1,
            fleet_in_home ? m[5]  : -1,
            fleet_in_home ? 0x1d2 : -1,
            fleet_in_home ? m[8]  : -1,
            fleet_in_home ? 0x1d3 : -1,
            fleet_in_home ? m[9]  : -1,
            has_extra ? 0x1f9        : -1,
            has_extra ? 0x1fa        : -1,
            has_extra ? hull_tier_id : -1,
            has_extra ? 0x20d        : -1,
            has_extra ? 0x20e        : -1,
            has_extra ? 0x20f        : -1,
            has_extra ? 0x20b        : -1
        };
        const int32_t* ids  = *reinterpret_cast<const int32_t* const*>(mod + 0x10u);
        const int64_t* mval = *reinterpret_cast<const int64_t* const*>(mod + 0x38u);
        const uint8_t* defs = read_gptr(s5_daily_rva::kModDefsTablePtr);
        get_s5_mod_lut().lookup_multi(ids, mval, mod_cnt, targets, v, 32u, defs);
        if (has_extra) {
            const int32_t idx20c = s5_mod_find_id_avx2(ids, mod_cnt, 0x20c, g_s5.has_avx2);
            if (idx20c >= 0) {
                v_armor_extra_mult = clamp_mod_val_s5(mval[static_cast<size_t>(idx20c) * 2u], 0x20c, defs);
            }
        }
    }

    // MaxHull
    int64_t hull_flat = *reinterpret_cast<const int64_t*>(design + 0x10u) + v[0] + v[1];
    int64_t hull_mult = v[2] + v[3] + v[4];
    if (fleet_in_home) {
        hull_flat += v[15];
        hull_mult += v[16];
    }
    if (has_extra) {
        hull_flat += v[25];
        hull_mult += v[26] + v[27];
    }
    hull_mult += s5_daily_rva::kFixedPointOne;
    if (hull_mult < 0) hull_mult = 0;
    const int64_t max_hull = s5_fixed_mul_exact(hull_flat, hull_mult);

    // MaxShield
    int64_t shield_flat = *reinterpret_cast<const int64_t*>(design + 0x130u) + v[7] + v[8];
    int64_t shield_mult = v[9] + v[10] + v[5];
    if (fleet_in_home) {
        shield_flat += v[17] + v[18];
        shield_mult += v[19] + v[20];
    }
    if (has_extra) {
        shield_flat += v[28] + s5_fixed_mul_exact(size_val, v[30]);
        shield_mult += v[29];
    }
    shield_mult += s5_daily_rva::kFixedPointOne;
    if (shield_mult < 0) shield_mult = 0;
    const int64_t max_shield = s5_fixed_mul_exact(shield_flat, shield_mult);

    // MaxArmor
    int64_t armor_flat = *reinterpret_cast<const int64_t*>(design + 0x70u) + v[11] + v[12];
    int64_t armor_mult = v[13] + v[14] + v[6];
    if (fleet_in_home) {
        armor_flat += v[21] + v[22];
        armor_mult += v[23] + v[24];
    }
    if (has_extra) {
        armor_flat += v[31];
        armor_mult += v_armor_extra_mult;
    }
    armor_mult += s5_daily_rva::kFixedPointOne;
    if (armor_mult < 0) armor_mult = 0;
    const int64_t max_armor = s5_fixed_mul_exact(armor_flat, armor_mult);

    // Populate 1-entry thread-local carry-over cache ONLY when called from CShip::RecalculateStats
    if (from_recalc) {
        t_s5_hsa_carry.design = design;
        t_s5_hsa_carry.mod    = mod;
        t_s5_hsa_carry.fleet  = fleet;
        t_s5_hsa_carry.hull   = max_hull;
        t_s5_hsa_carry.shield = max_shield;
        t_s5_hsa_carry.armor  = max_armor;
        t_s5_hsa_carry.mask   = 0x7u;

        // Stamp ship recalc epoch for S5C3 (duplicate CShip::RecalculateStats dedup)
        if (g_s5.ship_recalc_epoch) {
            const uint32_t sh  = *reinterpret_cast<const uint32_t*>(sb + s5_daily_rva::kShipHandleOff);
            const uint32_t ep  = g_s5.mod_epoch.load(std::memory_order_relaxed);
            const uint32_t tag = (ep << 8) | ((sh >> 24) & 0xFFu);
            g_s5.ship_recalc_epoch[sh & (kShipRecalcEpochCap - 1u)].store(tag, std::memory_order_release);
        }
    }

    // Evasion & DPS
    int64_t evasion_raw = 0;
    {
        uint8_t* iface20 = sb + 0x20u;
        void** vt20 = *reinterpret_cast<void***>(iface20);
        int64_t* evp = reinterpret_cast<ShipEvasionVfnFn>(vt20[13])(iface20, &evasion_raw, nullptr); // vfn + 0x68
        evasion_raw = *evp;
    }

    int64_t dps_raw = 0;
    g_s5.fn_ship_calc_dps(&dps_raw, design, mod, ship, 1u, nullptr);

    int64_t q7[7];
    q7[0] = s5_to_q7_exact(*reinterpret_cast<const int64_t*>(sb + 0x6e8u));
    q7[1] = s5_to_q7_exact(max_hull);
    q7[2] = s5_to_q7_exact(max_shield);
    q7[3] = s5_to_q7_exact(max_armor);
    q7[4] = s5_to_q7_exact(evasion_raw);
    q7[5] = s5_to_q7_exact(dps_raw);
    q7[6] = s5_to_q7_exact(size_val);

    const uint8_t size_flag = g_s5.fn_size_power_flag(sz_entry);
    g_s5.fn_combine_power(out, q7, size_flag);
    ++st->calc_power_fast;

    if (g_s5.verify_enabled) {
        // Temporarily disable carry-over so vanilla computes fresh
        const uint8_t saved_mask = t_s5_hsa_carry.mask;
        t_s5_hsa_carry.mask = 0u;
        int64_t van_pow = 0;
        g_s5.orig_calc_power(&van_pow, ship);
        t_s5_hsa_carry.mask = saved_mask;
        ++st->verify_checks;
        if (van_pow != *out) {
            ++st->verify_mismatches;
            if (g_s5.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s5_logf("OPT_S5_DAILY VERIFY MISMATCH [S5B2 CalcPower]: fast=%lld van=%lld (H=%lld S=%lld A=%lld)",
                        (long long)*out, (long long)van_pow, (long long)max_hull, (long long)max_shield, (long long)max_armor);
            }
            *out = van_pow;
            t_s5_hsa_carry.mask = 0u;
        }
    }

    return out;
}

// S5B3: CShipDesign::CalcMaxHull (0x00bbc2a0)
int64_t* __fastcall detour_calc_max_hull(int64_t* out, void* design, const void* mod, void* fleet, void* tooltip) {
    S5ThreadStats* const st = get_s5_stats();
    if (!tooltip && (t_s5_hsa_carry.mask & 1u) != 0u &&
        t_s5_hsa_carry.design == design && t_s5_hsa_carry.mod == mod && t_s5_hsa_carry.fleet == fleet)
    {
        t_s5_hsa_carry.mask &= static_cast<uint8_t>(~1u);
        *out = t_s5_hsa_carry.hull;
        ++st->hsa_carry_hits;
        if (g_s5.verify_enabled) {
            int64_t van = 0;
            g_s5.orig_calc_max_hull(&van, design, mod, fleet, tooltip);
            ++st->verify_checks;
            if (van != *out) {
                ++st->verify_mismatches;
                if (g_s5.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                    s5_logf("OPT_S5_DAILY VERIFY MISMATCH [S5B3 MaxHull]: fast=%lld van=%lld", (long long)*out, (long long)van);
                }
                *out = van;
            }
        }
        return out;
    }
    ++st->hsa_carry_misses;
    return g_s5.orig_calc_max_hull(out, design, mod, fleet, tooltip);
}

// S5B4: CShipDesign::CalcMaxShield (0x00bbcb20)
int64_t* __fastcall detour_calc_max_shield(int64_t* out, void* design, const void* mod, void* fleet, void* tooltip) {
    S5ThreadStats* const st = get_s5_stats();
    if (!tooltip && (t_s5_hsa_carry.mask & 2u) != 0u &&
        t_s5_hsa_carry.design == design && t_s5_hsa_carry.mod == mod && t_s5_hsa_carry.fleet == fleet)
    {
        t_s5_hsa_carry.mask &= static_cast<uint8_t>(~2u);
        *out = t_s5_hsa_carry.shield;
        ++st->hsa_carry_hits;
        if (g_s5.verify_enabled) {
            int64_t van = 0;
            g_s5.orig_calc_max_shield(&van, design, mod, fleet, tooltip);
            ++st->verify_checks;
            if (van != *out) {
                ++st->verify_mismatches;
                if (g_s5.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                    s5_logf("OPT_S5_DAILY VERIFY MISMATCH [S5B4 MaxShield]: fast=%lld van=%lld", (long long)*out, (long long)van);
                }
                *out = van;
            }
        }
        return out;
    }
    ++st->hsa_carry_misses;
    return g_s5.orig_calc_max_shield(out, design, mod, fleet, tooltip);
}

// S5B5: CShipDesign::CalcMaxArmor (0x00bbd510)
int64_t* __fastcall detour_calc_max_armor(int64_t* out, void* design, const void* mod, void* fleet, void* tooltip) {
    S5ThreadStats* const st = get_s5_stats();
    if (!tooltip && (t_s5_hsa_carry.mask & 4u) != 0u &&
        t_s5_hsa_carry.design == design && t_s5_hsa_carry.mod == mod && t_s5_hsa_carry.fleet == fleet)
    {
        t_s5_hsa_carry.mask &= static_cast<uint8_t>(~4u);
        *out = t_s5_hsa_carry.armor;
        ++st->hsa_carry_hits;
        if (g_s5.verify_enabled) {
            int64_t van = 0;
            g_s5.orig_calc_max_armor(&van, design, mod, fleet, tooltip);
            ++st->verify_checks;
            if (van != *out) {
                ++st->verify_mismatches;
                if (g_s5.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                    s5_logf("OPT_S5_DAILY VERIFY MISMATCH [S5B5 MaxArmor]: fast=%lld van=%lld", (long long)*out, (long long)van);
                }
                *out = van;
            }
        }
        return out;
    }
    ++st->hsa_carry_misses;
    return g_s5.orig_calc_max_armor(out, design, mod, fleet, tooltip);
}

// ============================================================================
// S5C: Fleet Parallel LPT + Duplicate Ship Recalc Dedup
// ============================================================================

// S5C1: CModifierNodeManager::Update (0x0033d380)
void __fastcall detour_modnode_mgr_update(void* mgr) {
    g_s5.orig_modnode_mgr_upd(mgr);
    // Advance epoch after modifier recomputation completes (never wraps to 0)
    uint32_t next = g_s5.mod_epoch.fetch_add(1u, std::memory_order_release) + 1u;
    if ((next & 0x00FFFFFFu) == 0u) {
        g_s5.mod_epoch.fetch_add(1u, std::memory_order_release);
    }
}

struct S5FleetParJob {
    const uint32_t*      handles;
    const int32_t*       order;
    size_t               heavy_count;
    size_t               total_count;
    const uint8_t*       fpool;
    void*                nullf;
    void*                logger_obj;
    std::atomic<size_t>  next_idx{0};
};

void s5_fleet_par_worker(void* raw_ctx, uint32_t /*wi*/, uint32_t /*nw*/) {
    auto* const ctx = static_cast<S5FleetParJob*>(raw_ctx);
    uint8_t* const tls_slot = g_s5.fn_tls_slot(ctx->logger_obj);
    uint64_t local_run = 0;

    for (;;) {
        const size_t cur = ctx->next_idx.load(std::memory_order_relaxed);
        if (cur >= ctx->total_count) break;
        const size_t chunk = (cur < ctx->heavy_count) ? 1u : 16u;
        const size_t start = ctx->next_idx.fetch_add(chunk, std::memory_order_relaxed);
        if (start >= ctx->total_count) break;
        const size_t end = (start + chunk < ctx->total_count) ? (start + chunk) : ctx->total_count;

        for (size_t k = start; k < end; ++k) {
            const int32_t orig_idx = ctx->order[k];
            *reinterpret_cast<int32_t*>(tls_slot + 0x10u) = orig_idx;
            void* fleet = resolve_pool_obj<s5_daily_rva::kFleetHandleOff>(
                ctx->fpool, ctx->nullf, ctx->handles[orig_idx]);
            if (fleet && fleet_is_valid(fleet)) {
                g_s5.fn_fleet_daily_par(fleet);
                ++local_run;
            }
        }
    }

    get_s5_stats()->fleet_par_fleets_run += local_run;
}

// S5C2: CFleet::DailyParWrapper (0x0034b2b0) — exact 8-arg ABI
void __fastcall detour_fleet_daily_par_wrapper(
    void*    rcx,
    void*    rdx,
    uint8_t  is_serial,
    void*    ctx_ptr,
    void*    arg5_unused,
    int32_t* p_begin,
    int32_t* p_end,
    int32_t* p_grain)
{
    const int32_t begin = p_begin ? *p_begin : 0;
    const int32_t end   = p_end   ? *p_end   : 0;
    const int32_t count = end - begin;
    const uint8_t* pdx_pool = read_gptr(s5_daily_rva::kPdxTaskPoolPtr);
    const int32_t  pdx_workers = pdx_pool
        ? *reinterpret_cast<const int32_t*>(pdx_pool + s5_daily_rva::kPdxTaskPoolWorkersOff)
        : 0;

    if (is_serial != 0u || pdx_workers <= 0 || count < 16 || !ctx_ptr || !g_s5.pool.try_acquire_dispatch()) {
        g_s5.in_daily_fleet_par.store(true, std::memory_order_release);
        g_s5.orig_fleet_par_wrap(rcx, rdx, is_serial, ctx_ptr, arg5_unused, p_begin, p_end, p_grain);
        g_s5.in_daily_fleet_par.store(false, std::memory_order_release);
        return;
    }

    const uint8_t* arr_ptr = *reinterpret_cast<const uint8_t* const*>(ctx_ptr);
    const uint32_t* handles = arr_ptr ? *reinterpret_cast<const uint32_t* const*>(arr_ptr + 0x08u) : nullptr;
    const uint8_t*  fpool   = read_gptr(s5_daily_rva::kFleetPoolPtr);
    void*           nullf   = read_gvoidp(s5_daily_rva::kNullFleetPtr);
    if (!handles || !fpool) {
        g_s5.pool.release_dispatch();
        g_s5.in_daily_fleet_par.store(true, std::memory_order_release);
        g_s5.orig_fleet_par_wrap(rcx, rdx, is_serial, ctx_ptr, arg5_unused, p_begin, p_end, p_grain);
        g_s5.in_daily_fleet_par.store(false, std::memory_order_release);
        return;
    }

    // Build O(N) 3-bucket LPT weight array (heavy combat/dirty/large fleets first!)
    static thread_local std::vector<uint32_t> t_weights;
    static thread_local std::vector<int32_t>  t_order;
    t_weights.resize(static_cast<size_t>(count));

    for (int32_t i = 0; i < count; ++i) {
        const auto* flt = static_cast<const uint8_t*>(
            resolve_pool_obj<s5_daily_rva::kFleetHandleOff>(fpool, nullf, handles[begin + i]));
        uint32_t w = 1u;
        if (flt && flt != nullf) {
            const int32_t sc = *reinterpret_cast<const int32_t*>(flt + s5_daily_rva::kFleetShipCountOff);
            const uint32_t dirty2a0 = *reinterpret_cast<const uint32_t*>(flt + s5_daily_rva::kFleetModDirtyFlagsOff);
            const int32_t  cflag    = *reinterpret_cast<const int32_t*>(flt + s5_daily_rva::kFleetCombatFlagOff);
            const uint32_t base_w   = (sc > 0) ? static_cast<uint32_t>(sc) : 1u;
            w = ((dirty2a0 & 2u) != 0u || cflag != 0) ? (base_w * 8u) : base_w;
        }
        t_weights[static_cast<size_t>(i)] = w;
    }

    size_t heavy_count = 0;
    s5_build_lpt_bucket_order(t_weights.data(), begin, end, 40u, 8u, t_order, &heavy_count);

    // Preserve exact vanilla ParallelFor guard flag [exe + 0x02a42688]
    auto* const guard_ptr = reinterpret_cast<uint8_t*>(g_s5.exe_base + s5_daily_rva::kParallelForGuardFlag);
    const uint8_t old_guard = *guard_ptr;
    *guard_ptr = 1u;
    g_s5.in_daily_fleet_par.store(true, std::memory_order_release);

    if (!g_s5.logger_inited.load(std::memory_order_acquire)) {
        (void)g_s5.fn_logger_get();
        g_s5.logger_inited.store(true, std::memory_order_release);
    }

    S5FleetParJob job{};
    job.handles     = handles;
    job.order       = t_order.data();
    job.heavy_count = heavy_count;
    job.total_count = t_order.size();
    job.fpool       = fpool;
    job.nullf       = nullf;
    job.logger_obj  = reinterpret_cast<void*>(g_s5.exe_base + s5_daily_rva::kLoggerSingletonObj);

    ++get_s5_stats()->fleet_par_lpt_batches;
    g_s5.pool.run_parallel_locked(&s5_fleet_par_worker, &job, g_s5.pool.total_threads());

    g_s5.in_daily_fleet_par.store(false, std::memory_order_release);
    *guard_ptr = old_guard;
    g_s5.pool.release_dispatch();
}

// S5C3: CFleet::UpdateShipStats (0x00d8b4f0) — epoch-guarded skip of redundant 2nd CShip::RecalculateStats
void __fastcall detour_fleet_update_ship_stats(void* fleet, uint8_t skip_recalc, uint8_t r8b) {
    if (!fleet || !g_s5.in_daily_fleet_par.load(std::memory_order_acquire) ||
        skip_recalc != 0u || r8b != 1u || !g_s5.ship_recalc_epoch)
    {
        g_s5.orig_fleet_upd_stats(fleet, skip_recalc, r8b);
        return;
    }

    auto* const fb = static_cast<uint8_t*>(fleet);
    // Exact zeroing of [fleet + 0x1340..0x134c] matching 0x00d8b509..0x00d8b514
    *reinterpret_cast<uint64_t*>(fb + 0x1340u) = 0ULL;
    *reinterpret_cast<uint64_t*>(fb + 0x1348u) = 0ULL;

    const int32_t ship_cnt = *reinterpret_cast<const int32_t*>(fb + s5_daily_rva::kFleetShipCountOff);
    if (ship_cnt <= 0) return;

    const uint32_t* ship_handles = *reinterpret_cast<const uint32_t* const*>(fb + s5_daily_rva::kFleetShipDataOff);
    const uint8_t*  spool        = read_gptr(s5_daily_rva::kShipPoolPtr);
    void*           nulls        = read_gvoidp(s5_daily_rva::kNullShipPtr);
    const uint32_t  cur_ep       = g_s5.mod_epoch.load(std::memory_order_acquire);

    uint64_t local_skips = 0;
    uint64_t local_runs  = 0;
    S5ThreadStats* const st = get_s5_stats();

    for (int32_t i = 0; i < ship_cnt; ++i) {
        void* ship = resolve_pool_obj<s5_daily_rva::kShipHandleOff>(spool, nulls, ship_handles[i]);
        auto* const sb = static_cast<uint8_t*>(ship);

        // Exact alive check: [ship+0x20]->vfn[14]() (vfn + 0x70)
        uint8_t* iface20 = sb + 0x20u;
        void** vt20 = *reinterpret_cast<void***>(iface20);
        if (reinterpret_cast<BoolVfn0Fn>(vt20[14])(iface20) == 0u) {
            ++(*reinterpret_cast<uint32_t*>(fb + 0x1340u));
            continue;
        }

        const uint32_t sflags = *reinterpret_cast<const uint32_t*>(sb + s5_daily_rva::kShipFlagsOff);
        bool bit5 = false;
        if ((sflags >> 5) & 1u) {
            ++(*reinterpret_cast<uint32_t*>(fb + 0x1344u));
            bit5 = true;
        }
        if ((sflags >> 8) & 1u) {
            ++(*reinterpret_cast<uint32_t*>(fb + 0x1348u));
            ++(*reinterpret_cast<uint32_t*>(fb + 0x134cu));
        } else if (bit5) {
            ++(*reinterpret_cast<uint32_t*>(fb + 0x134cu));
        }

        const uint32_t sh  = *reinterpret_cast<const uint32_t*>(sb + s5_daily_rva::kShipHandleOff);
        const uint32_t tag = (cur_ep << 8) | ((sh >> 24) & 0xFFu);
        const bool already_done =
            (g_s5.ship_recalc_epoch[sh & (kShipRecalcEpochCap - 1u)].load(std::memory_order_acquire) == tag) &&
            (sb[s5_daily_rva::kShipStatsDirtyOff] == 0u) &&
            (sb[s5_daily_rva::kShipModNodeDirtyOff] == 0u);

        if (already_done) {
            ++local_skips;
            if (g_s5.verify_enabled) {
                const int64_t b_pow = *reinterpret_cast<const int64_t*>(sb + 0x1018u);
                const int64_t b_mh  = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipMaxHullOff);
                const int64_t b_ms  = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipMaxShieldOff);
                const int64_t b_ma  = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipMaxArmorOff);
                const int64_t b_hr  = *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipHullRegenOff);
                g_s5.fn_ship_recalc(ship, 0u);
                ++st->verify_checks;
                if (b_pow != *reinterpret_cast<const int64_t*>(sb + 0x1018u) ||
                    b_mh  != *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipMaxHullOff) ||
                    b_ms  != *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipMaxShieldOff) ||
                    b_ma  != *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipMaxArmorOff) ||
                    b_hr  != *reinterpret_cast<const int64_t*>(sb + s5_daily_rva::kShipHullRegenOff))
                {
                    ++st->verify_mismatches;
                    if (g_s5.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                        s5_logf("OPT_S5_DAILY VERIFY MISMATCH [S5C3 ShipRecalcDedup]: sh=0x%x pow=%lld->%lld",
                                sh, (long long)b_pow, (long long)*reinterpret_cast<const int64_t*>(sb + 0x1018u));
                    }
                }
            }
        } else {
            ++local_runs;
            g_s5.fn_ship_recalc(ship, 0u);
        }
    }

    st->ship_recalc_dedup_skips += local_skips;
    st->ship_recalc_dedup_runs  += local_runs;
}

// ============================================================================
// S5D: Zero-RFO CModifier Merge/Clone + Leaf MarkDirty
// ============================================================================
struct ModEntry16Raw {
    int64_t  val;
    int32_t  id;
    uint32_t pad;
};
static_assert(sizeof(ModEntry16Raw) == 16, "ModEntry16Raw must be 16 bytes");

struct ModChild32Raw {
    void*    mod;
    int64_t  scale;
    void*    label;
    uint32_t mask;
    uint8_t  flag;
    uint8_t  pad[3];
};
static_assert(sizeof(ModChild32Raw) == 32, "ModChild32Raw must be 32 bytes");

inline void mark_mod_def_used_norfo(uint8_t* def_entry) noexcept {
    auto* const p = reinterpret_cast<volatile uint32_t*>(def_entry + s5_daily_rva::kModDefFlagsOff);
    if ((*p & 0x20000000u) == 0u) {
        _InterlockedOr(reinterpret_cast<volatile long*>(def_entry + s5_daily_rva::kModDefFlagsOff), 0x20000000L);
    }
}

inline void append_mod_entry_direct(uint8_t* dst, int32_t id, int64_t val, uint8_t* def_entry) noexcept {
    int32_t sz = *reinterpret_cast<int32_t*>(dst + 0x1cu);
    int32_t cap = *reinterpret_cast<int32_t*>(dst + 0x18u);
    if (sz >= cap) {
        g_s5.fn_mod_res_ids(dst + 0x08u, sz + 1);
    }
    int32_t* ids = *reinterpret_cast<int32_t**>(dst + 0x10u);
    ids[sz] = id;
    *reinterpret_cast<int32_t*>(dst + 0x1cu) = sz + 1;

    int32_t vsz = *reinterpret_cast<int32_t*>(dst + 0x44u);
    int32_t vcap = *reinterpret_cast<int32_t*>(dst + 0x40u);
    if (vsz >= vcap) {
        g_s5.fn_mod_res_vals(dst + 0x30u, vsz + 1);
    }
    auto* vals = *reinterpret_cast<ModEntry16Raw**>(dst + 0x38u);
    vals[vsz].val = val;
    vals[vsz].id  = id;
    vals[vsz].pad = 0u;
    *reinterpret_cast<int32_t*>(dst + 0x44u) = vsz + 1;

    mark_mod_def_used_norfo(def_entry);
}

// S5D1: CModifier::AddModifier (0x002ca070)
void __fastcall detour_mod_add_modifier(
    void*        dst_ptr,
    const void*  src_ptr,
    void*        freelist,
    int64_t      scale,
    uint32_t     inc_mask,
    uint32_t     exc_mask,
    void* const* label_override)
{
    ++get_s5_stats()->mod_add_calls;
    if (!dst_ptr || !src_ptr) {
        g_s5.orig_mod_add_mod(dst_ptr, src_ptr, freelist, scale, inc_mask, exc_mask, label_override);
        return;
    }

    auto* const dst       = static_cast<uint8_t*>(dst_ptr);
    const auto* const src = static_cast<const uint8_t*>(src_ptr);
    const int32_t src_n   = *reinterpret_cast<const int32_t*>(src + 0x44u);
    if (src_n <= 0) return;

    const uint32_t eff_inc   = (*reinterpret_cast<const uint32_t*>(dst + 0xacu)) & inc_mask;
    const uint32_t child_msk = eff_inc & (~exc_mask);
    if (eff_inc == 0u) return;

    const auto* src_vals = *reinterpret_cast<const ModEntry16Raw* const*>(src + 0x38u);
    uint8_t* const defs  = read_gptr(s5_daily_rva::kModDefsTablePtr);
    const bool unscaled  = (scale == s5_daily_rva::kFixedPointOne);
    const bool use_avx2  = g_s5.has_avx2;

    bool any_matched = false;
    for (int32_t i = 0; i < src_n; ++i) {
        const int32_t id = src_vals[i].id;
        uint8_t* const def_e = defs + static_cast<ptrdiff_t>(id) * static_cast<ptrdiff_t>(s5_daily_rva::kModDefStride);
        const uint32_t cat = *reinterpret_cast<const uint32_t*>(def_e + s5_daily_rva::kModDefCatOff);
        // Exact vanilla predicate: (eff_inc & cat) != 0 && (exc_mask & cat) == 0
        if ((eff_inc & cat) == 0u || (exc_mask & cat) != 0u) continue;

        any_matched = true;
        const int64_t add_val = unscaled ? src_vals[i].val : s5_fixed_mul_exact(src_vals[i].val, scale);

        const int32_t dst_n = *reinterpret_cast<const int32_t*>(dst + 0x1cu);
        const int32_t* dst_ids = *reinterpret_cast<const int32_t* const*>(dst + 0x10u);
        const int32_t found = s5_mod_find_id_avx2(dst_ids, dst_n, id, use_avx2);
        if (found >= 0) {
            auto* dst_vals = *reinterpret_cast<ModEntry16Raw**>(dst + 0x38u);
            dst_vals[found].val += add_val;
        } else {
            append_mod_entry_direct(dst, id, add_val, def_e);
        }
    }

    if (any_matched && *reinterpret_cast<const int32_t*>(dst + 0xa8u) > 0) {
        void* empty_str = reinterpret_cast<void*>(g_s5.exe_base + s5_daily_rva::kEmptyStrObj);
        void* lbl = empty_str;
        uint8_t cflag = 0u;
        if (label_override && *label_override) {
            void* lo = *label_override;
            void** lvt = *reinterpret_cast<void***>(lo);
            lbl = reinterpret_cast<PtrVfn0Fn>(lvt[1])(lo); // AddRef
            cflag = 1u;
        }
        void** svt = *reinterpret_cast<void***>(const_cast<uint8_t*>(src));
        void* cloned = reinterpret_cast<ModCloneVfnFn>(svt[10])(src_ptr, freelist); // vfn + 0x50

        uint8_t* const ch_arr = dst + 0x88u;
        const int32_t ch_sz  = *reinterpret_cast<const int32_t*>(ch_arr + 0x14u);
        const int32_t ch_cap = *reinterpret_cast<const int32_t*>(ch_arr + 0x10u);
        if (ch_sz >= ch_cap) {
            g_s5.fn_mod_res_children(ch_arr, ch_sz + 1);
        }
        auto* ch_data = *reinterpret_cast<ModChild32Raw**>(ch_arr + 0x08u);
        ch_data[ch_sz].mod    = cloned;
        ch_data[ch_sz].scale  = scale;
        ch_data[ch_sz].label  = lbl;
        ch_data[ch_sz].mask   = child_msk;
        ch_data[ch_sz].flag   = cflag;
        ch_data[ch_sz].pad[0] = 0u;
        ch_data[ch_sz].pad[1] = 0u;
        ch_data[ch_sz].pad[2] = 0u;
        *reinterpret_cast<int32_t*>(ch_arr + 0x14u) = ch_sz + 1;
    }
}

// S5D2: CModifier::AddEntryUnscaled (0x002c9bf0)
void __fastcall detour_mod_add_entry_unscaled(void* dst_ptr, const void* entry_ptr) {
    ++get_s5_stats()->mod_entry_calls;
    if (!dst_ptr || !entry_ptr) {
        g_s5.orig_mod_add_unscaled(dst_ptr, entry_ptr);
        return;
    }
    auto* const dst = static_cast<uint8_t*>(dst_ptr);
    const auto* e   = static_cast<const ModEntry16Raw*>(entry_ptr);
    uint8_t* const defs = read_gptr(s5_daily_rva::kModDefsTablePtr);
    uint8_t* const def_e = defs + static_cast<ptrdiff_t>(e->id) * static_cast<ptrdiff_t>(s5_daily_rva::kModDefStride);
    const uint32_t cat = *reinterpret_cast<const uint32_t*>(def_e + s5_daily_rva::kModDefCatOff);
    if (((*reinterpret_cast<const uint32_t*>(dst + 0xacu)) & cat) == 0u) return;

    const int32_t dst_n = *reinterpret_cast<const int32_t*>(dst + 0x1cu);
    const int32_t* dst_ids = *reinterpret_cast<const int32_t* const*>(dst + 0x10u);
    const int32_t found = s5_mod_find_id_avx2(dst_ids, dst_n, e->id, g_s5.has_avx2);
    if (found >= 0) {
        auto* dst_vals = *reinterpret_cast<ModEntry16Raw**>(dst + 0x38u);
        dst_vals[found].val += e->val;
    } else {
        append_mod_entry_direct(dst, e->id, e->val, def_e);
    }
}

// S5D3: CModifier::AddEntryScaled (0x002c9e30)
void __fastcall detour_mod_add_entry_scaled(void* dst_ptr, const void* entry_ptr, int64_t scale) {
    ++get_s5_stats()->mod_entry_calls;
    if (!dst_ptr || !entry_ptr) {
        g_s5.orig_mod_add_scaled(dst_ptr, entry_ptr, scale);
        return;
    }
    auto* const dst = static_cast<uint8_t*>(dst_ptr);
    const auto* e   = static_cast<const ModEntry16Raw*>(entry_ptr);
    uint8_t* const defs = read_gptr(s5_daily_rva::kModDefsTablePtr);
    uint8_t* const def_e = defs + static_cast<ptrdiff_t>(e->id) * static_cast<ptrdiff_t>(s5_daily_rva::kModDefStride);
    const uint32_t cat = *reinterpret_cast<const uint32_t*>(def_e + s5_daily_rva::kModDefCatOff);
    if (((*reinterpret_cast<const uint32_t*>(dst + 0xacu)) & cat) == 0u) return;

    const int64_t add_val = (scale == s5_daily_rva::kFixedPointOne) ? e->val : s5_fixed_mul_exact(e->val, scale);
    const int32_t dst_n = *reinterpret_cast<const int32_t*>(dst + 0x1cu);
    const int32_t* dst_ids = *reinterpret_cast<const int32_t* const*>(dst + 0x10u);
    const int32_t found = s5_mod_find_id_avx2(dst_ids, dst_n, e->id, g_s5.has_avx2);
    if (found >= 0) {
        auto* dst_vals = *reinterpret_cast<ModEntry16Raw**>(dst + 0x38u);
        dst_vals[found].val += add_val;
    } else {
        append_mod_entry_direct(dst, e->id, add_val, def_e);
    }
}

// S5D4: CModifier::CopyScaled (0x002d7f60) — single Reserve + branch-hoisted direct write
void __fastcall detour_mod_copy_scaled(void* dst_ptr, const void* src_ptr, int64_t scale) {
    ++get_s5_stats()->mod_copy_scaled_calls;
    if (!dst_ptr || !src_ptr) {
        g_s5.orig_mod_copy_scaled(dst_ptr, src_ptr, scale);
        return;
    }

    auto* const dst       = static_cast<uint8_t*>(dst_ptr);
    const auto* const src = static_cast<const uint8_t*>(src_ptr);

    dst[0xb0u] = src[0xb0u];
    *reinterpret_cast<int32_t*>(dst + 0xa8u) = *reinterpret_cast<const int32_t*>(src + 0xa8u);

    void* const src_name = *reinterpret_cast<void* const*>(src + 0xa0u);
    void* const dst_name = *reinterpret_cast<void* const*>(dst + 0xa0u);
    if (src_name != dst_name) {
        void** svt = *reinterpret_cast<void***>(src_name);
        void* new_name = reinterpret_cast<PtrVfn0Fn>(svt[1])(src_name);
        void** dvt = *reinterpret_cast<void***>(dst_name);
        reinterpret_cast<VoidVfn0Fn>(dvt[0])(dst_name);
        *reinterpret_cast<void**>(dst + 0xa0u) = new_name;
    }

    *reinterpret_cast<uint32_t*>(dst + 0xacu) = *reinterpret_cast<const uint32_t*>(src + 0xacu);
    *reinterpret_cast<int32_t*>(dst + 0x1cu)  = 0;
    const int32_t src_ids_n = *reinterpret_cast<const int32_t*>(src + 0x1cu);
    if (src_ids_n > *reinterpret_cast<const int32_t*>(dst + 0x18u)) {
        g_s5.fn_mod_res_ids(dst + 0x08u, src_ids_n);
    }

    *reinterpret_cast<int32_t*>(dst + 0x44u) = 0;
    const int32_t src_n = *reinterpret_cast<const int32_t*>(src + 0x44u);
    if (src_n > *reinterpret_cast<const int32_t*>(dst + 0x40u)) {
        g_s5.fn_mod_res_vals(dst + 0x30u, src_n);
    }
    if (src_n <= 0) return;

    // Ensure ids cap also covers src_n (in case src_ids_n < src_n)
    if (src_n > *reinterpret_cast<const int32_t*>(dst + 0x18u)) {
        g_s5.fn_mod_res_ids(dst + 0x08u, src_n);
    }

    const auto* src_vals  = *reinterpret_cast<const ModEntry16Raw* const*>(src + 0x38u);
    int32_t*    dst_ids   = *reinterpret_cast<int32_t**>(dst + 0x10u);
    auto*       dst_vals  = *reinterpret_cast<ModEntry16Raw**>(dst + 0x38u);
    const uint8_t* defs   = read_gptr(s5_daily_rva::kModDefsTablePtr);

    int32_t out_n = 0;
    if (scale == s5_daily_rva::kFixedPointOne) {
        for (int32_t i = 0; i < src_n; ++i) {
            const int32_t id = src_vals[i].id;
            const uint32_t cat = *reinterpret_cast<const uint32_t*>(
                defs + static_cast<ptrdiff_t>(id) * static_cast<ptrdiff_t>(s5_daily_rva::kModDefStride) + s5_daily_rva::kModDefCatOff);
            if (cat == 0u) continue;
            dst_ids[out_n]  = id;
            dst_vals[out_n] = src_vals[i];
            ++out_n;
        }
    } else {
        for (int32_t i = 0; i < src_n; ++i) {
            const int32_t id = src_vals[i].id;
            const uint32_t cat = *reinterpret_cast<const uint32_t*>(
                defs + static_cast<ptrdiff_t>(id) * static_cast<ptrdiff_t>(s5_daily_rva::kModDefStride) + s5_daily_rva::kModDefCatOff);
            if (cat == 0u) continue;
            dst_ids[out_n]      = id;
            dst_vals[out_n].val = s5_fixed_mul_exact(src_vals[i].val, scale);
            dst_vals[out_n].id  = id;
            dst_vals[out_n].pad = src_vals[i].pad;
            ++out_n;
        }
    }

    *reinterpret_cast<int32_t*>(dst + 0x1cu) = out_n;
    *reinterpret_cast<int32_t*>(dst + 0x44u) = out_n;
}

// S5D5: CModifier::CloneChildren (0x002d86d0) — single Reserve + direct array write
void __fastcall detour_mod_clone_children(void* dst_arr_ptr, const void* src_arr_ptr, void* freelist) {
    ++get_s5_stats()->mod_clone_children_calls;
    if (!dst_arr_ptr || !src_arr_ptr) {
        g_s5.orig_mod_clone_child(dst_arr_ptr, src_arr_ptr, freelist);
        return;
    }

    auto* const dst_arr       = static_cast<uint8_t*>(dst_arr_ptr);
    const auto* const src_arr = static_cast<const uint8_t*>(src_arr_ptr);
    const int32_t src_n       = *reinterpret_cast<const int32_t*>(src_arr + 0x14u);
    if (src_n <= 0) return;

    const int32_t dst_n   = *reinterpret_cast<const int32_t*>(dst_arr + 0x14u);
    const int32_t need    = dst_n + src_n;
    if (need > *reinterpret_cast<const int32_t*>(dst_arr + 0x10u)) {
        g_s5.fn_mod_res_children(dst_arr, need);
    }

    const auto* src_data = *reinterpret_cast<const ModChild32Raw* const*>(src_arr + 0x08u);
    auto*       dst_data = *reinterpret_cast<ModChild32Raw**>(dst_arr + 0x08u);

    for (int32_t i = 0; i < src_n; ++i) {
        const auto& s = src_data[i];
        void** lvt = *reinterpret_cast<void***>(s.label);
        void* new_lbl = reinterpret_cast<PtrVfn0Fn>(lvt[1])(s.label);
        void** mvt = *reinterpret_cast<void***>(s.mod);
        void* new_mod = reinterpret_cast<ModCloneVfnFn>(mvt[10])(s.mod, freelist);

        auto& d = dst_data[dst_n + i];
        d.mod    = new_mod;
        d.scale  = s.scale;
        d.label  = new_lbl;
        d.mask   = s.mask;
        d.flag   = s.flag;
        d.pad[0] = 0u;
        d.pad[1] = 0u;
        d.pad[2] = 0u;
    }

    *reinterpret_cast<int32_t*>(dst_arr + 0x14u) = need;
}

// S5D6: CModifierNode::MarkDirtyEntry (0x002d4040) — leaf fast-path skipping 0x002d2d30!
uint8_t __fastcall detour_mod_node_mark_dirty_entry(void* node_ptr, uint32_t cat_mask) {
    if (!node_ptr) {
        return g_s5.orig_mod_mark_dirty_e(node_ptr, cat_mask);
    }
    auto* const node = static_cast<uint8_t*>(node_ptr);
    const int32_t node_id = *reinterpret_cast<const int32_t*>(node + 0x08u);
    if (node_id == -1) return 0u;

    const uint32_t node_cat = *reinterpret_cast<const uint32_t*>(node + 0xfcu);
    if (node_cat != 0u) {
        if (node_cat == 0xFFFFFFFFu) {
            if (cat_mask == 0u) return 0u;
        } else if (cat_mask != 0xFFFFFFFFu) {
            if ((node_cat & cat_mask) == 0u) return 0u;
        }
    }

    // Exact atomic byte exchange matching 0x002d4072: xchg byte ptr [node+0x108], 1
    _InterlockedExchange8(reinterpret_cast<volatile char*>(node + 0x108u), 1);

    // Leaf fast-path: if children_count == 0 and no writer holds RW-spinlock [node+0x124],
    // 0x002d2d30 does zero work (verified 0x002d2e12..0x002d30a3)!
    const uint32_t child_cnt = *reinterpret_cast<const volatile uint32_t*>(node + 0x138u);
    const uint32_t rw_lock   = *reinterpret_cast<const volatile uint32_t*>(node + 0x124u);
    S5ThreadStats* const st  = get_s5_stats();
    if (child_cnt == 0u && rw_lock == 0u) {
        ++st->mod_mark_dirty_leaf_skips;
    } else {
        ++st->mod_mark_dirty_full_runs;
        g_s5.fn_mod_mark_dirty(node_ptr, cat_mask);
    }

    // ALWAYS register dirty node in TLS set (never skip even if already dirty!)
    void** vt = *reinterpret_cast<void***>(node);
    const uint32_t type_id = *reinterpret_cast<const uint32_t*>(reinterpret_cast<const uint8_t*>(vt) + 0x08u);
    void* mgr = read_gvoidp(s5_daily_rva::kModNodeManagerPtr);
    g_s5.fn_mod_reg_dirty(mgr, static_cast<uint32_t>(node_id), type_id);
    return 1u;
}

// ============================================================================
// S5E1: CCloakDetection Dirty-Tracked O(1) Skip + Sparse Merge
// ============================================================================

inline void sync_cloak_own_sparse(CloakCountryShadow& sh, void* country) {
    auto* const cb = static_cast<uint8_t*>(country);
    uint8_t* const cd = cb + s5_daily_rva::kCountryCloakDetectOff;
    uint8_t* const own_buckets = *reinterpret_cast<uint8_t* const*>(cd + 0x10u);
    const int32_t  own_count   = *reinterpret_cast<const int32_t*>(cd + 0x18u);

    const bool ptr_changed = (sh.country_ptr != country) ||
                             (sh.own_buckets_ptr != own_buckets) ||
                             (sh.own_count != own_count);
    if (!ptr_changed && !sh.dirty.load(std::memory_order_acquire) && sh.synced) {
        return;
    }

    if (sh.country_ptr != country) {
        sh.eff_seeded = false;
        sh.prev_eff_nonzero.clear();
        sh.last_merge_sig = 0;
    }

    sh.country_ptr     = country;
    sh.own_buckets_ptr = own_buckets;
    sh.own_count       = own_count;
    sh.nonzero_own.clear();

    if (own_buckets && own_count > 0) {
        const uint8_t* b = own_buckets;
        for (;;) {
            const uint8_t psl = b[0];
            if (psl == 0xFFu) break;
            if (psl != 0u) {
                const int32_t max_idx = *reinterpret_cast<const int32_t*>(b + 0xA8u);
                if (max_idx >= 0 && max_idx < 20) {
                    const int32_t str = *reinterpret_cast<const int32_t*>(b + 8u + static_cast<size_t>(max_idx) * 8u);
                    if (str > 0) {
                        const uint32_t sys_h = *reinterpret_cast<const uint32_t*>(b + 4u);
                        sh.nonzero_own.push_back({ sys_h, str });
                    }
                }
            }
            b += 0xACu;
        }
    }

    sh.dirty.store(false, std::memory_order_release);
    sh.synced = true;
    ++sh.own_gen;
    if (sh.own_gen == 0u) sh.own_gen = 1u;
}

inline void mark_cloak_shadow_dirty(void* cloak_det) noexcept {
    if (!cloak_det || !g_s5.cloak_shadows) return;
    void* owner = *reinterpret_cast<void* const*>(cloak_det);
    if (!owner) return;
    const uint32_t ch = *reinterpret_cast<const uint32_t*>(
        static_cast<const uint8_t*>(owner) + s5_daily_rva::kCountryHandleOff);
    const uint32_t idx = ch & 0x00FFFFFFu;
    if (idx < kMaxCloakCountries) {
        g_s5.cloak_shadows[idx].dirty.store(true, std::memory_order_release);
    }
}

// S5E1c: CCloakDetection::InitOwnMap (0x00c01fd0)
void __fastcall detour_cloak_init_own(void* cloak_det) {
    g_s5.orig_cloak_init_own(cloak_det);
    mark_cloak_shadow_dirty(cloak_det);
}

// S5E1d: CCloakDetection::UpdateOwnBFS (0x00c027e0) — exact 5-arg ABI
void __fastcall detour_cloak_upd_bfs(void* cloak_det, uint32_t sys_h, int32_t val, void* arg4, void* arg5) {
    g_s5.orig_cloak_upd_bfs(cloak_det, sys_h, val, arg4, arg5);
    mark_cloak_shadow_dirty(cloak_det);
}

// S5E1a: Pass1_Wrapper (0x00349cb0) — sync dirty own_detection shadows once on main thread
void __fastcall detour_pass1_wrapper(void* ctx, uint32_t edx_val, uint32_t count, uint32_t r9_val) {
    bool synced = false;
    if (g_s5.cloak_shadows) {
        const uint8_t* gs    = read_gptr(s5_daily_rva::kGameStatePtr);
        const uint8_t* cpool = read_gptr(s5_daily_rva::kCountryPoolPtr);
        void*          nullc = read_gvoidp(s5_daily_rva::kNullCountryPtr);
        if (gs && cpool) {
            const uint32_t* ch_arr = *reinterpret_cast<const uint32_t* const*>(gs + 0x350u);
            const int32_t   c_cnt  = *reinterpret_cast<const int32_t*>(gs + 0x35cu);
            if (ch_arr && c_cnt > 0) {
                for (int32_t i = 0; i < c_cnt; ++i) {
                    void* c = resolve_pool_obj<s5_daily_rva::kCountryHandleOff>(cpool, nullc, ch_arr[i]);
                    if (!c || c == nullc) continue;
                    const uint32_t ch = *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(c) + s5_daily_rva::kCountryHandleOff);
                    const uint32_t idx = ch & 0x00FFFFFFu;
                    if (idx < kMaxCloakCountries) {
                        sync_cloak_own_sparse(g_s5.cloak_shadows[idx], c);
                    }
                }
                g_s5.pass1_cloak_synced.store(true, std::memory_order_release);
                synced = true;
            }
        }
    }

    g_s5.orig_pass1_wrap(ctx, edx_val, count, r9_val);

    if (synced) {
        g_s5.pass1_cloak_synced.store(false, std::memory_order_release);
    }
}

struct alignas(8) CloakAlliesArrayRaw {
    uintptr_t vtable;   // +0x00
    void**    data;     // +0x08
    int32_t   cap;      // +0x10
    int32_t   size;     // +0x14
    void**    sbo_ptr;  // +0x18
    uint8_t   has_sbo;  // +0x20
    uint8_t   pad[7];
};
static_assert(offsetof(CloakAlliesArrayRaw, has_sbo) == 0x20, "CloakAlliesArrayRaw layout mismatch");

struct CloakEffTryEmplaceOut {
    uint8_t* slot_ptr;
    uint8_t  inserted;
    uint8_t  pad[7];
};

inline void cloak_eff_set_value(uint8_t* eff_map, uint32_t sys_h, int32_t val) noexcept {
    CloakEffTryEmplaceOut out{};
    const uint32_t h = s5_fnv1a_u32(sys_h);
    g_s5.fn_cloak_eff_ins(eff_map, &out, h, &sys_h, &val);
    if (out.inserted == 0u && out.slot_ptr) {
        *reinterpret_cast<int32_t*>(out.slot_ptr + 8u) = val;
    }
}

// S5E1b: CCloakDetection::Update (0x00c01580) — O(1) unchanged skip + sparse merge
void __fastcall detour_cloak_detect_update(void* cloak_det) {
    S5ThreadStats* const st = get_s5_stats();
    if (!cloak_det || !g_s5.cloak_shadows || !g_s5.pass1_cloak_synced.load(std::memory_order_acquire)) {
        ++st->cloak_upd_fallbacks;
        g_s5.orig_cloak_det_upd(cloak_det);
        return;
    }

    auto* const cd = static_cast<uint8_t*>(cloak_det);
    void* const owner = *reinterpret_cast<void* const*>(cd + 0x00u);
    if (!owner) {
        ++st->cloak_upd_fallbacks;
        g_s5.orig_cloak_det_upd(cloak_det);
        return;
    }

    const uint32_t my_h   = *reinterpret_cast<const uint32_t*>(
        static_cast<const uint8_t*>(owner) + s5_daily_rva::kCountryHandleOff);
    const uint32_t my_idx = my_h & 0x00FFFFFFu;
    if (my_idx >= kMaxCloakCountries) {
        ++st->cloak_upd_fallbacks;
        g_s5.orig_cloak_det_upd(cloak_det);
        return;
    }

    CloakCountryShadow& self_sh = g_s5.cloak_shadows[my_idx];
    if (!self_sh.synced || self_sh.country_ptr != owner || self_sh.dirty.load(std::memory_order_acquire)) {
        ++st->cloak_upd_fallbacks;
        g_s5.orig_cloak_det_upd(cloak_det);
        return;
    }

    // Gather allies via exact 0x007e6ab0 using SBO stack buffer matching 0x00c0159b..0x00c01610
    void* sbo_buf[512];
    CloakAlliesArrayRaw allies{};
    allies.vtable  = g_s5.exe_base + s5_daily_rva::kCloakAlliesArrVtable;
    allies.data    = sbo_buf;
    allies.cap     = 512;
    allies.size    = 0;
    allies.sbo_ptr = sbo_buf;
    allies.has_sbo = 1u;

    g_s5.fn_get_allies(owner, &allies);

    auto cleanup_allies = [&]() {
        if (allies.data != allies.sbo_ptr && allies.data != nullptr) {
            g_s5.fn_crt_free(allies.data);
            allies.data = nullptr;
        }
    };

    // Build 64-bit signature over self_gen + all allies' (idx, own_gen)
    uint64_t sig = 14695981039346656037ULL;
    auto mix64 = [&](uint64_t x) {
        sig ^= x;
        sig *= 1099511628211ULL;
    };
    mix64(self_sh.own_gen);
    mix64(static_cast<uint64_t>(allies.size));

    static thread_local std::vector<const std::vector<S5CloakEntry>*> t_sources;
    t_sources.clear();
    if (!self_sh.nonzero_own.empty()) {
        t_sources.push_back(&self_sh.nonzero_own);
    }

    for (int32_t i = 0; i < allies.size; ++i) {
        void* ally = allies.data[i];
        if (!ally || ally == owner) continue;
        const uint32_t ah   = *reinterpret_cast<const uint32_t*>(
            static_cast<const uint8_t*>(ally) + s5_daily_rva::kCountryHandleOff);
        const uint32_t aidx = ah & 0x00FFFFFFu;
        if (aidx >= kMaxCloakCountries) {
            cleanup_allies();
            ++st->cloak_upd_fallbacks;
            g_s5.orig_cloak_det_upd(cloak_det);
            return;
        }
        const CloakCountryShadow& ash = g_s5.cloak_shadows[aidx];
        if (!ash.synced || ash.country_ptr != ally || ash.dirty.load(std::memory_order_acquire)) {
            cleanup_allies();
            ++st->cloak_upd_fallbacks;
            g_s5.orig_cloak_det_upd(cloak_det);
            return;
        }
        mix64((static_cast<uint64_t>(aidx) << 32) ^ ash.own_gen);
        if (!ash.nonzero_own.empty()) {
            t_sources.push_back(&ash.nonzero_own);
        }
    }
    cleanup_allies();

    // O(1) unchanged skip (99%+ of calls!)
    if (self_sh.eff_seeded && sig == self_sh.last_merge_sig && !g_s5.verify_enabled) {
        ++st->cloak_upd_unchanged_skips;
        return;
    }

    // Sparse merge of non-zero own + ally detection entries
    static thread_local std::vector<uint32_t>     t_stamp;
    static thread_local std::vector<int32_t>      t_best_val;
    static thread_local std::vector<uint32_t>     t_best_handle;
    static thread_local uint32_t                  t_gen = 0;
    static thread_local std::vector<S5CloakEntry> t_merged;
    s5_cloak_sparse_merge_pure(t_sources, t_stamp, t_best_val, t_best_handle, t_gen, t_merged);

    uint8_t* const eff_map     = cd + 0x28u;
    uint8_t* const eff_buckets = *reinterpret_cast<uint8_t* const*>(cd + 0x30u);
    auto*    const eff_cnt_ptr = reinterpret_cast<int32_t*>(cd + 0x38u);

    // On first run, clear effective_detection (strictly preserving 0xFF end sentinel!)
    if (!self_sh.eff_seeded && eff_buckets) {
        if (*eff_cnt_ptr > 0) {
            uint8_t* b = eff_buckets;
            while (b[0] != 0xFFu) {
                if (b[0] != 0u) b[0] = 0u;
                b += 12u;
            }
            *eff_cnt_ptr = 0;
        }
        self_sh.prev_eff_nonzero.clear();
    }

    // Zero any system that was previously non-zero but is no longer in t_merged
    for (uint32_t old_h : self_sh.prev_eff_nonzero) {
        const uint32_t sidx = old_h & 0x00FFFFFFu;
        const bool still_nz = (sidx < t_stamp.size() && t_stamp[sidx] == t_gen && t_best_handle[sidx] == old_h);
        if (!still_nz) {
            cloak_eff_set_value(eff_map, old_h, 0);
        }
    }

    // Write all current non-zero entries
    self_sh.prev_eff_nonzero.clear();
    self_sh.prev_eff_nonzero.reserve(t_merged.size());
    for (const auto& e : t_merged) {
        cloak_eff_set_value(eff_map, e.sys_h, e.strength);
        self_sh.prev_eff_nonzero.push_back(e.sys_h);
    }

    self_sh.eff_seeded     = true;
    self_sh.last_merge_sig = sig;
    ++st->cloak_upd_sparse_merges;

    if (g_s5.verify_enabled) {
        // Verify every active system's GetDetectionStrength matches vanilla!
        const uint8_t* gs = read_gptr(s5_daily_rva::kGameStatePtr);
        if (gs) {
            const uint32_t* sysh_arr = *reinterpret_cast<const uint32_t* const*>(gs + 0x380u);
            const int32_t   sys_cnt  = *reinterpret_cast<const int32_t*>(gs + 0x38cu);
            std::vector<int32_t> fast_det;
            fast_det.resize(static_cast<size_t>(sys_cnt > 0 ? sys_cnt : 0));
            for (int32_t i = 0; i < sys_cnt; ++i) {
                fast_det[static_cast<size_t>(i)] = g_s5.fn_cloak_det(cloak_det, sysh_arr[i]);
            }
            g_s5.orig_cloak_det_upd(cloak_det);
            ++st->verify_checks;
            for (int32_t i = 0; i < sys_cnt; ++i) {
                const int32_t van_d = g_s5.fn_cloak_det(cloak_det, sysh_arr[i]);
                if (fast_det[static_cast<size_t>(i)] != van_d) {
                    ++st->verify_mismatches;
                    if (g_s5.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                        s5_logf("OPT_S5_DAILY VERIFY MISMATCH [S5E1 CloakDetect]: cidx=%u sysh=0x%x fast=%d van=%d",
                                my_idx, sysh_arr[i], fast_det[static_cast<size_t>(i)], van_d);
                    }
                    break;
                }
            }
            // Vanilla refilled all 4965 slots -> force re-seed next pass if verifying
            self_sh.eff_seeded = false;
        }
    }
}

// ============================================================================
// S5E2: Pass2 Exact-Once Parallel 0x00642ad0 + Galaxy Fleet CSR + AVX2 vis>=3
// ============================================================================

struct S5SysBlocksJob {
    void*            rule_mgr;
    const uint32_t*  sys_handles;
    int32_t          sys_count;
    const uint8_t*   gpool;
    void*            nullg;
    uint8_t*         out_flags;
    std::atomic<int32_t> next_idx{0};
};

void s5_sys_blocks_worker(void* raw_ctx, uint32_t /*wi*/, uint32_t /*nw*/) {
    auto* const ctx = static_cast<S5SysBlocksJob*>(raw_ctx);
    constexpr int32_t kChunk = 32;
    for (;;) {
        const int32_t start = ctx->next_idx.fetch_add(kChunk, std::memory_order_relaxed);
        if (start >= ctx->sys_count) break;
        const int32_t end = (start + kChunk < ctx->sys_count) ? (start + kChunk) : ctx->sys_count;
        for (int32_t i = start; i < end; ++i) {
            void* sys = resolve_pool_obj<s5_daily_rva::kGalObjHandleOff>(
                ctx->gpool, ctx->nullg, ctx->sys_handles[i]);
            ctx->out_flags[i] = (sys && galobj_is_valid(sys)) ? g_s5.fn_sys_blocks(ctx->rule_mgr, sys) : 0u;
        }
    }
}

void build_pass2_snapshot() {
    auto& snap = g_s5.pass2_snap;
    const uint8_t* gs    = read_gptr(s5_daily_rva::kGameStatePtr);
    const uint8_t* gpool = read_gptr(s5_daily_rva::kGalObjPoolPtr);
    void*          nullg = read_gvoidp(s5_daily_rva::kNullGalObjPtr);
    const uint8_t* fpool = read_gptr(s5_daily_rva::kFleetPoolPtr);
    void*          nullf = read_gvoidp(s5_daily_rva::kNullFleetPtr);
    const uint8_t* cpool = read_gptr(s5_daily_rva::kCountryPoolPtr);
    void*          nullc = read_gvoidp(s5_daily_rva::kNullCountryPtr);
    void*          rmgr  = read_gvoidp(s5_daily_rva::kGameRuleManagerPtr);
    if (!gs || !gpool || !fpool || !cpool || !rmgr) return;

    const uint8_t* gal_mgr = *reinterpret_cast<const uint8_t* const*>(gs + 0x750u);
    if (!gal_mgr) return;

    const int32_t max_sys   = *reinterpret_cast<const int32_t*>(gpool + s5_daily_rva::kPoolMaxIdOff);
    const int32_t max_flt   = *reinterpret_cast<const int32_t*>(gal_mgr + 0x106cu);
    const int32_t max_cntry = *reinterpret_cast<const int32_t*>(cpool + s5_daily_rva::kPoolMaxIdOff);
    if (max_sys < 0 || max_sys >= 65535 || max_flt < 0 || max_flt >= 262144 || max_cntry < 0 || max_cntry >= 4096) {
        return;
    }

    snap.max_sys_id     = max_sys;
    snap.max_fleet_id   = max_flt;
    snap.max_country_id = max_cntry;

    // (a) Exact-once parallel 0x00642ad0 over all active systems (zero thundering herd!)
    const uint32_t* sys_handles = *reinterpret_cast<const uint32_t* const*>(gs + 0x380u);
    const int32_t   sys_count   = *reinterpret_cast<const int32_t*>(gs + 0x38cu);

    static std::vector<uint8_t> s_blocks_flags;
    s_blocks_flags.assign(static_cast<size_t>(sys_count > 0 ? sys_count : 0), 0u);

    if (sys_count > 0 && sys_handles) {
        S5SysBlocksJob job{};
        job.rule_mgr    = rmgr;
        job.sys_handles = sys_handles;
        job.sys_count   = sys_count;
        job.gpool       = gpool;
        job.nullg       = nullg;
        job.out_flags   = s_blocks_flags.data();

        if (sys_count >= 256 && g_s5.pool.try_acquire_dispatch()) {
            g_s5.pool.run_parallel_locked(&s5_sys_blocks_worker, &job, g_s5.pool.total_threads());
            g_s5.pool.release_dispatch();
        } else {
            s5_sys_blocks_worker(&job, 0u, 1u);
        }
    }

    const size_t sys_dim = static_cast<size_t>(max_sys + 1);
    if (snap.revealed_sys_gen.size() < sys_dim) {
        snap.revealed_sys_gen.assign(sys_dim, 0u);
        snap.revealed_gen = 1u;
    } else {
        ++snap.revealed_gen;
        if (snap.revealed_gen == 0u) {
            std::fill(snap.revealed_sys_gen.begin(), snap.revealed_sys_gen.end(), 0u);
            snap.revealed_gen = 1u;
        }
    }
    snap.revealed_sys.clear();
    for (int32_t i = 0; i < sys_count; ++i) {
        if (s_blocks_flags[static_cast<size_t>(i)] != 0u) {
            const uint32_t sh = sys_handles[i];
            snap.revealed_sys.push_back(sh);
            const uint32_t sidx = sh & 0x00FFFFFFu;
            if (sidx < sys_dim) {
                snap.revealed_sys_gen[sidx] = snap.revealed_gen;
            }
        }
    }

    // (b) Single-pass galaxy fleet pre-index + CSR by owner & by system
    const uint32_t* flt_handles = *reinterpret_cast<const uint32_t* const*>(gs + 0x2f0u);
    const int32_t   flt_count   = *reinterpret_cast<const int32_t*>(gs + 0x2fcu);

    snap.fleets.clear();
    snap.hyperjump_indices.clear();
    snap.revealed_fleet_indices.clear();

    const size_t owner_dim = static_cast<size_t>(max_cntry + 1);
    snap.owner_head.assign(owner_dim + 1u, 0u);
    snap.sys_head.assign(sys_dim + 1u, 0u);

    if (flt_count > 0 && flt_handles) {
        snap.fleets.reserve(static_cast<size_t>(flt_count));
        for (int32_t i = 0; i < flt_count; ++i) {
            const uint32_t fh = flt_handles[i];
            void* flt = resolve_pool_obj<s5_daily_rva::kFleetHandleOff>(fpool, nullf, fh);
            if (!flt || !fleet_is_valid(flt)) continue;

            const auto* fb = static_cast<const uint8_t*>(flt);
            const int32_t  ship_cnt = *reinterpret_cast<const int32_t*>(fb + s5_daily_rva::kFleetShipCountOff);
            const int32_t  disabled = *reinterpret_cast<const int32_t*>(fb + s5_daily_rva::kFleetDisabledCountOff);
            const uint32_t fflags   = *reinterpret_cast<const uint32_t*>(fb + s5_daily_rva::kFleetFlagsOff);
            if (disabled >= ship_cnt || (((fflags >> 5) & 1u) != 0u)) continue;

            const uint32_t fowner_h = *reinterpret_cast<const uint32_t*>(fb + s5_daily_rva::kFleetOwnerHandleOff);
            void* fowner = resolve_pool_obj<s5_daily_rva::kCountryHandleOff>(cpool, nullc, fowner_h);
            const uint32_t real_owner_h = fowner
                ? *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(fowner) + s5_daily_rva::kCountryHandleOff)
                : 0xFFFFFFFFu;
            const uint32_t oidx = real_owner_h & 0x00FFFFFFu;

            const int32_t  fstate = *reinterpret_cast<const int32_t*>(fb + s5_daily_rva::kFleetStateEnumOff);
            const uint8_t  is_hj  = (fstate == 4) ? 1u : 0u;
            const uint32_t sysh   = *reinterpret_cast<const uint32_t*>(fb + s5_daily_rva::kFleetSysHandleOff);
            const uint32_t sidx   = sysh & 0x00FFFFFFu;
            uint8_t sys_valid = 0u;
            if (!is_hj) {
                void* sys = resolve_pool_obj<s5_daily_rva::kGalObjHandleOff>(gpool, nullg, sysh);
                if (sys && galobj_is_valid(sys)) {
                    sys_valid = 1u;
                }
            }

            const uint32_t rec_idx = static_cast<uint32_t>(snap.fleets.size());
            S5VisFleetRec rec{};
            rec.handle       = *reinterpret_cast<const uint32_t*>(fb + s5_daily_rva::kFleetHandleOff);
            rec.fleet_idx    = rec.handle & 0x00FFFFFFu;
            rec.owner_idx    = oidx;
            rec.sys_idx      = sidx;
            rec.is_cloaked   = static_cast<uint8_t>((fflags >> 13) & 1u);
            rec.is_hyperjump = is_hj;
            rec.sys_valid    = sys_valid;
            rec.fleet_ptr    = flt;
            rec.owner_ptr    = fowner;
            snap.fleets.push_back(rec);

            if (oidx < owner_dim) {
                ++snap.owner_head[oidx + 1u];
            }
            if (!is_hj && sys_valid && sidx < sys_dim) {
                ++snap.sys_head[sidx + 1u];
            }
            if (is_hj) {
                snap.hyperjump_indices.push_back(rec_idx);
            }
            if (!snap.revealed_sys.empty() && sidx < sys_dim && snap.revealed_sys_gen[sidx] == snap.revealed_gen) {
                // Verify exact handle equality against revealed_sys
                for (uint32_t rh : snap.revealed_sys) {
                    if (rh == sysh) {
                        snap.revealed_fleet_indices.push_back(rec_idx);
                        break;
                    }
                }
            }
        }
    }

    // Prefix sum CSR heads
    for (size_t i = 0; i < owner_dim; ++i) {
        snap.owner_head[i + 1u] += snap.owner_head[i];
    }
    for (size_t i = 0; i < sys_dim; ++i) {
        snap.sys_head[i + 1u] += snap.sys_head[i];
    }

    snap.owner_idx_arr.resize(snap.owner_head[owner_dim]);
    snap.sys_idx_arr.resize(snap.sys_head[sys_dim]);

    static std::vector<uint32_t> s_owner_cur;
    static std::vector<uint32_t> s_sys_cur;
    s_owner_cur.assign(snap.owner_head.begin(), snap.owner_head.begin() + static_cast<ptrdiff_t>(owner_dim));
    s_sys_cur.assign(snap.sys_head.begin(), snap.sys_head.begin() + static_cast<ptrdiff_t>(sys_dim));

    for (uint32_t i = 0; i < static_cast<uint32_t>(snap.fleets.size()); ++i) {
        const auto& r = snap.fleets[i];
        if (r.owner_idx < owner_dim) {
            snap.owner_idx_arr[s_owner_cur[r.owner_idx]++] = i;
        }
        if (!r.is_hyperjump && r.sys_valid && r.sys_idx < sys_dim) {
            snap.sys_idx_arr[s_sys_cur[r.sys_idx]++] = i;
        }
    }

    snap.active.store(true, std::memory_order_release);
}

// S5E2a: Pass2_Dispatch (0x00362c30)
void __fastcall detour_pass2_dispatch(void* range_ctx, void* ctx_ptr, void* task_pool, void* r9) {
    ++get_s5_stats()->pass2_batches;
    build_pass2_snapshot();
    g_s5.orig_pass2_dispatch(range_ctx, ctx_ptr, task_pool, r9);
    g_s5.pass2_snap.active.store(false, std::memory_order_release);
}

struct PdxU32ArrRaw {
    void*     vtable;
    uint32_t* data;
    int32_t   cap;
    int32_t   size;
};

inline void write_sorted_u32_pdx_arr(PdxU32ArrRaw* arr, const std::vector<uint32_t>& vals) noexcept {
    const int32_t n = static_cast<int32_t>(vals.size());
    if (n <= arr->cap) {
        if (n > 0 && arr->data) {
            std::memcpy(arr->data, vals.data(), static_cast<size_t>(n) * sizeof(uint32_t));
        }
        arr->size = n;
        return;
    }
    arr->size = 0;
    for (int32_t i = 0; i < n; ++i) {
        g_s5.fn_u32_arr_ins(arr, i, &vals[static_cast<size_t>(i)]);
    }
}

// S5E2b: CCountry::UpdateVisibleFleets (0x007e5d90)
void __fastcall detour_update_visible_fleets(void* country) {
    if (!country || !g_s5.pass2_snap.active.load(std::memory_order_acquire)) {
        g_s5.orig_upd_vis_fleets(country);
        return;
    }

    S5ThreadStats* const st = get_s5_stats();
    const auto& snap = g_s5.pass2_snap;
    auto* const cb = static_cast<uint8_t*>(country);

    // Optional verify backup BEFORE mutating country
    std::vector<uint32_t> orig_vis_backup;
    std::vector<uint32_t> orig_new_backup;
    if (g_s5.verify_enabled) {
        auto* va = reinterpret_cast<const PdxU32ArrRaw*>(cb + s5_daily_rva::kCountryVisFleetsOff);
        auto* na = reinterpret_cast<const PdxU32ArrRaw*>(cb + s5_daily_rva::kCountryNewlyVisFleetsOff);
        if (va->size > 0 && va->data) orig_vis_backup.assign(va->data, va->data + va->size);
        if (na->size > 0 && na->data) orig_new_backup.assign(na->data, na->data + na->size);
    }

    // 1. Update [country + 0x1f50] (reveal_systems) in O(|revealed_sys|) instead of O(4965)!
    {
        auto* const rev_cnt = reinterpret_cast<int32_t*>(cb + 0x1f60u);
        if (*rev_cnt > 0) {
            uint8_t* b = *reinterpret_cast<uint8_t**>(cb + 0x1f58u);
            while (*rev_cnt > 0) {
                if (b[0] != 0u) {
                    b[0] = 0u;
                    --(*rev_cnt);
                }
                b += 8u;
            }
        }
        uint8_t out_pair[24];
        for (uint32_t rh : snap.revealed_sys) {
            g_s5.fn_reveal_ins(cb + s5_daily_rva::kCountryRevealSetOff, out_pair, s5_fnv1a_u32(rh), &rh);
        }
    }

    // 2. Snapshot previous visible_fleets into TLS generation-stamped array
    static thread_local std::vector<uint32_t> t_prev_gen;
    static thread_local std::vector<uint32_t> t_cur_gen;
    static thread_local uint32_t              t_gen_val = 0;
    static thread_local std::vector<uint32_t> t_new_vis;
    static thread_local std::vector<uint32_t> t_newly_vis;

    const size_t fdim = static_cast<size_t>(snap.max_fleet_id + 1);
    if (t_prev_gen.size() < fdim) {
        t_prev_gen.assign(fdim, 0u);
        t_cur_gen.assign(fdim, 0u);
        t_gen_val = 1u;
    } else {
        ++t_gen_val;
        if (t_gen_val == 0u) {
            std::fill(t_prev_gen.begin(), t_prev_gen.end(), 0u);
            std::fill(t_cur_gen.begin(), t_cur_gen.end(), 0u);
            t_gen_val = 1u;
        }
    }
    const uint32_t g = t_gen_val;

    auto* const vis_arr = reinterpret_cast<PdxU32ArrRaw*>(cb + s5_daily_rva::kCountryVisFleetsOff);
    auto* const new_arr = reinterpret_cast<PdxU32ArrRaw*>(cb + s5_daily_rva::kCountryNewlyVisFleetsOff);
    if (vis_arr->size > 0 && vis_arr->data) {
        for (int32_t i = 0; i < vis_arr->size; ++i) {
            const uint32_t idx = vis_arr->data[i] & 0x00FFFFFFu;
            if (idx < fdim) {
                t_prev_gen[idx] = g;
            }
        }
    }

    t_new_vis.clear();
    auto add_rec_uncond = [&](uint32_t ridx) {
        const auto& r = snap.fleets[ridx];
        if (r.fleet_idx < fdim && t_cur_gen[r.fleet_idx] != g) {
            t_cur_gen[r.fleet_idx] = g;
            t_new_vis.push_back(r.handle);
        }
    };

    auto add_rec_with_cloak = [&](uint32_t ridx) {
        const auto& r = snap.fleets[ridx];
        if (r.fleet_idx >= fdim || t_cur_gen[r.fleet_idx] == g) return;
        if (r.is_cloaked) {
            uint32_t cur_sysh = 0;
            g_s5.fn_fleet_sys_h(&cur_sysh, r.fleet_ptr);
            const int32_t det = g_s5.fn_cloak_det(cb + s5_daily_rva::kCountryCloakDetectOff, cur_sysh);
            if (g_s5.fn_fleet_cloaked_det(r.fleet_ptr, country, det) != 0u) {
                return;
            }
        }
        t_cur_gen[r.fleet_idx] = g;
        t_new_vis.push_back(r.handle);
    };

    // (2a) Own fleets — unconditionally visible
    const uint32_t my_h   = *reinterpret_cast<const uint32_t*>(cb + s5_daily_rva::kCountryHandleOff);
    const uint32_t my_idx = my_h & 0x00FFFFFFu;
    if (my_idx <= static_cast<uint32_t>(snap.max_country_id)) {
        const uint32_t b = snap.owner_head[my_idx];
        const uint32_t e = snap.owner_head[my_idx + 1u];
        for (uint32_t k = b; k < e; ++k) {
            add_rec_uncond(snap.owner_idx_arr[k]);
        }
    }

    // (2b) Allied fleet-sharing countries — scan active countries ONCE (only those with fleets!)
    {
        const uint8_t* gs    = read_gptr(s5_daily_rva::kGameStatePtr);
        const uint8_t* cpool = read_gptr(s5_daily_rva::kCountryPoolPtr);
        void*          nullc = read_gvoidp(s5_daily_rva::kNullCountryPtr);
        const uint32_t* ch_arr = *reinterpret_cast<const uint32_t* const*>(gs + 0x350u);
        const int32_t   c_cnt  = *reinterpret_cast<const int32_t*>(gs + 0x35cu);
        for (int32_t ci = 0; ci < c_cnt; ++ci) {
            void* other = resolve_pool_obj<s5_daily_rva::kCountryHandleOff>(cpool, nullc, ch_arr[ci]);
            if (!other || other == country) continue;
            const auto* ob = static_cast<const uint8_t*>(other);
            const uint32_t oh   = *reinterpret_cast<const uint32_t*>(ob + s5_daily_rva::kCountryHandleOff);
            const uint32_t oidx = oh & 0x00FFFFFFu;
            if (oidx > static_cast<uint32_t>(snap.max_country_id)) continue;
            const uint32_t b = snap.owner_head[oidx];
            const uint32_t e = snap.owner_head[oidx + 1u];
            if (b == e) continue; // country owns 0 active fleets -> skip!

            const uint8_t* ctype = *reinterpret_cast<const uint8_t* const*>(ob + s5_daily_rva::kCountryTypePtrOff);
            if (!ctype || (((*reinterpret_cast<const uint32_t*>(ctype + 0x80u)) >> 9) & 1u) == 0u) continue;
            uint32_t rel_tmp = 0;
            const uint32_t* rfp = g_s5.fn_rel_flags(other, &rel_tmp, country);
            if (((*rfp) >> 3) & 1u) {
                for (uint32_t k = b; k < e; ++k) {
                    add_rec_uncond(snap.owner_idx_arr[k]);
                }
            }
        }
    }

    // (2c) Revealed-system fleets — unconditionally visible
    for (uint32_t ridx : snap.revealed_fleet_indices) {
        add_rec_uncond(ridx);
    }

    // (2d) System-visible non-hyperjump fleets (vis >= 3)
    const uint8_t fow_off = *reinterpret_cast<const uint8_t*>(g_s5.exe_base + s5_daily_rva::kGlobalFowOffFlag);
    const uint8_t* my_type = *reinterpret_cast<const uint8_t* const*>(cb + s5_daily_rva::kCountryTypePtrOff);
    const bool full_vision = (fow_off != 0u) || !country_is_valid(country) ||
                             (my_type && (((*reinterpret_cast<const uint32_t*>(my_type + 0x80u)) >> 22) & 1u) != 0u);

    if (full_vision) {
        for (uint32_t ridx = 0; ridx < static_cast<uint32_t>(snap.fleets.size()); ++ridx) {
            const auto& r = snap.fleets[ridx];
            if (!r.is_hyperjump && r.sys_valid) {
                add_rec_with_cloak(ridx);
            }
        }
    } else {
        const uint8_t* vis_bytes = *reinterpret_cast<const uint8_t* const*>(cb + s5_daily_rva::kCountryVisDataOff);
        const int32_t  vis_len   = *reinterpret_cast<const int32_t*>(cb + s5_daily_rva::kCountryVisLenOff);
        const int32_t  scan_len  = (vis_len < snap.max_sys_id + 1) ? vis_len : (snap.max_sys_id + 1);
        if (vis_bytes && scan_len > 0) {
            int32_t s = 0;
            if (g_s5.has_avx2 && scan_len >= 32) {
                const __m256i vtwo = _mm256_set1_epi8(2);
                const int32_t limit = scan_len - 31;
                for (; s < limit; s += 32) {
                    const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(vis_bytes + s));
                    // Vis values are 0..4 (signed compare > 2 matches 3, 4)
                    uint32_t mask = static_cast<uint32_t>(_mm256_movemask_epi8(_mm256_cmpgt_epi8(v, vtwo)));
                    while (mask != 0u) {
                        unsigned long bit = 0;
                        _BitScanForward(&bit, mask);
                        mask &= (mask - 1u);
                        const uint32_t sys_idx = static_cast<uint32_t>(s) + bit;
                        const uint32_t b = snap.sys_head[sys_idx];
                        const uint32_t e = snap.sys_head[sys_idx + 1u];
                        for (uint32_t k = b; k < e; ++k) {
                            add_rec_with_cloak(snap.sys_idx_arr[k]);
                        }
                    }
                }
                _mm256_zeroupper();
            }
            for (; s < scan_len; ++s) {
                if (vis_bytes[s] >= 3u) {
                    const uint32_t b = snap.sys_head[static_cast<size_t>(s)];
                    const uint32_t e = snap.sys_head[static_cast<size_t>(s) + 1u];
                    for (uint32_t k = b; k < e; ++k) {
                        add_rec_with_cloak(snap.sys_idx_arr[k]);
                    }
                }
            }
        }
    }

    // (2e) Hyperjump fleets (typically 1-3% of fleets)
    for (uint32_t ridx : snap.hyperjump_indices) {
        const auto& r = snap.fleets[ridx];
        if (r.fleet_idx >= fdim || t_cur_gen[r.fleet_idx] == g) continue;
        if (g_s5.fn_cansee_sys(country, r.fleet_ptr, 0u) != 0u) {
            add_rec_with_cloak(ridx);
        }
    }

    // 3. Sort ascending by uint32_t handle and populate visible_fleets & newly_visible_fleets
    std::sort(t_new_vis.begin(), t_new_vis.end());

    t_newly_vis.clear();
    for (uint32_t h : t_new_vis) {
        const uint32_t fidx = h & 0x00FFFFFFu;
        if (fidx < fdim && t_prev_gen[fidx] != g) {
            t_newly_vis.push_back(h);
        }
    }

    write_sorted_u32_pdx_arr(vis_arr, t_new_vis);
    write_sorted_u32_pdx_arr(new_arr, t_newly_vis);
    ++st->pass2_vis_fleets_fast;

    if (g_s5.verify_enabled) {
        std::vector<uint32_t> fast_vis = t_new_vis;
        std::vector<uint32_t> fast_new = t_newly_vis;
        // Restore pre-call arrays and invoke vanilla
        write_sorted_u32_pdx_arr(vis_arr, orig_vis_backup);
        write_sorted_u32_pdx_arr(new_arr, orig_new_backup);
        g_s5.orig_upd_vis_fleets(country);
        ++st->verify_checks;
        bool mismatch = (static_cast<size_t>(vis_arr->size) != fast_vis.size()) ||
                        (static_cast<size_t>(new_arr->size) != fast_new.size());
        if (!mismatch && vis_arr->size > 0 && std::memcmp(vis_arr->data, fast_vis.data(), fast_vis.size() * 4u) != 0) {
            mismatch = true;
        }
        if (!mismatch && new_arr->size > 0 && std::memcmp(new_arr->data, fast_new.data(), fast_new.size() * 4u) != 0) {
            mismatch = true;
        }
        if (mismatch) {
            ++st->verify_mismatches;
            if (g_s5.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                s5_logf("OPT_S5_DAILY VERIFY MISMATCH [S5E2 VisFleets]: cidx=%u vis=%zu/%d new=%zu/%d",
                        my_idx, fast_vis.size(), vis_arr->size, fast_new.size(), new_arr->size);
            }
        }
    }
}

// ============================================================================
// S5E3: Pass4 160 KB L2-Resident System Snapshot + Lazy Cloak-Detect (0x00362e00)
// ============================================================================

inline bool fleet_passes_static_hostile_filter(const uint8_t* fleet) noexcept {
    const int32_t ship_cnt = *reinterpret_cast<const int32_t*>(fleet + s5_daily_rva::kFleetShipCountOff);
    const int32_t disabled = *reinterpret_cast<const int32_t*>(fleet + s5_daily_rva::kFleetDisabledCountOff);
    if (ship_cnt != 0) {
        const int32_t alive = ship_cnt - disabled;
        const int32_t mia   = *reinterpret_cast<const int32_t*>(fleet + s5_daily_rva::kFleetMiaCountOff);
        if (mia > 0 && mia >= alive) return false;
    }
    const uint32_t fflags = *reinterpret_cast<const uint32_t*>(fleet + s5_daily_rva::kFleetFlagsOff);
    if ((fflags & 0x28u) != 0u) return false;
    if (disabled >= ship_cnt) return false;

    const uint8_t state = fleet[s5_daily_rva::kFleetStateByteOff];
    if (!((fflags >> 4) & 1u)) {
        if (state != 0u) return false;
    }
    if ((fflags >> 10) & 1u) {
        if ((fflags >> 1) & 1u) {
            if (state == 10u) {
                if (!((fflags >> 9) & 1u)) return false;
                const int64_t power = *reinterpret_cast<const int64_t*>(fleet + s5_daily_rva::kFleetPowerOff);
                if (power <= 0) return false;
            } else {
                if (state != 0u) return false;
            }
        } else {
            if (state == 4u) return false;
            const int64_t power = *reinterpret_cast<const int64_t*>(fleet + s5_daily_rva::kFleetPowerOff);
            if (power <= 0 && state != 0u) return false;
        }
    } else {
        if (state != 0u) return false;
    }
    return true;
}

bool build_pass4_snapshot(int32_t* out_dim) {
    const uint8_t* gs    = read_gptr(s5_daily_rva::kGameStatePtr);
    const uint8_t* gpool = read_gptr(s5_daily_rva::kGalObjPoolPtr);
    void*          nullg = read_gvoidp(s5_daily_rva::kNullGalObjPtr);
    const uint8_t* fpool = read_gptr(s5_daily_rva::kFleetPoolPtr);
    void*          nullf = read_gvoidp(s5_daily_rva::kNullFleetPtr);
    const uint8_t* cpool = read_gptr(s5_daily_rva::kCountryPoolPtr);
    void*          nullc = read_gvoidp(s5_daily_rva::kNullCountryPtr);
    const uint8_t* spool = read_gptr(s5_daily_rva::kStarbasePoolPtr);
    void*          nulls = read_gvoidp(s5_daily_rva::kNullStarbasePtr);
    if (!gs || !gpool || !fpool || !cpool || !spool) return false;

    const uint8_t* gal_mgr = *reinterpret_cast<const uint8_t* const*>(gs + 0x750u);
    if (!gal_mgr) return false;
    const int32_t dim = *reinterpret_cast<const int32_t*>(gal_mgr + 0x10dcu) + 1;
    if (dim <= 0 || dim > 65535) return false;
    *out_dim = dim;

    const uint32_t* sys_handles = *reinterpret_cast<const uint32_t* const*>(gs + 0x380u);
    const int32_t   sys_count   = *reinterpret_cast<const int32_t*>(gs + 0x38cu);

    g_s5.pass4_sys.clear();
    g_s5.pass4_fleets.clear();
    if (sys_count <= 0 || !sys_handles) return true;

    g_s5.pass4_sys.reserve(static_cast<size_t>(sys_count));
    g_s5.pass4_fleets.reserve(4096u);

    for (int32_t i = 0; i < sys_count; ++i) {
        void* sys = resolve_pool_obj<s5_daily_rva::kGalObjHandleOff>(gpool, nullg, sys_handles[i]);
        if (!sys || !galobj_is_valid(sys)) continue;

        const auto* sb = static_cast<const uint8_t*>(sys);
        const uint32_t sysh = *reinterpret_cast<const uint32_t*>(sb + s5_daily_rva::kGalObjHandleOff);
        const int32_t  sidx = static_cast<int32_t>(sysh & 0x00FFFFFFu);
        if (sidx < 0 || sidx >= dim) continue;

        const uint32_t own_h = *reinterpret_cast<const uint32_t*>(sb + s5_daily_rva::kGalObjOwnerHandleOff);
        void* owner = resolve_pool_obj<s5_daily_rva::kCountryHandleOff>(cpool, nullc, own_h);

        uint8_t sb_bit4 = 0u;
        const uint32_t sbh = *reinterpret_cast<const uint32_t*>(sb + s5_daily_rva::kGalObjStarbaseHandleOff);
        const auto* starbase = static_cast<const uint8_t*>(resolve_pool_obj<0x20u>(spool, nulls, sbh));
        if (starbase) {
            const uint8_t* sb_type = *reinterpret_cast<const uint8_t* const*>(starbase + 0x338u);
            if (sb_type && (((*reinterpret_cast<const uint32_t*>(sb_type + 0x80u)) >> 3) & 1u) != 0u) {
                sb_bit4 = 1u;
            }
        }

        const uint32_t f_off = static_cast<uint32_t>(g_s5.pass4_fleets.size());
        uint8_t has_cloaked = 0u;
        const uint32_t* f_arr = *reinterpret_cast<const uint32_t* const*>(sb + s5_daily_rva::kGalObjFleetsDataOff);
        const int32_t   f_cnt = *reinterpret_cast<const int32_t*>(sb + s5_daily_rva::kGalObjFleetsCountOff);
        for (int32_t fi = 0; fi < f_cnt; ++fi) {
            void* flt = resolve_pool_obj<s5_daily_rva::kFleetHandleOff>(fpool, nullf, f_arr[fi]);
            if (!flt) continue;
            const auto* fb = static_cast<const uint8_t*>(flt);
            if (!fleet_passes_static_hostile_filter(fb)) continue;

            const uint32_t fo_h = *reinterpret_cast<const uint32_t*>(fb + s5_daily_rva::kFleetOwnerHandleOff);
            void* fowner = resolve_pool_obj<s5_daily_rva::kCountryHandleOff>(cpool, nullc, fo_h);
            const uint32_t fflags = *reinterpret_cast<const uint32_t*>(fb + s5_daily_rva::kFleetFlagsOff);
            const uint8_t  cloaked = static_cast<uint8_t>((fflags >> 13) & 1u);
            int32_t cstr = 0;
            if (cloaked) {
                has_cloaked = 1u;
                const uint8_t* cobj = *reinterpret_cast<const uint8_t* const*>(fb + s5_daily_rva::kFleetCloakPtrOff);
                cstr = cobj ? *reinterpret_cast<const int32_t*>(cobj + 0x08u) : 0;
            }
            g_s5.pass4_fleets.push_back({ flt, fowner, cstr, cloaked, {0, 0, 0} });
        }

        const uint32_t kept = static_cast<uint32_t>(g_s5.pass4_fleets.size()) - f_off;
        g_s5.pass4_sys.push_back({
            sys, owner, sysh, sidx, f_off,
            static_cast<uint16_t>(kept > 0xFFFFu ? 0xFFFFu : kept),
            sb_bit4, has_cloaked
        });
    }
    return true;
}

struct PdxU16ArrRaw {
    void*     vtable;
    uint16_t* data;
    int32_t   cap;
    int32_t   size;
};

void compute_country_sys_access_from_snap(void* country, int32_t dim, bool indexed,
                                          pass4::DeltaPlan* delta, uint32_t reader) {
    auto* const cb      = static_cast<uint8_t*>(country);
    auto* const out_arr = reinterpret_cast<PdxU16ArrRaw*>(cb + s5_daily_rva::kCountrySysAccessArrOff);

    out_arr->size = 0;
    if (dim > 0) {
        g_s5.fn_reserve_u16(out_arr, dim);
        if (out_arr->data) {
            std::memset(out_arr->data, 0, static_cast<size_t>(dim) * sizeof(uint16_t));
        }
        out_arr->size = dim;
    } else {
        out_arr->size = dim;
        return;
    }
    if (!out_arr->data) return;

    const uint8_t* gpool = read_gptr(s5_daily_rva::kGalObjPoolPtr);
    void*          nullg = read_gvoidp(s5_daily_rva::kNullGalObjPtr);

    static thread_local std::vector<uint32_t> t_blk_gen;
    static thread_local std::vector<uint32_t> t_res_gen;
    static thread_local uint32_t              t_gen = 0;
    if (static_cast<int32_t>(t_blk_gen.size()) < dim) {
        t_blk_gen.assign(static_cast<size_t>(dim), 0u);
        t_res_gen.assign(static_cast<size_t>(dim), 0u);
        t_gen = 1u;
    } else {
        ++t_gen;
        if (t_gen == 0u) {
            std::fill(t_blk_gen.begin(), t_blk_gen.end(), 0u);
            std::fill(t_res_gen.begin(), t_res_gen.end(), 0u);
            t_gen = 1u;
        }
    }
    const uint32_t gen = t_gen;

    const int32_t blk_cnt = *reinterpret_cast<const int32_t*>(cb + s5_daily_rva::kCountryBlockedCountOff);
    if (blk_cnt > 0) {
        const uint32_t* arr = *reinterpret_cast<const uint32_t* const*>(cb + s5_daily_rva::kCountryBlockedDataOff);
        for (int32_t i = 0; i < blk_cnt; ++i) {
            const uint32_t h = arr[i];
            const uint32_t idx = h & 0x00FFFFFFu;
            if (static_cast<int32_t>(idx) < dim) {
                void* obj = resolve_pool_obj<s5_daily_rva::kGalObjHandleOff>(gpool, nullg, h);
                if (obj != nullg && *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(obj) + s5_daily_rva::kGalObjHandleOff) == h) {
                    t_blk_gen[idx] = gen;
                }
            }
        }
    }

    const int32_t res_cnt = *reinterpret_cast<const int32_t*>(cb + s5_daily_rva::kCountryRestrictCountOff);
    if (res_cnt > 0) {
        const uint32_t* arr = *reinterpret_cast<const uint32_t* const*>(cb + s5_daily_rva::kCountryRestrictDataOff);
        for (int32_t i = 0; i < res_cnt; ++i) {
            const uint32_t h = arr[i];
            const uint32_t idx = h & 0x00FFFFFFu;
            if (static_cast<int32_t>(idx) < dim) {
                void* obj = resolve_pool_obj<s5_daily_rva::kGalObjHandleOff>(gpool, nullg, h);
                if (obj != nullg && *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(obj) + s5_daily_rva::kGalObjHandleOff) == h) {
                    t_res_gen[idx] = gen;
                }
            }
        }
    }

    const uint8_t* vis_bytes  = *reinterpret_cast<const uint8_t* const*>(cb + s5_daily_rva::kCountryVisDataOff);
    const int32_t  vis_len    = *reinterpret_cast<const int32_t*>(cb + s5_daily_rva::kCountryVisLenOff);
    const bool     has_sensors = (vis_len != 0);
    const bool     fow_mode    = (*reinterpret_cast<const int32_t*>(g_s5.exe_base + s5_daily_rva::kGlobalFowModeInt) == 1);
    const bool     has_players = (*reinterpret_cast<const int32_t*>(cb + s5_daily_rva::kCountryPlayerCountOff) != 0);
    const bool     ai_obs_flag = (*reinterpret_cast<const uint8_t*>(g_s5.exe_base + s5_daily_rva::kGlobalAiObserveFlag) != 0u);

    const uint8_t  fow_off  = *reinterpret_cast<const uint8_t*>(g_s5.exe_base + s5_daily_rva::kGlobalFowOffFlag);
    const uint8_t* ctype    = *reinterpret_cast<const uint8_t* const*>(cb + s5_daily_rva::kCountryTypePtrOff);
    const bool     full_vis = (fow_off != 0u) || !country_is_valid(country) ||
                              (ctype && (((*reinterpret_cast<const uint32_t*>(ctype + 0x80u)) >> 22) & 1u) != 0u);
    const bool     min_vis2 = !(ctype && (((*reinterpret_cast<const uint32_t*>(ctype + 0x80u)) >> 21) & 1u) != 0u);
    const bool     has_ev1  = (*reinterpret_cast<const int32_t*>(cb + s5_daily_rva::kCountryExtraVis1CountOff) > 0);

    auto get_vis_fast = [&](int32_t idx, const S5Pass4SysSnap& cold) noexcept -> uint8_t {
        uint8_t v = full_vis ? 4u : ((idx < vis_len && vis_bytes) ? vis_bytes[idx] : 0u);
        if (min_vis2) return (v < 2u) ? 2u : v;
        if (v != 0u) return v;
        if (has_ev1) return g_s5.fn_get_sys_vis(country, cold.sys_ptr);
        return 0u;
    };

    uint16_t* const out_data = out_arr->data;
    const auto& sys_snaps = g_s5.pass4_sys;
    const auto& flt_snaps = g_s5.pass4_fleets;
    uint64_t cloak_probes_saved = 0;

    auto visit = [&](const auto& s, void* owner, const S5Pass4SysSnap& cold) -> uint16_t {
        uint16_t flags = 0u;
        if (owner != country && t_blk_gen[static_cast<size_t>(s.sys_idx)] == gen) {
            flags |= 1u;
        }

        uint8_t vis = 0u;
        bool vis_done = false;

        if (has_sensors) {
            vis = get_vis_fast(s.sys_idx, cold);
            vis_done = true;

            if (vis >= 3u) {
                if (s.fleet_cnt == 0u) {
                    ++cloak_probes_saved;
                } else {
                    int32_t cloak_det = 0;
                    bool cloak_queried = false;
                    if (!s.has_cloaked_fleet) {
                        ++cloak_probes_saved;
                    }
                    const uint32_t end_f = s.fleet_off + s.fleet_cnt;
                    for (uint32_t fi = s.fleet_off; fi < end_f; ++fi) {
                        const auto& f = flt_snaps[fi];
                        if (f.is_cloaked) {
                            if (g_s5.fn_fleet_cloaked_to(f.fleet_ptr, country)) {
                                if (!cloak_queried) {
                                    cloak_det = g_s5.fn_cloak_det(cb + s5_daily_rva::kCountryCloakDetectOff, cold.sys_handle);
                                    cloak_queried = true;
                                }
                                if (cloak_det < f.cloak_strength) continue;
                            }
                        }
                        if (f.owner_ptr == country) continue;
                        if (g_s5.fn_is_hostile(f.owner_ptr, country)) {
                            if (fleet_is_valid(f.fleet_ptr)) {
                                flags |= 2u;
                            }
                            break;
                        }
                        g_s5.fn_is_ally(f.owner_ptr, country);
                    }
                }
            } else if (vis >= 1u) {
                if (g_s5.fn_is_hostile(owner, country)) {
                    flags |= 2u;
                } else if (has_players && !ai_obs_flag) {
                    const uint8_t* intel = static_cast<const uint8_t*>(g_s5.fn_get_intel(country, cold.sys_ptr));
                    if (intel && *reinterpret_cast<const int32_t*>(intel + 0x24u) != 0) {
                        flags |= 2u;
                    }
                } else if (s.fleet_cnt == 0u) {
                    ++cloak_probes_saved;
                } else {
                    int32_t cloak_det = 0;
                    bool cloak_queried = false;
                    if (!s.has_cloaked_fleet) {
                        ++cloak_probes_saved;
                    }
                    const uint32_t end_f = s.fleet_off + s.fleet_cnt;
                    for (uint32_t fi = s.fleet_off; fi < end_f; ++fi) {
                        const auto& f = flt_snaps[fi];
                        if (f.is_cloaked) {
                            if (g_s5.fn_fleet_cloaked_to(f.fleet_ptr, country)) {
                                if (!cloak_queried) {
                                    cloak_det = g_s5.fn_cloak_det(cb + s5_daily_rva::kCountryCloakDetectOff, cold.sys_handle);
                                    cloak_queried = true;
                                }
                                if (cloak_det < f.cloak_strength) continue;
                            }
                        }
                        if (g_s5.fn_rel_type(f.owner_ptr, country) == 3) {
                            if (fleet_is_valid(f.fleet_ptr)) {
                                flags |= 2u;
                            }
                            break;
                        }
                    }
                }
            }
        }

        if (fow_mode) {
            if (!vis_done) vis = get_vis_fast(s.sys_idx, cold);
            if (vis < 1u) flags |= 4u;
        }
        if (t_res_gen[static_cast<size_t>(s.sys_idx)] == gen) {
            flags |= 8u;
        }
        if (s.sb_bit4) {
            flags |= 0x10u;
        }

        return flags;
    };
    auto access = [&](void* owner) {
        uint8_t mask = 0;
        for (int32_t b = 0; b < 6; ++b) {
            if (g_s5.fn_has_access(country, b, owner, nullptr))
                mask |= static_cast<uint8_t>(1u << b);
        }
        return mask;
    };
    S5ThreadStats* const st = get_s5_stats();
    bool applied = false;
    if (delta && !g_s5.pass4_delta_disabled.load(std::memory_order_relaxed)) {
        auto handles = [&](size_t offset, int32_t count) -> std::span<const uint32_t> {
            if (count <= 0) return {};
            return {*reinterpret_cast<const uint32_t* const*>(cb + offset), static_cast<size_t>(count)};
        };
        const pass4::DeltaInputs in{
            vis_bytes, vis_len, full_vis, min_vis2, has_ev1, fow_mode,
            handles(s5_daily_rva::kCountryBlockedDataOff, blk_cnt),
            handles(s5_daily_rva::kCountryRestrictDataOff, res_cnt)
        };
        pass4::DeltaStats stats{};
        const auto handle = *reinterpret_cast<const uint32_t*>(cb + s5_daily_rva::kCountryHandleOff);
        applied = delta->apply(reader, reinterpret_cast<uintptr_t>(country), handle, sys_snaps,
                               g_s5.pass4_columns, in, out_data, visit, access, stats);
        if (!applied) ++st->pass4_delta_fallbacks;
        else {
            if (stats.cold) ++st->pass4_delta_cold;
            else ++st->pass4_delta_warm;
            st->pass4_delta_reused += stats.reused;
            st->pass4_delta_patched += stats.patched;
        }
    }
    if (!applied) {
        if (indexed) pass4::scan<true>(sys_snaps, g_s5.pass4_columns, out_data, visit, access);
        else pass4::scan<false>(sys_snaps, g_s5.pass4_columns, out_data, visit, access);
    }

    ++st->pass4_countries_fast;
    st->pass4_cloak_probes_saved += cloak_probes_saved;

    if (g_s5.verify_enabled) {
        std::vector<uint16_t> fast_snap(out_data, out_data + dim);
        g_s5.fn_sys_access(country);
        ++st->verify_checks;
        if (applied) ++st->pass4_delta_checks;
        if (out_arr->size != dim || !out_arr->data ||
            std::memcmp(fast_snap.data(), out_arr->data, static_cast<size_t>(dim) * 2u) != 0) {
            ++st->verify_mismatches;
            if (applied) {
                ++st->pass4_delta_mismatches;
                g_s5.pass4_delta_disabled.store(true, std::memory_order_relaxed);
            }
            if (g_s5.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed) < 20u) {
                for (int32_t k = 0; k < dim && k < out_arr->size; ++k) {
                    if (out_arr->data && fast_snap[static_cast<size_t>(k)] != out_arr->data[k]) {
                        s5_logf("OPT_S5_DAILY VERIFY MISMATCH [S5E3 Pass4]: sys_idx=%d fast=0x%04x van=0x%04x",
                                k, fast_snap[static_cast<size_t>(k)], out_arr->data[k]);
                        break;
                    }
                }
            }
        }
    }
}

struct S5Pass4Job {
    pass4::DeltaPlan*    delta;
    bool                 indexed;
    void* const*         countries;
    int32_t              begin;
    int32_t              end;
    int32_t              dim;
    void*                logger_obj;
    std::atomic<int32_t> next_idx{0};
};

void s5_pass4_worker(void* raw_ctx, uint32_t /*wi*/, uint32_t /*nw*/) {
    auto* const ctx = static_cast<S5Pass4Job*>(raw_ctx);
    uint8_t* const tls_slot = g_s5.fn_tls_slot(ctx->logger_obj);
    constexpr int32_t kChunk = 2;

    for (;;) {
        const int32_t off = ctx->next_idx.fetch_add(kChunk, std::memory_order_relaxed);
        const int32_t start = ctx->begin + off;
        if (start >= ctx->end) break;
        const int32_t end = (start + kChunk < ctx->end) ? (start + kChunk) : ctx->end;
        for (int32_t i = start; i < end; ++i) {
            *reinterpret_cast<int32_t*>(tls_slot + 0x10u) = i;
            void* country = ctx->countries[i];
            if (country) {
                compute_country_sys_access_from_snap(country, ctx->dim, ctx->indexed, ctx->delta,
                                                     static_cast<uint32_t>(i - ctx->begin));
                g_s5.fn_bypass_access(country);
            }
        }
    }
}

// S5E3: Pass4_Dispatch (0x00362e00)
void __fastcall detour_pass4_dispatch(void* range_ctx, void* ctx_ptr, void* task_pool, void* r9) {
    if (!range_ctx || !ctx_ptr) {
        g_s5.orig_pass4_dispatch(range_ctx, ctx_ptr, task_pool, r9);
        return;
    }
    const auto* rc = static_cast<const uint8_t*>(range_ctx);
    const int32_t begin = *reinterpret_cast<const int32_t*>(rc + 0x0cu);
    const int32_t end   = *reinterpret_cast<const int32_t*>(rc + 0x10u);
    if (begin >= end) return;

    const uint8_t* arr = *reinterpret_cast<const uint8_t* const*>(ctx_ptr);
    void* const* countries = arr ? *reinterpret_cast<void* const* const*>(arr + 0x08u) : nullptr;
    int32_t dim = 0;
    // Acquire ownership before touching shared vectors used by an active dispatch.
    if (!countries || !g_s5.pool.try_acquire_dispatch()) {
        g_s5.orig_pass4_dispatch(range_ctx, ctx_ptr, task_pool, r9);
        return;
    }
    if (!build_pass4_snapshot(&dim)) {
        g_s5.pool.release_dispatch();
        g_s5.orig_pass4_dispatch(range_ctx, ctx_ptr, task_pool, r9);
        return;
    }

    if (!g_s5.logger_inited.load(std::memory_order_acquire)) {
        (void)g_s5.fn_logger_get();
        g_s5.logger_inited.store(true, std::memory_order_release);
    }

    S5Pass4Job job{};
    if (g_s5.enable_pass4_columns) {
        job.indexed = pass4::enough_readers(countries, begin, end) &&
                      g_s5.pass4_columns.build(g_s5.pass4_sys);
        if (job.indexed) ++get_s5_stats()->pass4_indexed_batches;
        else ++get_s5_stats()->pass4_index_fallbacks;
        if (job.indexed && g_s5.enable_pass4_delta &&
            !g_s5.pass4_delta_disabled.load(std::memory_order_relaxed)) {
            if (!g_s5.pass4_delta) g_s5.pass4_delta.reset(new (std::nothrow) pass4::DeltaPlan);
            if (g_s5.pass4_delta && g_s5.pass4_delta->try_prepare(
                    g_s5.pass4_sys, g_s5.pass4_columns, static_cast<uint32_t>(dim))) {
                job.delta = g_s5.pass4_delta.get();
                ++get_s5_stats()->pass4_delta_plans;
            } else ++get_s5_stats()->pass4_delta_rejected;
        }
    }
    job.countries  = countries;
    job.begin      = begin;
    job.end        = end;
    job.dim        = dim;
    job.logger_obj = reinterpret_cast<void*>(g_s5.exe_base + s5_daily_rva::kLoggerSingletonObj);

    ++get_s5_stats()->pass4_batches;
    const uint32_t want = static_cast<uint32_t>((end - begin + 1) / 2);
    g_s5.pool.run_parallel_locked(&s5_pass4_worker, &job, want);
    g_s5.pool.release_dispatch();
}

} // namespace

// ============================================================================
// Pure Core Exported Implementations (shared with mt/test/test_s5_daily.cpp)
// ============================================================================

bool s5_daily_cpu_supports_avx2() {
    int info[4] = {};
    __cpuid(info, 0);
    if (info[0] < 7) return false;
    __cpuid(info, 1);
    const bool osxsave = (info[2] & (1 << 27)) != 0;
    const bool avx     = (info[2] & (1 << 28)) != 0;
    if (!osxsave || !avx) return false;
    const unsigned long long xcr0 = _xgetbv(0);
    if ((xcr0 & 0x6ULL) != 0x6ULL) return false;
    __cpuidex(info, 7, 0);
    return (info[1] & (1 << 5)) != 0;
}

int64_t s5_fixed_mul_exact(int64_t a, int64_t b) noexcept {
    constexpr uint64_t kBias = 0xb504f333ULL;
    constexpr uint64_t kSpan = 0x16a09e666ULL;
    const uint64_t ua = static_cast<uint64_t>(a) + kBias;
    const uint64_t ub = static_cast<uint64_t>(b) + kBias;
    if (ua <= kSpan && ub <= kSpan) {
        return (a * b) / s5_daily_rva::kFixedPointOne;
    }
    const int64_t hi = (a >= b) ? a : b;
    const int64_t lo = (a >= b) ? b : a;
    const int64_t q  = hi / s5_daily_rva::kFixedPointOne;
    const int64_t r  = hi - q * s5_daily_rva::kFixedPointOne;
    return (r * lo) / s5_daily_rva::kFixedPointOne + q * lo;
}

int64_t s5_to_q7_exact(int64_t v) noexcept {
    const int64_t q = v / s5_daily_rva::kFixedPointOne;
    const int64_t r = v - q * s5_daily_rva::kFixedPointOne;
    return (q * 128LL) + ((r * 128LL) / s5_daily_rva::kFixedPointOne);
}

int32_t s5_mod_find_id_avx2(const int32_t* ids, int32_t count, int32_t target, bool use_avx2) noexcept {
    if (!ids || count <= 0) return -1;
    int32_t i = 0;
    if (use_avx2 && count >= 8) {
        const __m256i vt = _mm256_set1_epi32(target);
        const int32_t limit = count - 7;
        for (; i < limit; i += 8) {
            const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ids + i));
            const int m = _mm256_movemask_epi8(_mm256_cmpeq_epi32(v, vt));
            if (m != 0) {
                unsigned long bit = 0;
                _BitScanForward(&bit, static_cast<unsigned long>(m));
                _mm256_zeroupper();
                return i + static_cast<int32_t>(bit >> 2);
            }
        }
        _mm256_zeroupper();
    }
    for (; i < count; ++i) {
        if (ids[i] == target) return i;
    }
    return -1;
}

void s5_build_lpt_bucket_order(
    const uint32_t*       weights,
    int32_t               begin,
    int32_t               end,
    uint32_t              heavy_thresh,
    uint32_t              med_thresh,
    std::vector<int32_t>& out_order,
    size_t*               out_heavy_count)
{
    const int32_t n = (end > begin) ? (end - begin) : 0;
    out_order.resize(static_cast<size_t>(n));
    if (n == 0) {
        if (out_heavy_count) *out_heavy_count = 0;
        return;
    }

    size_t c_heavy = 0;
    size_t c_med   = 0;
    for (int32_t i = 0; i < n; ++i) {
        const uint32_t w = weights[i];
        if (w >= heavy_thresh) ++c_heavy;
        else if (w >= med_thresh) ++c_med;
    }

    size_t pos_h = 0;
    size_t pos_m = c_heavy;
    size_t pos_l = c_heavy + c_med;
    for (int32_t i = 0; i < n; ++i) {
        const uint32_t w = weights[i];
        if (w >= heavy_thresh)    out_order[pos_h++] = begin + i;
        else if (w >= med_thresh) out_order[pos_m++] = begin + i;
        else                      out_order[pos_l++] = begin + i;
    }
    if (out_heavy_count) *out_heavy_count = c_heavy;
}

void s5_cloak_sparse_merge_pure(
    const std::vector<const std::vector<S5CloakEntry>*>& sources,
    std::vector<uint32_t>&     stamp,
    std::vector<int32_t>&      best_val,
    std::vector<uint32_t>&     best_handle,
    uint32_t&                  cur_gen,
    std::vector<S5CloakEntry>& out_merged)
{
    out_merged.clear();
    if (sources.empty()) return;

    ++cur_gen;
    if (cur_gen == 0u) {
        std::fill(stamp.begin(), stamp.end(), 0u);
        cur_gen = 1u;
    }
    const uint32_t g = cur_gen;

    static thread_local std::vector<uint32_t> t_touched;
    t_touched.clear();

    for (const auto* src : sources) {
        if (!src) continue;
        for (const auto& e : *src) {
            if (e.strength <= 0) continue;
            const uint32_t sidx = e.sys_h & 0x00FFFFFFu;
            if (sidx >= stamp.size()) {
                const size_t new_sz = static_cast<size_t>(sidx) + 256u;
                stamp.resize(new_sz, 0u);
                best_val.resize(new_sz, 0);
                best_handle.resize(new_sz, 0u);
            }
            if (stamp[sidx] != g) {
                stamp[sidx]       = g;
                best_val[sidx]    = e.strength;
                best_handle[sidx] = e.sys_h;
                t_touched.push_back(sidx);
            } else if (e.strength > best_val[sidx]) {
                best_val[sidx] = e.strength;
            }
        }
    }

    out_merged.reserve(t_touched.size());
    for (uint32_t sidx : t_touched) {
        out_merged.push_back({ best_handle[sidx], best_val[sidx] });
    }
}

bool run_s5_daily_pool_selftest(uint32_t num_threads, uint32_t num_batches, uint32_t items_per_batch) {
    S5DailyWorkerPool test_pool;
    test_pool.configure(num_threads, 0, true);

    struct TestJob {
        std::vector<std::atomic<uint32_t>>* hits;
        std::atomic<uint32_t>               next{0};
        uint32_t                            count = 0;
    };

    auto worker = [](void* raw, uint32_t /*wi*/, uint32_t /*nw*/) {
        auto* j = static_cast<TestJob*>(raw);
        for (;;) {
            const uint32_t base = j->next.fetch_add(4u, std::memory_order_relaxed);
            if (base >= j->count) break;
            const uint32_t end = (base + 4u < j->count) ? (base + 4u) : j->count;
            for (uint32_t i = base; i < end; ++i) {
                (*j->hits)[i].fetch_add(1u, std::memory_order_relaxed);
            }
        }
    };

    bool ok = true;
    for (uint32_t b = 0; b < num_batches; ++b) {
        if (!test_pool.try_acquire_dispatch()) { ok = false; break; }
        std::vector<std::atomic<uint32_t>> hits(items_per_batch);
        for (uint32_t i = 0; i < items_per_batch; ++i) hits[i].store(0u, std::memory_order_relaxed);

        TestJob job{};
        job.hits  = &hits;
        job.count = items_per_batch;

        const uint32_t widths[] = { 2u, num_threads, 3u, num_threads, 4u, 2u, 1u, num_threads };
        uint32_t req = widths[b % _countof(widths)];
        if (req > num_threads) req = num_threads;
        if (b == 3u) Sleep(2);
        test_pool.run_parallel_locked(worker, &job, req);
        test_pool.release_dispatch();

        for (uint32_t i = 0; i < items_per_batch; ++i) {
            if (hits[i].load() != 1u) ok = false;
        }
    }

    test_pool.shutdown(false);
    return ok;
}

bool run_s5_pacing_fixes_selftest() {
    static double  s_seen_double      = 0.0;
    static uint32_t s_orig_qpc_calls  = 0;
    static bool    s_pregate_allow    = true;
    static uint32_t s_orig_fleet_runs = 0;
    static uint32_t s_midtick_renders = 0;
    static void*   s_last_gs          = nullptr;
    static uint8_t s_last_force       = 0xFFu;

    auto mock_orig_qpc = [](void* /*app*/, double arg1) -> uint8_t {
        s_seen_double = arg1;
        ++s_orig_qpc_calls;
        return 1u;
    };
    auto mock_pregate = []() noexcept -> bool {
        return s_pregate_allow;
    };
    auto mock_orig_fleet = [](void* /*fleet*/) {
        ++s_orig_fleet_runs;
    };
    auto mock_try_midtick = [](void* gs, uint8_t force_flag) {
        ++s_midtick_renders;
        s_last_gs    = gs;
        s_last_force = force_flag;
    };

    // Save g_s5 fields touched by test
    const auto saved_orig_render  = g_s5.orig_should_render;
    const auto saved_orig_fleet   = g_s5.orig_fleet_daily_serial;
    const auto saved_try_midtick  = g_s5.fn_try_midtick_render;
    const auto saved_throttle_tsc = g_s5.qpc_throttle_tsc;
    const auto saved_last_tsc     = g_s5.last_render_tsc;
    const auto saved_main_tid     = g_s5.main_tid;
    const auto saved_tick         = g_s5.fleet_serial_render_tick;
    const auto saved_in_mid       = g_s5.in_fleet_midtick_render;
    const auto saved_mock_idler   = g_s5.mock_idler_slot;
    const auto saved_mock_gs      = g_s5.mock_gamestate_slot;

    bool ok = true;

    // 1. Test S5A7: 64-bit double ABI & outer-render ([app + 0x5d0] == 0) bypass
    alignas(16) uint8_t fake_app[0x600] = {};
    g_s5.orig_should_render = +mock_orig_qpc;
    g_s5.qpc_throttle_tsc   = 500000000ULL; // huge (~150 ms) window to guarantee deterministic RDTSC skip in mid-tick
    g_s5.last_render_tsc    = 0ULL;
    mts_set_midtick_pregate(+mock_pregate);

    s_orig_qpc_calls = 0;
    s_seen_double    = 0.0;
    s_pregate_allow  = true;

    // Mid-tick call #1 ([app + 0x5d0] == 1): passes through and arms last_render_tsc
    fake_app[kIdlerInMidTickOff] = 1u;
    const double kExpectedDouble = 0.001;
    uint8_t r1 = detour_should_render_midtick_qpc(fake_app, kExpectedDouble);
    uint64_t expected_bits = 0, seen_bits = 0;
    std::memcpy(&expected_bits, &kExpectedDouble, sizeof(double));
    std::memcpy(&seen_bits, &s_seen_double, sizeof(double));
    if (r1 != 1u || s_orig_qpc_calls != 1u || seen_bits != expected_bits) ok = false;

    // Mid-tick call #2 immediately (<1ms): throttled by RDTSC!
    uint8_t r2 = detour_should_render_midtick_qpc(fake_app, kExpectedDouble);
    if (r2 != 0u || s_orig_qpc_calls != 1u) ok = false;

    // Outer render call ([app + 0x5d0] == 0) immediately (<1ms) AND even with pregate=false:
    // MUST NEVER be suppressed by mid-tick RDTSC throttle or mid-tick pregate!
    fake_app[kIdlerInMidTickOff] = 0u;
    s_pregate_allow = false;
    s_seen_double   = 0.0;
    uint8_t r3 = detour_should_render_midtick_qpc(fake_app, kExpectedDouble);
    std::memcpy(&seen_bits, &s_seen_double, sizeof(double));
    if (r3 != 1u || s_orig_qpc_calls != 2u || seen_bits != expected_bits) ok = false;

    // Mid-tick call #3 with last_render_tsc reset & pregate=false: blocked by pregate!
    fake_app[kIdlerInMidTickOff] = 1u;
    g_s5.last_render_tsc = 0ULL;
    uint8_t r4 = detour_should_render_midtick_qpc(fake_app, kExpectedDouble);
    if (r4 != 0u || s_orig_qpc_calls != 2u) ok = false;

    mts_set_midtick_pregate(nullptr);

    // 2. Test S5A8: CFleet::DailyUpdateSerial 64-fleet TryMidTickRender checkpoint
    alignas(16) uint8_t fake_gs[0xa00] = {};
    uint8_t* p_app = fake_app;
    uint8_t* p_gs  = fake_gs;
    g_s5.orig_fleet_daily_serial  = +mock_orig_fleet;
    g_s5.fn_try_midtick_render    = +mock_try_midtick;
    g_s5.main_tid                 = GetCurrentThreadId();
    g_s5.fleet_serial_render_tick = 0u;
    g_s5.in_fleet_midtick_render  = false;
    g_s5.mock_idler_slot          = &p_app;
    g_s5.mock_gamestate_slot      = &p_gs;

    s_orig_fleet_runs = 0;
    s_midtick_renders = 0;
    s_last_gs         = nullptr;
    s_last_force      = 0xFFu;
    fake_app[kIdlerInMidTickOff]      = 1u;
    fake_gs[kGameStatePerfActiveOff]  = 0u;

    for (int i = 1; i <= 130; ++i) {
        detour_fleet_daily_update_serial(nullptr);
        const uint32_t exp_renders = static_cast<uint32_t>(i / 64);
        if (s_midtick_renders != exp_renders) ok = false;
    }
    if (s_orig_fleet_runs != 130u || s_midtick_renders != 2u || s_last_gs != fake_gs || s_last_force != 0u) {
        ok = false;
    }

    // When perf_active ([gs + 0x95c] != 0, `--one-year` benchmark): ZERO extra render checks!
    fake_gs[kGameStatePerfActiveOff] = 1u;
    g_s5.fleet_serial_render_tick    = 0u;
    for (int i = 0; i < 128; ++i) {
        detour_fleet_daily_update_serial(nullptr);
    }
    if (s_midtick_renders != 2u) ok = false;

    // When !in_midtick ([app + 0x5d0] == 0): ZERO extra render checks!
    fake_gs[kGameStatePerfActiveOff] = 0u;
    fake_app[kIdlerInMidTickOff]     = 0u;
    g_s5.fleet_serial_render_tick    = 0u;
    for (int i = 0; i < 128; ++i) {
        detour_fleet_daily_update_serial(nullptr);
    }
    if (s_midtick_renders != 2u) ok = false;

    // When thread ID != main_tid: ZERO extra render checks!
    fake_app[kIdlerInMidTickOff]  = 1u;
    g_s5.main_tid                 = GetCurrentThreadId() ^ 0xFFFFu;
    g_s5.fleet_serial_render_tick = 0u;
    for (int i = 0; i < 128; ++i) {
        detour_fleet_daily_update_serial(nullptr);
    }
    if (s_midtick_renders != 2u) ok = false;

    // Restore g_s5
    g_s5.orig_should_render       = saved_orig_render;
    g_s5.orig_fleet_daily_serial  = saved_orig_fleet;
    g_s5.fn_try_midtick_render    = saved_try_midtick;
    g_s5.qpc_throttle_tsc         = saved_throttle_tsc;
    g_s5.last_render_tsc          = saved_last_tsc;
    g_s5.main_tid                 = saved_main_tid;
    g_s5.fleet_serial_render_tick = saved_tick;
    g_s5.in_fleet_midtick_render  = saved_in_mid;
    g_s5.mock_idler_slot          = saved_mock_idler;
    g_s5.mock_gamestate_slot      = saved_mock_gs;
    return ok;
}

// ============================================================================
// Module Lifecycle & Telemetry
// ============================================================================

size_t get_s5_daily_verify_table(const S5DailyVerifyEntry** out_entries) {
    if (out_entries) *out_entries = kS5DailyVerifyTable;
    return _countof(kS5DailyVerifyTable);
}

S5DailyStatsSnapshot get_opt_s5_daily_stats() {
    S5DailyStatsSnapshot s{};
    s.enabled        = g_s5.enabled;
    s.installed      = g_s5.installed;
    s.hooks_ok       = g_s5.hooks_ok;
    s.hooks_failed   = g_s5.hooks_failed;
    s.worker_threads = g_s5.pool.total_threads();
    s.has_avx2       = g_s5.has_avx2;
    s.verify_enabled = g_s5.verify_enabled;

    uint32_t n = g_s5_tls_count.load(std::memory_order_relaxed);
    if (n > kMaxS5StatThreads) n = static_cast<uint32_t>(kMaxS5StatThreads);
    for (uint32_t i = 0; i < n; ++i) {
        const auto& t = g_s5_tls_slots[i];
        s.delayed_ev_fast_skips     += t.delayed_ev_fast_skips;
        s.delayed_ev_slow_runs      += t.delayed_ev_slow_runs;
        s.dead_ship_arr_skips       += t.dead_ship_arr_skips;
        s.cloak_vis_writes_skipped  += t.cloak_vis_writes_skipped;
        s.cloak_vis_writes_done     += t.cloak_vis_writes_done;
        s.cloak_comp_fast_skips     += t.cloak_comp_fast_skips;
        s.ship_regen_idle_skips     += t.ship_regen_idle_skips;
        s.ship_regen_active_runs    += t.ship_regen_active_runs;
        s.qpc_render_skips          += t.qpc_render_skips;
        s.qpc_render_calls          += t.qpc_render_calls;

        s.regen_all_fast            += t.regen_all_fast;
        s.regen_all_fallback        += t.regen_all_fallback;
        s.calc_power_fast           += t.calc_power_fast;
        s.calc_power_fallback       += t.calc_power_fallback;
        s.hsa_carry_hits            += t.hsa_carry_hits;
        s.hsa_carry_misses          += t.hsa_carry_misses;

        s.fleet_par_lpt_batches     += t.fleet_par_lpt_batches;
        s.fleet_par_fleets_run      += t.fleet_par_fleets_run;
        s.ship_recalc_dedup_skips   += t.ship_recalc_dedup_skips;
        s.ship_recalc_dedup_runs    += t.ship_recalc_dedup_runs;

        s.mod_add_calls             += t.mod_add_calls;
        s.mod_entry_calls           += t.mod_entry_calls;
        s.mod_copy_scaled_calls     += t.mod_copy_scaled_calls;
        s.mod_clone_children_calls  += t.mod_clone_children_calls;
        s.mod_mark_dirty_leaf_skips += t.mod_mark_dirty_leaf_skips;
        s.mod_mark_dirty_full_runs  += t.mod_mark_dirty_full_runs;

        s.cloak_upd_unchanged_skips += t.cloak_upd_unchanged_skips;
        s.cloak_upd_sparse_merges   += t.cloak_upd_sparse_merges;
        s.cloak_upd_fallbacks       += t.cloak_upd_fallbacks;
        s.pass2_batches             += t.pass2_batches;
        s.pass2_vis_fleets_fast     += t.pass2_vis_fleets_fast;
        s.pass4_indexed_batches    += t.pass4_indexed_batches;
        s.pass4_index_fallbacks    += t.pass4_index_fallbacks;
        s.pass4_delta_plans        += t.pass4_delta_plans;
        s.pass4_delta_rejected     += t.pass4_delta_rejected;
        s.pass4_delta_cold         += t.pass4_delta_cold;
        s.pass4_delta_warm         += t.pass4_delta_warm;
        s.pass4_delta_fallbacks    += t.pass4_delta_fallbacks;
        s.pass4_delta_reused       += t.pass4_delta_reused;
        s.pass4_delta_patched      += t.pass4_delta_patched;
        s.pass4_delta_checks       += t.pass4_delta_checks;
        s.pass4_delta_mismatches   += t.pass4_delta_mismatches;
        s.pass4_batches             += t.pass4_batches;
        s.pass4_countries_fast      += t.pass4_countries_fast;
        s.pass4_cloak_probes_saved  += t.pass4_cloak_probes_saved;

        s.verify_checks             += t.verify_checks;
        s.verify_mismatches         += t.verify_mismatches;
    }
    return s;
}

OptModuleResult init_opt_s5_daily(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s5_daily";

    const bool master = mts_env_bool(L"MTS_OPT_S5_DAILY", false);
    if (!master) {
        g_s5.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S5_DAILY=0)");
        return res;
    }

    g_s5.enabled          = true;
    g_s5.exe_base         = ctx.exe_base;
    g_s5.log_fn           = ctx.log_fn;
    g_s5.has_avx2         = s5_daily_cpu_supports_avx2();
    g_s5.verify_enabled   = mts_env_bool(L"MTS_S5_DAILY_VERIFY", false);
    g_s5.main_tid         = GetCurrentThreadId();
    g_s5.fleet_serial_render_tick = 0u;
    g_s5.in_fleet_midtick_render  = false;
    g_s5.mock_idler_slot          = nullptr;
    g_s5.mock_gamestate_slot      = nullptr;

    g_s5.enable_serial        = mts_env_bool(L"MTS_OPT_S5_DAILY_SERIAL",    true);
    g_s5.enable_fleet_midtick = g_s5.enable_serial && mts_env_bool(L"MTS_OPT_S5_FLEET_MIDTICK", true);
    g_s5.enable_shipstats     = mts_env_bool(L"MTS_OPT_S5_DAILY_SHIPSTATS", true);
    g_s5.enable_fleetpar  = mts_env_bool(L"MTS_OPT_S5_DAILY_FLEETPAR",  true);
    g_s5.enable_modifier  = mts_env_bool(L"MTS_OPT_S5_DAILY_MODIFIER",  true);
    g_s5.enable_pass4_columns = mts_env_bool(L"MTS_OPT_S5_PASS4_COLUMNS", false);
    g_s5.enable_pass4_delta = mts_env_bool(L"MTS_OPT_S5_PASS4_DELTA", false);
    g_s5.pass4_delta_disabled.store(false, std::memory_order_relaxed);
    g_s5.enable_sensor    = mts_env_bool(L"MTS_OPT_S5_DAILY_SENSOR",    true);

    // Calibrate ~1.0 ms RDTSC threshold (~3.5M cycles at 3.5 GHz) for S5A7 QPC throttle
    g_s5.qpc_throttle_tsc = 3400000ULL;

    int req_threads = mts_env_int(L"MTS_OPT_S5_DAILY_THREADS", 0);
    uint32_t pool_threads = 0;
    uint64_t pool_mask    = 0;
    if (ctx.is_asymmetric_vcache && ctx.vcache_ccd_mask != 0) {
        pool_mask = ctx.vcache_ccd_mask;
        const uint32_t ccd0_lp = count_bits64(ctx.vcache_ccd_mask);
        pool_threads = (ccd0_lp > 8u) ? 8u : (ccd0_lp > 0u ? ccd0_lp : 4u);
    } else {
        const uint32_t phys = (ctx.physical_cores > 0u) ? ctx.physical_cores : 4u;
        pool_threads = (phys > 8u) ? 8u : phys;
    }
    pool_threads = mts_cap_helper_pool_threads(pool_threads);
    if (req_threads > 0) {
        pool_threads = static_cast<uint32_t>(req_threads > 16 ? 16 : req_threads);
    }
    g_s5.pool.configure(pool_threads, pool_mask, ctx.is_amd_cpu);

    // Allocate S5C3 ship recalc epoch table & S5E1 cloak shadow array
    if (g_s5.enable_fleetpar || g_s5.enable_shipstats || g_s5.enable_serial) {
        g_s5.ship_recalc_epoch = new (std::nothrow) std::atomic<uint32_t>[kShipRecalcEpochCap];
        if (g_s5.ship_recalc_epoch) {
            for (size_t i = 0; i < kShipRecalcEpochCap; ++i) {
                g_s5.ship_recalc_epoch[i].store(0u, std::memory_order_relaxed);
            }
        }
    }
    if (g_s5.enable_sensor) {
        g_s5.cloak_shadows = new (std::nothrow) CloakCountryShadow[kMaxCloakCountries];
    }

    // Resolve direct game helpers
    const uintptr_t base = ctx.exe_base;
    g_s5.fn_logger_get      = reinterpret_cast<LoggerSingletonFn>(base + s5_daily_rva::kLoggerSingletonGetter);
    g_s5.fn_tls_slot        = reinterpret_cast<TlsSlotGetterFn>(base + s5_daily_rva::kTlsSlotGetter);
    g_s5.fn_crt_free        = reinterpret_cast<CrtFreeFn>(base + s5_daily_rva::kCrtFree);
    g_s5.fn_ship_recalc     = reinterpret_cast<ShipRecalcStatsFn>(base + s5_daily_rva::kShipRecalcStats);
    g_s5.fn_fleet_daily_par = reinterpret_cast<FleetDailyParOneFn>(base + s5_daily_rva::kFleetDailyUpdateParallel);
    g_s5.fn_design_get_size = reinterpret_cast<ShipDesignGetSizeFn>(base + s5_daily_rva::kShipDesignGetSize);
    g_s5.fn_fleet_home_dist = reinterpret_cast<FleetGetHomeDistFn>(base + s5_daily_rva::kFleetGetHomeDist);
    g_s5.fn_ship_calc_dps   = reinterpret_cast<ShipCalcDpsFn>(base + s5_daily_rva::kShipCalcDps);
    g_s5.fn_size_power_flag = reinterpret_cast<ShipSizePowerFlagFn>(base + s5_daily_rva::kShipSizePowerFlag);
    g_s5.fn_combine_power   = reinterpret_cast<ShipCombinePowerFn>(base + s5_daily_rva::kShipCombinePower);
    g_s5.fn_map_ship_mod    = reinterpret_cast<MapShipSizeModIdFn>(base + s5_daily_rva::kMapShipSizeModId);
    g_s5.fn_regen_combine   = reinterpret_cast<ShipRegenCombineFn>(base + s5_daily_rva::kShipRegenCombineHelper);
    g_s5.fn_mod_res_ids     = reinterpret_cast<ModReserveFn>(base + s5_daily_rva::kModReserveIds);
    g_s5.fn_mod_res_vals    = reinterpret_cast<ModReserveFn>(base + s5_daily_rva::kModReserveVals);
    g_s5.fn_mod_res_children= reinterpret_cast<ModReserveFn>(base + s5_daily_rva::kModReserveChildren);
    g_s5.fn_mod_insert_child= reinterpret_cast<ModInsertChildFn>(base + s5_daily_rva::kModInsertChild);
    g_s5.fn_mod_mark_dirty  = reinterpret_cast<ModNodeMarkDirtyFn>(base + s5_daily_rva::kModNodeMarkDirty);
    g_s5.fn_mod_reg_dirty   = reinterpret_cast<ModNodeRegDirtyFn>(base + s5_daily_rva::kModNodeRegisterDirty);
    g_s5.fn_get_allies      = reinterpret_cast<CountryGetAlliesFn>(base + s5_daily_rva::kCountryGetSensorAllies);
    g_s5.fn_cloak_eff_ins   = reinterpret_cast<CloakEffInsGetFn>(base + s5_daily_rva::kCloakEffInsertOrGet);
    g_s5.fn_sys_blocks      = reinterpret_cast<SysBlocksSensorsFn>(base + s5_daily_rva::kSysBlocksSensors);
    g_s5.fn_reveal_ins      = reinterpret_cast<RevealSysInsertFn>(base + s5_daily_rva::kRevealSysInsert);
    g_s5.fn_u32_arr_ins     = reinterpret_cast<PdxArrayU32InsertFn>(base + s5_daily_rva::kPdxArrayU32Insert);
    g_s5.fn_rel_flags       = reinterpret_cast<CountryRelFlagsFn>(base + s5_daily_rva::kCountryRelFlags);
    g_s5.fn_cansee_sys      = reinterpret_cast<CountryCanSeeSysFn>(base + s5_daily_rva::kCountryCanSeeFleetSys);
    g_s5.fn_fleet_sys_h     = reinterpret_cast<FleetGetSysHandleFn>(base + s5_daily_rva::kFleetGetSystemHandle);
    g_s5.fn_cloak_det       = reinterpret_cast<CountryCloakDetFn>(base + s5_daily_rva::kCountryGetCloakDetect);
    g_s5.fn_fleet_cloaked_det=reinterpret_cast<FleetIsCloakedDetFn>(base + s5_daily_rva::kFleetIsCloakedWithDetect);
    g_s5.fn_fleet_cloaked_to= reinterpret_cast<FleetIsCloakedToFn>(base + s5_daily_rva::kFleetIsCloakedForCountry);
    g_s5.fn_reserve_u16     = reinterpret_cast<CountryReserveU16Fn>(base + s5_daily_rva::kCountryReserveU16);
    g_s5.fn_get_sys_vis     = reinterpret_cast<CountryGetSysVisFn>(base + s5_daily_rva::kCountryGetSysVis);
    g_s5.fn_is_hostile      = reinterpret_cast<CountryIsHostileFn>(base + s5_daily_rva::kCountryIsHostileTo);
    g_s5.fn_is_ally         = reinterpret_cast<CountryIsAllyFn>(base + s5_daily_rva::kCountryIsAllyOf);
    g_s5.fn_rel_type        = reinterpret_cast<CountryRelTypeFn>(base + s5_daily_rva::kCountryGetRelationType);
    g_s5.fn_get_intel       = reinterpret_cast<CountryGetIntelFn>(base + s5_daily_rva::kCountryGetSysIntel);
    g_s5.fn_has_access      = reinterpret_cast<CountryHasAccessFn>(base + s5_daily_rva::kCountryHasAccessTo);
    g_s5.fn_bypass_access   = reinterpret_cast<CountryBypassAccessFn>(base + s5_daily_rva::kCountryBypassAccess);
    g_s5.fn_sys_access      = reinterpret_cast<CountrySysAccessFn>(base + s5_daily_rva::kCountrySysAccess);
    g_s5.fn_try_midtick_render = reinterpret_cast<TryMidTickRenderFn>(base + kTryMidTickRender);

    g_s5.hooks_ok     = 0u;
    g_s5.hooks_failed = 0u;
    const HookTxMark tx = mts_hook_tx_begin();

    auto install_detour_idx = [&](size_t idx, void* detour_fn, void** out_orig) -> bool {
        const auto& e = kS5DailyVerifyTable[idx];
        if (mts_install_detour(e.name, base + e.rva, detour_fn, out_orig, e.expected_bytes, e.len)) {
            ++g_s5.hooks_ok;
            return true;
        }
        ++g_s5.hooks_failed;
        return false;
    };

    // S5A: Serial Fast-Skips & Dead Code (indices 0..6)
    if (g_s5.enable_serial) {
        install_detour_idx(0, reinterpret_cast<void*>(&detour_delayed_events_daily),
                           reinterpret_cast<void**>(&g_s5.orig_delayed_ev));
        install_detour_idx(1, reinterpret_cast<void*>(&detour_dead_ship_arr),
                           reinterpret_cast<void**>(&g_s5.orig_dead_ship_arr));
        // S5A3: 2B dead-code skip patch (`eb 5a` + 10x NOP at 0x00d7f309 -> 0x00d7f365)
        {
            const auto& e = kS5DailyVerifyTable[2];
            constexpr uint8_t kPatchDeadGetLeader[12] = {
                0xeb, 0x5a, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90
            };
            if (mts_apply_code_patch(e.name, base + e.rva, e.expected_bytes, kPatchDeadGetLeader, sizeof(kPatchDeadGetLeader))) {
                ++g_s5.hooks_ok;
            } else {
                ++g_s5.hooks_failed;
            }
        }
        install_detour_idx(3, reinterpret_cast<void*>(&detour_fleet_set_ships_cloak_vis),
                           reinterpret_cast<void**>(&g_s5.orig_set_cloak_vis));
        install_detour_idx(4, reinterpret_cast<void*>(&detour_cloak_comp_update),
                           reinterpret_cast<void**>(&g_s5.orig_cloak_comp_upd));
        install_detour_idx(5, reinterpret_cast<void*>(&detour_ship_daily_regen),
                           reinterpret_cast<void**>(&g_s5.orig_ship_daily_regen));
        install_detour_idx(6, reinterpret_cast<void*>(&detour_should_render_midtick_qpc),
                           reinterpret_cast<void**>(&g_s5.orig_should_render));
        if (g_s5.enable_fleet_midtick) {
            install_detour_idx(28, reinterpret_cast<void*>(&detour_fleet_daily_update_serial),
                               reinterpret_cast<void**>(&g_s5.orig_fleet_daily_serial));
        }
    }

    // S5B: Fused Ship Regen & Power/MaxHP (indices 7..11)
    if (g_s5.enable_shipstats) {
        install_detour_idx(7, reinterpret_cast<void*>(&detour_ship_calc_regen_all),
                           reinterpret_cast<void**>(&g_s5.orig_calc_regen_all));
        install_detour_idx(8, reinterpret_cast<void*>(&detour_ship_calc_power),
                           reinterpret_cast<void**>(&g_s5.orig_calc_power));
        install_detour_idx(9, reinterpret_cast<void*>(&detour_calc_max_hull),
                           reinterpret_cast<void**>(&g_s5.orig_calc_max_hull));
        install_detour_idx(10, reinterpret_cast<void*>(&detour_calc_max_shield),
                           reinterpret_cast<void**>(&g_s5.orig_calc_max_shield));
        install_detour_idx(11, reinterpret_cast<void*>(&detour_calc_max_armor),
                           reinterpret_cast<void**>(&g_s5.orig_calc_max_armor));
    }

    // S5C: Fleet Parallel LPT + Duplicate Recalc Dedup (indices 12..14)
    if (g_s5.enable_fleetpar) {
        install_detour_idx(12, reinterpret_cast<void*>(&detour_modnode_mgr_update),
                           reinterpret_cast<void**>(&g_s5.orig_modnode_mgr_upd));
        install_detour_idx(13, reinterpret_cast<void*>(&detour_fleet_daily_par_wrapper),
                           reinterpret_cast<void**>(&g_s5.orig_fleet_par_wrap));
        install_detour_idx(14, reinterpret_cast<void*>(&detour_fleet_update_ship_stats),
                           reinterpret_cast<void**>(&g_s5.orig_fleet_upd_stats));
    }

    // S5D: Zero-RFO CModifier + Leaf MarkDirty (indices 15..20)
    if (g_s5.enable_modifier) {
        install_detour_idx(15, reinterpret_cast<void*>(&detour_mod_add_modifier),
                           reinterpret_cast<void**>(&g_s5.orig_mod_add_mod));
        install_detour_idx(16, reinterpret_cast<void*>(&detour_mod_add_entry_unscaled),
                           reinterpret_cast<void**>(&g_s5.orig_mod_add_unscaled));
        install_detour_idx(17, reinterpret_cast<void*>(&detour_mod_add_entry_scaled),
                           reinterpret_cast<void**>(&g_s5.orig_mod_add_scaled));
        install_detour_idx(18, reinterpret_cast<void*>(&detour_mod_copy_scaled),
                           reinterpret_cast<void**>(&g_s5.orig_mod_copy_scaled));
        install_detour_idx(19, reinterpret_cast<void*>(&detour_mod_clone_children),
                           reinterpret_cast<void**>(&g_s5.orig_mod_clone_child));
        install_detour_idx(20, reinterpret_cast<void*>(&detour_mod_node_mark_dirty_entry),
                           reinterpret_cast<void**>(&g_s5.orig_mod_mark_dirty_e));
    }

    // S5E: Sensor / Cloak / Access Galaxy-Once Overhaul (indices 21..27)
    if (g_s5.enable_sensor) {
        install_detour_idx(21, reinterpret_cast<void*>(&detour_pass1_wrapper),
                           reinterpret_cast<void**>(&g_s5.orig_pass1_wrap));
        install_detour_idx(22, reinterpret_cast<void*>(&detour_cloak_detect_update),
                           reinterpret_cast<void**>(&g_s5.orig_cloak_det_upd));
        install_detour_idx(23, reinterpret_cast<void*>(&detour_cloak_init_own),
                           reinterpret_cast<void**>(&g_s5.orig_cloak_init_own));
        install_detour_idx(24, reinterpret_cast<void*>(&detour_cloak_upd_bfs),
                           reinterpret_cast<void**>(&g_s5.orig_cloak_upd_bfs));
        install_detour_idx(25, reinterpret_cast<void*>(&detour_pass2_dispatch),
                           reinterpret_cast<void**>(&g_s5.orig_pass2_dispatch));
        install_detour_idx(26, reinterpret_cast<void*>(&detour_update_visible_fleets),
                           reinterpret_cast<void**>(&g_s5.orig_upd_vis_fleets));
        install_detour_idx(27, reinterpret_cast<void*>(&detour_pass4_dispatch),
                           reinterpret_cast<void**>(&g_s5.orig_pass4_dispatch));
    }

    if (g_s5.hooks_failed > 0u) {
        mts_hook_tx_rollback(tx);
        g_s5.enable_serial    = false;
        g_s5.enable_shipstats = false;
        g_s5.enable_fleetpar  = false;
        g_s5.enable_modifier  = false;
        g_s5.enable_sensor    = false;
        g_s5.hooks_ok         = 0u;
    }

    g_s5.installed   = (g_s5.hooks_ok > 0u && g_s5.hooks_failed == 0u);
    res.enabled      = true;
    res.installed    = g_s5.installed;
    res.hooks_ok     = g_s5.hooks_ok;
    res.hooks_failed = g_s5.hooks_failed;

    std::snprintf(
        res.summary, sizeof(res.summary),
        "threads=%u avx2=%d verify=%d serial=%d shipstats=%d fleetpar=%d modifier=%d sensor=%d",
        g_s5.pool.total_threads(),
        g_s5.has_avx2 ? 1 : 0,
        g_s5.verify_enabled ? 1 : 0,
        g_s5.enable_serial ? 1 : 0,
        g_s5.enable_shipstats ? 1 : 0,
        g_s5.enable_fleetpar ? 1 : 0,
        g_s5.enable_modifier ? 1 : 0,
        g_s5.enable_sensor ? 1 : 0);

    return res;
}

void shutdown_opt_s5_daily(bool process_terminating) {
    g_s5.pool.shutdown(process_terminating);
    if (!process_terminating) {
        g_s5.pass4_delta.reset();
        delete[] g_s5.ship_recalc_epoch;
        g_s5.ship_recalc_epoch = nullptr;
        delete[] g_s5.cloak_shadows;
        g_s5.cloak_shadows = nullptr;
    }
}

void append_opt_s5_daily_json(char* buf, size_t buf_cap, size_t* pos) {
    const S5DailyStatsSnapshot s = get_opt_s5_daily_stats();
    uint64_t fleet_serial_midtick_checks = 0;
    uint32_t n_tls = g_s5_tls_count.load(std::memory_order_relaxed);
    if (n_tls > kMaxS5StatThreads) n_tls = static_cast<uint32_t>(kMaxS5StatThreads);
    for (uint32_t i = 0; i < n_tls; ++i) {
        fleet_serial_midtick_checks += g_s5_tls_slots[i].fleet_serial_midtick_checks;
    }
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\n"
        "      \"enabled\": %s,\n"
        "      \"installed\": %s,\n"
        "      \"hooks_ok\": %u,\n"
        "      \"hooks_failed\": %u,\n"
        "      \"worker_threads\": %u,\n"
        "      \"has_avx2\": %s,\n"
        "      \"verify_enabled\": %s,\n"
        "      \"delayed_ev_fast_skips\": %llu,\n"
        "      \"delayed_ev_slow_runs\": %llu,\n"
        "      \"dead_ship_arr_skips\": %llu,\n"
        "      \"cloak_vis_writes_skipped\": %llu,\n"
        "      \"cloak_vis_writes_done\": %llu,\n"
        "      \"cloak_comp_fast_skips\": %llu,\n"
        "      \"ship_regen_idle_skips\": %llu,\n"
        "      \"ship_regen_active_runs\": %llu,\n"
        "      \"qpc_render_skips\": %llu,\n"
        "      \"qpc_render_calls\": %llu,\n"
        "      \"fleet_serial_midtick_checks\": %llu,\n"
        "      \"regen_all_fast\": %llu,\n"
        "      \"regen_all_fallback\": %llu,\n"
        "      \"calc_power_fast\": %llu,\n"
        "      \"calc_power_fallback\": %llu,\n"
        "      \"hsa_carry_hits\": %llu,\n"
        "      \"hsa_carry_misses\": %llu,\n"
        "      \"fleet_par_lpt_batches\": %llu,\n"
        "      \"fleet_par_fleets_run\": %llu,\n"
        "      \"ship_recalc_dedup_skips\": %llu,\n"
        "      \"ship_recalc_dedup_runs\": %llu,\n"
        "      \"mod_add_calls\": %llu,\n"
        "      \"mod_entry_calls\": %llu,\n"
        "      \"mod_copy_scaled_calls\": %llu,\n"
        "      \"mod_clone_children_calls\": %llu,\n"
        "      \"mod_mark_dirty_leaf_skips\": %llu,\n"
        "      \"mod_mark_dirty_full_runs\": %llu,\n"
        "      \"cloak_upd_unchanged_skips\": %llu,\n"
        "      \"cloak_upd_sparse_merges\": %llu,\n"
        "      \"cloak_upd_fallbacks\": %llu,\n"
        "      \"pass2_batches\": %llu,\n"
        "      \"pass2_vis_fleets_fast\": %llu,\n"
        "      \"pass4_indexed_batches\": %llu,\n"
        "      \"pass4_index_fallbacks\": %llu,\n"
        "      \"pass4_delta_plans\": %llu,\n"
        "      \"pass4_delta_rejected\": %llu,\n"
        "      \"pass4_delta_cold\": %llu,\n"
        "      \"pass4_delta_warm\": %llu,\n"
        "      \"pass4_delta_fallbacks\": %llu,\n"
        "      \"pass4_delta_reused\": %llu,\n"
        "      \"pass4_delta_patched\": %llu,\n"
        "      \"pass4_delta_checks\": %llu,\n"
        "      \"pass4_delta_mismatches\": %llu,\n"
        "      \"pass4_batches\": %llu,\n"
        "      \"pass4_countries_fast\": %llu,\n"
        "      \"pass4_cloak_probes_saved\": %llu,\n"
        "      \"verify_checks\": %llu,\n"
        "      \"verify_mismatches\": %llu\n"
        "    }",
        s.enabled ? "true" : "false",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        s.worker_threads,
        s.has_avx2 ? "true" : "false",
        s.verify_enabled ? "true" : "false",
        static_cast<unsigned long long>(s.delayed_ev_fast_skips),
        static_cast<unsigned long long>(s.delayed_ev_slow_runs),
        static_cast<unsigned long long>(s.dead_ship_arr_skips),
        static_cast<unsigned long long>(s.cloak_vis_writes_skipped),
        static_cast<unsigned long long>(s.cloak_vis_writes_done),
        static_cast<unsigned long long>(s.cloak_comp_fast_skips),
        static_cast<unsigned long long>(s.ship_regen_idle_skips),
        static_cast<unsigned long long>(s.ship_regen_active_runs),
        static_cast<unsigned long long>(s.qpc_render_skips),
        static_cast<unsigned long long>(s.qpc_render_calls),
        static_cast<unsigned long long>(fleet_serial_midtick_checks),
        static_cast<unsigned long long>(s.regen_all_fast),
        static_cast<unsigned long long>(s.regen_all_fallback),
        static_cast<unsigned long long>(s.calc_power_fast),
        static_cast<unsigned long long>(s.calc_power_fallback),
        static_cast<unsigned long long>(s.hsa_carry_hits),
        static_cast<unsigned long long>(s.hsa_carry_misses),
        static_cast<unsigned long long>(s.fleet_par_lpt_batches),
        static_cast<unsigned long long>(s.fleet_par_fleets_run),
        static_cast<unsigned long long>(s.ship_recalc_dedup_skips),
        static_cast<unsigned long long>(s.ship_recalc_dedup_runs),
        static_cast<unsigned long long>(s.mod_add_calls),
        static_cast<unsigned long long>(s.mod_entry_calls),
        static_cast<unsigned long long>(s.mod_copy_scaled_calls),
        static_cast<unsigned long long>(s.mod_clone_children_calls),
        static_cast<unsigned long long>(s.mod_mark_dirty_leaf_skips),
        static_cast<unsigned long long>(s.mod_mark_dirty_full_runs),
        static_cast<unsigned long long>(s.cloak_upd_unchanged_skips),
        static_cast<unsigned long long>(s.cloak_upd_sparse_merges),
        static_cast<unsigned long long>(s.cloak_upd_fallbacks),
        static_cast<unsigned long long>(s.pass2_batches),
        static_cast<unsigned long long>(s.pass2_vis_fleets_fast),
        static_cast<unsigned long long>(s.pass4_indexed_batches),
        static_cast<unsigned long long>(s.pass4_index_fallbacks),
        static_cast<unsigned long long>(s.pass4_delta_plans),
        static_cast<unsigned long long>(s.pass4_delta_rejected),
        static_cast<unsigned long long>(s.pass4_delta_cold),
        static_cast<unsigned long long>(s.pass4_delta_warm),
        static_cast<unsigned long long>(s.pass4_delta_fallbacks),
        static_cast<unsigned long long>(s.pass4_delta_reused),
        static_cast<unsigned long long>(s.pass4_delta_patched),
        static_cast<unsigned long long>(s.pass4_delta_checks),
        static_cast<unsigned long long>(s.pass4_delta_mismatches),
        static_cast<unsigned long long>(s.pass4_batches),
        static_cast<unsigned long long>(s.pass4_countries_fast),
        static_cast<unsigned long long>(s.pass4_cloak_probes_saved),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts
