#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace mts {

// ============================================================================
// Stage 5 Module: Deep DailyUpdate Overhaul (MTS_OPT_S5_DAILY)
// ============================================================================
// Audited against stellaris.exe Corona Borealis v4.6.2 (9281), ImageBase 0x140000000.
// Driven by Post-Stage-4 200 Hz RIP X-Ray on mega_5000star_2700.sav where
// DailyUpdate (0x002f9ac0) remained the #1 bottleneck at 172.9 ms/day (54.5% of sim,
// 52.8% strictly serial 0W) and mega_5000star_2200.sav early-game O(Countries*Systems)
// sensor/cloak/access sweeps.
//
// Five surgical, 100.000% bit-exact optimization groups (28 verified sites total:
// 27 detours + 1 2B dead-code patch, ZERO collisions with all 110 Stage 3A+3B+4 sites):
//
//   S5A (MTS_OPT_S5_DAILY_SERIAL) — Serial Planet / Fleet / Ship Fast-Skips & Dead Code:
//     - S5A1 (0x00ba0990): CDelayedEvents::DailyUpdate O(1) empty fast-skip (~99.9% empty)
//     - S5A2 (0x00d85830): DeadCode_ShipArr immediate return (pure stack VLA dead code)
//     - S5A3 (0x00d7f309): 2B patch (eb 5a) skipping 92B dead GetLeader+IsValid block
//     - S5A4 (0x00da69c0): CFleet::SetShipsCloakVisible read-before-write + prefetch
//     - S5A5 (0x00fba670): CCloakDetectComp::Update non-starbase non-detector fast-return
//     - S5A6 (0x00dbacb0): CShip::DailyRegen healthy/non-repairing/non-starving fast-skip
//     - S5A7 (0x00a44970): ShouldRenderMidTick fast RDTSC gate (kills 3,204 QPC vcalls/d)
//
//   S5B (MTS_OPT_S5_DAILY_SHIPSTATS) — Fused Ship Regen & Power/MaxHP Carry-Over:
//     - S5B1 (0x00dd8ee0): CShip::CalcRegenAll 3-in-1 fused single-pass + ShipSize cache
//     - S5B2 (0x00bb4aa0): CShip::CalcPower single-pass Hull/Shield/Armor + TLS carry-over
//     - S5B3 (0x00bbc2a0): CShipDesign::CalcMaxHull instant ~3ns carry-over hit
//     - S5B4 (0x00bbcb20): CShipDesign::CalcMaxShield instant ~3ns carry-over hit
//     - S5B5 (0x00bbd510): CShipDesign::CalcMaxArmor instant ~3ns carry-over hit
//
//   S5C (MTS_OPT_S5_DAILY_FLEETPAR) — Fleet Parallel LPT + Duplicate Recalc Dedup:
//     - S5C1 (0x0033d380): CModifierNodeManager::Update epoch tracker
//     - S5C2 (0x0034b2b0): CFleet::DailyParWrapper LPT-bucketed CCD0 pool + main-thread
//                          participation + exact TLS orig_idx preservation
//     - S5C3 (0x00d8b4f0): CFleet::UpdateShipStats epoch-guarded skip of redundant 2nd
//                          CShip::RecalculateStats(ship, 0) immediately after D2 flush
//
//   S5D (MTS_OPT_S5_DAILY_MODIFIER) — Zero-RFO CModifier Merge/Clone + Leaf MarkDirty:
//     - S5D1 (0x002ca070): CModifier::AddModifier AVX2 + zero-RFO bit 29 + no std::rotate
//     - S5D2 (0x002c9bf0): CModifier::AddEntryUnscaled AVX2 + zero-RFO + direct append
//     - S5D3 (0x002c9e30): CModifier::AddEntryScaled AVX2 + zero-RFO + direct append
//     - S5D4 (0x002d7f60): CModifier::CopyScaled single Reserve + branch-hoisted copy
//     - S5D5 (0x002d86d0): CModifier::CloneChildren single Reserve + direct write
//     - S5D6 (0x002d4040): CModifierNode::MarkDirtyEntry leaf fast-path (children == 0)
//
//   S5E (MTS_OPT_S5_DAILY_SENSOR) — Sensor / Cloak / Access Galaxy-Once Overhaul:
//     - S5E1a-d (0x00349cb0, 0x00c01580, 0x00c01fd0, 0x00c027e0):
//         CCloakDetection dirty-tracked O(1) unchanged skip + sparse non-zero merge
//     - S5E2a-b (0x00362c30, 0x007e5d90):
//         Pass2 exact-once parallel 0x00642ad0 (zero thundering herd) + single-pass
//         galaxy fleet CSR + AVX2 vis>=3 scan
//     - S5E3 (0x00362e00):
//         Pass4 160 KB L2-resident SysSnap[] + SnapFleet[] + lazy cloak-detect
//
// Env toggles:
//   MTS_OPT_S5_DAILY=1            (master switch, default 0 -> zero overhead when off)
//   MTS_OPT_S5_DAILY_SERIAL=1     (S5A, default 1 when master on)
//   MTS_OPT_S5_DAILY_SHIPSTATS=1  (S5B, default 1 when master on)
//   MTS_OPT_S5_DAILY_FLEETPAR=1   (S5C, default 1 when master on)
//   MTS_OPT_S5_DAILY_MODIFIER=1   (S5D, default 1 when master on)
//   MTS_OPT_S5_DAILY_SENSOR=1     (S5E, default 1 when master on)
//   MTS_OPT_S5_DAILY_THREADS=N    (0 = auto: min(CCD0/phys, 8))
//   MTS_S5_DAILY_VERIFY=1         (live shadow-verify against vanilla; default 0)
// ============================================================================

namespace s5_daily_rva {

// 27 Detour targets + 1 mid-function code patch (28 sites total, 0 collisions w/ 110 prior sites)
// S5A: Serial Fast-Skips & Dead Code
inline constexpr uint32_t kDelayedEventsDaily         = 0x00ba0990u; // S5A1 detour
inline constexpr uint32_t kDeadCodeShipArr            = 0x00d85830u; // S5A2 detour
inline constexpr uint32_t kDeadCodeGetLeaderPatch     = 0x00d7f309u; // S5A3 2B patch (eb 5a -> 0x00d7f365)
inline constexpr uint32_t kFleetSetShipsCloakVis      = 0x00da69c0u; // S5A4 detour
inline constexpr uint32_t kCloakDetectCompUpdate      = 0x00fba670u; // S5A5 detour
inline constexpr uint32_t kShipDailyRegen             = 0x00dbacb0u; // S5A6 detour
inline constexpr uint32_t kShouldRenderMidTickQpc     = 0x00a44970u; // S5A7 detour

// S5B: Fused Ship Regen & Power/MaxHP
inline constexpr uint32_t kShipCalcRegenAll           = 0x00dd8ee0u; // S5B1 detour
inline constexpr uint32_t kShipCalcPower              = 0x00bb4aa0u; // S5B2 detour
inline constexpr uint32_t kShipDesignCalcMaxHull      = 0x00bbc2a0u; // S5B3 detour
inline constexpr uint32_t kShipDesignCalcMaxShield    = 0x00bbcb20u; // S5B4 detour
inline constexpr uint32_t kShipDesignCalcMaxArmor     = 0x00bbd510u; // S5B5 detour

// S5C: Fleet Parallel LPT + Duplicate Recalc Dedup
inline constexpr uint32_t kModNodeMgrUpdate           = 0x0033d380u; // S5C1 detour
inline constexpr uint32_t kFleetDailyParWrapper       = 0x0034b2b0u; // S5C2 detour
inline constexpr uint32_t kFleetUpdateShipStats       = 0x00d8b4f0u; // S5C3 detour

// S5D: Zero-RFO CModifier + Leaf MarkDirty
inline constexpr uint32_t kModAddModifier             = 0x002ca070u; // S5D1 detour
inline constexpr uint32_t kModAddEntryUnscaled        = 0x002c9bf0u; // S5D2 detour
inline constexpr uint32_t kModAddEntryScaled          = 0x002c9e30u; // S5D3 detour
inline constexpr uint32_t kModCopyScaled              = 0x002d7f60u; // S5D4 detour
inline constexpr uint32_t kModCloneChildren           = 0x002d86d0u; // S5D5 detour
inline constexpr uint32_t kModNodeMarkDirtyEntry      = 0x002d4040u; // S5D6 detour

// S5E: Sensor / Cloak / Access Galaxy-Once Overhaul
inline constexpr uint32_t kPass1Wrapper               = 0x00349cb0u; // S5E1a detour
inline constexpr uint32_t kCloakDetectUpdate          = 0x00c01580u; // S5E1b detour
inline constexpr uint32_t kCloakDetectInitOwn         = 0x00c01fd0u; // S5E1c detour
inline constexpr uint32_t kCloakDetectUpdateOwnBFS    = 0x00c027e0u; // S5E1d detour
inline constexpr uint32_t kPass2Dispatch              = 0x00362c30u; // S5E2a detour
inline constexpr uint32_t kCountryUpdateVisibleFleets = 0x007e5d90u; // S5E2b detour
inline constexpr uint32_t kPass4Dispatch              = 0x00362e00u; // S5E3 detour

// Audited internal Stellaris helpers (called directly, NEVER hooked by S5)
inline constexpr uint32_t kLoggerSingletonGetter      = 0x01d0b8e0u;
inline constexpr uint32_t kTlsSlotGetter              = 0x01d0aac0u;
inline constexpr uint32_t kCrtFree                    = 0x021ecddcu;
inline constexpr uint32_t kShipRecalcStats            = 0x00dd9060u; // hooked by D2
inline constexpr uint32_t kShipRecalcCalcPowerRet     = 0x00dd90acu; // return addr in 0x00dd9060 after call 0x00bb4aa0
inline constexpr uint32_t kFleetDailyUpdateParallel   = 0x00d7ee40u;
inline constexpr uint32_t kShipDesignGetSize          = 0x003b02f0u;
inline constexpr uint32_t kFleetGetHomeDist           = 0x00d85940u;
inline constexpr uint32_t kShipCalcDps                = 0x00bbf5b0u;
inline constexpr uint32_t kShipSizePowerFlag          = 0x00e903a0u;
inline constexpr uint32_t kShipCombinePower           = 0x00bb3d10u;
inline constexpr uint32_t kMapShipSizeModId           = 0x00e4be70u;
inline constexpr uint32_t kShipRegenCombineHelper     = 0x00dd4430u;
inline constexpr uint32_t kModReserveIds              = 0x0028d7f0u;
inline constexpr uint32_t kModReserveVals             = 0x00295850u;
inline constexpr uint32_t kModReserveChildren         = 0x002d8330u;
inline constexpr uint32_t kModInsertChild             = 0x002d84f0u;
inline constexpr uint32_t kModNodeMarkDirty           = 0x002d2d30u;
inline constexpr uint32_t kModNodeRegisterDirty       = 0x002d3fc0u;
inline constexpr uint32_t kCountryGetSensorAllies     = 0x007e6ab0u;
inline constexpr uint32_t kCloakEffInsertOrGet        = 0x00c03e40u;
inline constexpr uint32_t kSysBlocksSensors           = 0x00642ad0u; // hooked by S4D3b
inline constexpr uint32_t kRevealSysInsert            = 0x00845550u;
inline constexpr uint32_t kPdxArrayU32Insert          = 0x00359070u;
inline constexpr uint32_t kCountryRelFlags            = 0x007a7250u;
inline constexpr uint32_t kCountryCanSeeFleetSys      = 0x007e7390u;
inline constexpr uint32_t kFleetGetSystemHandle       = 0x00f9b1c0u;
inline constexpr uint32_t kCountryGetCloakDetect      = 0x00c01e70u;
inline constexpr uint32_t kFleetIsCloakedWithDetect   = 0x00d9f980u;
inline constexpr uint32_t kFleetIsCloakedForCountry   = 0x00d9f9d0u;
inline constexpr uint32_t kCountryReserveU16          = 0x0083e950u;
inline constexpr uint32_t kCountryGetSysVis           = 0x007e6ef0u;
inline constexpr uint32_t kCountryIsHostileTo         = 0x008246d0u;
inline constexpr uint32_t kCountryIsAllyOf            = 0x00824640u;
inline constexpr uint32_t kCountryGetRelationType     = 0x007d4400u;
inline constexpr uint32_t kCountryGetSysIntel         = 0x007e7470u;
inline constexpr uint32_t kCountryHasAccessTo         = 0x007ef7c0u;
inline constexpr uint32_t kCountrySysAccess           = 0x00823bc0u; // hooked by D4
inline constexpr uint32_t kCountryBypassAccess        = 0x00823a20u;

// Audited globals
inline constexpr uint32_t kGameStatePtr               = 0x03359b98u;
inline constexpr uint32_t kGameRuleManagerPtr         = 0x03357a00u;
inline constexpr uint32_t kGalObjPoolPtr              = 0x0335a398u;
inline constexpr uint32_t kNullGalObjPtr              = 0x03359b80u;
inline constexpr uint32_t kCountryPoolPtr             = 0x0335a1e8u;
inline constexpr uint32_t kNullCountryPtr             = 0x03358118u;
inline constexpr uint32_t kFleetPoolPtr               = 0x03357ba0u;
inline constexpr uint32_t kNullFleetPtr               = 0x03358130u;
inline constexpr uint32_t kShipPoolPtr                = 0x0335a1c8u;
inline constexpr uint32_t kNullShipPtr                = 0x033587a8u;
inline constexpr uint32_t kStarbasePoolPtr            = 0x0335a338u;
inline constexpr uint32_t kNullStarbasePtr            = 0x03357f10u;
inline constexpr uint32_t kModDefsTablePtr            = 0x02a42d50u;
inline constexpr uint32_t kModNodeManagerPtr          = 0x03359b78u; // verified via 0x002d4083+7+0x3085aee = 0x03359b78
inline constexpr uint32_t kParallelForGuardFlag       = 0x02a42688u; // 0x0034b2d8+7+0x26f73a9 (set @ 0x0034b2e3)
inline constexpr uint32_t kTaskNumThreads             = 0x02a35844u; // actually g_TicksPerTurn (0x0034b2d2); kept as alias
inline constexpr uint32_t kPdxTaskPoolPtr             = 0x0384a800u; // CPdxTaskPool* (worker count at +0x6c8, verified 0x0034b2ea)
inline constexpr uint32_t kPdxTaskPoolWorkersOff      = 0x6c8u;      // int32_t worker threads (>0 => parallel enabled)
inline constexpr uint32_t kLoggerSingletonObj         = 0x02adc1d0u; // 0x01d0b900+7+0xdd08c9
inline constexpr uint32_t kEmptyStrObj                = 0x02a357b0u; // 0x002d8713+7+0x275d096
inline constexpr uint32_t kGlobalFowOffFlag           = 0x02a431fcu; // non-zero disables fog of war
inline constexpr uint32_t kGlobalFowModeInt           = 0x0335acdcu; // == 1 in Pass4
inline constexpr uint32_t kGlobalAiObserveFlag        = 0x02a431f3u;
inline constexpr uint32_t kShipRegenClampMinGlobal    = 0x03398bf0u;
inline constexpr uint32_t kShipHullRegenOocMult       = 0x03396970u;
inline constexpr uint32_t kShipShieldRegenOocMult     = 0x03396988u;
inline constexpr uint32_t kShipArmorRegenOocMult      = 0x03396990u;
inline constexpr uint32_t kShipHullTier0Global        = 0x03396830u;
inline constexpr uint32_t kShipHullTier1Global        = 0x03396818u;
inline constexpr uint32_t kShipHullTier2Global        = 0x03396820u;
inline constexpr uint32_t kShipHullTier3Global        = 0x03396810u;
inline constexpr uint32_t kRoleHullModTable           = 0x02a44d04u;
inline constexpr uint32_t kRoleArmorModTable          = 0x02a44d40u;
inline constexpr uint32_t kRoleShieldModTable         = 0x02a44d7cu;
inline constexpr uint32_t kCloakAlliesArrVtable       = 0x025835b0u; // 0x00c015ec+7+0x1981fbd

// Audited struct offsets
inline constexpr size_t   kPoolSlotsOff               = 0x18u;
inline constexpr size_t   kPoolCapOff                 = 0x20u;
inline constexpr size_t   kPoolMaxIdOff               = 0x24u;

inline constexpr size_t   kGalObjHandleOff            = 0x08u;
inline constexpr size_t   kGalObjFleetsDataOff        = 0x1268u;
inline constexpr size_t   kGalObjFleetsCountOff       = 0x1274u;
inline constexpr size_t   kGalObjStarbaseHandleOff    = 0x12f8u;
inline constexpr size_t   kGalObjOwnerHandleOff       = 0x1598u;

inline constexpr size_t   kCountryHandleOff           = 0x20u;
inline constexpr size_t   kCountryVisDataOff          = 0x60u;
inline constexpr size_t   kCountryVisLenOff           = 0x6cu;
inline constexpr size_t   kCountryRestrictDataOff     = 0xe0u;
inline constexpr size_t   kCountryRestrictCountOff    = 0xecu;
inline constexpr size_t   kCountrySysAccessArrOff     = 0x1f8u;
inline constexpr size_t   kCountryCloakDetectOff      = 0x1768u;
inline constexpr size_t   kCountryRevealSetOff        = 0x1f50u;
inline constexpr size_t   kCountryVisFleetsOff        = 0x1f70u;
inline constexpr size_t   kCountryBlockedDataOff      = 0x2c10u;
inline constexpr size_t   kCountryBlockedCountOff     = 0x2c1cu;
inline constexpr size_t   kCountryTypePtrOff          = 0x2f28u;
inline constexpr size_t   kCountryRelDataOff          = 0x3058u;
inline constexpr size_t   kCountryRelCountOff         = 0x3064u;
inline constexpr size_t   kCountryPlayerCountOff      = 0x361cu;
inline constexpr size_t   kCountryNewlyVisFleetsOff   = 0x3788u;
inline constexpr size_t   kCountryExtraVis1DataOff    = 0x3a68u;
inline constexpr size_t   kCountryExtraVis1CountOff   = 0x3a74u;

inline constexpr size_t   kFleetHandleOff             = 0x30u;
inline constexpr size_t   kFleetModDirtyFlagsOff      = 0x2a0u;
inline constexpr size_t   kFleetPowerOff              = 0x308u;
inline constexpr size_t   kFleetShipDataOff           = 0x320u;
inline constexpr size_t   kFleetShipCountOff          = 0x32cu;
inline constexpr size_t   kFleetOwnerHandleOff        = 0x448u;
inline constexpr size_t   kFleetSysHandleOff          = 0x5a8u;
inline constexpr size_t   kFleetStateEnumOff          = 0x690u;
inline constexpr size_t   kFleetCombatFlagOff         = 0x7b4u;
inline constexpr size_t   kFleetCombatObjPtrOff       = 0x810u;
inline constexpr size_t   kFleetFlagsOff              = 0x1268u;
inline constexpr size_t   kFleetStateByteOff          = 0x1280u;
inline constexpr size_t   kFleetCloakPtrOff           = 0x12b8u;
inline constexpr size_t   kFleetDisabledCountOff      = 0x1340u;
inline constexpr size_t   kFleetMiaCountOff           = 0x134cu;

inline constexpr size_t   kShipHandleOff              = 0x18u;
inline constexpr size_t   kShipFlagsOff               = 0x510u;
inline constexpr size_t   kShipDesignOff              = 0x518u;
inline constexpr size_t   kShipDesignSizeIdxOff       = 0xa44u;
inline constexpr size_t   kShipFleetHandleOff         = 0xa58u;
inline constexpr size_t   kShipCurHullOff             = 0xb00u;
inline constexpr size_t   kShipCurShieldOff           = 0xb08u;
inline constexpr size_t   kShipCurArmorOff            = 0xb10u;
inline constexpr size_t   kShipShieldDelayOff         = 0xb1cu;
inline constexpr size_t   kShipModNodeDirtyOff        = 0xc40u;
inline constexpr size_t   kShipRepairTimerOff         = 0xd98u;
inline constexpr size_t   kShipMaxHullOff             = 0xfb8u;
inline constexpr size_t   kShipMaxShieldOff           = 0xfc0u;
inline constexpr size_t   kShipMaxArmorOff            = 0xfc8u;
inline constexpr size_t   kShipArmorCapRatioOff       = 0xfd8u;
inline constexpr size_t   kShipHullRegenOff           = 0x1028u;
inline constexpr size_t   kShipArmorRegenOff          = 0x1030u;
inline constexpr size_t   kShipShieldRegenOff         = 0x1038u;
inline constexpr size_t   kShipStatsDirtyOff          = 0x132au;

inline constexpr size_t   kModDefStride               = 0xb0u;
inline constexpr size_t   kModDefCatOff               = 0x9cu;
inline constexpr size_t   kModDefFlagsOff             = 0xa8u;

inline constexpr int64_t  kFixedPointOne              = 100000LL;

} // namespace s5_daily_rva

struct S5DailyVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

struct S5DailyStatsSnapshot {
    bool     enabled                   = false;
    bool     installed                 = false;
    uint32_t hooks_ok                  = 0;
    uint32_t hooks_failed              = 0;
    uint32_t worker_threads            = 0;
    bool     has_avx2                  = false;
    bool     verify_enabled            = false;

    // S5A: Serial Fast-Skips & Dead Code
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

    // S5B: Fused Ship Regen & Power/MaxHP
    uint64_t regen_all_fast            = 0;
    uint64_t regen_all_fallback        = 0;
    uint64_t calc_power_fast           = 0;
    uint64_t calc_power_fallback       = 0;
    uint64_t hsa_carry_hits            = 0;
    uint64_t hsa_carry_misses          = 0;

    // S5C: Fleet Parallel LPT + RecalcStats Dedup
    uint64_t fleet_par_lpt_batches     = 0;
    uint64_t fleet_par_fleets_run      = 0;
    uint64_t ship_recalc_dedup_skips   = 0;
    uint64_t ship_recalc_dedup_runs    = 0;

    // S5D: Zero-RFO CModifier + Leaf MarkDirty
    uint64_t mod_add_calls             = 0;
    uint64_t mod_entry_calls           = 0;
    uint64_t mod_copy_scaled_calls     = 0;
    uint64_t mod_clone_children_calls  = 0;
    uint64_t mod_mark_dirty_leaf_skips = 0;
    uint64_t mod_mark_dirty_full_runs  = 0;

    // S5E: Sensor / Cloak / Access Overhaul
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

    // Shadow verification (MTS_S5_DAILY_VERIFY=1)
    uint64_t verify_checks             = 0;
    uint64_t verify_mismatches         = 0;
};

// ============================================================================
// Pure Core Algorithms (shared directly with mt/test/test_s5_daily.cpp)
// ============================================================================

bool    s5_daily_cpu_supports_avx2();
int64_t s5_fixed_mul_exact(int64_t a, int64_t b) noexcept;
int64_t s5_to_q7_exact(int64_t v) noexcept;
int32_t s5_mod_find_id_avx2(const int32_t* ids, int32_t count, int32_t target, bool use_avx2) noexcept;

// Pure 3-bucket LPT ordering: returns indices sorted heavy -> medium -> light.
void s5_build_lpt_bucket_order(
    const uint32_t* weights,
    int32_t         begin,
    int32_t         end,
    uint32_t        heavy_thresh,
    uint32_t        med_thresh,
    std::vector<int32_t>& out_order,
    size_t*         out_heavy_count);

// Pure sparse cloak detection merge: merges self + ally sparse (sys_h, strength) lists
// into deduplicated max-per-system output.
struct S5CloakEntry {
    uint32_t sys_h;
    int32_t  strength;
};

void s5_cloak_sparse_merge_pure(
    const std::vector<const std::vector<S5CloakEntry>*>& sources,
    std::vector<uint32_t>& stamp,
    std::vector<int32_t>&  best_val,
    std::vector<uint32_t>& best_handle,
    uint32_t&              cur_gen,
    std::vector<S5CloakEntry>& out_merged);

// Pure S5DailyWorkerPool stress self-test (including alternating worker widths).
bool run_s5_daily_pool_selftest(uint32_t num_threads, uint32_t num_batches, uint32_t items_per_batch);

// Verify-table & stats accessors
size_t               get_s5_daily_verify_table(const S5DailyVerifyEntry** out_entries);
S5DailyStatsSnapshot get_opt_s5_daily_stats();

// Standard Stage 5 MtModule Entry Points
OptModuleResult init_opt_s5_daily(const MtContext& ctx);
void            shutdown_opt_s5_daily(bool process_terminating);
void            append_opt_s5_daily_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
