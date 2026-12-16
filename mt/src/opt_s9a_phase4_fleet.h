#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::s9 {

// ============================================================================
// Stage 9A Module: MicroUpdate Phase 4 Fleet Combat Target-Cache Construction,
//                  Average Combat Range Memoization & Parallel Primary Target
//                  Scoring (opt_s9a_phase4_fleet)
// ============================================================================
// Audited against Stellaris v4.6.2 "Corona Borealis" (9281),
// ImageBase 0x140000000, TimeDateStamp 0x6b12a621.
//
// Targets the 23.11% Main-Thread wall-clock hotspot in MicroUpdate Phase 4
// during large fleet battles (e.g. 96 fleets, 6,302 ships in a single solar
// system, previously 100% single-threaded on the Main Thread) via 6 clean
// .pdata-ENTRY function prologue detours with ZERO RVA or byte-range overlap
// across all Stage 3A-8 modules and sibling Stage 9 modules (S9B, S9C, S9D):
//
//   1. S9A1  (0x00bb60b0 — BuildCombatTargetCache, 5.57% Main Inclusive):
//      - Within a single Phase-4 pass (tracked via (subtick, date_ticks,
//        g_FleetCombatBuffMap.count) and invalidated on any [fleet+0x1224]
//        combat order execution), caches prototype SCombatTargetCache builds
//        keyed by (CGalacticObject*, owner_handle, controller_handle) plus an
//        exact per-system-fleet combat/hostility state vector.
//      - Clones matching caches for same-empire fleets in O(N_ships) L2/L3 memcpy
//        while updating each STargetInfo64's exact fleet-relative Manhattan
//        distance (+0x30: |fleet_x - ship_x| + |fleet_y - ship_y|) and
//        per-fleet indiscriminate-ship arr4 (+0x60), reducing 96 full 12,604-
//        entity scans to 6 (93.75% cache hit rate in 6-empire 96-fleet combat).
//
//   2. S9A2  (0x00bb9ab0 — BuildCombatTargetCache_ParallelFor, 4.76% Main):
//      - Eliminates the N_sys_ships redundant g_pNullShip (0xFFFFFFFF handle)
//        evaluations caused by vanilla 0x00bb60b0's pre-sized dummy prefix:
//        evaluates 1 dummy slot via orig_target_cache_parallel_for and
//        broadcasts the 64B STargetInfo64 + 64B STargetAttr64 across the
//        dummy prefix before dispatching only the real combat ship slice.
//
//   3. S9A3  (0x00e95320 — CFleetCombatComponent::MicroUpdate, 23.07% Main):
//      - Scoped Phase-4 simulation epoch guard proving zero concurrent ship
//        hull/shield/alive/weapon/coordinate mutation while Phase 4 runs,
//        ensuring out-of-phase UI tooltip callers always read live ship state.
//
//   4. S9A4  (0x00e9ad60 — CFleetCombatComponent::GetAverageCombatRange, 5.10%):
//      - O(1) generation-stamped per-Phase-4 memoization table keyed by
//        (fleet_handle, ship_count, ships_data_ptr), eliminating the quadratic
//        O(F^2 * S) recomputation in 0x00e958d0..0x00e9593c (7,872 fleet-wide
//        ship+CModifier scans -> 96 scans, 98.8% hit rate).
//
//   5. S9A5a (0x00bb7720 — PickShipPrimaryCombatTarget, 20.07% Main) &
//      S9A5b (0x00bb7bd0 — ScorePrimaryCombatTarget, 19.15% Main, 0% Worker):
//      - Pre-resolves each unique combat ship once per Phase-4 sub-tick into
//        S9aShipHotEntry (eliminating millions of g_pShipPool/g_pGalObjPool
//        chases, virtual IsAlive/GetCoord calls, 0x00dd3500 hull divisions,
//        and collapsing the O(N_fleet_ships) escort-screening loop at
//        0x00bb7f21..0x00bb7fbd into an O(1) precomputed fleet minimum).
//      - Packs per-slice target invariants (including fleet-relative Term-2
//        dist_factor and Term-3 attr_mult) into a contiguous 64B-aligned
//        L2-resident S9aDenseCandidate stream shared across all ships of the
//        same fleet, and parallelizes candidate base-score evaluation across a
//        topology-aware worker pool (capped by mts_cap_helper_pool_threads)
//        when N >= MTS_S9A_PAR_MIN_TARGETS (default 256), followed by a strict
//        index-ordered sequential reduction preserving 100% bit-exact CRandom
//        state ([0x033660d8]/[0x0339af80]), sticky/history multipliers, and
//        first-index tie-breaking.
//
// Environment toggles:
//   MTS_OPT_S9_COMBAT=1            (Stage 9 umbrella switch, default 0)
//   MTS_OPT_S9A_PHASE4=1           (Stage 9A switch, default 1 when S9 enabled)
//   MTS_OPT_S9A_TARGET_CACHE=1     (S9A1 0x00bb60b0 + S9A2 0x00bb9ab0, default 1)
//   MTS_OPT_S9A_AVG_RANGE=1        (S9A4 0x00e9ad60, default 1)
//   MTS_OPT_S9A_TARGET_SCORE=1     (S9A5a 0x00bb7720 + S9A5b 0x00bb7bd0, default 1)
//   MTS_S9A_SLOT_RNG=1            (experimental single-player stream, requires BATCH, default 0)
//   MTS_OPT_S9A_BATCH=1            (experimental score reuse and indexed RNG, default 0)
//   MTS_S9A_PAR_MIN_TARGETS=256    (Parallel candidate threshold in 0x00bb7720)
//   MTS_S9A_THREADS=0              (0 = auto topology + mts_cap_helper_pool_threads)
//   MTS_S9_COMBAT_VERIFY=0|1|N|all (Live shadow-verifier against orig_*, default 0)
// ============================================================================

namespace s9a_rva {

// Exclusive Stage 9A .pdata-ENTRY detour targets (6 sites, 0 cross-module overlap)
inline constexpr uint32_t kS9aBuildCombatTargetCache      = 0x00bb60b0u; // S9A1
inline constexpr uint32_t kS9aTargetCacheParallelFor      = 0x00bb9ab0u; // S9A2
inline constexpr uint32_t kS9aFleetCombatMicroUpdate      = 0x00e95320u; // S9A3
inline constexpr uint32_t kS9aFleetGetAvgCombatRange      = 0x00e9ad60u; // S9A4
inline constexpr uint32_t kS9aPickShipPrimaryTarget       = 0x00bb7720u; // S9A5a
inline constexpr uint32_t kS9aScorePrimaryTarget          = 0x00bb7bd0u; // S9A5b

// Audited read-only engine helpers (called directly, NEVER hooked)
inline constexpr uint32_t kS9aFnCombatCacheDtor           = 0x002ef350u; // void(SCombatTargetCache*)
inline constexpr uint32_t kS9aFnGetShipSizeDef            = 0x003b02f0u; // const void*(const void* ship_518)
inline constexpr uint32_t kS9aFnResolveTargetIface        = 0x009b0730u; // void*(int32_t type, uint32_t id)
inline constexpr uint32_t kS9aFnFleetIsFriendly           = 0x00bb7270u; // uint8_t(const void* f1, const void* f2)
inline constexpr uint32_t kS9aFnShipGetFleet              = 0x00dc4380u; // void*(const void* ship)
inline constexpr uint32_t kS9aFnGetRandomInt              = 0x01c3e010u; // uint32_t(const char* file, int32_t line)
inline constexpr uint32_t kS9aFnGetThreadSyncState        = 0x01cefb10u; // const uint8_t*()
inline constexpr uint32_t kS9aFnOperatorDelete            = 0x021ecddcu; // void(void*)
inline constexpr uint32_t kS9aFnOperatorNew               = 0x021ecde4u; // void*(size_t)

// Audited vtables & read-only strings
inline constexpr uint32_t kS9aVtblPdxArrayU32             = 0x024e8370u;
inline constexpr uint32_t kS9aVtblCombatTargetRef         = 0x02528b70u;
inline constexpr uint32_t kS9aVtblCoordinate              = 0x02534610u;
inline constexpr uint32_t kS9aVtblPdxArrayTargetAttr64    = 0x02537ef0u;
inline constexpr uint32_t kS9aVtblPdxArrayTargetInfo64    = 0x02537f10u;
inline constexpr uint32_t kS9aStrTargetingCpp             = 0x025b6700u;

// Audited engine globals
inline constexpr uint32_t kS9aGblInParallelBlock          = 0x02a42688u; // uint8_t
inline constexpr uint32_t kS9aGblAttackAllFleets          = 0x02a431a0u; // uint8_t
inline constexpr uint32_t kS9aGblFleetPool                = 0x03357ba0u; // CEntityPool<CFleet>*
inline constexpr uint32_t kS9aGblNullTargetIface          = 0x03357cb0u; // void*
inline constexpr uint32_t kS9aGblNullCountry              = 0x03358118u; // CCountry*
inline constexpr uint32_t kS9aGblNullFleet                = 0x03358130u; // CFleet*
inline constexpr uint32_t kS9aGblNullShip                 = 0x033587a8u; // CShip*
inline constexpr uint32_t kS9aGblNullGalObj               = 0x03359b80u; // CGalacticObject*
inline constexpr uint32_t kS9aGblGameState                = 0x03359b98u; // CGameState*
inline constexpr uint32_t kS9aGblShipPool                 = 0x0335a1c8u; // CEntityPool<CShip>*
inline constexpr uint32_t kS9aGblCountryPool              = 0x0335a1e8u; // CEntityPool<CCountry>*
inline constexpr uint32_t kS9aGblGalObjPool               = 0x0335a398u; // CEntityPool<CGalacticObject>*
inline constexpr uint32_t kS9aGblRandomCount              = 0x033660d8u; // uint32_t
inline constexpr uint32_t kS9aGblRandomSeed               = 0x033660dcu; // uint32_t

// Combat targeting fixed-point defines (scale = 100000)
inline constexpr uint32_t kS9aDefEscortSizeDiffMin        = 0x03397d90u; // int64_t (0x00bb7f11)
inline constexpr uint32_t kS9aDefEscortAttackerSizeMin    = 0x03397d98u; // int64_t (0x00bb7efd)
inline constexpr uint32_t kS9aDefNoShieldMult             = 0x03397da0u; // int64_t (0x00bb83b4)
inline constexpr uint32_t kS9aDefShieldedSpecMult         = 0x03397da8u; // int64_t (0x00bb83d9)
inline constexpr uint32_t kS9aDefLowHullMult              = 0x03397db0u; // int64_t (0x00bb8325)
inline constexpr uint32_t kS9aDefDistFactorFloor          = 0x03397db8u; // int64_t (0x00bb81e4)
inline constexpr uint32_t kS9aDefDistPenaltyWeight        = 0x03397dc0u; // int64_t (0x00bb8158)
inline constexpr uint32_t kS9aDefSizeDiffWeight           = 0x03397dc8u; // int64_t (0x00bb7fbf)
inline constexpr uint32_t kS9aDefAttackerSizeScale        = 0x03397dd0u; // int64_t (0x00bb7e47)
inline constexpr uint32_t kS9aDefLowHullThreshold         = 0x03397dd8u; // int64_t (0x00bb830f)
inline constexpr uint32_t kS9aDefTargetSizeWeight         = 0x03397de0u; // int64_t (0x00bb7d63)
inline constexpr uint32_t kS9aDefTargetSizeCap            = 0x03397de8u; // int64_t (0x00bb7d71)
inline constexpr uint32_t kS9aDefRandomJitterWeight       = 0x03397df8u; // int64_t (0x00bb8481)
inline constexpr uint32_t kS9aDefStickyTargetMult         = 0x03397e00u; // int64_t (0x00bb79b1)
inline constexpr uint32_t kS9aDefHistoryTargetMult        = 0x03397e10u; // int64_t (0x00bb7ac9)

// CRandom mirror & debug flags
inline constexpr uint32_t kS9aGblRandomCountMirror        = 0x0339af80u; // uint32_t
inline constexpr uint32_t kS9aGblRandomAllowUnsync        = 0x0339b061u; // uint8_t
inline constexpr uint32_t kS9aGblRandomStackLog           = 0x0339b062u; // uint8_t
inline constexpr uint32_t kS9aGblRandomFileLog            = 0x0339b063u; // uint8_t
inline constexpr uint32_t kS9aGblRandomCheckThreadSync    = 0x0339b400u; // uint8_t
inline constexpr uint32_t kS9aGblFleetCombatBuffMap       = 0x03747140u; // Robin-Hood hash map (+0x10 count)

// Audited struct offsets
inline constexpr size_t   kPoolSlotsOff                   = 0x18u;
inline constexpr size_t   kPoolCapOff                     = 0x20u;
inline constexpr uint32_t kHandleIndexMask                = 0x00FFFFFFu;

inline constexpr size_t   kGameStateSubtickOff            = 0x08u;
inline constexpr size_t   kGameStateDateTicksOff          = 0xc0u;
inline constexpr size_t   kGameStateDayCounterOff         = 0xc4u;

inline constexpr size_t   kGalObjHandleOff                = 0x08u;
inline constexpr size_t   kGalObjFleetsDataOff            = 0x1268u;
inline constexpr size_t   kGalObjFleetsCntOff             = 0x1274u;

inline constexpr size_t   kFleetHandleOff                 = 0x30u;
inline constexpr size_t   kFleetCoordIfaceOff             = 0x38u;
inline constexpr size_t   kFleetShipsDataOff              = 0x320u;
inline constexpr size_t   kFleetShipsCntOff               = 0x32cu;
inline constexpr size_t   kFleetOwnerHandleOff            = 0x448u;
inline constexpr size_t   kFleetControllerHandleOff       = 0x44cu;
inline constexpr size_t   kFleetCurSysHandleOff           = 0x5a8u;
inline constexpr size_t   kFleetMoveStateOff              = 0x690u;
inline constexpr size_t   kFleetCombatCompOff             = 0x798u;
inline constexpr size_t   kFleetCombatEnemiesDataOff      = 0x7a8u;
inline constexpr size_t   kFleetCombatEnemiesCntOff       = 0x7b4u;
inline constexpr size_t   kFleetCombatPtrOff              = 0x810u;
inline constexpr size_t   kFleetCombatActionsCntOff       = 0x1224u;
inline constexpr size_t   kFleetCloakFlagsOff             = 0x1278u;
inline constexpr size_t   kFleetDisengagedCntAOff         = 0x1340u;
inline constexpr size_t   kFleetDisengagedCntBOff         = 0x134cu;

inline constexpr size_t   kFleetCombatCompOwnerFleetOff   = 0x78u;

inline constexpr size_t   kShipHandleOff                  = 0x18u;
inline constexpr size_t   kShipTargetableIfaceOff         = 0x20u;
inline constexpr size_t   kShipFlags510Off                = 0x510u;
inline constexpr size_t   kShipComponentsIfaceOff         = 0x518u;
inline constexpr size_t   kShipCurShieldOff               = 0x5e8u;
inline constexpr size_t   kShipCombatSizeValOff           = 0x628u; // 0x518 + 0x110
inline constexpr size_t   kShipAttackerSize8A8Off         = 0x8a8u;
inline constexpr size_t   kShipShieldSpecByte980Off       = 0x980u;
inline constexpr size_t   kShipDesignSizeIdxOff           = 0xa44u; // 0x518 + 0x52c
inline constexpr size_t   kShipFleetHandleOff             = 0xa58u;
inline constexpr size_t   kShipCurHullOff                 = 0xb00u;
inline constexpr size_t   kShipPrimaryTargetTypeOff       = 0xf00u;
inline constexpr size_t   kShipPrimaryTargetIdOff         = 0xf04u;
inline constexpr size_t   kShipMaxHullOff                 = 0xfb8u;

inline constexpr size_t   kShipSizeTargetingValOff        = 0x6a8u;
inline constexpr int64_t  kFixedPointScale                = 100000LL;
inline constexpr int64_t  kFixedPointHundred              = 10000000LL;

} // namespace s9a_rva

// ============================================================================
// Audited Engine Data Structures
// ============================================================================

struct S9aPdxArrayRaw {
    uintptr_t vtable   = 0;
    void*     data     = nullptr;
    int32_t   capacity = 0;
    int32_t   size     = 0;
};
static_assert(sizeof(S9aPdxArrayRaw) == 0x18, "S9aPdxArrayRaw must be 24 bytes");

struct S9aCombatTargetCache {
    S9aPdxArrayRaw arr0;         // +0x00: hostile target indices (uint32_t)
    S9aPdxArrayRaw arr1;         // +0x18: friendly target indices (uint32_t)
    S9aPdxArrayRaw arr2;         // +0x30: same-owner target indices (uint32_t)
    S9aPdxArrayRaw arr3;         // +0x48: same-controller target indices (uint32_t)
    S9aPdxArrayRaw arr4;         // +0x60: combined arr0+arr1 indices when indiscriminate ship present
    S9aPdxArrayRaw target_infos; // +0x78: STargetInfo64 (64B each)
    S9aPdxArrayRaw target_attrs; // +0x90: STargetAttr64 (64B each)
    uint16_t       flags_a8 = 0; // +0xA8
    uint8_t        pad_aa[6]{};  // +0xAA..0xAF
};
static_assert(sizeof(S9aCombatTargetCache) == 0xB0, "S9aCombatTargetCache must be 0xB0 bytes");

struct S9aTargetInfo64 {
    const void* p_ship_size      = nullptr; // +0x00
    uintptr_t   coord_vtable     = 0;       // +0x08
    int64_t     x                = 0;       // +0x10
    int64_t     y                = 0;       // +0x18
    int64_t     z                = 0;       // +0x20
    uint32_t    gal_obj_handle   = 0;       // +0x28
    uint8_t     coord_b24        = 0;       // +0x2C
    uint8_t     coord_b25        = 0;       // +0x2D
    uint16_t    pad_2e           = 0;       // +0x2E
    int64_t     manhattan_dist   = 0;       // +0x30
    uint32_t    ship_handle      = 0;       // +0x38
    uint32_t    pad_3c           = 0;       // +0x3C
};
static_assert(sizeof(S9aTargetInfo64) == 0x40, "S9aTargetInfo64 must be 64 bytes");

struct S9aTargetAttr64 {
    uint8_t     raw_00[0x30]{};             // +0x00..0x2F
    int64_t     attr_mult_30     = 0;       // +0x30
    uint32_t    country_val_38   = 0;       // +0x38
    uint16_t    cloak_flags_3c   = 0;       // +0x3C
    uint16_t    pad_3e           = 0;       // +0x3E
};
static_assert(sizeof(S9aTargetAttr64) == 0x40, "S9aTargetAttr64 must be 64 bytes");

struct S9aCombatTargetSlice {
    const uint32_t*        idx_begin   = nullptr; // +0x00
    const uint32_t*        idx_end     = nullptr; // +0x08
    const S9aTargetInfo64* infos_begin = nullptr; // +0x10
    const S9aTargetInfo64* infos_end   = nullptr; // +0x18
    const S9aTargetAttr64* attrs_begin = nullptr; // +0x20
    const S9aTargetAttr64* attrs_end   = nullptr; // +0x28
};
static_assert(sizeof(S9aCombatTargetSlice) == 0x30, "S9aCombatTargetSlice must be 48 bytes");

struct S9aCombatTargetRef {
    uintptr_t vtable = 0;           // +0x00
    int32_t   type   = 0;           // +0x08 (0 = CShip, 3 = None)
    uint32_t  handle = 0xFFFFFFFFu; // +0x0C
};
static_assert(sizeof(S9aCombatTargetRef) == 0x10, "S9aCombatTargetRef must be 16 bytes");

struct S9aPhase4VerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

struct S9aPhase4StatsSnapshot {
    bool     enabled                        = false;
    bool     installed                      = false;
    bool     fast_teb_tls                   = false;
    uint32_t hooks_ok                       = 0;
    uint32_t hooks_failed                   = 0;
    uint32_t worker_threads                 = 0;
    uint32_t par_min_targets                = 0;

    // S9A1: BuildCombatTargetCache (0x00bb60b0)
    uint64_t target_cache_calls             = 0;
    uint64_t target_cache_proto_hits        = 0;
    uint64_t target_cache_proto_misses      = 0;
    uint64_t target_cache_null_calls        = 0;

    // S9A2: TargetCacheParallelFor (0x00bb9ab0)
    uint64_t par_for_calls                  = 0;
    uint64_t par_for_dummy_elided           = 0;

    // S9A3: FleetCombatMicroUpdate (0x00e95320)
    uint64_t fleet_micro_calls              = 0;
    uint64_t phase4_epochs                  = 0;

    // S9A4: GetAverageCombatRange (0x00e9ad60)
    uint64_t avg_range_calls                = 0;
    uint64_t avg_range_memo_hits            = 0;
    uint64_t avg_range_memo_misses          = 0;
    uint64_t avg_range_empty_fast           = 0;

    // S9A5a/S9A5b: PickShipPrimaryTarget (0x00bb7720) & ScorePrimaryTarget (0x00bb7bd0)
    uint64_t pick_target_calls              = 0;
    uint64_t pick_target_sticky_skips       = 0;
    uint64_t pick_target_empty_slices       = 0;
    uint64_t pick_target_serial_sweeps      = 0;
    uint64_t pick_target_parallel_sweeps    = 0;
    uint64_t batch_picks                    = 0;
    uint64_t slot_applied                   = 0;
    uint64_t slot_previews                  = 0;
    uint64_t slot_changed                   = 0;
    uint64_t slot_counter_errors            = 0;
    uint64_t batch_row_hits                 = 0;
    uint64_t dense_slice_rebuilds           = 0;
    uint64_t dense_slice_reuses             = 0;
    uint64_t ship_hot_populates             = 0;
    uint64_t candidates_evaluated           = 0;
    uint64_t direct_score_calls             = 0;

    // Shadow verification (MTS_S9_COMBAT_VERIFY)
    uint64_t verify_limit                   = 0;
    uint64_t verify_checks                  = 0;
    uint64_t verify_mismatches              = 0;
};

// ============================================================================
// Pure Testable Kernels & Hermetic Test Harness Hooks
// ============================================================================

// Bit-exact Clausewitz CFixedPoint (scale = 100000) multiply & divide matching
// 0x00bb7d80..0x00bb7e0b and 0x00bb8074..0x00bb813f across all 64-bit inputs.
int64_t  s9a_fixed_mul_exact(int64_t a, int64_t b) noexcept;
int64_t  s9a_fixed_div_exact(int64_t num, int64_t den) noexcept;

// Bit-exact Manhattan distance matching 0x00bb5fc0 (+0xae..+0xd8) two's-complement
// SF/neg semantics across all 64-bit coordinate values.
int64_t  s9a_exact_manhattan(int64_t fx, int64_t fy, int64_t sx, int64_t sy) noexcept;

// Bit-exact closed-form Clausewitz counter PRNG matching 0x01c3e079..0x01c3e0d2.
uint32_t s9a_eval_random_at(uint32_t seed, uint32_t count) noexcept;

// Bit-exact 0x00bb5de0 (ship combat size / 100.0 fixed-point) evaluation.
int64_t  s9a_compute_ship_combat_val_div100(int64_t raw_val_628) noexcept;

// Parses MTS_S9_COMBAT_VERIFY ("0"/"" -> 0, "1"/"true"/"on"/"all" -> UINT64_MAX, "N" -> N).
uint64_t parse_s9a_verify_limit(const wchar_t* value) noexcept;

// Optional hermetic mock environment overrides for unit testing live detours
// without requiring a live Stellaris game session in memory.
struct S9aTestMockEnv {
    uint8_t* const*       p_game_state              = nullptr;
    const uint8_t* const* p_ship_pool               = nullptr;
    void* const*          p_null_ship               = nullptr;
    const uint8_t* const* p_fleet_pool              = nullptr;
    void* const*          p_null_fleet              = nullptr;
    const uint8_t* const* p_country_pool            = nullptr;
    void* const*          p_null_country            = nullptr;
    const uint8_t* const* p_galobj_pool             = nullptr;
    void* const*          p_null_galobj             = nullptr;
    void* const*          p_null_target_iface       = nullptr;
    const uint8_t*        p_combat_buff_map         = nullptr;
    const uint8_t*        p_in_parallel_block       = nullptr;
    const uint8_t*        p_attack_all_fleets       = nullptr;

    uint32_t*             p_rng_count               = nullptr;
    const uint32_t*       p_rng_seed                = nullptr;
    uint32_t*             p_rng_count_mirror        = nullptr;
    const uint8_t*        p_rng_allow_unsync        = nullptr;
    const uint8_t*        p_rng_stack_log           = nullptr;
    const uint8_t*        p_rng_file_log            = nullptr;
    const uint8_t*        p_rng_check_thread_sync   = nullptr;

    const int64_t*        p_def_escort_diff_min     = nullptr;
    const int64_t*        p_def_escort_atk_min      = nullptr;
    const int64_t*        p_def_no_shield_mult      = nullptr;
    const int64_t*        p_def_shielded_spec_mult  = nullptr;
    const int64_t*        p_def_low_hull_mult       = nullptr;
    const int64_t*        p_def_dist_factor_floor   = nullptr;
    const int64_t*        p_def_dist_penalty_weight = nullptr;
    const int64_t*        p_def_size_diff_weight    = nullptr;
    const int64_t*        p_def_atk_size_scale      = nullptr;
    const int64_t*        p_def_low_hull_thresh     = nullptr;
    const int64_t*        p_def_target_size_weight  = nullptr;
    const int64_t*        p_def_target_size_cap     = nullptr;
    const int64_t*        p_def_rng_jitter_weight   = nullptr;
    const int64_t*        p_def_sticky_target_mult  = nullptr;
    const int64_t*        p_def_history_target_mult = nullptr;

    uintptr_t             va_vtbl_pdx_array_u32     = 0;
    uintptr_t             va_vtbl_target_ref        = 0;
    uintptr_t             va_vtbl_coordinate        = 0;
    uintptr_t             va_vtbl_pdx_array_info64  = 0;
    uintptr_t             va_vtbl_pdx_array_attr64  = 0;
    const char*           va_str_targeting_cpp      = nullptr;

    void*                 fn_operator_new           = nullptr;
    void*                 fn_operator_delete        = nullptr;
    void*                 fn_combat_cache_dtor      = nullptr;
    void*                 fn_get_ship_size_def      = nullptr;
    void*                 fn_resolve_target_iface   = nullptr;
    void*                 fn_ship_get_fleet         = nullptr;
    void*                 fn_get_random_int         = nullptr;
    void*                 fn_get_thread_sync_state  = nullptr;
};

void configure_s9a_test_mock_env(const S9aTestMockEnv* env) noexcept;

// ============================================================================
// Stage 9A Module Lifecycle, Verify Table & Telemetry Entry Points
// ============================================================================

size_t                 get_s9a_phase4_fleet_verify_table(const S9aPhase4VerifyEntry** out_entries) noexcept;
S9aPhase4StatsSnapshot get_s9a_phase4_fleet_stats() noexcept;
void                   reset_s9a_phase4_fleet_stats() noexcept;

OptModuleResult init_s9a_phase4_fleet(const MtContext& ctx);
void            shutdown_s9a_phase4_fleet(bool process_terminating);
void            append_s9a_phase4_fleet_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts::s9
