#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s9a_phase4_fleet.h"

#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <memory>
#include <new>
#include <vector>
#include <windows.h>

namespace mts::s9 {

namespace {

// ============================================================================
// Audited 12-Byte Prologue Signatures (Stellaris v4.6.2 9281, TS=0x6b12a621)
// ============================================================================

constexpr uint8_t kSigS9aBuildCombatTargetCache[12] = {
    0x48, 0x8b, 0xc4, 0x48, 0x89, 0x50, 0x10, 0x48, 0x89, 0x48, 0x08, 0x55
};
constexpr uint8_t kSigS9aTargetCacheParallelFor[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x4c, 0x89
};
constexpr uint8_t kSigS9aFleetCombatMicroUpdate[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
};
constexpr uint8_t kSigS9aFleetGetAvgCombatRange[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x56, 0x57
};
constexpr uint8_t kSigS9aPickShipPrimaryTarget[12] = {
    0x48, 0x89, 0x54, 0x24, 0x10, 0x48, 0x89, 0x4c, 0x24, 0x08, 0x55, 0x57
};
constexpr uint8_t kSigS9aScorePrimaryTarget[12] = {
    0x4c, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89, 0x54, 0x24, 0x10, 0x53, 0x57
};

constexpr S9aPhase4VerifyEntry kS9aVerifyTable[] = {
    {
        "S9A1_BuildCombatTargetCache",
        s9a_rva::kS9aBuildCombatTargetCache,
        kSigS9aBuildCombatTargetCache,
        sizeof(kSigS9aBuildCombatTargetCache),
        false
    },
    {
        "S9A2_TargetCacheParallelFor",
        s9a_rva::kS9aTargetCacheParallelFor,
        kSigS9aTargetCacheParallelFor,
        sizeof(kSigS9aTargetCacheParallelFor),
        false
    },
    {
        "S9A3_FleetCombatMicroUpdate",
        s9a_rva::kS9aFleetCombatMicroUpdate,
        kSigS9aFleetCombatMicroUpdate,
        sizeof(kSigS9aFleetCombatMicroUpdate),
        false
    },
    {
        "S9A4_FleetGetAvgCombatRange",
        s9a_rva::kS9aFleetGetAvgCombatRange,
        kSigS9aFleetGetAvgCombatRange,
        sizeof(kSigS9aFleetGetAvgCombatRange),
        false
    },
    {
        "S9A5a_PickShipPrimaryTarget",
        s9a_rva::kS9aPickShipPrimaryTarget,
        kSigS9aPickShipPrimaryTarget,
        sizeof(kSigS9aPickShipPrimaryTarget),
        false
    },
    {
        "S9A5b_ScorePrimaryTarget",
        s9a_rva::kS9aScorePrimaryTarget,
        kSigS9aScorePrimaryTarget,
        sizeof(kSigS9aScorePrimaryTarget),
        false
    },
};

// ============================================================================
// Engine Function Pointer Typedefs (Windows x64 __fastcall)
// ============================================================================

using BuildCombatTargetCacheFn = S9aCombatTargetCache* (__fastcall*)(S9aCombatTargetCache* out, uint8_t* fleet);
using TargetCacheParallelForFn = void                  (__fastcall*)(void* range_desc, void* closure);
using FleetCombatMicroUpdateFn = void                  (__fastcall*)(void* comp, const S9aCombatTargetCache* cache);
using FleetGetAvgCombatRangeFn = int64_t*              (__fastcall*)(void* comp, int64_t* out_range);
using PickShipPrimaryTargetFn  = S9aCombatTargetRef*   (__fastcall*)(
    void*                       target_history,
    S9aCombatTargetRef*         out_ref,
    uint8_t*                    attacker,
    const S9aCombatTargetSlice* slice);
using ScorePrimaryTargetFn     = uint8_t               (__fastcall*)(
    uint8_t*               attacker,
    const S9aTargetInfo64* info,
    const S9aTargetAttr64* attr,
    int64_t*               out_score,
    uint8_t                use_random_jitter);

using OperatorNewFn            = void*          (__fastcall*)(size_t sz);
using OperatorDeleteFn         = void           (__fastcall*)(void* ptr);
using CombatCacheDtorFn        = void           (__fastcall*)(S9aCombatTargetCache* cache);
using GetShipSizeDefFn         = const uint8_t* (__fastcall*)(const void* ship_518);
using ResolveTargetIfaceFn     = uint8_t*       (__fastcall*)(int32_t type, uint32_t id);
using ShipGetFleetFn           = uint8_t*       (__fastcall*)(const void* ship);
using GetRandomIntFn           = uint32_t       (__fastcall*)(const char* file, int32_t line);
using GetThreadSyncStateFn     = const uint8_t* (__fastcall*)();

using VfnBoolObjFn             = uint8_t        (__fastcall*)(const void* obj);
using VfnGetPtrFn              = const uint8_t* (__fastcall*)(const void* obj);

// ============================================================================
// Topology-Aware Persistent Helper Worker Pool (Lazy Start, 0 Static TLS)
// ============================================================================

class S9aWorkerPool {
public:
    using TaskFn = void (*)(void* ctx, uint32_t worker_idx, uint32_t num_workers) noexcept;

    void configure(uint32_t total_threads, uint64_t affinity_mask) noexcept {
        total_threads_ = std::clamp(total_threads, 1u, kMaxThreads);
        affinity_mask_ = affinity_mask;
    }

    uint32_t total_threads() const noexcept { return total_threads_; }

    uint32_t active_threads() const noexcept {
        return started_.load(std::memory_order_acquire) ? active_total_ : total_threads_;
    }

    void ensure_started() noexcept {
        if (started_.load(std::memory_order_acquire)) return;
        AcquireSRWLockExclusive(&lock_);
        if (!started_.load(std::memory_order_relaxed) && !stopping_.load(std::memory_order_acquire)) {
            const uint32_t bg_count = (total_threads_ > 1u) ? (total_threads_ - 1u) : 0u;
            workers_.reserve(bg_count);
            for (uint32_t i = 0; i < bg_count; ++i) {
                auto* arg = new (std::nothrow) WorkerArg{ this, i + 1u };
                if (!arg) break;
                HANDLE h = CreateThread(nullptr, 65536u, &S9aWorkerPool::thread_proc, arg, 0, nullptr);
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

    void run_parallel(TaskFn fn, void* ctx, uint32_t max_workers) noexcept {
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

        // The scratch lock serializes submitters. Publish width and generation as
        // one ticket. An excluded helper can skip any number of jobs without
        // reading their stack contexts or acknowledging a later job by mistake.
        job_fn_  = fn;
        job_ctx_ = ctx;
        const uint64_t next = (ticket_.load(std::memory_order_relaxed) & ~kWidthMask) + kStep;

        const uint64_t ticket = next | n;
        AcquireSRWLockExclusive(&lock_);
        ticket_.store(ticket, std::memory_order_release);
        // The lock pairs this publication with the final check before sleeping.
        if (sleeping_mask_ != 0u) {
            for (uint32_t i = 1u; i < n; ++i) {
                if (sleeping_mask_ & (1u << i)) WakeConditionVariable(&wake_[i - 1u]);
            }
        }
        ReleaseSRWLockExclusive(&lock_);

        // Main thread runs slice 0 concurrently with background workers 1..n-1
        fn(ctx, 0u, n);

        uint32_t spin = 0u;
        for (uint32_t i = 1u; i < n; ++i) {
            while (done_[i - 1u].value.load(std::memory_order_acquire) != ticket) {
                if (spin < 512u) {
                    _mm_pause();
                    ++spin;
                } else {
                    SwitchToThread();
                }
            }
        }
    }

    void shutdown(bool process_terminating) noexcept {
        if (process_terminating || !started_.load(std::memory_order_acquire)) return;
        AcquireSRWLockExclusive(&lock_);
        stopping_.store(true, std::memory_order_release);
        for (uint32_t i = 1u; i < active_total_; ++i) {
            WakeConditionVariable(&wake_[i - 1u]);
        }
        ReleaseSRWLockExclusive(&lock_);
        for (HANDLE h : workers_) {
            WaitForSingleObject(h, 2000u);
            CloseHandle(h);
        }
        workers_.clear();
        ticket_.store(0u, std::memory_order_relaxed);
        for (auto& slot : done_) slot.value.store(0u, std::memory_order_relaxed);
        started_.store(false, std::memory_order_release);
        stopping_.store(false, std::memory_order_release);
        active_total_ = 1u;
    }

private:
    static constexpr uint32_t kMaxThreads = 16u;
    static constexpr uint64_t kStep = 32u; // Low five bits hold the total width (1..16).
    static constexpr uint64_t kWidthMask = kStep - 1u;

    static_assert(kMaxThreads <= kWidthMask && kMaxThreads <= 32u);

    struct WorkerArg {
        S9aWorkerPool* self;
        uint32_t       idx;
    };

    static DWORD WINAPI thread_proc(LPVOID lp) {
        auto* arg  = static_cast<WorkerArg*>(lp);
        auto* self = arg->self;
        const uint32_t my_idx = arg->idx;
        delete arg;

        uint64_t seen = 0u;
        const auto has_work = [my_idx, &seen](uint64_t ticket) {
            return ticket != seen && my_idx < (ticket & kWidthMask);
        };
        for (;;) {
            uint64_t ticket = self->ticket_.load(std::memory_order_acquire);
            // Spinning through a run of narrower jobs must still lead to parking.
            for (uint32_t s = 0u; !has_work(ticket) && s < 1024u; ++s) {
                _mm_pause();
                ticket = self->ticket_.load(std::memory_order_acquire);
            }
            if (!has_work(ticket)) {
                AcquireSRWLockExclusive(&self->lock_);
                self->sleeping_mask_ |= 1u << my_idx;
                ticket = self->ticket_.load(std::memory_order_acquire);
                while (!has_work(ticket) && !self->stopping_.load(std::memory_order_acquire)) {
                    SleepConditionVariableSRW(&self->wake_[my_idx - 1u], &self->lock_, INFINITE, 0);
                    ticket = self->ticket_.load(std::memory_order_acquire);
                }
                self->sleeping_mask_ &= ~(1u << my_idx);
                ReleaseSRWLockExclusive(&self->lock_);
            }
            if (self->stopping_.load(std::memory_order_acquire)) break;
            seen = ticket;
            self->job_fn_(self->job_ctx_, my_idx, static_cast<uint32_t>(ticket & kWidthMask));
            self->done_[my_idx - 1u].value.store(ticket, std::memory_order_release);
        }
        return 0;
    }

    std::atomic<uint64_t> ticket_{ 0u };
    TaskFn                job_fn_          = nullptr;
    void*                 job_ctx_         = nullptr;
    std::atomic<bool>     stopping_{ false };
    std::atomic<bool>     started_{ false };
    uint32_t              total_threads_   = 4u;
    uint32_t              active_total_    = 1u;
    uint64_t              affinity_mask_   = 0u;
    std::vector<HANDLE>   workers_;
    SRWLOCK               lock_            = SRWLOCK_INIT;
    uint32_t              sleeping_mask_   = 0u; // protected by lock_
    CONDITION_VARIABLE    wake_[kMaxThreads - 1u]{};

    // Each helper writes its own completion stamp. Keep independent writers on
    // separate cache lines so the last helper never queues on an atomic decrement.
    struct Completion {
        std::atomic<uint64_t> value{ 0u };
        uint8_t padding[64 - sizeof(value)]{};
    };
    Completion done_[kMaxThreads - 1u];
};

// ============================================================================
// Lazy Heap-Allocated Phase-4 Caches & L2-Resident Target Tables
// (0 bytes allocated in peacetime; 0 static thread_local bytes -> Issue #11)
// ============================================================================

constexpr uint8_t kCandAliveActive         = 1u << 0;
constexpr uint8_t kCandLowHull             = 1u << 1;
constexpr uint8_t kCandPositiveShield      = 1u << 2;
constexpr uint8_t kCandByte980Eq0A         = 1u << 3;
constexpr uint8_t kCandFleetHasShips       = 1u << 4;
constexpr uint8_t kCandExtremeValFallback  = 1u << 5;

constexpr int64_t kExtremeCombatValLimit   = (1LL << 60);

struct S9aRangeMemoSlot {
    uint32_t    epoch_gen    = 0;
    uint32_t    fleet_handle = 0xFFFFFFFFu;
    int32_t     ship_count   = -1;
    int32_t     pad          = 0;
    const void* ships_ptr    = nullptr;
    int64_t     avg_range    = 0;
};

struct S9aFleetMinSlot {
    uint32_t    epoch_gen    = 0;
    uint32_t    fleet_handle = 0xFFFFFFFFu;
    const void* fleet_ptr    = nullptr;
    int64_t     min_val      = 0;
    uint8_t     has_ships    = 0;
    uint8_t     has_extreme  = 0;
    uint8_t     pad[6]{};
};

struct S9aShipHotSlot {
    uint32_t    epoch_gen            = 0;
    uint32_t    ship_handle          = 0xFFFFFFFFu;
    const void* ship_ptr             = nullptr;
    const void* sys_ptr              = nullptr;
    const void* ship_size_ptr        = nullptr;
    int64_t     pre_size_score       = 0;
    int64_t     target_combat_val    = 0;
    int64_t     min_fleet_combat_val = 0;
    uint8_t     flags                = 0;
    uint8_t     occupied             = 0;
    uint8_t     pad[6]{};
};
static_assert(sizeof(S9aShipHotSlot) == 64, "S9aShipHotSlot must be 64 bytes");

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) S9aDenseCandidate {
    const void* ship_ptr             = nullptr; // +0x00
    const void* sys_ptr              = nullptr; // +0x08
    int64_t     pre_size_score       = 0;       // +0x10
    int64_t     target_combat_val    = 0;       // +0x18
    int64_t     min_fleet_combat_val = 0;       // +0x20
    int64_t     dist_factor          = 0;       // +0x28
    int64_t     attr_mult_30         = 0;       // +0x30
    uint32_t    ship_handle          = 0;       // +0x38
    uint8_t     flags                = 0;       // +0x3C
    uint8_t     pad[3]{};                       // +0x3D..0x3F
};
#pragma warning(pop)
static_assert(sizeof(S9aDenseCandidate) == 64, "S9aDenseCandidate must be 64 bytes");

struct S9aActiveFleetSnap {
    const void* ships_ptr    = nullptr; // +0x00 (8B)
    uint32_t    fleet_handle = 0;       // +0x08 (4B)
    uint32_t    owner_handle = 0;       // +0x0C (4B)
    uint32_t    ctrl_handle  = 0;       // +0x10 (4B)
    int32_t     ship_count   = 0;       // +0x14 (4B)
    uint8_t     is_hostile   = 0;       // +0x18 (1B)
    uint8_t     cloak_c0     = 0;       // +0x19 (1B)
    uint16_t    pad_1a       = 0;       // +0x1A (2B)
    uint32_t    pad_1c       = 0;       // +0x1C (4B)

    bool operator==(const S9aActiveFleetSnap& o) const noexcept {
        return ships_ptr    == o.ships_ptr    &&
               fleet_handle == o.fleet_handle &&
               owner_handle == o.owner_handle &&
               ctrl_handle  == o.ctrl_handle  &&
               ship_count   == o.ship_count   &&
               is_hostile   == o.is_hostile   &&
               cloak_c0     == o.cloak_c0;
    }
};
static_assert(sizeof(S9aActiveFleetSnap) == 32, "S9aActiveFleetSnap must be 32 bytes with zero unnamed padding");

struct S9aTargetCacheProto {
    bool                            valid           = false;
    const void*                     sys_galobj      = nullptr;
    uint32_t                        owner_handle    = 0;
    uint32_t                        ctrl_handle     = 0;
    int32_t                         total_sys_ships = 0;
    uint8_t                         attack_all      = 0;
    uint16_t                        flags_a8        = 0;
    uint64_t                        fp_hash         = 0;
    int64_t                         proto_fleet_x   = 0;
    int64_t                         proto_fleet_y   = 0;
    int32_t                         dummy_prefix    = 0;
    std::vector<S9aActiveFleetSnap> active_snaps;
    std::vector<uint32_t>           arr0;
    std::vector<uint32_t>           arr1;
    std::vector<uint32_t>           arr2;
    std::vector<uint32_t>           arr3;
    std::vector<S9aTargetInfo64>    infos;
    std::vector<S9aTargetAttr64>    attrs;

    void clear_data() noexcept {
        valid = false;
        active_snaps.clear();
        arr0.clear();
        arr1.clear();
        arr2.clear();
        arr3.clear();
        infos.clear();
        attrs.clear();
    }
};

constexpr size_t kRangeMemoCap  = 2048u; // power of 2 (64 KB)
constexpr size_t kFleetMinCap   = 1024u; // power of 2 (32 KB)
constexpr size_t kMaxProtos     = 16u;

struct S9aPhase4Scratch {
    // Phase-4 simulation epoch tracking
    uint32_t epoch_gen              = 1u;
    uint64_t fleet_micro_seq        = 1u;
    uint32_t micro_subtick          = UINT32_MAX;
    int32_t  micro_date_ticks       = INT32_MIN;
    bool     micro_epoch_valid      = false;

    // BuildCombatTargetCache pass tracking
    uint32_t proto_subtick          = UINT32_MAX;
    int32_t  proto_date_ticks       = INT32_MIN;
    int32_t  proto_last_map_count   = -1;
    bool     proto_prev_had_action  = false;
    size_t   proto_count            = 0;
    size_t   proto_evict_cursor     = 0;
    S9aTargetCacheProto protos[kMaxProtos];
    std::vector<S9aActiveFleetSnap> tmp_snaps;

    // GetAverageCombatRange O(1) memo table
    S9aRangeMemoSlot range_memo[kRangeMemoCap]{};

    // Escort-screen O(1) fleet minimum table
    S9aFleetMinSlot  fleet_min[kFleetMinCap]{};

    // Open-addressed power-of-two per-ship hot table (grows on demand)
    std::vector<S9aShipHotSlot> ship_hot;
    uint32_t ship_hot_mask          = 0;
    uint32_t ship_hot_used          = 0;
    uint32_t ship_hot_gen           = 0;

    // Prepared contiguous L2-resident slice for PickShipPrimaryCombatTarget
    uint32_t               dense_epoch_gen   = 0;
    uint64_t               dense_micro_seq   = 0;
    const uint32_t*        dense_idx_begin   = nullptr;
    size_t                 dense_count       = 0;
    const S9aTargetInfo64* dense_infos_begin = nullptr;
    const S9aTargetAttr64* dense_attrs_begin = nullptr;
    int64_t                dense_c_dc0       = 0;
    int64_t                dense_c_db8       = 0;
    std::vector<S9aDenseCandidate> dense_candidates;
    std::vector<int64_t>           cand_scores;
    std::vector<uint8_t>           cand_valid;

    void bump_epoch() noexcept {
        ++epoch_gen;
        if (epoch_gen == 0u) {
            epoch_gen = 1u;
            std::memset(range_memo, 0, sizeof(range_memo));
            std::memset(fleet_min, 0, sizeof(fleet_min));
            for (auto& s : ship_hot) {
                s.epoch_gen = 0;
                s.occupied  = 0;
            }
            dense_epoch_gen = 0;
        }
        ship_hot_used = 0;
        ship_hot_gen  = epoch_gen;
    }

    void reset_protos() noexcept {
        for (size_t i = 0; i < proto_count; ++i) {
            protos[i].clear_data();
        }
        proto_count        = 0;
        proto_evict_cursor = 0;
    }
};

// ============================================================================
// Fast TEB TLS Per-Thread Telemetry & Re-Entrancy Guard (Zero LOCK XADD)
// ============================================================================

constexpr size_t   kTebTlsSlotsOffset = 0x1480u;
constexpr uint32_t kMaxS9aThreads     = 256u;

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) S9aThreadState {
    bool     in_verify                      = false;

    uint64_t target_cache_calls             = 0;
    uint64_t target_cache_proto_hits        = 0;
    uint64_t target_cache_proto_misses      = 0;
    uint64_t target_cache_null_calls        = 0;

    uint64_t par_for_calls                  = 0;
    uint64_t par_for_dummy_elided           = 0;

    uint64_t fleet_micro_calls              = 0;
    uint64_t phase4_epochs                  = 0;

    uint64_t avg_range_calls                = 0;
    uint64_t avg_range_memo_hits            = 0;
    uint64_t avg_range_memo_misses          = 0;
    uint64_t avg_range_empty_fast           = 0;

    uint64_t pick_target_calls              = 0;
    uint64_t pick_target_sticky_skips       = 0;
    uint64_t pick_target_empty_slices       = 0;
    uint64_t pick_target_serial_sweeps      = 0;
    uint64_t pick_target_parallel_sweeps    = 0;
    uint64_t dense_slice_rebuilds           = 0;
    uint64_t dense_slice_reuses             = 0;
    uint64_t ship_hot_populates             = 0;
    uint64_t candidates_evaluated           = 0;
    uint64_t direct_score_calls             = 0;
};

struct S9aGlobalState {
    bool                           enabled                   = false;
    bool                           installed                 = false;
    bool                           opt_target_cache          = false;
    bool                           opt_avg_range             = false;
    bool                           opt_target_score          = false;
    uint32_t                       hooks_ok                  = 0;
    uint32_t                       hooks_failed              = 0;
    uint32_t                       par_min_targets           = 256u;
    uintptr_t                      exe_base                  = 0;
    MtLogFn                        log_fn                    = nullptr;

    // Fast TEB TLS
    DWORD                          tls_idx                   = TLS_OUT_OF_INDEXES;
    bool                           fast_teb_tls              = false;
    S9aThreadState*                threads                   = nullptr;
    volatile LONG                  thread_count              = 0;
    S9aThreadState                 fallback_tls{};

    // Exclusive Phase-4 scratch & worker pool
    SRWLOCK                        scratch_lock              = SRWLOCK_INIT;
    std::unique_ptr<S9aPhase4Scratch> scratch;
    std::atomic<DWORD>             phase4_owner_tid{ 0 };
    std::atomic<bool>              in_phase4_micro{ false };
    S9aWorkerPool                  pool;

    // Original trampolines
    BuildCombatTargetCacheFn       orig_build_target_cache   = nullptr;
    TargetCacheParallelForFn       orig_target_cache_par_for = nullptr;
    FleetCombatMicroUpdateFn       orig_fleet_combat_micro   = nullptr;
    FleetGetAvgCombatRangeFn       orig_get_avg_range        = nullptr;
    PickShipPrimaryTargetFn        orig_pick_primary_target  = nullptr;
    ScorePrimaryTargetFn           orig_score_primary_target = nullptr;

    // Pre-resolved runtime pointers (exe_base + RVA in production; mockable in tests)
    uint8_t* const*                p_game_state              = nullptr;
    const uint8_t* const*          p_ship_pool               = nullptr;
    void* const*                   p_null_ship               = nullptr;
    const uint8_t* const*          p_fleet_pool              = nullptr;
    void* const*                   p_null_fleet              = nullptr;
    const uint8_t* const*          p_country_pool            = nullptr;
    void* const*                   p_null_country            = nullptr;
    const uint8_t* const*          p_galobj_pool             = nullptr;
    void* const*                   p_null_galobj             = nullptr;
    void* const*                   p_null_target_iface       = nullptr;
    const uint8_t*                 p_combat_buff_map         = nullptr;
    const uint8_t*                 p_in_parallel_block       = nullptr;
    const uint8_t*                 p_attack_all_fleets       = nullptr;

    uint32_t*                      p_rng_count               = nullptr;
    const uint32_t*                p_rng_seed                = nullptr;
    uint32_t*                      p_rng_count_mirror        = nullptr;
    const uint8_t*                 p_rng_allow_unsync        = nullptr;
    const uint8_t*                 p_rng_stack_log           = nullptr;
    const uint8_t*                 p_rng_file_log            = nullptr;
    const uint8_t*                 p_rng_check_thread_sync   = nullptr;

    const int64_t*                 p_def_escort_diff_min     = nullptr;
    const int64_t*                 p_def_escort_atk_min      = nullptr;
    const int64_t*                 p_def_no_shield_mult      = nullptr;
    const int64_t*                 p_def_shielded_spec_mult  = nullptr;
    const int64_t*                 p_def_low_hull_mult       = nullptr;
    const int64_t*                 p_def_dist_factor_floor   = nullptr;
    const int64_t*                 p_def_dist_penalty_weight = nullptr;
    const int64_t*                 p_def_size_diff_weight    = nullptr;
    const int64_t*                 p_def_atk_size_scale      = nullptr;
    const int64_t*                 p_def_low_hull_thresh     = nullptr;
    const int64_t*                 p_def_target_size_weight  = nullptr;
    const int64_t*                 p_def_target_size_cap     = nullptr;
    const int64_t*                 p_def_rng_jitter_weight   = nullptr;
    const int64_t*                 p_def_sticky_target_mult  = nullptr;
    const int64_t*                 p_def_history_target_mult = nullptr;

    uintptr_t                      va_vtbl_pdx_array_u32     = 0;
    uintptr_t                      va_vtbl_target_ref        = 0;
    uintptr_t                      va_vtbl_coordinate        = 0;
    uintptr_t                      va_vtbl_pdx_array_info64  = 0;
    uintptr_t                      va_vtbl_pdx_array_attr64  = 0;
    const char*                    va_str_targeting_cpp      = nullptr;

    OperatorNewFn                  fn_operator_new           = nullptr;
    OperatorDeleteFn               fn_operator_delete        = nullptr;
    CombatCacheDtorFn              fn_combat_cache_dtor      = nullptr;
    GetShipSizeDefFn               fn_get_ship_size_def      = nullptr;
    ResolveTargetIfaceFn           fn_resolve_target_iface   = nullptr;
    ShipGetFleetFn                 fn_ship_get_fleet         = nullptr;
    GetRandomIntFn                 fn_get_random_int         = nullptr;
    GetThreadSyncStateFn           fn_get_thread_sync_state  = nullptr;

    // Shadow verification (MTS_S9_COMBAT_VERIFY)
    uint64_t                       verify_limit              = 0;
    std::atomic<uint64_t>          verify_checks{ 0 };
    std::atomic<uint64_t>          verify_mismatches{ 0 };
    std::atomic<uint32_t>          verify_logs_emitted{ 0 };
};
#pragma warning(pop)

S9aGlobalState g_s9a{};

void s9a_logf(const char* fmt, ...) {
    if (!g_s9a.log_fn) return;
    char buf[512];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    g_s9a.log_fn("%s", buf);
}

__forceinline S9aThreadState* get_s9a_tls() noexcept {
    if (g_s9a.tls_idx == TLS_OUT_OF_INDEXES || !g_s9a.threads) {
        return &g_s9a.fallback_tls;
    }
    S9aThreadState* p = nullptr;
    if (g_s9a.fast_teb_tls) {
        uint8_t* teb = reinterpret_cast<uint8_t*>(NtCurrentTeb());
        p = *reinterpret_cast<S9aThreadState**>(
            teb + kTebTlsSlotsOffset + static_cast<size_t>(g_s9a.tls_idx) * sizeof(void*));
    } else {
        p = static_cast<S9aThreadState*>(TlsGetValue(g_s9a.tls_idx));
    }
    if (p) return p;

    const LONG slot = InterlockedIncrement(&g_s9a.thread_count) - 1;
    if (slot >= 0 && static_cast<uint32_t>(slot) < kMaxS9aThreads) {
        p = &g_s9a.threads[slot];
        TlsSetValue(g_s9a.tls_idx, p);
        return p;
    }
    InterlockedDecrement(&g_s9a.thread_count);
    return &g_s9a.fallback_tls;
}

__forceinline S9aPhase4Scratch* ensure_s9a_scratch() noexcept {
    if (!g_s9a.scratch) {
        g_s9a.scratch = std::make_unique<S9aPhase4Scratch>();
    }
    return g_s9a.scratch.get();
}

__forceinline bool should_run_s9a_verify(const S9aThreadState* tls) noexcept {
    if (g_s9a.verify_limit == 0 || !tls || tls->in_verify) return false;
    const uint64_t cur = g_s9a.verify_checks.load(std::memory_order_relaxed);
    if (cur >= g_s9a.verify_limit) return false;
    const uint64_t idx = g_s9a.verify_checks.fetch_add(1u, std::memory_order_relaxed);
    if (idx >= g_s9a.verify_limit) {
        g_s9a.verify_checks.fetch_sub(1u, std::memory_order_relaxed);
        return false;
    }
    return true;
}

void report_s9a_verify_mismatch(const char* site, const char* detail) noexcept {
    g_s9a.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
    const uint32_t logged = g_s9a.verify_logs_emitted.fetch_add(1u, std::memory_order_relaxed);
    if (logged < 16u) {
        s9a_logf("[stellaris_mt][ERROR] s9a_phase4_fleet VERIFY MISMATCH in %s: %s", site, detail);
    }
}

void bind_s9a_from_exe_base(uintptr_t base) noexcept {
    if (!base) return;
    g_s9a.p_game_state              = reinterpret_cast<uint8_t* const*>(base + s9a_rva::kS9aGblGameState);
    g_s9a.p_ship_pool               = reinterpret_cast<const uint8_t* const*>(base + s9a_rva::kS9aGblShipPool);
    g_s9a.p_null_ship               = reinterpret_cast<void* const*>(base + s9a_rva::kS9aGblNullShip);
    g_s9a.p_fleet_pool              = reinterpret_cast<const uint8_t* const*>(base + s9a_rva::kS9aGblFleetPool);
    g_s9a.p_null_fleet              = reinterpret_cast<void* const*>(base + s9a_rva::kS9aGblNullFleet);
    g_s9a.p_country_pool            = reinterpret_cast<const uint8_t* const*>(base + s9a_rva::kS9aGblCountryPool);
    g_s9a.p_null_country            = reinterpret_cast<void* const*>(base + s9a_rva::kS9aGblNullCountry);
    g_s9a.p_galobj_pool             = reinterpret_cast<const uint8_t* const*>(base + s9a_rva::kS9aGblGalObjPool);
    g_s9a.p_null_galobj             = reinterpret_cast<void* const*>(base + s9a_rva::kS9aGblNullGalObj);
    g_s9a.p_null_target_iface       = reinterpret_cast<void* const*>(base + s9a_rva::kS9aGblNullTargetIface);
    g_s9a.p_combat_buff_map         = reinterpret_cast<const uint8_t*>(base + s9a_rva::kS9aGblFleetCombatBuffMap);
    g_s9a.p_in_parallel_block       = reinterpret_cast<const uint8_t*>(base + s9a_rva::kS9aGblInParallelBlock);
    g_s9a.p_attack_all_fleets       = reinterpret_cast<const uint8_t*>(base + s9a_rva::kS9aGblAttackAllFleets);

    g_s9a.p_rng_count               = reinterpret_cast<uint32_t*>(base + s9a_rva::kS9aGblRandomCount);
    g_s9a.p_rng_seed                = reinterpret_cast<const uint32_t*>(base + s9a_rva::kS9aGblRandomSeed);
    g_s9a.p_rng_count_mirror        = reinterpret_cast<uint32_t*>(base + s9a_rva::kS9aGblRandomCountMirror);
    g_s9a.p_rng_allow_unsync        = reinterpret_cast<const uint8_t*>(base + s9a_rva::kS9aGblRandomAllowUnsync);
    g_s9a.p_rng_stack_log           = reinterpret_cast<const uint8_t*>(base + s9a_rva::kS9aGblRandomStackLog);
    g_s9a.p_rng_file_log            = reinterpret_cast<const uint8_t*>(base + s9a_rva::kS9aGblRandomFileLog);
    g_s9a.p_rng_check_thread_sync   = reinterpret_cast<const uint8_t*>(base + s9a_rva::kS9aGblRandomCheckThreadSync);

    g_s9a.p_def_escort_diff_min     = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefEscortSizeDiffMin);
    g_s9a.p_def_escort_atk_min      = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefEscortAttackerSizeMin);
    g_s9a.p_def_no_shield_mult      = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefNoShieldMult);
    g_s9a.p_def_shielded_spec_mult  = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefShieldedSpecMult);
    g_s9a.p_def_low_hull_mult       = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefLowHullMult);
    g_s9a.p_def_dist_factor_floor   = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefDistFactorFloor);
    g_s9a.p_def_dist_penalty_weight = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefDistPenaltyWeight);
    g_s9a.p_def_size_diff_weight    = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefSizeDiffWeight);
    g_s9a.p_def_atk_size_scale      = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefAttackerSizeScale);
    g_s9a.p_def_low_hull_thresh     = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefLowHullThreshold);
    g_s9a.p_def_target_size_weight  = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefTargetSizeWeight);
    g_s9a.p_def_target_size_cap     = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefTargetSizeCap);
    g_s9a.p_def_rng_jitter_weight   = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefRandomJitterWeight);
    g_s9a.p_def_sticky_target_mult  = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefStickyTargetMult);
    g_s9a.p_def_history_target_mult = reinterpret_cast<const int64_t*>(base + s9a_rva::kS9aDefHistoryTargetMult);

    g_s9a.va_vtbl_pdx_array_u32     = base + s9a_rva::kS9aVtblPdxArrayU32;
    g_s9a.va_vtbl_target_ref        = base + s9a_rva::kS9aVtblCombatTargetRef;
    g_s9a.va_vtbl_coordinate        = base + s9a_rva::kS9aVtblCoordinate;
    g_s9a.va_vtbl_pdx_array_info64  = base + s9a_rva::kS9aVtblPdxArrayTargetInfo64;
    g_s9a.va_vtbl_pdx_array_attr64  = base + s9a_rva::kS9aVtblPdxArrayTargetAttr64;
    g_s9a.va_str_targeting_cpp      = reinterpret_cast<const char*>(base + s9a_rva::kS9aStrTargetingCpp);

    g_s9a.fn_operator_new           = reinterpret_cast<OperatorNewFn>(base + s9a_rva::kS9aFnOperatorNew);
    g_s9a.fn_operator_delete        = reinterpret_cast<OperatorDeleteFn>(base + s9a_rva::kS9aFnOperatorDelete);
    g_s9a.fn_combat_cache_dtor      = reinterpret_cast<CombatCacheDtorFn>(base + s9a_rva::kS9aFnCombatCacheDtor);
    g_s9a.fn_get_ship_size_def      = reinterpret_cast<GetShipSizeDefFn>(base + s9a_rva::kS9aFnGetShipSizeDef);
    g_s9a.fn_resolve_target_iface   = reinterpret_cast<ResolveTargetIfaceFn>(base + s9a_rva::kS9aFnResolveTargetIface);
    g_s9a.fn_ship_get_fleet         = reinterpret_cast<ShipGetFleetFn>(base + s9a_rva::kS9aFnShipGetFleet);
    g_s9a.fn_get_random_int         = reinterpret_cast<GetRandomIntFn>(base + s9a_rva::kS9aFnGetRandomInt);
    g_s9a.fn_get_thread_sync_state  = reinterpret_cast<GetThreadSyncStateFn>(base + s9a_rva::kS9aFnGetThreadSyncState);
}

// ============================================================================
// Entity Pool & Virtual Interface Helpers (100% Bit-Exact Engine Semantics)
// ============================================================================

__forceinline uint8_t* resolve_pool_entity(
    const uint8_t* const* pp_pool,
    void* const*          pp_null_sentinel,
    uint32_t              handle,
    size_t                handle_off) noexcept
{
    uint8_t* const fallback = pp_null_sentinel ? static_cast<uint8_t*>(*pp_null_sentinel) : nullptr;
    if (!pp_pool) return fallback;
    const uint8_t* const pool = *pp_pool;
    if (!pool) return fallback;
    const uint32_t idx = handle & s9a_rva::kHandleIndexMask;
    const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + s9a_rva::kPoolCapOff);
    if (idx >= cap) return fallback;
    const uint8_t* const* const slots = *reinterpret_cast<const uint8_t* const* const*>(pool + s9a_rva::kPoolSlotsOff);
    if (!slots) return fallback;
    uint8_t* const ent = const_cast<uint8_t*>(slots[static_cast<size_t>(idx) * 2u + 1u]);
    if (!ent) return fallback;
    if (*reinterpret_cast<const uint32_t*>(ent + handle_off) != handle) return fallback;
    return ent;
}

__forceinline uint8_t* resolve_ship(uint32_t handle) noexcept {
    return resolve_pool_entity(g_s9a.p_ship_pool, g_s9a.p_null_ship, handle, s9a_rva::kShipHandleOff);
}

__forceinline uint8_t* resolve_fleet(uint32_t handle) noexcept {
    return resolve_pool_entity(g_s9a.p_fleet_pool, g_s9a.p_null_fleet, handle, s9a_rva::kFleetHandleOff);
}

__forceinline uint8_t* resolve_galobj(uint32_t handle) noexcept {
    return resolve_pool_entity(g_s9a.p_galobj_pool, g_s9a.p_null_galobj, handle, s9a_rva::kGalObjHandleOff);
}

__forceinline bool call_ship_vfn_is_valid_20(const uint8_t* ship) noexcept {
    if (!ship) return false;
    const uintptr_t* const vtbl = *reinterpret_cast<const uintptr_t* const*>(ship);
    return reinterpret_cast<VfnBoolObjFn>(vtbl[4])(ship) != 0; // +0x20
}

__forceinline bool call_ship_is_alive(const uint8_t* ship) noexcept {
    if (!ship) return false;
    const uint8_t* const iface = ship + s9a_rva::kShipTargetableIfaceOff;
    const uintptr_t* const vtbl = *reinterpret_cast<const uintptr_t* const*>(iface);
    return reinterpret_cast<VfnBoolObjFn>(vtbl[14])(iface) != 0; // +0x70
}

__forceinline const uint8_t* call_ship_get_coord(const uint8_t* ship) noexcept {
    const uint8_t* const iface = ship + s9a_rva::kShipTargetableIfaceOff;
    const uintptr_t* const vtbl = *reinterpret_cast<const uintptr_t* const*>(iface);
    return reinterpret_cast<VfnGetPtrFn>(vtbl[1])(iface); // +0x08
}

__forceinline const uint8_t* call_ship_get_galobj(const uint8_t* ship) noexcept {
    const uint8_t* const coord = call_ship_get_coord(ship);
    const uint32_t gal_h = *reinterpret_cast<const uint32_t*>(coord + 0x20u);
    return resolve_galobj(gal_h);
}

__forceinline void call_fleet_get_xy(const uint8_t* fleet, int64_t* out_x, int64_t* out_y) noexcept {
    const uint8_t* const iface = fleet + s9a_rva::kFleetCoordIfaceOff;
    const uintptr_t* const vtbl = *reinterpret_cast<const uintptr_t* const*>(iface);
    const uint8_t* const coord = reinterpret_cast<VfnGetPtrFn>(vtbl[1])(iface); // +0x08
    *out_x = *reinterpret_cast<const int64_t*>(coord + 0x08u);
    *out_y = *reinterpret_cast<const int64_t*>(coord + 0x10u);
}

__forceinline int32_t eval_ship_retarget_mode(const uint8_t* ship) noexcept {
    const uint32_t flags_510 = *reinterpret_cast<const uint32_t*>(ship + s9a_rva::kShipFlags510Off);
    if (((flags_510 >> 15) & 1u) != 0u) {
        return 1;
    }
    const uint8_t* const comp_iface = ship + s9a_rva::kShipComponentsIfaceOff;
    const uintptr_t* const vtbl = *reinterpret_cast<const uintptr_t* const*>(comp_iface);
    const uint8_t* const design = reinterpret_cast<VfnGetPtrFn>(vtbl[2])(comp_iface); // +0x10
    return *reinterpret_cast<const int32_t*>(design + 0x128u);
}

// Exact 0x003b02f0: resolves CShipSize* from ship + 0x518 without extra function call if mock lacks fn_get_ship_size_def
__forceinline const uint8_t* resolve_ship_size_def(const uint8_t* ship) noexcept {
    if (g_s9a.fn_get_ship_size_def) {
        return g_s9a.fn_get_ship_size_def(ship + s9a_rva::kShipComponentsIfaceOff);
    }
    const uint8_t* const comp_iface = ship + s9a_rva::kShipComponentsIfaceOff;
    const uintptr_t* const vtbl = *reinterpret_cast<const uintptr_t* const*>(comp_iface);
    const uint8_t* const owner = reinterpret_cast<VfnGetPtrFn>(vtbl[2])(comp_iface);
    const int32_t idx = *reinterpret_cast<const int32_t*>(ship + s9a_rva::kShipDesignSizeIdxOff);
    const uint8_t* const arr_base = *reinterpret_cast<const uint8_t* const*>(owner + 0x20u);
    const int32_t arr_cnt = *reinterpret_cast<const int32_t*>(owner + 0x2cu);
    const uint8_t* const elem = (idx >= 0 && idx < arr_cnt)
        ? (arr_base + static_cast<int64_t>(idx) * 0x110LL)
        : arr_base;
    return *reinterpret_cast<const uint8_t* const*>(elem + 0x08u);
}

// Exact 0x00bb776b..0x00bb77c6 / 0x00dd2fd0: resolves attacker's current primary target CShip*
__forceinline uint8_t* resolve_attacker_current_target_ship(const uint8_t* attacker) noexcept {
    uint8_t* const null_ship = g_s9a.p_null_ship ? static_cast<uint8_t*>(*g_s9a.p_null_ship) : nullptr;
    const int32_t cur_type = *reinterpret_cast<const int32_t*>(attacker + s9a_rva::kShipPrimaryTargetTypeOff);
    const uint32_t cur_id  = *reinterpret_cast<const uint32_t*>(attacker + s9a_rva::kShipPrimaryTargetIdOff);

    uint8_t* iface = nullptr;
    if (cur_type != 3 && cur_id != 0xFFFFFFFFu) {
        if (g_s9a.fn_resolve_target_iface) {
            uint8_t* cand = g_s9a.fn_resolve_target_iface(cur_type, cur_id);
            if (cand) {
                const uintptr_t* const vtbl = *reinterpret_cast<const uintptr_t* const*>(cand);
                if (reinterpret_cast<VfnBoolObjFn>(vtbl[15])(cand) != 0) { // +0x78
                    iface = g_s9a.fn_resolve_target_iface(cur_type, cur_id);
                }
            }
        } else if (cur_type == 0) {
            uint8_t* s = resolve_ship(cur_id);
            if (s) {
                uint8_t* cand = s + s9a_rva::kShipTargetableIfaceOff;
                const uintptr_t* const vtbl = *reinterpret_cast<const uintptr_t* const*>(cand);
                if (reinterpret_cast<VfnBoolObjFn>(vtbl[15])(cand) != 0) {
                    iface = cand;
                }
            }
        }
    }
    if (!iface && g_s9a.p_null_target_iface) {
        iface = static_cast<uint8_t*>(*g_s9a.p_null_target_iface);
    }
    if (!iface) return null_ship;
    if (*reinterpret_cast<const int32_t*>(iface + 0x08u) == 0) {
        return iface - s9a_rva::kShipTargetableIfaceOff;
    }
    return null_ship;
}

// Exact 0x00bb9a60: writes S9aCombatTargetRef from targetable iface (r15 + 0x20)
__forceinline void write_target_ref_from_iface(S9aCombatTargetRef* out_ref, const uint8_t* iface) noexcept {
    out_ref->vtable = g_s9a.va_vtbl_target_ref;
    const int32_t t = *reinterpret_cast<const int32_t*>(iface + 0x08u);
    out_ref->type = t;
    if (t == 0) {
        out_ref->handle = *reinterpret_cast<const uint32_t*>(iface - 0x08u);
    } else if (t == 1 || t == 2) {
        out_ref->handle = *reinterpret_cast<const uint32_t*>(iface - 0x10u);
    } else {
        out_ref->handle = 0xFFFFFFFFu;
    }
}

// ============================================================================
// Exact Term-1, Escort-Fleet Min, and Hot-Ship Table Builders
// ============================================================================

__forceinline int64_t compute_term1_size_score(const void* p_ship_size) noexcept {
    const int64_t size_6a8 = p_ship_size
        ? *reinterpret_cast<const int64_t*>(static_cast<const uint8_t*>(p_ship_size) + s9a_rva::kShipSizeTargetingValOff)
        : 0LL;
    const int64_t cap_de8 = *g_s9a.p_def_target_size_cap;
    const int64_t clamped = (cap_de8 < size_6a8) ? cap_de8 : size_6a8;
    const int64_t prod    = s9a_fixed_mul_exact(clamped, *g_s9a.p_def_target_size_weight);
    int64_t denom = static_cast<int64_t>(static_cast<uint64_t>(prod) + static_cast<uint64_t>(s9a_rva::kFixedPointScale));
    if (denom < s9a_rva::kFixedPointScale) {
        denom = s9a_rva::kFixedPointScale;
    }
    if (denom == 0) {
        return static_cast<int64_t>(0x00000000FFFFFFFFULL);
    }
    return 0x2540be400LL / denom;
}

__forceinline uint8_t* resolve_ship_fleet(const uint8_t* ship) noexcept {
    if (g_s9a.fn_ship_get_fleet) {
        return g_s9a.fn_ship_get_fleet(ship);
    }
    const uint32_t fh = *reinterpret_cast<const uint32_t*>(ship + s9a_rva::kShipFleetHandleOff);
    return resolve_fleet(fh);
}

void query_fleet_min_combat_val(
    S9aPhase4Scratch* sc,
    const uint8_t*    target_ship,
    int64_t*          out_min_val,
    bool*             out_has_ships,
    bool*             out_has_extreme) noexcept
{
    const uint32_t fh = *reinterpret_cast<const uint32_t*>(target_ship + s9a_rva::kShipFleetHandleOff);
    const size_t slot_idx = static_cast<size_t>((fh * 0x9E3779B1u) >> 22) & (kFleetMinCap - 1u);
    S9aFleetMinSlot& slot = sc->fleet_min[slot_idx];
    if (slot.epoch_gen == sc->epoch_gen && slot.fleet_handle == fh) {
        *out_min_val     = slot.min_val;
        *out_has_ships   = (slot.has_ships != 0u);
        *out_has_extreme = (slot.has_extreme != 0u);
        return;
    }

    const uint8_t* const fleet = resolve_ship_fleet(target_ship);
    const int32_t cnt = fleet ? *reinterpret_cast<const int32_t*>(fleet + s9a_rva::kFleetShipsCntOff) : 0;
    int64_t min_v = LLONG_MAX;
    bool extreme = false;
    if (cnt > 0) {
        const uint32_t* const handles = *reinterpret_cast<const uint32_t* const*>(fleet + s9a_rva::kFleetShipsDataOff);
        for (int32_t i = 0; i < cnt; ++i) {
            const uint8_t* const s = resolve_ship(handles[i]);
            const int64_t raw_628 = *reinterpret_cast<const int64_t*>(s + s9a_rva::kShipCombatSizeValOff);
            const int64_t v = s9a_compute_ship_combat_val_div100(raw_628);
            if (v < min_v) min_v = v;
            if (v > kExtremeCombatValLimit || v < -kExtremeCombatValLimit) {
                extreme = true;
            }
        }
    }

    slot.epoch_gen    = sc->epoch_gen;
    slot.fleet_handle = fh;
    slot.fleet_ptr    = fleet;
    slot.min_val      = (cnt > 0) ? min_v : 0LL;
    slot.has_ships    = (cnt > 0) ? 1u : 0u;
    slot.has_extreme  = extreme ? 1u : 0u;

    *out_min_val     = slot.min_val;
    *out_has_ships   = (cnt > 0);
    *out_has_extreme = extreme;
}

bool eval_escort_screen_slow_exact(const uint8_t* target_ship, int64_t attacker_val, int64_t c_d90) noexcept {
    const uint8_t* const fleet = resolve_ship_fleet(target_ship);
    if (!fleet) return true;
    const int32_t cnt = *reinterpret_cast<const int32_t*>(fleet + s9a_rva::kFleetShipsCntOff);
    if (cnt <= 0) return true;
    const uint32_t* const handles = *reinterpret_cast<const uint32_t* const*>(fleet + s9a_rva::kFleetShipsDataOff);
    for (int32_t i = 0; i < cnt; ++i) {
        const uint8_t* const s = resolve_ship(handles[i]);
        const int64_t raw_628 = *reinterpret_cast<const int64_t*>(s + s9a_rva::kShipCombatSizeValOff);
        const int64_t v = s9a_compute_ship_combat_val_div100(raw_628);
        const int64_t d = static_cast<int64_t>(static_cast<uint64_t>(v) - static_cast<uint64_t>(attacker_val));
        if (d < c_d90) {
            return false;
        }
    }
    return true;
}

void ensure_ship_hot_capacity(S9aPhase4Scratch* sc, size_t min_needed) noexcept {
    size_t want_cap = 2048u;
    while (want_cap < min_needed * 2u && want_cap < (1u << 20)) {
        want_cap <<= 1u;
    }
    if (sc->ship_hot.size() >= want_cap) {
        return;
    }
    std::vector<S9aShipHotSlot> old_tbl = std::move(sc->ship_hot);
    sc->ship_hot.assign(want_cap, S9aShipHotSlot{});
    sc->ship_hot_mask = static_cast<uint32_t>(want_cap - 1u);
    sc->ship_hot_used = 0u;
    sc->ship_hot_gen  = sc->epoch_gen;

    for (const auto& entry : old_tbl) {
        if (entry.occupied && entry.epoch_gen == sc->epoch_gen) {
            uint32_t pos = ((entry.ship_handle * 0x9E3779B9u) >> 12) & sc->ship_hot_mask;
            for (;;) {
                auto& dst = sc->ship_hot[pos];
                if (!dst.occupied || dst.epoch_gen != sc->epoch_gen) {
                    dst = entry;
                    ++sc->ship_hot_used;
                    break;
                }
                pos = (pos + 1u) & sc->ship_hot_mask;
            }
        }
    }
}

const S9aShipHotSlot& lookup_or_populate_ship_hot(
    S9aPhase4Scratch* sc,
    S9aThreadState*   tls,
    uint32_t          ship_handle,
    const void*       hint_ship_size) noexcept
{
    if (sc->ship_hot.empty() || (sc->ship_hot_used + 1u) * 2u > sc->ship_hot.size()) {
        ensure_ship_hot_capacity(sc, static_cast<size_t>(sc->ship_hot_used) + 256u);
    }

    uint32_t pos = ((ship_handle * 0x9E3779B9u) >> 12) & sc->ship_hot_mask;
    for (;;) {
        S9aShipHotSlot& slot = sc->ship_hot[pos];
        if (!slot.occupied || slot.epoch_gen != sc->epoch_gen) {
            // Populate fresh entry for this Phase-4 subtick
            const uint8_t* const ship = resolve_ship(ship_handle);
            uint8_t flags = 0u;
            const void* sys_ptr = nullptr;
            int64_t target_val = 0LL;
            int64_t min_fleet_val = 0LL;

            if (ship && call_ship_is_alive(ship)) {
                const uint32_t f510 = *reinterpret_cast<const uint32_t*>(ship + s9a_rva::kShipFlags510Off);
                if (((f510 >> 5) & 1u) == 0u && ((f510 >> 8) & 1u) == 0u) {
                    flags |= kCandAliveActive;
                    sys_ptr = call_ship_get_galobj(ship);

                    const int64_t raw_628 = *reinterpret_cast<const int64_t*>(ship + s9a_rva::kShipCombatSizeValOff);
                    target_val = s9a_compute_ship_combat_val_div100(raw_628);

                    bool fleet_has_ships = false;
                    bool fleet_extreme   = false;
                    query_fleet_min_combat_val(sc, ship, &min_fleet_val, &fleet_has_ships, &fleet_extreme);
                    if (fleet_has_ships) flags |= kCandFleetHasShips;
                    if (fleet_extreme || target_val > kExtremeCombatValLimit || target_val < -kExtremeCombatValLimit) {
                        flags |= kCandExtremeValFallback;
                    }

                    // Exact 0x00dd3500: cur_hull / max_hull < low_hull_thresh
                    const int64_t max_hull = *reinterpret_cast<const int64_t*>(ship + s9a_rva::kShipMaxHullOff);
                    const int64_t cur_hull = *reinterpret_cast<const int64_t*>(ship + s9a_rva::kShipCurHullOff);
                    const int64_t hull_ratio = (max_hull <= 0) ? 0LL : s9a_fixed_div_exact(cur_hull, max_hull);
                    if (hull_ratio < *g_s9a.p_def_low_hull_thresh) {
                        flags |= kCandLowHull;
                    }

                    const int64_t cur_shield = *reinterpret_cast<const int64_t*>(ship + s9a_rva::kShipCurShieldOff);
                    if (cur_shield > 0) {
                        flags |= kCandPositiveShield;
                    }
                    if (ship[s9a_rva::kShipShieldSpecByte980Off] == 0x0Au) {
                        flags |= kCandByte980Eq0A;
                    }
                }
            }

            slot.epoch_gen            = sc->epoch_gen;
            slot.ship_handle          = ship_handle;
            slot.ship_ptr             = ship;
            slot.sys_ptr              = sys_ptr;
            slot.ship_size_ptr        = hint_ship_size;
            slot.pre_size_score       = compute_term1_size_score(hint_ship_size);
            slot.target_combat_val    = target_val;
            slot.min_fleet_combat_val = min_fleet_val;
            slot.flags                = flags;
            slot.occupied             = 1u;
            ++sc->ship_hot_used;
            if (tls) ++tls->ship_hot_populates;
            return slot;
        }
        if (slot.ship_handle == ship_handle) {
            return slot;
        }
        pos = (pos + 1u) & sc->ship_hot_mask;
    }
}

void prepare_dense_slice(
    S9aPhase4Scratch*           sc,
    S9aThreadState*             tls,
    const S9aCombatTargetSlice* slice,
    size_t                      count) noexcept
{
    const int64_t c_dc0 = *g_s9a.p_def_dist_penalty_weight;
    const int64_t c_db8 = *g_s9a.p_def_dist_factor_floor;

    if (sc->dense_epoch_gen   == sc->epoch_gen &&
        sc->dense_micro_seq   == sc->fleet_micro_seq &&
        sc->dense_idx_begin   == slice->idx_begin &&
        sc->dense_count       == count &&
        sc->dense_infos_begin == slice->infos_begin &&
        sc->dense_attrs_begin == slice->attrs_begin &&
        sc->dense_c_dc0       == c_dc0 &&
        sc->dense_c_db8       == c_db8)
    {
        if (tls) ++tls->dense_slice_reuses;
        return;
    }

    ensure_ship_hot_capacity(sc, static_cast<size_t>(sc->ship_hot_used) + count);
    if (sc->dense_candidates.size() < count) {
        sc->dense_candidates.resize(count);
    }
    if (sc->cand_scores.size() < count) {
        sc->cand_scores.resize(count);
    }
    if (sc->cand_valid.size() < count) {
        sc->cand_valid.resize(count);
    }

    const uint32_t* const        indices = slice->idx_begin;
    const S9aTargetInfo64* const infos   = slice->infos_begin;
    const S9aTargetAttr64* const attrs   = slice->attrs_begin;
    S9aDenseCandidate* const     dst     = sc->dense_candidates.data();

    for (size_t i = 0; i < count; ++i) {
        const int32_t cache_idx = static_cast<int32_t>(indices[i]);
        const S9aTargetInfo64& info = infos[cache_idx];
        const S9aTargetAttr64& attr = attrs[cache_idx];

        const S9aShipHotSlot& hot = lookup_or_populate_ship_hot(sc, tls, info.ship_handle, info.p_ship_size);

        S9aDenseCandidate& c = dst[i];
        c.ship_ptr             = hot.ship_ptr;
        c.sys_ptr              = hot.sys_ptr;
        c.pre_size_score       = (hot.ship_size_ptr == info.p_ship_size)
            ? hot.pre_size_score
            : compute_term1_size_score(info.p_ship_size);
        c.target_combat_val    = hot.target_combat_val;
        c.min_fleet_combat_val = hot.min_fleet_combat_val;

        const int64_t dist_pen = s9a_fixed_mul_exact(info.manhattan_dist, c_dc0);
        int64_t factor = static_cast<int64_t>(
            static_cast<uint64_t>(s9a_rva::kFixedPointScale) - static_cast<uint64_t>(dist_pen));
        if (c_db8 > factor) {
            factor = c_db8;
        }
        c.dist_factor  = factor;
        c.attr_mult_30 = attr.attr_mult_30;
        c.ship_handle  = info.ship_handle;
        c.flags        = hot.flags;
    }

    sc->dense_epoch_gen   = sc->epoch_gen;
    sc->dense_micro_seq   = sc->fleet_micro_seq;
    sc->dense_idx_begin   = slice->idx_begin;
    sc->dense_count       = count;
    sc->dense_infos_begin = slice->infos_begin;
    sc->dense_attrs_begin = slice->attrs_begin;
    sc->dense_c_dc0       = c_dc0;
    sc->dense_c_db8       = c_db8;
    if (tls) ++tls->dense_slice_rebuilds;
}

// ============================================================================
// Parallel Phase-1 Worker Kernel for PickShipPrimaryCombatTarget (0x00bb7720)
// ============================================================================

struct S9aParallelScoreJob {
    const S9aDenseCandidate* dense              = nullptr;
    int64_t*                 out_scores         = nullptr;
    uint8_t*                 out_valid          = nullptr;
    size_t                   count              = 0;

    uint32_t                 attacker_handle    = 0;
    const void*              attacker_sys       = nullptr;
    const void*              attacker_cur_tgt   = nullptr;
    int64_t                  attacker_val       = 0;
    bool                     attacker_chk_esc   = false;
    bool                     attacker_extreme   = false;

    int64_t                  c_d90              = 0;
    int64_t                  c_dc8              = 0;
    int64_t                  c_db0              = 0;
    int64_t                  c_da0              = 0;
    int64_t                  c_da8              = 0;
};

void eval_dense_candidate_range(const S9aParallelScoreJob& job, size_t begin, size_t end) noexcept {
    const S9aDenseCandidate* const dense      = job.dense;
    int64_t* const                 out_scores = job.out_scores;
    uint8_t* const                 out_valid  = job.out_valid;

    const uint32_t    atk_h       = job.attacker_handle;
    const void* const atk_sys     = job.attacker_sys;
    const void* const atk_cur_tgt = job.attacker_cur_tgt;
    const int64_t     atk_val     = job.attacker_val;
    const bool        chk_esc     = job.attacker_chk_esc;
    const bool        atk_ext     = job.attacker_extreme;

    const int64_t c_d90 = job.c_d90;
    const int64_t c_dc8 = job.c_dc8;
    const int64_t c_db0 = job.c_db0;
    const int64_t c_da0 = job.c_da0;
    const int64_t c_da8 = job.c_da8;

    for (size_t i = begin; i < end; ++i) {
        if (i + 4u < end) {
            _mm_prefetch(reinterpret_cast<const char*>(&dense[i + 4u]), _MM_HINT_T0);
        }
        const S9aDenseCandidate& c = dense[i];
        if (c.ship_handle == atk_h || (c.flags & kCandAliveActive) == 0u || c.sys_ptr != atk_sys) {
            out_valid[i] = 0u;
            continue;
        }

        int64_t score = c.pre_size_score;
        const int64_t diff = static_cast<int64_t>(
            static_cast<uint64_t>(c.target_combat_val) - static_cast<uint64_t>(atk_val));
        if (diff > 0) {
            if (chk_esc && diff >= c_d90) {
                if ((c.flags & kCandExtremeValFallback) != 0u || atk_ext) {
                    if (!eval_escort_screen_slow_exact(static_cast<const uint8_t*>(c.ship_ptr), atk_val, c_d90)) {
                        out_valid[i] = 0u;
                        continue;
                    }
                } else if ((c.flags & kCandFleetHasShips) != 0u) {
                    if ((c.min_fleet_combat_val - atk_val) < c_d90) {
                        out_valid[i] = 0u;
                        continue;
                    }
                }
            }
            const int64_t prod2 = s9a_fixed_mul_exact(diff, c_dc8);
            int64_t denom2 = static_cast<int64_t>(
                static_cast<uint64_t>(prod2) + static_cast<uint64_t>(s9a_rva::kFixedPointScale));
            if (denom2 < s9a_rva::kFixedPointScale) {
                denom2 = s9a_rva::kFixedPointScale;
            }
            score = s9a_fixed_div_exact(score, denom2);
        }

        score = s9a_fixed_mul_exact(score, c.dist_factor);
        score = s9a_fixed_mul_exact(score, c.attr_mult_30);
        if ((c.flags & kCandLowHull) != 0u) {
            score = s9a_fixed_mul_exact(score, c_db0);
        }
        if ((c.flags & kCandPositiveShield) == 0u) {
            score = s9a_fixed_mul_exact(score, c_da0);
        } else if ((c.flags & kCandByte980Eq0A) != 0u && c.ship_ptr != atk_cur_tgt) {
            score = s9a_fixed_mul_exact(score, c_da8);
        }

        out_scores[i] = score;
        out_valid[i]  = 1u;
    }
}

void s9a_parallel_score_worker(void* raw_ctx, uint32_t worker_idx, uint32_t num_workers) noexcept {
    const auto& job = *static_cast<const S9aParallelScoreJob*>(raw_ctx);
    const size_t n  = job.count;
    // Align internal slice boundaries to 64-element multiples so neither out_valid[] (1B)
    // nor out_scores[] (8B) ever shares a 64-byte cache line between adjacent workers.
    const size_t raw_begin = (static_cast<size_t>(worker_idx) * n) / static_cast<size_t>(num_workers);
    const size_t raw_end   = (static_cast<size_t>(worker_idx + 1u) * n) / static_cast<size_t>(num_workers);
    const size_t begin     = (worker_idx == 0u) ? 0u : ((raw_begin + 63u) & ~static_cast<size_t>(63u));
    const size_t end       = (worker_idx + 1u == num_workers)
        ? n
        : std::min(n, (raw_end + 63u) & ~static_cast<size_t>(63u));
    if (begin < end && begin < n) {
        eval_dense_candidate_range(job, begin, end);
    }
}

__forceinline bool can_use_closed_form_rng() noexcept {
    if (!g_s9a.p_rng_count || !g_s9a.p_rng_seed) return false;
    if (g_s9a.p_in_parallel_block && *g_s9a.p_in_parallel_block != 0u) return false;
    if (g_s9a.p_rng_file_log && *g_s9a.p_rng_file_log != 0u) return false;
    if (g_s9a.p_rng_stack_log && *g_s9a.p_rng_stack_log != 0u) return false;
    if (g_s9a.p_rng_allow_unsync && *g_s9a.p_rng_allow_unsync != 0u) return true;
    if (g_s9a.p_rng_check_thread_sync && *g_s9a.p_rng_check_thread_sync != 0u && g_s9a.fn_get_thread_sync_state) {
        const uint8_t* sync_tls = g_s9a.fn_get_thread_sync_state();
        if (sync_tls && sync_tls[0x10] != 0u) return true;
    }
    // In hermetic mock environments without debug logger flags bound, closed-form RNG is authoritative.
    if (!g_s9a.p_rng_allow_unsync && !g_s9a.p_rng_check_thread_sync && !g_s9a.fn_get_random_int) {
        return true;
    }
    return false;
}

__forceinline bool history_contains_ship(const void* target_history, uint32_t ship_handle) noexcept {
    if (!target_history) return false;
    const uint8_t* const hist = static_cast<const uint8_t*>(target_history);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(hist + 0x2cu);
    if (cnt <= 0) return false;
    const uint8_t* p = *reinterpret_cast<const uint8_t* const*>(hist + 0x20u);
    for (int32_t i = 0; i < cnt; ++i, p += 0x10u) {
        if (*reinterpret_cast<const int32_t*>(p + 0x08u) == 0 &&
            *reinterpret_cast<const uint32_t*>(p + 0x0cu) == ship_handle)
        {
            return true;
        }
    }
    return false;
}

// ============================================================================
// Core Fast Implementation of PickShipPrimaryCombatTarget (0x00bb7720)
// ============================================================================

S9aCombatTargetRef* eval_pick_ship_primary_target_fast(
    S9aPhase4Scratch*           sc,
    S9aThreadState*             tls,
    void*                       target_history,
    S9aCombatTargetRef*         out_ref,
    uint8_t*                    attacker,
    const S9aCombatTargetSlice* slice) noexcept
{
    const int32_t retarget_mode = eval_ship_retarget_mode(attacker);
    uint8_t* const cur_tgt_ship = resolve_attacker_current_target_ship(attacker);

    const bool cur_tgt_v20 = call_ship_vfn_is_valid_20(cur_tgt_ship);
    bool has_valid_cur_target = false;
    const uint8_t* attacker_sys = nullptr;

    if (cur_tgt_v20 && call_ship_is_alive(cur_tgt_ship)) {
        const uint32_t ct_flags = *reinterpret_cast<const uint32_t*>(cur_tgt_ship + s9a_rva::kShipFlags510Off);
        if (((ct_flags >> 5) & 1u) == 0u && ((ct_flags >> 8) & 1u) == 0u) {
            has_valid_cur_target = true;
            const uint8_t* const cur_tgt_sys = call_ship_get_galobj(cur_tgt_ship);
            attacker_sys = call_ship_get_galobj(attacker);
            if (cur_tgt_sys == attacker_sys && g_s9a.p_game_state && *g_s9a.p_game_state) {
                const uint8_t* const gs = *g_s9a.p_game_state;
                const uint32_t day_cnt  = *reinterpret_cast<const uint32_t*>(gs + s9a_rva::kGameStateDayCounterOff);
                const uint32_t subtick  = *reinterpret_cast<const uint32_t*>(gs + s9a_rva::kGameStateSubtickOff);
                const uint32_t atk_h    = *reinterpret_cast<const uint32_t*>(attacker + s9a_rva::kShipHandleOff);
                const uint32_t period   = (retarget_mode == 1) ? 50u : 10u;
                const uint32_t tick_val = day_cnt * 10u + subtick + atk_h;
                if ((tick_val % period) != 0u) {
                    write_target_ref_from_iface(out_ref, cur_tgt_ship + s9a_rva::kShipTargetableIfaceOff);
                    if (tls) ++tls->pick_target_sticky_skips;
                    return out_ref;
                }
            }
        }
    }

    if (!slice || slice->idx_begin == slice->idx_end) {
        out_ref->vtable = g_s9a.va_vtbl_target_ref;
        out_ref->type   = 0;
        out_ref->handle = 0xFFFFFFFFu;
        if (tls) ++tls->pick_target_empty_slices;
        return out_ref;
    }

    if (!attacker_sys) {
        attacker_sys = call_ship_get_galobj(attacker);
    }

    const size_t count = static_cast<size_t>(slice->idx_end - slice->idx_begin);
    prepare_dense_slice(sc, tls, slice, count);

    const uint32_t atk_handle   = *reinterpret_cast<const uint32_t*>(attacker + s9a_rva::kShipHandleOff);
    const int64_t  atk_raw_8a8  = *reinterpret_cast<const int64_t*>(attacker + s9a_rva::kShipAttackerSize8A8Off);
    const int64_t  atk_val      = s9a_fixed_mul_exact(atk_raw_8a8, *g_s9a.p_def_atk_size_scale);
    const uint8_t* atk_size_def = resolve_ship_size_def(attacker);
    const int64_t  atk_size_6a8 = atk_size_def
        ? *reinterpret_cast<const int64_t*>(atk_size_def + s9a_rva::kShipSizeTargetingValOff)
        : 0LL;

    S9aParallelScoreJob job{};
    job.dense            = sc->dense_candidates.data();
    job.out_scores       = sc->cand_scores.data();
    job.out_valid        = sc->cand_valid.data();
    job.count            = count;
    job.attacker_handle  = atk_handle;
    job.attacker_sys     = attacker_sys;
    job.attacker_cur_tgt = cur_tgt_v20 ? cur_tgt_ship : nullptr;
    job.attacker_val     = atk_val;
    job.attacker_chk_esc = (atk_size_6a8 >= *g_s9a.p_def_escort_atk_min);
    job.attacker_extreme = (atk_val > kExtremeCombatValLimit || atk_val < -kExtremeCombatValLimit);
    job.c_d90            = *g_s9a.p_def_escort_diff_min;
    job.c_dc8            = *g_s9a.p_def_size_diff_weight;
    job.c_db0            = *g_s9a.p_def_low_hull_mult;
    job.c_da0            = *g_s9a.p_def_no_shield_mult;
    job.c_da8            = *g_s9a.p_def_shielded_spec_mult;

    if (count >= static_cast<size_t>(g_s9a.par_min_targets) && g_s9a.pool.total_threads() > 1u) {
        // At least 128 candidates per active worker to ensure cache-aligned positive scaling
        const uint32_t max_w = static_cast<uint32_t>(std::min<size_t>(
            g_s9a.pool.total_threads(),
            std::max<size_t>(1u, count / 128u)));
        if (max_w > 1u) {
            g_s9a.pool.run_parallel(&s9a_parallel_score_worker, &job, max_w);
            if (tls) ++tls->pick_target_parallel_sweeps;
        } else {
            eval_dense_candidate_range(job, 0u, count);
            if (tls) ++tls->pick_target_serial_sweeps;
        }
    } else {
        eval_dense_candidate_range(job, 0u, count);
        if (tls) ++tls->pick_target_serial_sweeps;
    }

    if (tls) tls->candidates_evaluated += count;

    // Phase 2: Strict index-ordered RNG jitter, sticky/history multipliers & first-index tie-breaking
    const bool     fast_rng      = can_use_closed_form_rng();
    const uint32_t rng_seed      = fast_rng ? *g_s9a.p_rng_seed : 0u;
    uint32_t       rng_cur_count = fast_rng ? *g_s9a.p_rng_count : 0u;
    const uint32_t rng_start_cnt = rng_cur_count;

    const int64_t  c_df8_jitter  = *g_s9a.p_def_rng_jitter_weight;
    const int64_t  c_e00_sticky  = *g_s9a.p_def_sticky_target_mult;
    const int64_t  c_e10_hist    = *g_s9a.p_def_history_target_mult;
    const bool     apply_sticky  = has_valid_cur_target && (retarget_mode == 0);
    const uint32_t cur_tgt_h     = cur_tgt_ship
        ? *reinterpret_cast<const uint32_t*>(cur_tgt_ship + s9a_rva::kShipHandleOff)
        : 0xFFFFFFFFu;

    int64_t  best_score  = -s9a_rva::kFixedPointScale; // 0xfffffffffffe7960 (-1.0)
    uint32_t best_handle = 0xFFFFFFFFu;

    const S9aDenseCandidate* const dense  = sc->dense_candidates.data();
    const int64_t* const           scores = sc->cand_scores.data();
    const uint8_t* const           valid  = sc->cand_valid.data();

    for (size_t i = 0; i < count; ++i) {
        if (!valid[i]) continue;

        uint32_t rnd = 0u;
        if (fast_rng) {
            rnd = s9a_eval_random_at(rng_seed, rng_cur_count);
            ++rng_cur_count;
        } else if (g_s9a.fn_get_random_int) {
            rnd = g_s9a.fn_get_random_int(g_s9a.va_str_targeting_cpp, 0x1BA);
        }

        const int64_t rem    = static_cast<int64_t>(static_cast<int32_t>(rnd) % 100000);
        const int64_t jprod  = s9a_fixed_mul_exact(c_df8_jitter, rem);
        const int64_t jitter = static_cast<int64_t>(
            static_cast<uint64_t>(jprod) + static_cast<uint64_t>(s9a_rva::kFixedPointScale));

        int64_t score = s9a_fixed_mul_exact(scores[i], jitter);
        const uint32_t cand_h = dense[i].ship_handle;

        if (apply_sticky && cand_h == cur_tgt_h) {
            score = s9a_fixed_mul_exact(score, c_e00_sticky);
        }

        if (score <= best_score) continue;

        if (retarget_mode == 1 && history_contains_ship(target_history, cand_h)) {
            score = s9a_fixed_mul_exact(score, c_e10_hist);
            if (score <= best_score) continue;
        }

        best_score  = score;
        best_handle = cand_h;
    }

    if (fast_rng && rng_cur_count != rng_start_cnt) {
        *g_s9a.p_rng_count = rng_cur_count;
        if (g_s9a.p_rng_count_mirror) {
            *g_s9a.p_rng_count_mirror = rng_cur_count;
        }
    }

    out_ref->vtable = g_s9a.va_vtbl_target_ref;
    out_ref->type   = 0;
    out_ref->handle = best_handle;
    return out_ref;
}

// ============================================================================
// Core Fast Implementation of ScorePrimaryCombatTarget (0x00bb7bd0)
// ============================================================================

uint8_t eval_score_primary_target_live(
    uint8_t*               attacker,
    const S9aTargetInfo64* info,
    const S9aTargetAttr64* attr,
    int64_t*               out_score,
    uint8_t                use_random_jitter) noexcept
{
    const uint8_t* const target = resolve_ship(info->ship_handle);
    if (!target || !call_ship_is_alive(target)) return 0u;

    const uint32_t t_flags = *reinterpret_cast<const uint32_t*>(target + s9a_rva::kShipFlags510Off);
    if (((t_flags >> 5) & 1u) != 0u || ((t_flags >> 8) & 1u) != 0u) return 0u;

    if (call_ship_get_galobj(target) != call_ship_get_galobj(attacker)) return 0u;

    uint8_t* const cur_tgt = resolve_attacker_current_target_ship(attacker);
    const bool is_cur_target = call_ship_vfn_is_valid_20(cur_tgt) && (target == cur_tgt);

    int64_t score = compute_term1_size_score(info->p_ship_size);
    *out_score = score;

    const int64_t atk_val = s9a_fixed_mul_exact(
        *reinterpret_cast<const int64_t*>(attacker + s9a_rva::kShipAttackerSize8A8Off),
        *g_s9a.p_def_atk_size_scale);
    const int64_t tgt_val = s9a_compute_ship_combat_val_div100(
        *reinterpret_cast<const int64_t*>(target + s9a_rva::kShipCombatSizeValOff));

    const int64_t diff = static_cast<int64_t>(static_cast<uint64_t>(tgt_val) - static_cast<uint64_t>(atk_val));
    if (diff > 0) {
        const uint8_t* const atk_size_def = resolve_ship_size_def(attacker);
        const int64_t atk_size_6a8 = atk_size_def
            ? *reinterpret_cast<const int64_t*>(atk_size_def + s9a_rva::kShipSizeTargetingValOff)
            : 0LL;
        const int64_t c_d90 = *g_s9a.p_def_escort_diff_min;
        if (atk_size_6a8 >= *g_s9a.p_def_escort_atk_min && diff >= c_d90) {
            if (!eval_escort_screen_slow_exact(target, atk_val, c_d90)) {
                return 0u;
            }
        }
        const int64_t prod2 = s9a_fixed_mul_exact(diff, *g_s9a.p_def_size_diff_weight);
        int64_t denom2 = static_cast<int64_t>(
            static_cast<uint64_t>(prod2) + static_cast<uint64_t>(s9a_rva::kFixedPointScale));
        if (denom2 < s9a_rva::kFixedPointScale) {
            denom2 = s9a_rva::kFixedPointScale;
        }
        score = s9a_fixed_div_exact(score, denom2);
        *out_score = score;
    }

    const int64_t dist_pen = s9a_fixed_mul_exact(info->manhattan_dist, *g_s9a.p_def_dist_penalty_weight);
    int64_t dist_factor = static_cast<int64_t>(
        static_cast<uint64_t>(s9a_rva::kFixedPointScale) - static_cast<uint64_t>(dist_pen));
    const int64_t c_db8 = *g_s9a.p_def_dist_factor_floor;
    if (c_db8 > dist_factor) {
        dist_factor = c_db8;
    }

    score = s9a_fixed_mul_exact(score, dist_factor);
    score = s9a_fixed_mul_exact(score, attr->attr_mult_30);
    *out_score = score;

    const int64_t max_hull = *reinterpret_cast<const int64_t*>(target + s9a_rva::kShipMaxHullOff);
    const int64_t cur_hull = *reinterpret_cast<const int64_t*>(target + s9a_rva::kShipCurHullOff);
    const int64_t hull_ratio = (max_hull <= 0) ? 0LL : s9a_fixed_div_exact(cur_hull, max_hull);
    if (hull_ratio < *g_s9a.p_def_low_hull_thresh) {
        score = s9a_fixed_mul_exact(score, *g_s9a.p_def_low_hull_mult);
        *out_score = score;
    }

    const int64_t cur_shield = *reinterpret_cast<const int64_t*>(target + s9a_rva::kShipCurShieldOff);
    if (cur_shield <= 0) {
        score = s9a_fixed_mul_exact(score, *g_s9a.p_def_no_shield_mult);
        *out_score = score;
    } else if (target[s9a_rva::kShipShieldSpecByte980Off] == 0x0Au && !is_cur_target) {
        score = s9a_fixed_mul_exact(score, *g_s9a.p_def_shielded_spec_mult);
        *out_score = score;
    }

    if (use_random_jitter != 0u) {
        uint32_t rnd = 0u;
        if (can_use_closed_form_rng()) {
            const uint32_t cnt = *g_s9a.p_rng_count;
            rnd = s9a_eval_random_at(*g_s9a.p_rng_seed, cnt);
            *g_s9a.p_rng_count = cnt + 1u;
            if (g_s9a.p_rng_count_mirror) {
                *g_s9a.p_rng_count_mirror = cnt + 1u;
            }
        } else if (g_s9a.fn_get_random_int) {
            rnd = g_s9a.fn_get_random_int(g_s9a.va_str_targeting_cpp, 0x1BA);
        }
        const int64_t rem    = static_cast<int64_t>(static_cast<int32_t>(rnd) % 100000);
        const int64_t jprod  = s9a_fixed_mul_exact(*g_s9a.p_def_rng_jitter_weight, rem);
        const int64_t jitter = static_cast<int64_t>(
            static_cast<uint64_t>(jprod) + static_cast<uint64_t>(s9a_rva::kFixedPointScale));
        score = s9a_fixed_mul_exact(score, jitter);
        *out_score = score;
    }

    return 1u;
}

// ============================================================================
// S9A1 Helpers: Prototype Key Extraction, Cloning & Shadow Comparison
// ============================================================================

__forceinline uint64_t fnv1a_mix64(uint64_t h, uint64_t v) noexcept {
    h ^= v;
    h *= 0x100000001B3ULL;
    return h;
}

__forceinline bool fleet_enemies_contains(const uint8_t* fleet, uint32_t other_fleet_handle) noexcept {
    const int32_t cnt = *reinterpret_cast<const int32_t*>(fleet + s9a_rva::kFleetCombatEnemiesCntOff);
    if (cnt <= 0) return false;
    const uint8_t* p = *reinterpret_cast<const uint8_t* const*>(fleet + s9a_rva::kFleetCombatEnemiesDataOff);
    const uint8_t* const end = p + static_cast<size_t>(cnt) * 0x10u;
    for (; p != end; p += 0x10u) {
        if (*reinterpret_cast<const uint32_t*>(p + 0x08u) == other_fleet_handle) {
            return true;
        }
    }
    return false;
}

__forceinline bool fleet_has_indiscriminate_ship(const uint8_t* fleet) noexcept {
    const int32_t cnt = *reinterpret_cast<const int32_t*>(fleet + s9a_rva::kFleetShipsCntOff);
    if (cnt <= 0) return false;
    const uint32_t* const handles = *reinterpret_cast<const uint32_t* const*>(fleet + s9a_rva::kFleetShipsDataOff);
    for (int32_t i = 0; i < cnt; ++i) {
        const uint8_t* const s = resolve_ship(handles[i]);
        if (s) {
            const uint32_t f510 = *reinterpret_cast<const uint32_t*>(s + s9a_rva::kShipFlags510Off);
            if (((f510 >> 15) & 1u) != 0u) {
                return true;
            }
        }
    }
    return false;
}

void build_sys_fleet_key(
    const uint8_t*                   fleet,
    const uint8_t*                   sys_galobj,
    uint8_t                          attack_all,
    int32_t*                         out_total_ships,
    uint64_t*                        out_fp_hash,
    std::vector<S9aActiveFleetSnap>& out_snaps) noexcept
{
    out_snaps.clear();
    int32_t total_ships = 0;
    uint64_t h = 0xCBF29CE484222325ULL;
    if (!sys_galobj) {
        *out_total_ships = 0;
        *out_fp_hash     = h;
        return;
    }

    const int32_t fcnt = *reinterpret_cast<const int32_t*>(sys_galobj + s9a_rva::kGalObjFleetsCntOff);
    const uint32_t* const fhandles = *reinterpret_cast<const uint32_t* const*>(sys_galobj + s9a_rva::kGalObjFleetsDataOff);
    if (fcnt > 0 && fhandles) {
        out_snaps.reserve(static_cast<size_t>(fcnt));
        for (int32_t i = 0; i < fcnt; ++i) {
            const uint8_t* const f = resolve_fleet(fhandles[i]);
            if (!f) continue;
            const int32_t f_ships = *reinterpret_cast<const int32_t*>(f + s9a_rva::kFleetShipsCntOff);
            total_ships += f_ships;
            h = fnv1a_mix64(h, static_cast<uint32_t>(f_ships));

            if (*reinterpret_cast<const int32_t*>(f + s9a_rva::kFleetMoveStateOff) == 4) continue;
            const uint8_t* const combat_other = *reinterpret_cast<const uint8_t* const*>(f + s9a_rva::kFleetCombatPtrOff);
            if (!combat_other || *reinterpret_cast<const int32_t*>(combat_other + s9a_rva::kFleetShipsCntOff) == 0) continue;
            if (*reinterpret_cast<const int32_t*>(f + s9a_rva::kFleetCombatEnemiesCntOff) == 0) continue;

            if (f_ships != 0) {
                const int32_t rem  = f_ships - *reinterpret_cast<const int32_t*>(f + s9a_rva::kFleetDisengagedCntAOff);
                const int32_t dcnt = *reinterpret_cast<const int32_t*>(f + s9a_rva::kFleetDisengagedCntBOff);
                if (dcnt > 0 && dcnt >= rem) continue;
            }

            const uint32_t fh = *reinterpret_cast<const uint32_t*>(f + s9a_rva::kFleetHandleOff);
            S9aActiveFleetSnap snap{};
            snap.fleet_handle = fh;
            snap.owner_handle = *reinterpret_cast<const uint32_t*>(f + s9a_rva::kFleetOwnerHandleOff);
            snap.ctrl_handle  = *reinterpret_cast<const uint32_t*>(f + s9a_rva::kFleetControllerHandleOff);
            snap.ship_count   = f_ships;
            snap.ships_ptr    = *reinterpret_cast<const void* const*>(f + s9a_rva::kFleetShipsDataOff);
            snap.is_hostile   = ((attack_all != 0u) || fleet_enemies_contains(fleet, fh)) ? 1u : 0u;
            snap.cloak_c0     = static_cast<uint8_t>(f[s9a_rva::kFleetCloakFlagsOff] & 0xC0u);
            snap.pad_1a       = 0u;
            snap.pad_1c       = 0u;

            h = fnv1a_mix64(h, (static_cast<uint64_t>(snap.fleet_handle) << 32) | snap.owner_handle);
            h = fnv1a_mix64(h, (static_cast<uint64_t>(snap.ctrl_handle) << 32) |
                               (static_cast<uint64_t>(snap.is_hostile) << 8) | snap.cloak_c0);
            h = fnv1a_mix64(h, reinterpret_cast<uintptr_t>(snap.ships_ptr));
            out_snaps.push_back(snap);
        }
    }

    *out_total_ships = total_ships;
    *out_fp_hash     = h;
}

__forceinline void* alloc_game_bytes(size_t nbytes) noexcept {
    if (nbytes == 0) return nullptr;
    if (g_s9a.fn_operator_new) {
        return g_s9a.fn_operator_new(nbytes);
    }
    return std::malloc(nbytes);
}

void init_cloned_u32_array(S9aPdxArrayRaw* dst, const std::vector<uint32_t>& src) noexcept {
    dst->vtable = g_s9a.va_vtbl_pdx_array_u32;
    const int32_t n = static_cast<int32_t>(src.size());
    if (n <= 0) {
        dst->data     = nullptr;
        dst->capacity = 0;
        dst->size     = 0;
        return;
    }
    const size_t nbytes = static_cast<size_t>(n) * sizeof(uint32_t);
    void* buf = alloc_game_bytes(nbytes);
    std::memcpy(buf, src.data(), nbytes);
    dst->data     = buf;
    dst->capacity = n;
    dst->size     = n;
}

void clone_target_cache_from_proto(
    S9aCombatTargetCache*      out,
    const S9aTargetCacheProto& proto,
    int64_t                    fleet_x,
    int64_t                    fleet_y,
    bool                       need_arr4) noexcept
{
    init_cloned_u32_array(&out->arr0, proto.arr0);
    init_cloned_u32_array(&out->arr1, proto.arr1);
    init_cloned_u32_array(&out->arr2, proto.arr2);
    init_cloned_u32_array(&out->arr3, proto.arr3);

    out->arr4.vtable = g_s9a.va_vtbl_pdx_array_u32;
    if (need_arr4 && (!proto.arr0.empty() || !proto.arr1.empty())) {
        const size_t n0  = proto.arr0.size();
        const size_t n1  = proto.arr1.size();
        const size_t tot = n0 + n1;
        auto* buf = static_cast<uint32_t*>(alloc_game_bytes(tot * sizeof(uint32_t)));
        if (n0 > 0) std::memcpy(buf, proto.arr0.data(), n0 * sizeof(uint32_t));
        if (n1 > 0) std::memcpy(buf + n0, proto.arr1.data(), n1 * sizeof(uint32_t));
        out->arr4.data     = buf;
        out->arr4.capacity = static_cast<int32_t>(tot);
        out->arr4.size     = static_cast<int32_t>(tot);
    } else {
        out->arr4.data     = nullptr;
        out->arr4.capacity = 0;
        out->arr4.size     = 0;
    }

    out->target_infos.vtable = g_s9a.va_vtbl_pdx_array_info64;
    const int32_t n_infos = static_cast<int32_t>(proto.infos.size());
    if (n_infos > 0) {
        const size_t nbytes = static_cast<size_t>(n_infos) * sizeof(S9aTargetInfo64);
        auto* infos_buf = static_cast<S9aTargetInfo64*>(alloc_game_bytes(nbytes));
        std::memcpy(infos_buf, proto.infos.data(), nbytes);
        if (fleet_x != proto.proto_fleet_x || fleet_y != proto.proto_fleet_y) {
            const int32_t dpref = std::min(proto.dummy_prefix, n_infos);
            if (dpref > 0) {
                const int64_t null_dist = s9a_exact_manhattan(
                    fleet_x, fleet_y, infos_buf[0].x, infos_buf[0].y);
                for (int32_t k = 0; k < dpref; ++k) {
                    infos_buf[k].manhattan_dist = null_dist;
                }
            }
            for (int32_t k = dpref; k < n_infos; ++k) {
                infos_buf[k].manhattan_dist = s9a_exact_manhattan(
                    fleet_x, fleet_y, infos_buf[k].x, infos_buf[k].y);
            }
        }
        out->target_infos.data     = infos_buf;
        out->target_infos.capacity = n_infos;
        out->target_infos.size     = n_infos;
    } else {
        out->target_infos.data     = nullptr;
        out->target_infos.capacity = 0;
        out->target_infos.size     = 0;
    }

    out->target_attrs.vtable = g_s9a.va_vtbl_pdx_array_attr64;
    const int32_t n_attrs = static_cast<int32_t>(proto.attrs.size());
    if (n_attrs > 0) {
        const size_t nbytes = static_cast<size_t>(n_attrs) * sizeof(S9aTargetAttr64);
        auto* attrs_buf = static_cast<S9aTargetAttr64*>(alloc_game_bytes(nbytes));
        std::memcpy(attrs_buf, proto.attrs.data(), nbytes);
        out->target_attrs.data     = attrs_buf;
        out->target_attrs.capacity = n_attrs;
        out->target_attrs.size     = n_attrs;
    } else {
        out->target_attrs.data     = nullptr;
        out->target_attrs.capacity = 0;
        out->target_attrs.size     = 0;
    }

    out->flags_a8 = proto.flags_a8;
}

void save_proto_from_built_cache(
    S9aPhase4Scratch*                   sc,
    const S9aCombatTargetCache*         built,
    const uint8_t*                      sys_galobj,
    uint32_t                            owner_h,
    uint32_t                            ctrl_h,
    int32_t                             total_ships,
    uint8_t                             attack_all,
    uint64_t                            fp_hash,
    int64_t                             fleet_x,
    int64_t                             fleet_y,
    const std::vector<S9aActiveFleetSnap>& snaps) noexcept
{
    size_t idx = 0;
    if (sc->proto_count < kMaxProtos) {
        idx = sc->proto_count++;
    } else {
        idx = sc->proto_evict_cursor;
        sc->proto_evict_cursor = (sc->proto_evict_cursor + 1u) % kMaxProtos;
    }

    S9aTargetCacheProto& p = sc->protos[idx];
    p.valid           = true;
    p.sys_galobj      = sys_galobj;
    p.owner_handle    = owner_h;
    p.ctrl_handle     = ctrl_h;
    p.total_sys_ships = total_ships;
    p.attack_all      = attack_all;
    p.flags_a8        = built->flags_a8;
    p.fp_hash         = fp_hash;
    p.proto_fleet_x   = fleet_x;
    p.proto_fleet_y   = fleet_y;
    p.active_snaps    = snaps;

    auto copy_u32 = [](std::vector<uint32_t>& dst, const S9aPdxArrayRaw& src) {
        if (src.size > 0 && src.data) {
            const auto* b = static_cast<const uint32_t*>(src.data);
            dst.assign(b, b + src.size);
        } else {
            dst.clear();
        }
    };
    copy_u32(p.arr0, built->arr0);
    copy_u32(p.arr1, built->arr1);
    copy_u32(p.arr2, built->arr2);
    copy_u32(p.arr3, built->arr3);

    if (built->target_infos.size > 0 && built->target_infos.data) {
        const auto* b = static_cast<const S9aTargetInfo64*>(built->target_infos.data);
        p.infos.assign(b, b + built->target_infos.size);
        for (S9aTargetInfo64& inf : p.infos) {
            inf.pad_2e = 0u;
            inf.pad_3c = 0u;
        }
    } else {
        p.infos.clear();
    }

    if (built->target_attrs.size > 0 && built->target_attrs.data) {
        const auto* b = static_cast<const S9aTargetAttr64*>(built->target_attrs.data);
        p.attrs.assign(b, b + built->target_attrs.size);
        for (S9aTargetAttr64& at : p.attrs) {
            at.pad_3e = 0u;
        }
    } else {
        p.attrs.clear();
    }

    int32_t dpref = 0;
    const int32_t n_infos = static_cast<int32_t>(p.infos.size());
    while (dpref < n_infos && p.infos[static_cast<size_t>(dpref)].ship_handle == 0xFFFFFFFFu) {
        if (p.infos[static_cast<size_t>(dpref)].x != p.infos[0].x ||
            p.infos[static_cast<size_t>(dpref)].y != p.infos[0].y)
        {
            break;
        }
        ++dpref;
    }
    p.dummy_prefix = dpref;
}

bool compare_target_caches_exact(const S9aCombatTargetCache& a, const S9aCombatTargetCache& b) noexcept {
    if (a.flags_a8 != b.flags_a8) return false;
    auto eq_u32_arr = [](const S9aPdxArrayRaw& x, const S9aPdxArrayRaw& y) -> bool {
        if (x.vtable != y.vtable || x.size != y.size) return false;
        if (x.size <= 0) return true;
        if (!x.data || !y.data) return false;
        return std::memcmp(x.data, y.data, static_cast<size_t>(x.size) * sizeof(uint32_t)) == 0;
    };
    if (!eq_u32_arr(a.arr0, b.arr0) ||
        !eq_u32_arr(a.arr1, b.arr1) ||
        !eq_u32_arr(a.arr2, b.arr2) ||
        !eq_u32_arr(a.arr3, b.arr3) ||
        !eq_u32_arr(a.arr4, b.arr4))
    {
        return false;
    }

    // Compare all 58/64 defined bytes of STargetInfo64 (excluding uninitialized C++ struct
    // padding at +0x2E..+0x2F and +0x3C..+0x3F left untouched by 0x00bb6a79..0x00bb6ab2).
    if (a.target_infos.vtable != b.target_infos.vtable ||
        a.target_infos.size   != b.target_infos.size)
    {
        return false;
    }
    if (a.target_infos.size > 0) {
        if (!a.target_infos.data || !b.target_infos.data) return false;
        const auto* ia = static_cast<const S9aTargetInfo64*>(a.target_infos.data);
        const auto* ib = static_cast<const S9aTargetInfo64*>(b.target_infos.data);
        for (int32_t i = 0; i < a.target_infos.size; ++i) {
            if (ia[i].p_ship_size    != ib[i].p_ship_size    ||
                ia[i].coord_vtable   != ib[i].coord_vtable   ||
                ia[i].x              != ib[i].x              ||
                ia[i].y              != ib[i].y              ||
                ia[i].z              != ib[i].z              ||
                ia[i].gal_obj_handle != ib[i].gal_obj_handle ||
                ia[i].coord_b24      != ib[i].coord_b24      ||
                ia[i].coord_b25      != ib[i].coord_b25      ||
                ia[i].manhattan_dist != ib[i].manhattan_dist ||
                ia[i].ship_handle    != ib[i].ship_handle)
            {
                return false;
            }
        }
    }

    // Compare all 62/64 defined bytes of STargetAttr64 (excluding uninitialized C++ struct
    // padding at +0x3E..+0x3F left untouched by 0x00bb5ef0).
    if (a.target_attrs.vtable != b.target_attrs.vtable ||
        a.target_attrs.size   != b.target_attrs.size)
    {
        return false;
    }
    if (a.target_attrs.size > 0) {
        if (!a.target_attrs.data || !b.target_attrs.data) return false;
        const auto* aa = static_cast<const S9aTargetAttr64*>(a.target_attrs.data);
        const auto* ab = static_cast<const S9aTargetAttr64*>(b.target_attrs.data);
        for (int32_t i = 0; i < a.target_attrs.size; ++i) {
            if (std::memcmp(&aa[i], &ab[i], 0x3Eu) != 0) {
                return false;
            }
        }
    }
    return true;
}

void destroy_target_cache_temp(S9aCombatTargetCache* c) noexcept {
    if (g_s9a.fn_combat_cache_dtor) {
        g_s9a.fn_combat_cache_dtor(c);
        return;
    }
    auto free_one = [](S9aPdxArrayRaw& arr) {
        if (arr.data) {
            if (g_s9a.fn_operator_delete) {
                g_s9a.fn_operator_delete(arr.data);
            } else {
                std::free(arr.data);
            }
            arr.data = nullptr;
        }
        arr.size = 0;
    };
    free_one(c->target_attrs);
    free_one(c->target_infos);
    free_one(c->arr4);
    free_one(c->arr3);
    free_one(c->arr2);
    free_one(c->arr1);
    free_one(c->arr0);
}

// ============================================================================
// Detour 1 (S9A1): 0x00bb60b0 — BuildCombatTargetCache
// ============================================================================

S9aCombatTargetCache* __fastcall hk_build_combat_target_cache(
    S9aCombatTargetCache* out,
    uint8_t*              fleet)
{
    S9aThreadState* const tls = get_s9a_tls();
    ++tls->target_cache_calls;

    if (!fleet) {
        ++tls->target_cache_null_calls;
        return g_s9a.orig_build_target_cache(out, nullptr);
    }

    if (tls->in_verify || !g_s9a.p_game_state || !*g_s9a.p_game_state || !g_s9a.p_combat_buff_map) {
        ++tls->target_cache_proto_misses;
        return g_s9a.orig_build_target_cache(out, fleet);
    }

    if (!TryAcquireSRWLockExclusive(&g_s9a.scratch_lock)) {
        ++tls->target_cache_proto_misses;
        return g_s9a.orig_build_target_cache(out, fleet);
    }

    S9aPhase4Scratch* const sc = ensure_s9a_scratch();
    const uint8_t* const gs = *g_s9a.p_game_state;
    const uint32_t subtick    = *reinterpret_cast<const uint32_t*>(gs + s9a_rva::kGameStateSubtickOff);
    const int32_t  date_ticks = *reinterpret_cast<const int32_t*>(gs + s9a_rva::kGameStateDateTicksOff);
    const int32_t  map_count  = *reinterpret_cast<const int32_t*>(g_s9a.p_combat_buff_map + 0x10u);

    const bool same_pass =
        (subtick == sc->proto_subtick) &&
        (date_ticks == sc->proto_date_ticks) &&
        (map_count > sc->proto_last_map_count) &&
        (!sc->proto_prev_had_action);

    if (!same_pass) {
        sc->reset_protos();
        sc->proto_subtick    = subtick;
        sc->proto_date_ticks = date_ticks;
        // Also invalidate hot-ship & range memo tables if a prior fleet executed a [fleet+0x1224] combat order
        if (sc->proto_prev_had_action) {
            sc->bump_epoch();
        }
    }
    sc->proto_last_map_count  = map_count;
    sc->proto_prev_had_action = (*reinterpret_cast<const int32_t*>(fleet + s9a_rva::kFleetCombatActionsCntOff) != 0);

    const uint32_t sys_h      = *reinterpret_cast<const uint32_t*>(fleet + s9a_rva::kFleetCurSysHandleOff);
    const uint8_t* sys_galobj = resolve_galobj(sys_h);
    const uint32_t owner_h    = *reinterpret_cast<const uint32_t*>(fleet + s9a_rva::kFleetOwnerHandleOff);
    const uint32_t ctrl_h     = *reinterpret_cast<const uint32_t*>(fleet + s9a_rva::kFleetControllerHandleOff);
    const uint8_t  attack_all = g_s9a.p_attack_all_fleets ? *g_s9a.p_attack_all_fleets : 0u;

    int32_t  total_ships = 0;
    uint64_t fp_hash     = 0;
    build_sys_fleet_key(fleet, sys_galobj, attack_all, &total_ships, &fp_hash, sc->tmp_snaps);

    int64_t fleet_x = 0;
    int64_t fleet_y = 0;
    call_fleet_get_xy(fleet, &fleet_x, &fleet_y);

    const S9aTargetCacheProto* hit = nullptr;
    for (size_t i = 0; i < sc->proto_count; ++i) {
        const S9aTargetCacheProto& cand = sc->protos[i];
        if (cand.valid &&
            cand.fp_hash         == fp_hash &&
            cand.sys_galobj      == sys_galobj &&
            cand.owner_handle    == owner_h &&
            cand.ctrl_handle     == ctrl_h &&
            cand.total_sys_ships == total_ships &&
            cand.attack_all      == attack_all &&
            cand.active_snaps    == sc->tmp_snaps)
        {
            hit = &cand;
            break;
        }
    }

    if (hit) {
        const bool need_arr4 = fleet_has_indiscriminate_ship(fleet);
        clone_target_cache_from_proto(out, *hit, fleet_x, fleet_y, need_arr4);
        ++tls->target_cache_proto_hits;
        ReleaseSRWLockExclusive(&g_s9a.scratch_lock);

        if (should_run_s9a_verify(tls)) {
            tls->in_verify = true;
            S9aCombatTargetCache shadow{};
            g_s9a.orig_build_target_cache(&shadow, fleet);
            if (!compare_target_caches_exact(*out, shadow)) {
                report_s9a_verify_mismatch("S9A1_BuildCombatTargetCache", "cloned SCombatTargetCache differed from orig");
            }
            destroy_target_cache_temp(&shadow);
            tls->in_verify = false;
        }
        return out;
    }

    // Prototype miss: release lock while orig_build_target_cache runs (since orig dispatches S9A2)
    std::vector<S9aActiveFleetSnap> saved_snaps = sc->tmp_snaps;
    ReleaseSRWLockExclusive(&g_s9a.scratch_lock);

    ++tls->target_cache_proto_misses;
    S9aCombatTargetCache* const built = g_s9a.orig_build_target_cache(out, fleet);

    if (built && TryAcquireSRWLockExclusive(&g_s9a.scratch_lock)) {
        S9aPhase4Scratch* const sc2 = ensure_s9a_scratch();
        if (sc2->proto_subtick == subtick && sc2->proto_date_ticks == date_ticks) {
            save_proto_from_built_cache(
                sc2, built, sys_galobj, owner_h, ctrl_h, total_ships,
                attack_all, fp_hash, fleet_x, fleet_y, saved_snaps);
        }
        ReleaseSRWLockExclusive(&g_s9a.scratch_lock);
    }

    return built;
}

// ============================================================================
// Detour 2 (S9A2): 0x00bb9ab0 — BuildCombatTargetCache_ParallelFor
// ============================================================================

struct S9aPdxParRange {
    void*   task_pool   = nullptr; // +0x00
    int32_t grain_min   = 1;       // +0x08
    int32_t begin_idx   = 0;       // +0x0C
    int32_t end_idx     = 0;       // +0x10
    int32_t num_threads = 1;       // +0x14
    int32_t chunk_size  = 1;       // +0x18
    int32_t mode        = 1;       // +0x1C
};
static_assert(sizeof(S9aPdxParRange) == 0x20, "S9aPdxParRange must be 32 bytes");

void __fastcall hk_target_cache_parallel_for(void* range_desc, void* closure) {
    S9aThreadState* const tls = get_s9a_tls();
    ++tls->par_for_calls;

    if (!range_desc || !closure || tls->in_verify) {
        g_s9a.orig_target_cache_par_for(range_desc, closure);
        return;
    }

    const auto* const rng = static_cast<const S9aPdxParRange*>(range_desc);
    const int32_t begin_idx = rng->begin_idx;
    const int32_t end_idx   = rng->end_idx;
    if (end_idx - begin_idx < 2) {
        g_s9a.orig_target_cache_par_for(range_desc, closure);
        return;
    }

    uint8_t* const cache = *reinterpret_cast<uint8_t* const*>(static_cast<uint8_t*>(closure) + 0x08u);
    if (!cache) {
        g_s9a.orig_target_cache_par_for(range_desc, closure);
        return;
    }

    auto* const infos = *reinterpret_cast<S9aTargetInfo64* const*>(cache + 0x80u);
    auto* const attrs = *reinterpret_cast<S9aTargetAttr64* const*>(cache + 0x98u);
    if (!infos || !attrs) {
        g_s9a.orig_target_cache_par_for(range_desc, closure);
        return;
    }

    // Detect homogeneous leading dummy g_pNullShip prefix (handle == 0xFFFFFFFF, country_val == 0x25f, flags == 0)
    int32_t first_real = begin_idx;
    while (first_real < end_idx) {
        const S9aTargetInfo64& inf = infos[first_real];
        const S9aTargetAttr64& att = attrs[first_real];
        if (inf.ship_handle != 0xFFFFFFFFu || att.country_val_38 != 0x25Fu || att.cloak_flags_3c != 0u) {
            break;
        }
        ++first_real;
    }

    const int32_t dummy_cnt = first_real - begin_idx;
    if (dummy_cnt < 2) {
        g_s9a.orig_target_cache_par_for(range_desc, closure);
        return;
    }

    // Evaluate 1 dummy slot serially (mode == 4 takes 0x00bb9d71 single-thread path in 0x00bb9ab0)
    S9aPdxParRange one_range = *rng;
    one_range.begin_idx  = begin_idx;
    one_range.end_idx    = begin_idx + 1;
    one_range.chunk_size = 1;
    one_range.mode       = 4;
    g_s9a.orig_target_cache_par_for(&one_range, closure);

    // Broadcast-copy the evaluated 64B info + 64B attr across [begin_idx + 1 .. first_real)
    const S9aTargetInfo64 proto_inf = infos[begin_idx];
    const S9aTargetAttr64 proto_att = attrs[begin_idx];
    for (int32_t k = begin_idx + 1; k < first_real; ++k) {
        infos[k] = proto_inf;
        attrs[k] = proto_att;
    }
    tls->par_for_dummy_elided += static_cast<uint64_t>(dummy_cnt - 1);

    // Dispatch remaining real ships [first_real .. end_idx) across CPdxTaskPool with balanced chunk_size
    if (first_real < end_idx) {
        S9aPdxParRange real_range = *rng;
        real_range.begin_idx = first_real;
        const int32_t real_cnt = end_idx - first_real;
        const int32_t nthr = (real_range.num_threads > 0) ? real_range.num_threads : 1;
        const int32_t chunk = (real_cnt / nthr) / 3;
        real_range.chunk_size = (chunk > 1) ? chunk : 1;
        g_s9a.orig_target_cache_par_for(&real_range, closure);
    }
}

// ============================================================================
// Detour 3 (S9A3): 0x00e95320 — CFleetCombatComponent::MicroUpdate
// ============================================================================

void __fastcall hk_fleet_combat_micro_update(void* comp, const S9aCombatTargetCache* cache) {
    S9aThreadState* const tls = get_s9a_tls();
    ++tls->fleet_micro_calls;

    const DWORD tid = GetCurrentThreadId();
    bool acquired = false;
    if (!g_s9a.in_phase4_micro.load(std::memory_order_relaxed) &&
        g_s9a.p_game_state && *g_s9a.p_game_state &&
        TryAcquireSRWLockExclusive(&g_s9a.scratch_lock))
    {
        acquired = true;
        S9aPhase4Scratch* const sc = ensure_s9a_scratch();
        const uint8_t* const gs = *g_s9a.p_game_state;
        const uint32_t subtick    = *reinterpret_cast<const uint32_t*>(gs + s9a_rva::kGameStateSubtickOff);
        const int32_t  date_ticks = *reinterpret_cast<const int32_t*>(gs + s9a_rva::kGameStateDateTicksOff);

        if (!sc->micro_epoch_valid || sc->micro_subtick != subtick || sc->micro_date_ticks != date_ticks) {
            sc->bump_epoch();
            sc->micro_subtick     = subtick;
            sc->micro_date_ticks  = date_ticks;
            sc->micro_epoch_valid = true;
            ++tls->phase4_epochs;
        }
        ++sc->fleet_micro_seq;
        g_s9a.phase4_owner_tid.store(tid, std::memory_order_relaxed);
        g_s9a.in_phase4_micro.store(true, std::memory_order_release);
    }

    g_s9a.orig_fleet_combat_micro(comp, cache);

    if (acquired) {
        g_s9a.in_phase4_micro.store(false, std::memory_order_release);
        g_s9a.phase4_owner_tid.store(0u, std::memory_order_relaxed);
        ReleaseSRWLockExclusive(&g_s9a.scratch_lock);
    }
}

// ============================================================================
// Detour 4 (S9A4): 0x00e9ad60 — CFleetCombatComponent::GetAverageCombatRange
// ============================================================================

int64_t* __fastcall hk_fleet_get_avg_combat_range(void* comp, int64_t* out_range) {
    S9aThreadState* const tls = get_s9a_tls();
    ++tls->avg_range_calls;

    if (!comp || !out_range || tls->in_verify) {
        return g_s9a.orig_get_avg_range(comp, out_range);
    }

    const uint8_t* const fleet = *reinterpret_cast<const uint8_t* const*>(
        static_cast<const uint8_t*>(comp) + s9a_rva::kFleetCombatCompOwnerFleetOff);
    if (!fleet) {
        return g_s9a.orig_get_avg_range(comp, out_range);
    }

    const int32_t ship_cnt = *reinterpret_cast<const int32_t*>(fleet + s9a_rva::kFleetShipsCntOff);
    if (ship_cnt == 0) {
        // Exact 0x00e9adff..0x00e9ae13: 0 ships -> r11 == 0 -> mov eax, 0xffffffff (zero-extended 64-bit!)
        *out_range = static_cast<int64_t>(0x00000000FFFFFFFFULL);
        ++tls->avg_range_empty_fast;
        if (should_run_s9a_verify(tls)) {
            tls->in_verify = true;
            int64_t shadow = 0;
            g_s9a.orig_get_avg_range(comp, &shadow);
            if (shadow != *out_range) {
                report_s9a_verify_mismatch("S9A4_GetAverageCombatRange_Empty", "empty fleet range != 0xFFFFFFFF");
            }
            tls->in_verify = false;
        }
        return out_range;
    }

    if (g_s9a.in_phase4_micro.load(std::memory_order_acquire) &&
        g_s9a.phase4_owner_tid.load(std::memory_order_relaxed) == GetCurrentThreadId() &&
        g_s9a.scratch)
    {
        S9aPhase4Scratch* const sc = g_s9a.scratch.get();
        const uint32_t fh = *reinterpret_cast<const uint32_t*>(fleet + s9a_rva::kFleetHandleOff);
        const void* const ships_ptr = *reinterpret_cast<const void* const*>(fleet + s9a_rva::kFleetShipsDataOff);
        const size_t base_idx = static_cast<size_t>((fh * 0x9E3779B1u) >> 21) & (kRangeMemoCap - 1u);

        for (size_t step = 0; step < 4u; ++step) {
            const S9aRangeMemoSlot& slot = sc->range_memo[(base_idx + step) & (kRangeMemoCap - 1u)];
            if (slot.epoch_gen != sc->epoch_gen) break;
            if (slot.fleet_handle == fh && slot.ship_count == ship_cnt && slot.ships_ptr == ships_ptr) {
                *out_range = slot.avg_range;
                ++tls->avg_range_memo_hits;
                if (should_run_s9a_verify(tls)) {
                    tls->in_verify = true;
                    int64_t shadow = 0;
                    g_s9a.orig_get_avg_range(comp, &shadow);
                    if (shadow != *out_range) {
                        report_s9a_verify_mismatch("S9A4_GetAverageCombatRange", "memoized avg_range differed from orig");
                    }
                    tls->in_verify = false;
                }
                return out_range;
            }
        }

        ++tls->avg_range_memo_misses;
        g_s9a.orig_get_avg_range(comp, out_range);

        size_t write_idx = base_idx;
        for (size_t step = 0; step < 4u; ++step) {
            const size_t cand_idx = (base_idx + step) & (kRangeMemoCap - 1u);
            if (sc->range_memo[cand_idx].epoch_gen != sc->epoch_gen ||
                sc->range_memo[cand_idx].fleet_handle == fh)
            {
                write_idx = cand_idx;
                break;
            }
        }
        S9aRangeMemoSlot& dst = sc->range_memo[write_idx];
        dst.epoch_gen    = sc->epoch_gen;
        dst.fleet_handle = fh;
        dst.ship_count   = ship_cnt;
        dst.ships_ptr    = ships_ptr;
        dst.avg_range    = *out_range;
        return out_range;
    }

    ++tls->avg_range_memo_misses;
    return g_s9a.orig_get_avg_range(comp, out_range);
}

// ============================================================================
// Detour 5a (S9A5a): 0x00bb7720 — PickShipPrimaryCombatTarget
// ============================================================================

S9aCombatTargetRef* __fastcall hk_pick_ship_primary_target(
    void*                       target_history,
    S9aCombatTargetRef*         out_ref,
    uint8_t*                    attacker,
    const S9aCombatTargetSlice* slice)
{
    S9aThreadState* const tls = get_s9a_tls();
    ++tls->pick_target_calls;

    if (!out_ref || !attacker || tls->in_verify) {
        return g_s9a.orig_pick_primary_target(target_history, out_ref, attacker, slice);
    }

    const bool owns_phase4 =
        g_s9a.in_phase4_micro.load(std::memory_order_acquire) &&
        g_s9a.phase4_owner_tid.load(std::memory_order_relaxed) == GetCurrentThreadId();

    bool locked_here = false;
    if (!owns_phase4) {
        if (!TryAcquireSRWLockExclusive(&g_s9a.scratch_lock)) {
            return g_s9a.orig_pick_primary_target(target_history, out_ref, attacker, slice);
        }
        locked_here = true;
    }

    S9aPhase4Scratch* const sc = ensure_s9a_scratch();
    if (locked_here) {
        // Standalone / out-of-Phase-4 call: bump epoch so live post-combat ship state is freshly read
        sc->bump_epoch();
    }

    const bool do_verify = should_run_s9a_verify(tls) && g_s9a.p_rng_count;
    const uint32_t saved_rng        = do_verify ? *g_s9a.p_rng_count : 0u;
    const uint32_t saved_rng_mirror = (do_verify && g_s9a.p_rng_count_mirror) ? *g_s9a.p_rng_count_mirror : 0u;

    eval_pick_ship_primary_target_fast(sc, tls, target_history, out_ref, attacker, slice);

    if (locked_here) {
        ReleaseSRWLockExclusive(&g_s9a.scratch_lock);
    }

    if (do_verify) {
        const uint32_t fast_rng = *g_s9a.p_rng_count;
        *g_s9a.p_rng_count = saved_rng;
        if (g_s9a.p_rng_count_mirror) {
            *g_s9a.p_rng_count_mirror = saved_rng_mirror;
        }

        tls->in_verify = true;
        S9aCombatTargetRef shadow_ref{};
        g_s9a.orig_pick_primary_target(target_history, &shadow_ref, attacker, slice);
        const uint32_t orig_rng = *g_s9a.p_rng_count;
        tls->in_verify = false;

        if (shadow_ref.vtable != out_ref->vtable ||
            shadow_ref.type   != out_ref->type   ||
            shadow_ref.handle != out_ref->handle ||
            orig_rng          != fast_rng)
        {
            char msg[192];
            std::snprintf(
                msg, sizeof(msg),
                "fast=(type=%d,h=0x%x,rng=%u) vs orig=(type=%d,h=0x%x,rng=%u)",
                out_ref->type, out_ref->handle, fast_rng,
                shadow_ref.type, shadow_ref.handle, orig_rng);
            report_s9a_verify_mismatch("S9A5a_PickShipPrimaryTarget", msg);
            *out_ref = shadow_ref;
        }
    }

    return out_ref;
}

// ============================================================================
// Detour 5b (S9A5b): 0x00bb7bd0 — ScorePrimaryCombatTarget
// ============================================================================

uint8_t __fastcall hk_score_primary_target(
    uint8_t*               attacker,
    const S9aTargetInfo64* info,
    const S9aTargetAttr64* attr,
    int64_t*               out_score,
    uint8_t                use_random_jitter)
{
    S9aThreadState* const tls = get_s9a_tls();
    if (tls->in_verify || !attacker || !info || !attr || !out_score) {
        return g_s9a.orig_score_primary_target(attacker, info, attr, out_score, use_random_jitter);
    }

    ++tls->direct_score_calls;

    const bool do_verify = should_run_s9a_verify(tls);
    const uint32_t saved_rng        = (do_verify && g_s9a.p_rng_count) ? *g_s9a.p_rng_count : 0u;
    const uint32_t saved_rng_mirror = (do_verify && g_s9a.p_rng_count_mirror) ? *g_s9a.p_rng_count_mirror : 0u;
    const int64_t  saved_out_score  = *out_score;

    const uint8_t fast_ret = eval_score_primary_target_live(attacker, info, attr, out_score, use_random_jitter);

    if (do_verify) {
        const int64_t  fast_score = *out_score;
        const uint32_t fast_rng   = g_s9a.p_rng_count ? *g_s9a.p_rng_count : 0u;

        if (g_s9a.p_rng_count) *g_s9a.p_rng_count = saved_rng;
        if (g_s9a.p_rng_count_mirror) *g_s9a.p_rng_count_mirror = saved_rng_mirror;

        int64_t shadow_score = saved_out_score;
        tls->in_verify = true;
        const uint8_t orig_ret = g_s9a.orig_score_primary_target(
            attacker, info, attr, &shadow_score, use_random_jitter);
        const uint32_t orig_rng = g_s9a.p_rng_count ? *g_s9a.p_rng_count : 0u;
        tls->in_verify = false;

        if (fast_ret != orig_ret ||
            fast_score != shadow_score ||
            (g_s9a.p_rng_count && fast_rng != orig_rng))
        {
            char msg[192];
            std::snprintf(
                msg, sizeof(msg),
                "fast=(ret=%u,score=%lld,rng=%u) vs orig=(ret=%u,score=%lld,rng=%u)",
                static_cast<unsigned>(fast_ret), static_cast<long long>(fast_score), fast_rng,
                static_cast<unsigned>(orig_ret), static_cast<long long>(shadow_score), orig_rng);
            report_s9a_verify_mismatch("S9A5b_ScorePrimaryTarget", msg);
            *out_score = shadow_score;
            return orig_ret;
        }
    }

    return fast_ret;
}

// ============================================================================
// Topology-Aware Helper Thread Pool Sizing
// ============================================================================

void compute_s9a_pool_topology(
    const MtContext& ctx,
    uint32_t*        out_threads,
    uint64_t*        out_affinity_mask) noexcept
{
    uint32_t raw_thr  = 4u;
    uint64_t aff_mask = 0u;

    if (ctx.is_asymmetric_vcache && ctx.other_ccd_mask != 0u && ctx.vcache_ccd_mask != 0u) {
        // Class 2 (7950X3D / 9950X3D): Pin latency-critical Phase-4 workers strictly onto 96MB 3D V-Cache CCD0
        aff_mask = ctx.vcache_ccd_mask;
        const uint32_t vcache_lps = static_cast<uint32_t>(__popcnt64(ctx.vcache_ccd_mask));
        raw_thr = (vcache_lps >= 4u) ? std::min<uint32_t>(8u, (vcache_lps / 2u) + 2u) : std::max<uint32_t>(1u, vcache_lps);
    } else if (!ctx.is_asymmetric_vcache && ctx.other_ccd_mask != 0u) {
        // Class 3 (5900X / 7900X / 9900X / 9950X): Symmetric Dual-CCD — utilize physical cores across both CCDs
        aff_mask = ctx.vcache_ccd_mask | ctx.other_ccd_mask;
        const uint32_t phys = (ctx.physical_cores > 0u) ? ctx.physical_cores : 8u;
        raw_thr = std::clamp<uint32_t>(phys, 2u, 12u);
    } else {
        // Class 1 (5800X3D / 7800X3D / 9800X3D / Single-CCD / Intel): Keep on primary L3 mask without full SMT thrash
        aff_mask = ctx.vcache_ccd_mask;
        const uint32_t phys = (ctx.physical_cores > 0u)
            ? ctx.physical_cores
            : ((ctx.logical_processors > 1u) ? (ctx.logical_processors / 2u) : 4u);
        raw_thr = std::clamp<uint32_t>(phys, 1u, 8u);
    }

    uint32_t capped = mts_cap_helper_pool_threads(raw_thr);
    const int user_thr = mts_env_int(L"MTS_S9A_THREADS", 0);
    if (user_thr > 0) {
        capped = static_cast<uint32_t>(std::clamp(user_thr, 1, 16));
    }

    *out_threads       = std::max<uint32_t>(1u, capped);
    *out_affinity_mask = aff_mask;
}

} // namespace

// ============================================================================
// Pure Testable Kernels Implementation
// ============================================================================

int64_t s9a_fixed_mul_exact(int64_t a, int64_t b) noexcept {
    // Fast 128-bit single-imul check: whenever true 128-bit product fits in signed 64-bit
    // (`hi == (lo >> 63)`), `lo / 100000` is 100% bit-identical to Clausewitz's `hi/lo` split
    // (because `q * lo` and `r * lo` share identical non-strict sign for `hi >= lo`), while
    // avoiding the `|x| > 0xb504f333` (30,370.00499) branch misprediction on Titan/Starbase scores!
    __int64 hi = 0;
    const __int64 lo = _mul128(a, b, &hi);
    if (hi == (lo >> 63)) {
        return lo / s9a_rva::kFixedPointScale;
    }
    const int64_t hi_v = (a >= b) ? a : b;
    const int64_t lo_v = (a >= b) ? b : a;
    const int64_t q    = hi_v / s9a_rva::kFixedPointScale;
    const int64_t q_sc = static_cast<int64_t>(
        static_cast<uint64_t>(q) * static_cast<uint64_t>(s9a_rva::kFixedPointScale));
    const int64_t r    = static_cast<int64_t>(static_cast<uint64_t>(hi_v) - static_cast<uint64_t>(q_sc));
    const int64_t r_lo = static_cast<int64_t>(static_cast<uint64_t>(r) * static_cast<uint64_t>(lo_v));
    const int64_t q_lo = static_cast<int64_t>(static_cast<uint64_t>(q) * static_cast<uint64_t>(lo_v));
    return static_cast<int64_t>(
        static_cast<uint64_t>(r_lo / s9a_rva::kFixedPointScale) + static_cast<uint64_t>(q_lo));
}

int64_t s9a_fixed_div_exact(int64_t num, int64_t den) noexcept {
    if (den == 0) {
        return static_cast<int64_t>(0x00000000FFFFFFFFULL);
    }
    constexpr uint64_t kDivOff  = 0x53e2d6238da3ULL; // 92,233,720,368,547
    constexpr uint64_t kDivSpan = 0xa7c5ac471b46ULL; // 2 * kDivOff
    if ((static_cast<uint64_t>(num) + kDivOff) <= kDivSpan) {
        return (num * s9a_rva::kFixedPointScale) / den;
    }
    // Exact two's-complement abs matching `cqo; xor rax, rdx; sub rax, rdx; cmp rax, 0x2540be400; jl`
    const int64_t sign_mask = den >> 63;
    const int64_t abs_den   = static_cast<int64_t>(
        (static_cast<uint64_t>(den) ^ static_cast<uint64_t>(sign_mask)) - static_cast<uint64_t>(sign_mask));
    if (abs_den >= 0x2540be400LL) {
        return num / (den / s9a_rva::kFixedPointScale);
    }
    const int64_t n_hi = static_cast<int64_t>(
        static_cast<uint64_t>(num / s9a_rva::kFixedPointScale) * static_cast<uint64_t>(s9a_rva::kFixedPointScale));
    const int64_t n_lo = static_cast<int64_t>(static_cast<uint64_t>(num) - static_cast<uint64_t>(n_hi));
    const int64_t q1   = n_hi / den;
    const int64_t r1   = n_hi % den;
    const int64_t p_lo = static_cast<int64_t>(
        static_cast<uint64_t>(n_lo) * static_cast<uint64_t>(s9a_rva::kFixedPointScale)) / den;
    const int64_t p_r1 = static_cast<int64_t>(
        static_cast<uint64_t>(r1) * static_cast<uint64_t>(s9a_rva::kFixedPointScale)) / den;
    const int64_t p_q1 = static_cast<int64_t>(
        static_cast<uint64_t>(q1) * static_cast<uint64_t>(s9a_rva::kFixedPointScale));
    return static_cast<int64_t>(
        static_cast<uint64_t>(p_lo) + static_cast<uint64_t>(p_r1) + static_cast<uint64_t>(p_q1));
}

int64_t s9a_exact_manhattan(int64_t fx, int64_t fy, int64_t sx, int64_t sy) noexcept {
    uint64_t dx = static_cast<uint64_t>(fx) - static_cast<uint64_t>(sx);
    if (static_cast<int64_t>(dx) < 0) dx = 0ULL - dx;
    uint64_t dy = static_cast<uint64_t>(fy) - static_cast<uint64_t>(sy);
    if (static_cast<int64_t>(dy) < 0) dy = 0ULL - dy;
    return static_cast<int64_t>(dx + dy);
}

uint32_t s9a_eval_random_at(uint32_t seed, uint32_t count) noexcept {
    uint32_t ecx = seed - count * 0x4ad685b3u;
    uint32_t edx = (ecx >> 8) ^ ecx;
    edx += 0x68e31da4u;
    uint32_t eax = (edx << 8) ^ edx;
    ecx = eax * 0x1b56c4e9u;
    eax = (ecx >> 8) ^ ecx;
    ecx = eax * 0x92d68ca2u;
    uint32_t ebx = (ecx >> 8) ^ ecx;
    return ebx & 0x7FFFFFFFu;
}

int64_t s9a_compute_ship_combat_val_div100(int64_t raw_val_628) noexcept {
    return s9a_fixed_div_exact(raw_val_628, s9a_rva::kFixedPointHundred);
}

uint64_t parse_s9a_verify_limit(const wchar_t* value) noexcept {
    if (!value || value[0] == L'\0') return 0;
    while (*value == L' ' || *value == L'\t') ++value;
    if (*value == L'\0') return 0;
    if (_wcsicmp(value, L"0") == 0 ||
        _wcsicmp(value, L"false") == 0 ||
        _wcsicmp(value, L"off") == 0 ||
        _wcsicmp(value, L"no") == 0)
    {
        return 0;
    }
    if (_wcsicmp(value, L"1") == 0 ||
        _wcsicmp(value, L"true") == 0 ||
        _wcsicmp(value, L"on") == 0 ||
        _wcsicmp(value, L"yes") == 0 ||
        _wcsicmp(value, L"all") == 0)
    {
        return UINT64_MAX;
    }
    wchar_t* end = nullptr;
    const unsigned long long parsed = std::wcstoull(value, &end, 10);
    if (end == value) return 0;
    return static_cast<uint64_t>(parsed);
}

void configure_s9a_test_mock_env(const S9aTestMockEnv* env) noexcept {
    if (!env) {
        bind_s9a_from_exe_base(g_s9a.exe_base);
        return;
    }
    g_s9a.p_game_state              = env->p_game_state;
    g_s9a.p_ship_pool               = env->p_ship_pool;
    g_s9a.p_null_ship               = env->p_null_ship;
    g_s9a.p_fleet_pool              = env->p_fleet_pool;
    g_s9a.p_null_fleet              = env->p_null_fleet;
    g_s9a.p_country_pool            = env->p_country_pool;
    g_s9a.p_null_country            = env->p_null_country;
    g_s9a.p_galobj_pool             = env->p_galobj_pool;
    g_s9a.p_null_galobj             = env->p_null_galobj;
    g_s9a.p_null_target_iface       = env->p_null_target_iface;
    g_s9a.p_combat_buff_map         = env->p_combat_buff_map;
    g_s9a.p_in_parallel_block       = env->p_in_parallel_block;
    g_s9a.p_attack_all_fleets       = env->p_attack_all_fleets;

    g_s9a.p_rng_count               = env->p_rng_count;
    g_s9a.p_rng_seed                = env->p_rng_seed;
    g_s9a.p_rng_count_mirror        = env->p_rng_count_mirror;
    g_s9a.p_rng_allow_unsync        = env->p_rng_allow_unsync;
    g_s9a.p_rng_stack_log           = env->p_rng_stack_log;
    g_s9a.p_rng_file_log            = env->p_rng_file_log;
    g_s9a.p_rng_check_thread_sync   = env->p_rng_check_thread_sync;

    g_s9a.p_def_escort_diff_min     = env->p_def_escort_diff_min;
    g_s9a.p_def_escort_atk_min      = env->p_def_escort_atk_min;
    g_s9a.p_def_no_shield_mult      = env->p_def_no_shield_mult;
    g_s9a.p_def_shielded_spec_mult  = env->p_def_shielded_spec_mult;
    g_s9a.p_def_low_hull_mult       = env->p_def_low_hull_mult;
    g_s9a.p_def_dist_factor_floor   = env->p_def_dist_factor_floor;
    g_s9a.p_def_dist_penalty_weight = env->p_def_dist_penalty_weight;
    g_s9a.p_def_size_diff_weight    = env->p_def_size_diff_weight;
    g_s9a.p_def_atk_size_scale      = env->p_def_atk_size_scale;
    g_s9a.p_def_low_hull_thresh     = env->p_def_low_hull_thresh;
    g_s9a.p_def_target_size_weight  = env->p_def_target_size_weight;
    g_s9a.p_def_target_size_cap     = env->p_def_target_size_cap;
    g_s9a.p_def_rng_jitter_weight   = env->p_def_rng_jitter_weight;
    g_s9a.p_def_sticky_target_mult  = env->p_def_sticky_target_mult;
    g_s9a.p_def_history_target_mult = env->p_def_history_target_mult;

    g_s9a.va_vtbl_pdx_array_u32     = env->va_vtbl_pdx_array_u32;
    g_s9a.va_vtbl_target_ref        = env->va_vtbl_target_ref;
    g_s9a.va_vtbl_coordinate        = env->va_vtbl_coordinate;
    g_s9a.va_vtbl_pdx_array_info64  = env->va_vtbl_pdx_array_info64;
    g_s9a.va_vtbl_pdx_array_attr64  = env->va_vtbl_pdx_array_attr64;
    g_s9a.va_str_targeting_cpp      = env->va_str_targeting_cpp;

    g_s9a.fn_operator_new           = reinterpret_cast<OperatorNewFn>(env->fn_operator_new);
    g_s9a.fn_operator_delete        = reinterpret_cast<OperatorDeleteFn>(env->fn_operator_delete);
    g_s9a.fn_combat_cache_dtor      = reinterpret_cast<CombatCacheDtorFn>(env->fn_combat_cache_dtor);
    g_s9a.fn_get_ship_size_def      = reinterpret_cast<GetShipSizeDefFn>(env->fn_get_ship_size_def);
    g_s9a.fn_resolve_target_iface   = reinterpret_cast<ResolveTargetIfaceFn>(env->fn_resolve_target_iface);
    g_s9a.fn_ship_get_fleet         = reinterpret_cast<ShipGetFleetFn>(env->fn_ship_get_fleet);
    g_s9a.fn_get_random_int         = reinterpret_cast<GetRandomIntFn>(env->fn_get_random_int);
    g_s9a.fn_get_thread_sync_state  = reinterpret_cast<GetThreadSyncStateFn>(env->fn_get_thread_sync_state);
}

// ============================================================================
// Stage 9A Lifecycle, Verify Table & Telemetry Entry Points
// ============================================================================

size_t get_s9a_phase4_fleet_verify_table(const S9aPhase4VerifyEntry** out_entries) noexcept {
    if (out_entries) *out_entries = kS9aVerifyTable;
    return sizeof(kS9aVerifyTable) / sizeof(kS9aVerifyTable[0]);
}

S9aPhase4StatsSnapshot get_s9a_phase4_fleet_stats() noexcept {
    S9aPhase4StatsSnapshot snap{};
    snap.enabled         = g_s9a.enabled;
    snap.installed       = g_s9a.installed;
    snap.fast_teb_tls    = g_s9a.fast_teb_tls;
    snap.hooks_ok        = g_s9a.hooks_ok;
    snap.hooks_failed    = g_s9a.hooks_failed;
    snap.worker_threads  = g_s9a.pool.active_threads();
    snap.par_min_targets = g_s9a.par_min_targets;

    auto acc = [&](const S9aThreadState& t) {
        snap.target_cache_calls          += t.target_cache_calls;
        snap.target_cache_proto_hits     += t.target_cache_proto_hits;
        snap.target_cache_proto_misses   += t.target_cache_proto_misses;
        snap.target_cache_null_calls     += t.target_cache_null_calls;

        snap.par_for_calls               += t.par_for_calls;
        snap.par_for_dummy_elided        += t.par_for_dummy_elided;

        snap.fleet_micro_calls           += t.fleet_micro_calls;
        snap.phase4_epochs               += t.phase4_epochs;

        snap.avg_range_calls             += t.avg_range_calls;
        snap.avg_range_memo_hits         += t.avg_range_memo_hits;
        snap.avg_range_memo_misses       += t.avg_range_memo_misses;
        snap.avg_range_empty_fast        += t.avg_range_empty_fast;

        snap.pick_target_calls           += t.pick_target_calls;
        snap.pick_target_sticky_skips    += t.pick_target_sticky_skips;
        snap.pick_target_empty_slices    += t.pick_target_empty_slices;
        snap.pick_target_serial_sweeps   += t.pick_target_serial_sweeps;
        snap.pick_target_parallel_sweeps += t.pick_target_parallel_sweeps;
        snap.dense_slice_rebuilds        += t.dense_slice_rebuilds;
        snap.dense_slice_reuses          += t.dense_slice_reuses;
        snap.ship_hot_populates          += t.ship_hot_populates;
        snap.candidates_evaluated        += t.candidates_evaluated;
        snap.direct_score_calls          += t.direct_score_calls;
    };

    acc(g_s9a.fallback_tls);
    if (g_s9a.threads) {
        const LONG n = g_s9a.thread_count;
        const uint32_t bound = (n <= 0) ? 0u : std::min<uint32_t>(static_cast<uint32_t>(n), kMaxS9aThreads);
        for (uint32_t i = 0; i < bound; ++i) {
            acc(g_s9a.threads[i]);
        }
    }

    snap.verify_limit      = g_s9a.verify_limit;
    snap.verify_checks     = g_s9a.verify_checks.load(std::memory_order_relaxed);
    snap.verify_mismatches = g_s9a.verify_mismatches.load(std::memory_order_relaxed);
    return snap;
}

void reset_s9a_phase4_fleet_stats() noexcept {
    auto clr = [](S9aThreadState& t) {
        const bool inv = t.in_verify;
        t = S9aThreadState{};
        t.in_verify = inv;
    };
    clr(g_s9a.fallback_tls);
    if (g_s9a.threads) {
        const LONG n = g_s9a.thread_count;
        const uint32_t bound = (n <= 0) ? 0u : std::min<uint32_t>(static_cast<uint32_t>(n), kMaxS9aThreads);
        for (uint32_t i = 0; i < bound; ++i) {
            clr(g_s9a.threads[i]);
        }
    }
    g_s9a.verify_checks.store(0u, std::memory_order_relaxed);
    g_s9a.verify_mismatches.store(0u, std::memory_order_relaxed);
    g_s9a.verify_logs_emitted.store(0u, std::memory_order_relaxed);

    AcquireSRWLockExclusive(&g_s9a.scratch_lock);
    if (g_s9a.scratch) {
        g_s9a.scratch->reset_protos();
        g_s9a.scratch->bump_epoch();
        g_s9a.scratch->micro_epoch_valid     = false;
        g_s9a.scratch->proto_last_map_count  = -1;
        g_s9a.scratch->proto_prev_had_action = false;
    }
    ReleaseSRWLockExclusive(&g_s9a.scratch_lock);
}

OptModuleResult init_s9a_phase4_fleet(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "s9a_phase4_fleet";

    g_s9a.log_fn   = ctx.log_fn;
    g_s9a.exe_base = ctx.exe_base;

    const bool enable = mts_env_bool(L"MTS_OPT_S9A_PHASE4", true);
    if (!enable) {
        res.enabled   = false;
        res.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_S9A_PHASE4=0)");
        return res;
    }

    g_s9a.enabled          = true;
    g_s9a.opt_target_cache = mts_env_bool(L"MTS_OPT_S9A_TARGET_CACHE", true);
    g_s9a.opt_avg_range    = mts_env_bool(L"MTS_OPT_S9A_AVG_RANGE", true);
    g_s9a.opt_target_score = mts_env_bool(L"MTS_OPT_S9A_TARGET_SCORE", true);

    const int par_min = mts_env_int(L"MTS_S9A_PAR_MIN_TARGETS", 256);
    g_s9a.par_min_targets = static_cast<uint32_t>(std::clamp(par_min, 32, 65536));

    wchar_t verify_buf[64]{};
    const DWORD vlen = GetEnvironmentVariableW(L"MTS_S9_COMBAT_VERIFY", verify_buf, 64);
    g_s9a.verify_limit = (vlen > 0 && vlen < 64) ? parse_s9a_verify_limit(verify_buf) : 0u;
    g_s9a.verify_checks.store(0u, std::memory_order_relaxed);
    g_s9a.verify_mismatches.store(0u, std::memory_order_relaxed);
    g_s9a.verify_logs_emitted.store(0u, std::memory_order_relaxed);

    uint32_t pool_thr  = 4u;
    uint64_t pool_mask = 0u;
    compute_s9a_pool_topology(ctx, &pool_thr, &pool_mask);
    g_s9a.pool.configure(pool_thr, pool_mask);

    if (!ctx.exe_base) {
        res.enabled   = true;
        res.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "skipped (exe_base=0)");
        return res;
    }

    if (g_s9a.tls_idx == TLS_OUT_OF_INDEXES) {
        g_s9a.tls_idx      = TlsAlloc();
        g_s9a.fast_teb_tls = (g_s9a.tls_idx != TLS_OUT_OF_INDEXES && g_s9a.tls_idx < 64u);
    }
    if (!g_s9a.threads) {
        g_s9a.threads = static_cast<S9aThreadState*>(
            VirtualAlloc(nullptr, sizeof(S9aThreadState) * kMaxS9aThreads, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        g_s9a.thread_count = 0;
    }

    bind_s9a_from_exe_base(ctx.exe_base);

    uint32_t ok   = 0;
    uint32_t fail = 0;
    const HookTxMark tx = mts_hook_tx_begin();

    if (g_s9a.opt_target_cache) {
        const HookTxMark tc_tx = mts_hook_tx_begin();
        const bool ok1 = mts_install_detour(
            "S9A1_BuildCombatTargetCache",
            ctx.exe_base + s9a_rva::kS9aBuildCombatTargetCache,
            reinterpret_cast<void*>(&hk_build_combat_target_cache),
            reinterpret_cast<void**>(&g_s9a.orig_build_target_cache),
            kSigS9aBuildCombatTargetCache,
            sizeof(kSigS9aBuildCombatTargetCache));
        const bool ok2 = ok1 && mts_install_detour(
            "S9A2_TargetCacheParallelFor",
            ctx.exe_base + s9a_rva::kS9aTargetCacheParallelFor,
            reinterpret_cast<void*>(&hk_target_cache_parallel_for),
            reinterpret_cast<void**>(&g_s9a.orig_target_cache_par_for),
            kSigS9aTargetCacheParallelFor,
            sizeof(kSigS9aTargetCacheParallelFor));
        if (ok1 && ok2) {
            ok += 2u;
        } else {
            mts_hook_tx_rollback(tc_tx);
            g_s9a.orig_build_target_cache   = nullptr;
            g_s9a.orig_target_cache_par_for = nullptr;
            g_s9a.opt_target_cache          = false;
            ++fail;
        }
    }

    if (g_s9a.opt_avg_range || g_s9a.opt_target_score) {
        const HookTxMark fc_tx = mts_hook_tx_begin();
        bool group_ok = mts_install_detour(
            "S9A3_FleetCombatMicroUpdate",
            ctx.exe_base + s9a_rva::kS9aFleetCombatMicroUpdate,
            reinterpret_cast<void*>(&hk_fleet_combat_micro_update),
            reinterpret_cast<void**>(&g_s9a.orig_fleet_combat_micro),
            kSigS9aFleetCombatMicroUpdate,
            sizeof(kSigS9aFleetCombatMicroUpdate));
        uint32_t group_cnt = group_ok ? 1u : 0u;

        if (group_ok && g_s9a.opt_avg_range) {
            if (mts_install_detour(
                    "S9A4_FleetGetAvgCombatRange",
                    ctx.exe_base + s9a_rva::kS9aFleetGetAvgCombatRange,
                    reinterpret_cast<void*>(&hk_fleet_get_avg_combat_range),
                    reinterpret_cast<void**>(&g_s9a.orig_get_avg_range),
                    kSigS9aFleetGetAvgCombatRange,
                    sizeof(kSigS9aFleetGetAvgCombatRange)))
            {
                ++group_cnt;
            } else {
                group_ok = false;
            }
        }

        if (group_ok && g_s9a.opt_target_score) {
            const bool ok5a = mts_install_detour(
                "S9A5a_PickShipPrimaryTarget",
                ctx.exe_base + s9a_rva::kS9aPickShipPrimaryTarget,
                reinterpret_cast<void*>(&hk_pick_ship_primary_target),
                reinterpret_cast<void**>(&g_s9a.orig_pick_primary_target),
                kSigS9aPickShipPrimaryTarget,
                sizeof(kSigS9aPickShipPrimaryTarget));
            const bool ok5b = ok5a && mts_install_detour(
                "S9A5b_ScorePrimaryTarget",
                ctx.exe_base + s9a_rva::kS9aScorePrimaryTarget,
                reinterpret_cast<void*>(&hk_score_primary_target),
                reinterpret_cast<void**>(&g_s9a.orig_score_primary_target),
                kSigS9aScorePrimaryTarget,
                sizeof(kSigS9aScorePrimaryTarget));
            if (ok5a && ok5b) {
                group_cnt += 2u;
            } else {
                group_ok = false;
            }
        }

        if (group_ok) {
            ok += group_cnt;
        } else {
            mts_hook_tx_rollback(fc_tx);
            g_s9a.orig_fleet_combat_micro  = nullptr;
            g_s9a.orig_get_avg_range       = nullptr;
            g_s9a.orig_pick_primary_target = nullptr;
            g_s9a.orig_score_primary_target= nullptr;
            g_s9a.opt_avg_range            = false;
            g_s9a.opt_target_score         = false;
            ++fail;
        }
    }

    if (fail > 0u) {
        mts_hook_tx_rollback(tx);
        g_s9a.orig_build_target_cache   = nullptr;
        g_s9a.orig_target_cache_par_for = nullptr;
        g_s9a.orig_fleet_combat_micro   = nullptr;
        g_s9a.orig_get_avg_range        = nullptr;
        g_s9a.orig_pick_primary_target  = nullptr;
        g_s9a.orig_score_primary_target = nullptr;
        g_s9a.opt_target_cache          = false;
        g_s9a.opt_avg_range             = false;
        g_s9a.opt_target_score          = false;
        ok                              = 0u;
    }

    g_s9a.hooks_ok     = ok;
    g_s9a.hooks_failed = fail;
    g_s9a.installed    = (ok > 0u && fail == 0u);

    res.enabled      = true;
    res.installed    = g_s9a.installed;
    res.hooks_ok     = ok;
    res.hooks_failed = fail;
    std::snprintf(
        res.summary, sizeof(res.summary),
        "hooks=%u/%u thr=%u par_min=%u verify=%llu",
        ok, ok + fail, pool_thr, g_s9a.par_min_targets,
        static_cast<unsigned long long>(g_s9a.verify_limit));

    s9a_logf("[stellaris_mt] s9a_phase4_fleet initialized: %s", res.summary);
    return res;
}

void shutdown_s9a_phase4_fleet(bool process_terminating) {
    if (!g_s9a.enabled && !g_s9a.installed) return;

    g_s9a.pool.shutdown(process_terminating);

    if (!process_terminating) {
        AcquireSRWLockExclusive(&g_s9a.scratch_lock);
        g_s9a.scratch.reset();
        g_s9a.in_phase4_micro.store(false, std::memory_order_release);
        g_s9a.phase4_owner_tid.store(0u, std::memory_order_relaxed);
        ReleaseSRWLockExclusive(&g_s9a.scratch_lock);

        if (g_s9a.tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_s9a.tls_idx);
            g_s9a.tls_idx      = TLS_OUT_OF_INDEXES;
            g_s9a.fast_teb_tls = false;
        }
        if (g_s9a.threads) {
            VirtualFree(g_s9a.threads, 0, MEM_RELEASE);
            g_s9a.threads      = nullptr;
            g_s9a.thread_count = 0;
        }
    }

    g_s9a.enabled                   = false;
    g_s9a.installed                 = false;
    g_s9a.hooks_ok                  = 0;
    g_s9a.hooks_failed              = 0;
    g_s9a.orig_build_target_cache   = nullptr;
    g_s9a.orig_target_cache_par_for = nullptr;
    g_s9a.orig_fleet_combat_micro   = nullptr;
    g_s9a.orig_get_avg_range        = nullptr;
    g_s9a.orig_pick_primary_target  = nullptr;
    g_s9a.orig_score_primary_target = nullptr;
}

void append_s9a_phase4_fleet_json(char* buf, size_t buf_cap, size_t* pos) {
    const S9aPhase4StatsSnapshot s = get_s9a_phase4_fleet_stats();
    if (!s.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"enabled\": true, "
        "\"installed\": %s, "
        "\"fast_teb_tls\": %s, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"worker_threads\": %u, "
        "\"par_min_targets\": %u, "
        "\"target_cache_calls\": %llu, "
        "\"target_cache_proto_hits\": %llu, "
        "\"target_cache_proto_misses\": %llu, "
        "\"target_cache_null_calls\": %llu, "
        "\"par_for_calls\": %llu, "
        "\"par_for_dummy_elided\": %llu, "
        "\"fleet_micro_calls\": %llu, "
        "\"phase4_epochs\": %llu, "
        "\"avg_range_calls\": %llu, "
        "\"avg_range_memo_hits\": %llu, "
        "\"avg_range_memo_misses\": %llu, "
        "\"avg_range_empty_fast\": %llu, "
        "\"pick_target_calls\": %llu, "
        "\"pick_target_sticky_skips\": %llu, "
        "\"pick_target_empty_slices\": %llu, "
        "\"pick_target_serial_sweeps\": %llu, "
        "\"pick_target_parallel_sweeps\": %llu, "
        "\"dense_slice_rebuilds\": %llu, "
        "\"dense_slice_reuses\": %llu, "
        "\"ship_hot_populates\": %llu, "
        "\"candidates_evaluated\": %llu, "
        "\"direct_score_calls\": %llu, "
        "\"verify_limit\": %llu, "
        "\"verify_checks\": %llu, "
        "\"verify_mismatches\": %llu"
        "}",
        s.installed ? "true" : "false",
        s.fast_teb_tls ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        s.worker_threads,
        s.par_min_targets,
        static_cast<unsigned long long>(s.target_cache_calls),
        static_cast<unsigned long long>(s.target_cache_proto_hits),
        static_cast<unsigned long long>(s.target_cache_proto_misses),
        static_cast<unsigned long long>(s.target_cache_null_calls),
        static_cast<unsigned long long>(s.par_for_calls),
        static_cast<unsigned long long>(s.par_for_dummy_elided),
        static_cast<unsigned long long>(s.fleet_micro_calls),
        static_cast<unsigned long long>(s.phase4_epochs),
        static_cast<unsigned long long>(s.avg_range_calls),
        static_cast<unsigned long long>(s.avg_range_memo_hits),
        static_cast<unsigned long long>(s.avg_range_memo_misses),
        static_cast<unsigned long long>(s.avg_range_empty_fast),
        static_cast<unsigned long long>(s.pick_target_calls),
        static_cast<unsigned long long>(s.pick_target_sticky_skips),
        static_cast<unsigned long long>(s.pick_target_empty_slices),
        static_cast<unsigned long long>(s.pick_target_serial_sweeps),
        static_cast<unsigned long long>(s.pick_target_parallel_sweeps),
        static_cast<unsigned long long>(s.dense_slice_rebuilds),
        static_cast<unsigned long long>(s.dense_slice_reuses),
        static_cast<unsigned long long>(s.ship_hot_populates),
        static_cast<unsigned long long>(s.candidates_evaluated),
        static_cast<unsigned long long>(s.direct_score_calls),
        static_cast<unsigned long long>(s.verify_limit),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts::s9
