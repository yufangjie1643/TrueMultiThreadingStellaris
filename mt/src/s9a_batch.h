#pragma once

#include "opt_s9a_phase4_fleet.h"
#include "task_graph.h"

#include <algorithm>
#include <bitset>
#include <memory>
#include <new>
#include <span>

namespace mts::s9 {

inline constexpr uint8_t kCandAliveActive         = 1u << 0;
inline constexpr uint8_t kCandLowHull             = 1u << 1;
inline constexpr uint8_t kCandPositiveShield      = 1u << 2;
inline constexpr uint8_t kCandByte980Eq0A         = 1u << 3;
inline constexpr uint8_t kCandFleetHasShips       = 1u << 4;
inline constexpr uint8_t kCandExtremeValFallback  = 1u << 5;

inline constexpr int64_t kExtremeCombatValLimit   = (1LL << 60);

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

void eval_dense_candidate_range(const S9aParallelScoreJob& job, size_t begin, size_t end) noexcept;

void s9a_parallel_score_worker(void* raw_ctx, uint32_t worker_idx, uint32_t num_workers) noexcept;

// Only plain indexed RNG draws are eligible. The caller keeps logging,
// history-dependent selection and any intervening callbacks on the old path.
struct S9aPick {
    S9aParallelScoreJob base;
    int64_t jitter;
    int64_t sticky;
    uint32_t sticky_handle;
    bool apply_sticky;
};

enum class S9aRandomMode { Ordered, CandidateSlot };

// A separate deterministic stream for one synchronous pick. The original
// attacker's handle, never the normalized cache key, identifies the caller.
// Slot i always uses draw i, regardless of earlier validity or worker order.
inline uint32_t s9a_slot_key(uint32_t seed, uint32_t start, uint32_t handle) noexcept {
    return s9a_eval_random_at(seed ^ 0x53394131u, start) ^ (handle * 0x9e3779b9u);
}

struct S9aPickResult {
    int64_t score = -s9a_rva::kFixedPointScale;
    uint32_t handle = UINT32_MAX;
    uint32_t next_count = 0;
    bool operator==(const S9aPickResult&) const = default;
};

// An immutable slice can serve a contiguous batch, or a sequence of synchronous
// engine requests. No reads from live objects, callbacks or RNG writes on workers.
class S9aBatch {
public:
    static constexpr uint32_t max_picks = 64;
    static constexpr uint32_t max_candidates = 16384;
    static constexpr uint32_t max_lanes = 16;

    // Only begin_slice may change the frozen data. Reset even if a rebuild
    // reuses its address. An invalid slice disables the whole fast path.
    void begin_slice(const S9aDenseCandidate* data, size_t n) noexcept {
        used_ = 0;
        dense_ = nullptr;
        if (!data || n == 0 || n > max_candidates) return;
        present_.reset();
        for (size_t i = 0; i < n; ++i) {
            const auto& c = data[i];
            if ((c.flags & kCandExtremeValFallback) || c.target_combat_val > kExtremeCombatValLimit ||
                c.target_combat_val < -kExtremeCombatValLimit ||
                c.min_fleet_combat_val > kExtremeCombatValLimit ||
                c.min_fleet_combat_val < -kExtremeCombatValLimit) return;
            if (c.flags & kCandAliveActive) {
                if (c.ship_handle == UINT32_MAX) return;
                present_[c.ship_handle & handle_mask] = true;
            }
        }
        dense_ = data;
        count_ = static_cast<uint32_t>(n);
        stripes_ = std::clamp(count_ / 128u, 1u, max_lanes);
    }

    // Outputs remain untouched on rejection. One owner, as for Phase-4 scratch.
    template<class Pool>
    [[nodiscard]] bool run(Pool& pool, uint32_t width, std::span<const S9aPick> picks,
                           std::span<S9aPickResult> out, uint32_t seed, uint32_t start,
                           S9aRandomMode mode = S9aRandomMode::Ordered) noexcept {
        new_rows_ = 0;
        const bool slots = mode == S9aRandomMode::CandidateSlot;
        if (slots && picks.size() != 1) return false;
        if (!dense_ || picks.empty() || picks.size() > max_picks || out.size() != picks.size() ||
            !width) return false;
        for (const auto& request : picks) {
            const auto& j = request.base;
            if (j.dense != dense_ || j.count != count_ || j.attacker_extreme ||
                j.attacker_val > kExtremeCombatValLimit || j.attacker_val < -kExtremeCombatValLimit)
                return false;
        }
        const auto size = static_cast<uint32_t>(picks.size());
        // Keep the synchronous cache small. Never evict a row in use by this call.
        if (used_ + size > (size == 1 ? 8u : max_picks)) used_ = 0;
        const uint32_t old = used_;
        for (uint32_t i = 0; i < size; ++i) {
            auto key = picks[i].base;
            // A clear bit proves the attacker's handle cannot be a live candidate.
            // Collisions conservatively keep the exact self-exclusion key.
            if (!present_[key.attacker_handle & handle_mask]) key.attacker_handle = UINT32_MAX;
            uint32_t g = 0;
            while (g < used_ && !matches(rows_[g].job, key)) ++g;
            if (g == used_) {
                if (!rows_[g].prepare(key, count_)) { used_ = old; return false; }
                ++used_;
            }
            group_[i] = g;
        }
        const uint32_t fresh = used_ - old;
        picks_ = picks;
        out_ = out;
        seed_ = seed;
        start_ = start;
        const uint32_t parts = size == 1 ? stripes_ : size;
        const uint32_t lanes = (std::min)({width, parts, max_lanes});
        first_ = old;
        jobs_ = fresh * stripes_;
        lanes_ = lanes;
        if (slots) {
            // No dependencies between stripes. Finish each immediately after
            // scoring without a prefix node or another pass over validity.
            slot_key_ = s9a_slot_key(seed, start, picks[0].base.attacker_handle);
            pool.run_parallel(&score_slots, this, lanes);
        } else {
            TaskGraph graph;
            TaskGraph::Token base = 0;
            for (uint32_t lane = 0; lane < (std::min)(lanes, jobs_); ++lane)
                base |= graph.add(&score, this, lane);
            const auto prefix = graph.add(&assign_draws, this, 0, base);
            for (uint32_t lane = 0; lane < lanes; ++lane) {
                if (!graph.add(&finish, this, lane, prefix)) { used_ = old; return false; }
            }
            if (!graph.run(pool, lanes)) { used_ = old; return false; }
        }
        if (size == 1) {
            S9aPickResult best;
            for (uint32_t i = 0; i < stripes_; ++i)
                if (partial_[i].score > best.score) best = partial_[i];
            if (slots) {
                best.next_count = start;
                for (uint32_t s = 0; s < stripes_; ++s) best.next_count += partial_[s].next_count;
            } else {
                best.next_count = partial_[stripes_ - 1].next_count;
            }
            out[0] = best;
        }
        picks_ = {};
        out_ = {};
        new_rows_ = fresh;
        return true;
    }

    uint32_t new_rows() const noexcept { return new_rows_; }

private:
    struct Row {
        S9aParallelScoreJob job;
        std::unique_ptr<int64_t[]> scores;
        std::unique_ptr<uint8_t[]> valid;
        uint32_t capacity = 0;
        uint32_t draws[max_lanes]{};

        bool prepare(S9aParallelScoreJob key, uint32_t n) noexcept {
            if (capacity < n) {
                std::unique_ptr<int64_t[]> values(new (std::nothrow) int64_t[n]);
                std::unique_ptr<uint8_t[]> flags(new (std::nothrow) uint8_t[n]);
                if (!values || !flags) return false;
                scores.swap(values);
                valid.swap(flags);
                capacity = n;
            }
            key.out_scores = scores.get();
            key.out_valid = valid.get();
            job = key;
            return true;
        }
    };

    static bool matches(const S9aParallelScoreJob& a, const S9aParallelScoreJob& b) noexcept {
        return a.attacker_handle == b.attacker_handle && a.attacker_sys == b.attacker_sys &&
               a.attacker_cur_tgt == b.attacker_cur_tgt && a.attacker_val == b.attacker_val &&
               a.attacker_chk_esc == b.attacker_chk_esc && a.c_d90 == b.c_d90 &&
               a.c_dc8 == b.c_dc8 && a.c_db0 == b.c_db0 && a.c_da0 == b.c_da0 && a.c_da8 == b.c_da8;
    }

    uint32_t boundary(uint32_t i) const noexcept {
        // All internal splits are on 64-item boundaries. The final stripe
        // absorbs any remainder and no adjacent validity bytes share a line
        // when the array base is aligned.
        return i == stripes_ ? count_ : ((count_ * i / stripes_) & ~63u);
    }

    static void score(void* ctx, uint32_t lane) noexcept {
        auto& b = *static_cast<S9aBatch*>(ctx);
        for (uint32_t k = lane; k < b.jobs_; k += b.lanes_) {
            auto& r = b.rows_[b.first_ + k / b.stripes_];
            const auto s = k % b.stripes_;
            const auto lo = b.boundary(s), hi = b.boundary(s + 1);
            eval_dense_candidate_range(r.job, lo, hi);
            uint32_t draws = 0;
            for (auto i = lo; i < hi; ++i) draws += r.valid[i];
            r.draws[s] = draws;
        }
    }

    static void assign_draws(void* ctx, uint32_t) noexcept {
        auto& b = *static_cast<S9aBatch*>(ctx);
        uint32_t cursor = b.start_;
        // Reserve exactly one draw per valid candidate, even for shared
        // rows. Unsigned wrap matches the engine counter.
        for (uint32_t i = 0; i < b.picks_.size(); ++i) {
            const auto& row = b.rows_[b.group_[i]];
            for (uint32_t s = 0; s < b.stripes_; ++s) {
                if (b.picks_.size() == 1) b.offset_[s] = cursor;
                else if (!s) b.offset_[i] = cursor;
                cursor += row.draws[s];
            }
        }
    }

    static void score_slots(void* ctx, uint32_t lane, uint32_t workers) noexcept {
        auto& b = *static_cast<S9aBatch*>(ctx);
        auto& row = b.rows_[b.group_[0]];
        for (uint32_t s = lane; s < b.stripes_; s += workers) {
            const auto lo = b.boundary(s), hi = b.boundary(s + 1);
            if (b.jobs_) eval_dense_candidate_range(row.job, lo, hi);
            b.partial_[s] = b.reduce<true>(0, lo, hi, 0u);
            // Retain the exact number of valid draws for later ordered reuse.
            if (b.jobs_) row.draws[s] = b.partial_[s].next_count;
        }
    }

    template<bool Slots = false>
    S9aPickResult reduce(uint32_t idx, uint32_t lo, uint32_t hi, uint32_t cursor) const noexcept {
        const auto& row = rows_[group_[idx]];
        const auto& pick = picks_[idx];
        S9aPickResult best;
        for (uint32_t i = lo; i < hi; ++i) {
            if (!row.valid[i]) continue;
            const uint32_t rnd = Slots ? s9a_eval_random_at(slot_key_, i)
                                       : s9a_eval_random_at(seed_, cursor);
            ++cursor;
            const auto jitter = s9a_fixed_mul_exact(pick.jitter, rnd % 100000u);
            const auto multiplier = static_cast<int64_t>(
                static_cast<uint64_t>(jitter) + static_cast<uint64_t>(s9a_rva::kFixedPointScale));
            auto value = s9a_fixed_mul_exact(row.scores[i], multiplier);
            const auto handle = dense_[i].ship_handle;
            if (pick.apply_sticky && handle == pick.sticky_handle)
                value = s9a_fixed_mul_exact(value, pick.sticky);
            if (value > best.score) { best.score = value; best.handle = handle; }
        }
        best.next_count = cursor;
        return best;
    }

    static void finish(void* ctx, uint32_t lane) noexcept {
        auto& b = *static_cast<S9aBatch*>(ctx);
        if (b.picks_.size() == 1) {
            for (auto s = lane; s < b.stripes_; s += b.lanes_)
                b.partial_[s] = b.reduce(0, b.boundary(s), b.boundary(s + 1), b.offset_[s]);
        } else {
            for (auto i = lane; i < b.picks_.size(); i += b.lanes_)
                b.out_[i] = b.reduce(i, 0, b.count_, b.offset_[i]);
        }
    }

    static constexpr uint32_t handle_mask = 65535;
    std::bitset<handle_mask + 1> present_;
    const S9aDenseCandidate* dense_ = nullptr;
    uint32_t count_ = 0, stripes_ = 0, used_ = 0, new_rows_ = 0;
    Row rows_[max_picks];

    std::span<const S9aPick> picks_;
    std::span<S9aPickResult> out_;
    uint32_t first_ = 0, jobs_ = 0, lanes_ = 0, seed_ = 0, start_ = 0;
    uint32_t slot_key_ = 0;
    uint32_t group_[max_picks]{}, offset_[max_picks]{};
    S9aPickResult partial_[max_lanes];
};

} // namespace mts::s9
