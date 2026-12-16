#pragma once

#include "s5_pass4_layout.h"

#include <algorithm>
#include <bit>
#include <emmintrin.h>

namespace mts::pass4 {

// Indexed by system ID. Only ordered snapshots can restore skipped ranges
// without exposing future output to callbacks. Keep the sparse holes zero.
inline constexpr uint32_t kDeltaDim = 16384;
inline constexpr uint32_t kDeltaWords = kDeltaDim / 64;
inline constexpr uint32_t kDeltaReaders = 256;

struct DeltaInputs {
    const uint8_t* visibility;
    int32_t length;
    bool full, minimum_two, extra, fog;
    std::span<const uint32_t> blocked, restricted;
};

struct DeltaStats {
    uint32_t reused = 0;
    uint32_t patched = 0;
    bool cold = false;
};

// The SIMD comparison is unsigned. Values 128..255 also count as visible.
inline void visibility_bits(const uint8_t* p, uint32_t n, uint64_t& low, uint64_t& zero) noexcept {
    const auto zeros = _mm_setzero_si128();
    const auto two = _mm_set1_epi8(2);
    low = zero = 0;
    uint32_t i = 0;
    for (; i + 16 <= n; i += 16) {
        const auto v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i));
        low |= uint64_t(_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_subs_epu8(v, two), zeros))) << i;
        zero |= uint64_t(_mm_movemask_epi8(_mm_cmpeq_epi8(v, zeros))) << i;
    }
    for (; i < n; ++i) {
        low |= uint64_t(p[i] <= 2) << i;
        zero |= uint64_t(p[i] == 0) << i;
    }
    if (n < 64) {
        low |= ~uint64_t{0} << n;
        zero |= ~uint64_t{0} << n;
    }
}

class DeltaPlan {
    static constexpr uint16_t end = UINT16_MAX;
    static constexpr uint64_t bit(uint32_t i) noexcept { return uint64_t{1} << (i & 63); }
    struct Memo {
        uint64_t epoch = 0;
        uintptr_t identity = 0;
        uint32_t handle = 0;
        uint8_t masks[S5AccessOwnerCache::kCap];
        uint64_t dynamic[kDeltaWords], hidden[kDeltaWords];
        uint16_t output[kDeltaDim];
    };
    struct Block {
        uint64_t live, first, fleets, changed;
    };
    Block blocks_[kDeltaWords]{};
    uint16_t ordinal_[kDeltaDim]{}, next_[kDeltaDim]{}, tag_[kDeltaDim]{};
    std::unique_ptr<Memo> rows_[kDeltaReaders];
    uint64_t epoch_ = 0;
    uint32_t dim_ = 0, words_ = 0;
    bool stable_ = false;
    bool sampling_ = false;
    uint32_t wait_ = 0;

public:
    // Only this dispatch owner examines the previous epoch, after all joins.
    // If no country could use the plan, try once per eight indexed batches.
    bool try_prepare(std::span<const S5Pass4SysSnap> src, const Columns& cols, uint32_t dim) noexcept {
        if (wait_) { --wait_; return false; }
        if (sampling_) {
            sampling_ = false;
            bool used = false;
            for (const auto& p : rows_) {
                if (p && p->epoch == epoch_) { used = true; break; }
            }
            if (!used) { wait_ = 6; return false; }
        }
        sampling_ = prepare(src, cols, dim);
        return sampling_;
    }

    // Called once by the dispatch owner. Store only indices and value tags.
    // A failed prepare never publishes a partial plan to workers.
    bool prepare(std::span<const S5Pass4SysSnap> src, const Columns& cols, uint32_t dim) noexcept {
        if (src.empty() || !dim || dim > kDeltaDim || src.size() > dim || epoch_ == UINT64_MAX)
            return false;
        int32_t previous = -1;
        for (const auto& s : src) {
            if (s.sys_idx <= previous || static_cast<uint32_t>(s.sys_idx) >= dim) return false;
            previous = s.sys_idx;
        }
        ++epoch_;
        stable_ = dim == dim_;
        dim_ = dim;
        words_ = (dim + 63) / 64;
        uint16_t tail[S5AccessOwnerCache::kCap];
        std::memset(tail, 0xff, sizeof(tail));
        uint64_t old_live[kDeltaWords];
        for (uint32_t w = 0; w < words_; ++w) {
            old_live[w] = blocks_[w].live;
            blocks_[w] = {};
        }
        for (size_t i = 0; i < src.size(); ++i) {
            const auto& s = cols[i];
            const uint16_t id = s.sys_idx;
            const auto mask = bit(id);
            auto& b = blocks_[id >> 6];
            b.live |= mask;
            if (s.fleet_cnt) b.fleets |= mask;
            ordinal_[id] = static_cast<uint16_t>(i);
            auto& last = tail[s.owner_slot];
            if (last == end) b.first |= mask;
            else next_[last] = id;
            last = id;
            next_[id] = end;
            const uint16_t tag = uint16_t(s.owner_slot | (uint16_t(s.sb_bit4) << 9));
            if (tag_[id] != tag) b.changed |= mask;
            tag_[id] = tag;
        }
        for (uint32_t w = 0; w < words_; ++w)
            stable_ &= old_live[w] == blocks_[w].live;
        return true;
    }

    // One unique reader index per worker task, even when workers migrate.
    // Return false only before any output write, visit or access callback.
    template<class Visit, class Access>
    bool apply(uint32_t reader, uintptr_t identity, uint32_t handle,
               std::span<const S5Pass4SysSnap> src, const Columns& cols,
               const DeltaInputs& in, uint16_t* out, Visit visit, Access access, DeltaStats& stats) {
        if (reader >= kDeltaReaders || !dim_) return false;
        const bool sensors = in.length != 0;
        const bool read_vis = !in.full && (sensors || in.fog);
        const uint32_t length = in.visibility && in.length > 0 ? uint32_t(in.length) : 0;
        uint64_t work[kDeltaWords], hidden[kDeltaWords];
        const auto limit = static_cast<uint32_t>(src.size() / 4);
        uint32_t dynamic_count = 0;
        for (uint32_t w = 0; w < words_; ++w) {
            const auto& b = blocks_[w];
            uint64_t low = 0, zero = 0;
            if (read_vis) {
                const uint32_t offset = w * 64;
                if (offset >= length) low = zero = ~uint64_t{0};
                else visibility_bits(in.visibility + offset, (std::min)(64u, length - offset), low, zero);
            }
            // Low visibility may call hostility, intel, relations or extra
            // visibility. Fleets can change cloak state without changing IDs.
            uint64_t opaque = sensors ? low : 0;
            if (!in.minimum_two && !in.extra) opaque &= ~zero;
            if (!in.minimum_two && in.extra) opaque |= zero;
            work[w] = (opaque & b.live) | (sensors ? b.fleets : 0);
            hidden[w] = in.fog && !in.minimum_two ? zero & b.live : 0;
            dynamic_count += std::popcount(work[w]);
            if (dynamic_count > limit) return false;
        }
        // Mark even stale handles. The regular visitor resolves the exact
        // generation. Include the previous bits so removal clears the flags.
        auto mark = [&](std::span<const uint32_t> list) {
            for (const auto h : list) {
                const uint32_t id = h & 0xffffffu;
                if (id < dim_) work[id >> 6] |= bit(id);
            }
        };
        mark(in.blocked);
        mark(in.restricted);

        auto& ptr = rows_[reader];
        if (!ptr) ptr.reset(new (std::nothrow) Memo);
        if (!ptr) return false;
        auto& m = *ptr;
        const bool warm = stable_ && m.epoch == epoch_ - 1 && m.identity == identity && m.handle == handle;
        uint32_t events = 0;
        for (uint32_t w = 0; w < words_; ++w) {
            const auto& b = blocks_[w];
            const auto current = work[w] & b.live;
            work[w] = warm ? current | m.dynamic[w] | b.first | b.changed | (hidden[w] ^ m.hidden[w])
                           : b.live;
            m.dynamic[w] = current;
            m.hidden[w] = hidden[w];
            events += std::popcount(work[w]);
        }
        m.epoch = epoch_;
        m.identity = identity;
        m.handle = handle;
        if (!warm) std::memset(m.masks, 0xff, sizeof(m.masks));
        stats.cold = !warm;
        stats.reused = static_cast<uint32_t>(src.size()) - events;
        uint32_t cursor = 0;
        for (uint32_t w = 0; w < words_; ++w) {
            for (uint64_t bits = work[w]; bits; bits &= bits - 1) {
                const uint32_t id = w * 64 + std::countr_zero(bits);
                if (cursor < id && warm)
                    std::memcpy(out + cursor, m.output + cursor, (id - cursor) * sizeof(*out));
                const auto i = ordinal_[id];
                const auto& s = cols[i];
                auto* owner = cols.owner(s);
                const uint16_t flags = visit(s, owner, src[i]);
                auto& mask = m.masks[s.owner_slot];
                if (blocks_[w].first & bit(id)) {
                    // Recheck all six rights in original first-use order.
                    // Patch later members in the private memo only.
                    const uint8_t fresh = access(owner);
                    if (warm && mask != fresh) {
                        for (auto j = next_[id]; j != end; j = next_[j]) {
                            m.output[j] = uint16_t((m.output[j] & 0xffu) | (uint16_t(fresh) << 8));
                            ++stats.patched;
                        }
                    }
                    mask = fresh;
                }
                out[id] = uint16_t(flags | (uint16_t(mask) << 8));
                if (warm) m.output[id] = out[id];
                cursor = id + 1;
            }
        }
        if (!warm) std::memcpy(m.output, out, dim_ * sizeof(*out));
        else if (cursor < dim_) std::memcpy(out + cursor, m.output + cursor, (dim_ - cursor) * sizeof(*out));
        return true;
    }
};

} // namespace mts::pass4
