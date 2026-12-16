#pragma once

#include "opt_s5_daily.h"

#include <algorithm>
#include <bit>
#include <cstring>
#include <emmintrin.h>

namespace mts::s5 {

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

// O(1)-clear generation-stamped thread-local lookup for single-pass multi-ID CModifier reads.
// Handles up to 32 target IDs in ONE pass over mod->ids[0..mod_cnt-1]!
struct ModifierLookup {
    static constexpr uint32_t kLutSize = 16384u; // covers vanilla (<3000) + heavy modpacks (Gigastructures+NSC3+etc.)
    uint16_t gen[kLutSize]{};
    uint8_t  slot[kLutSize]{};
    uint16_t cur_gen = 0u;

    template<bool Record = false>
    void lookup_multi(
        const int32_t* ids,
        const int64_t* vals_stride16,
        int32_t        mod_cnt,
        const int32_t* targets,
        int64_t*       out_vals,
        uint32_t       num_targets,
        const uint8_t* mod_defs, [[maybe_unused]] int16_t* positions = nullptr) noexcept
    {
        for (uint32_t t = 0; t < num_targets; ++t) {
            out_vals[t] = 0;
        }
        if constexpr (Record) std::fill_n(positions, num_targets, int16_t{-1});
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
                    if constexpr (Record) positions[s] = static_cast<int16_t>(i);
                    // Clear so duplicate entries in mod->ids (if any) keep first match like vanilla
                    gen[id] = 0u;
                }
            } else if (overflow_mask != 0u) {
                uint32_t om = overflow_mask;
                while (om != 0u) {
                    const auto t = std::countr_zero(om);
                    om &= (om - 1u);
                    if (id == targets[t]) {
                        const int64_t raw = vals_stride16[static_cast<size_t>(i) * 2u];
                        out_vals[t] = clamp_mod_val_s5(raw, id, mod_defs);
                        if constexpr (Record) positions[t] = static_cast<int16_t>(i);
                        overflow_mask &= ~(1u << t);
                    }
                }
            }
        }

        // Propagate any duplicate target slots (e.g. if mapped_id == base_id or shared targets)
        uint32_t dm = dup_mask;
        while (dm != 0u) {
            const auto t = std::countr_zero(dm);
            dm &= (dm - 1u);
            out_vals[t] = out_vals[dup_parent[t]];
            if constexpr (Record) positions[t] = positions[dup_parent[t]];
        }
    }
};

// Save only the mapping. Values and clamp rules are read from the current
// inputs on every call. Reused game addresses cannot validate a hit.
class ModifierRowCache {
public:
    static constexpr int32_t min_rows = 64;
    static constexpr int32_t max_rows = 512;
    static constexpr uint32_t max_targets = 32;
    static constexpr size_t entry_count = 8;
    static constexpr uint32_t pause_calls = 48;

    enum class Result { Bypass, Built, Reused, Adjusted, Throttled };

    Result lookup(ModifierLookup& scan, const int32_t* ids, const int64_t* values,
                  int32_t size, const int32_t* targets, int64_t* output,
                  uint32_t count, const uint8_t* definitions) noexcept {
        if (!ids || !values || size < min_rows || size > max_rows || !count || count > max_targets) {
            scan.lookup_multi(ids, values, size, targets, output, count, definitions);
            return Result::Bypass;
        }
        const size_t id_bytes = static_cast<size_t>(size) * sizeof(*ids);
        const size_t target_bytes = count * sizeof(*targets);
        const uint32_t request_key = mix(mix(uint32_t(size), targets[count / 2]), targets[count - 1]);
        auto& budget = admission_[request_key >> 28];
        if (budget.wait) {
            --budget.wait;
            scan.lookup_multi(ids, values, size, targets, output, count, definitions);
            return Result::Throttled;
        }
        // The hash only selects a slot. A hit requires exact byte comparisons.
        const auto hash = mix(mix(mix(request_key, ids[0]), ids[size / 2]), ids[size - 1]);
        auto& e = entries_[hash >> 29];
        const bool query_matches = e.size == size && e.count == count &&
                                   std::memcmp(e.targets, targets, target_bytes) == 0;
        const bool exact = query_matches && std::memcmp(e.ids, ids, id_bytes) == 0;
        const bool adjusted = query_matches && !exact && irrelevant_changes(e, ids);
        if (exact || adjusted) {
            if (adjusted) std::memcpy(e.ids, ids, id_bytes);
            budget.misses = 0;
            std::fill_n(output, count, int64_t{0});
            for (uint32_t m = e.found; m; m &= m - 1) {
                const auto t = std::countr_zero(m);
                const auto row = static_cast<size_t>(e.rows[t]);
                output[t] = clamp_mod_val_s5(values[row * 2], targets[t], definitions);
            }
            return adjusted ? Result::Adjusted : Result::Reused;
        }
        if (++budget.misses == 4) {
            budget.misses = 0;
            budget.wait = pause_calls;
        }
        scan.lookup_multi<true>(ids, values, size, targets, output, count, definitions, e.rows);
        e.found = 0;
        e.query_bits = 0;
        for (uint32_t t = 0; t < count; ++t) {
            if (e.rows[t] >= 0) e.found |= uint32_t{1} << t;
            if (targets[t] >= 0) e.query_bits |= id_bit(targets[t]);
        }
        std::memcpy(e.ids, ids, id_bytes);
        std::memcpy(e.targets, targets, target_bytes);
        e.size = size;
        e.count = count;
        return Result::Built;
    }

private:
    static constexpr uint32_t mix(uint32_t seed, int32_t id) noexcept {
        return (seed ^ static_cast<uint32_t>(id)) * 0x9e3779b9u;
    }

    // Count misses by request shape, independent of the sampled source IDs.
    // Buckets can collide. This changes admission and timing only.
    struct Admission { uint8_t misses = 0, wait = 0; };
    Admission admission_[16];

    struct Entry {
        int32_t ids[max_rows];
        int32_t targets[max_targets];
        int16_t rows[max_targets];
        int32_t size = 0;
        uint32_t count = 0;
        uint32_t found = 0;
        uint64_t query_bits = 0;
    };
    Entry entries_[entry_count];

    static constexpr uint64_t id_bit(int32_t id) noexcept {
        return uint64_t{1} << (static_cast<uint32_t>(id) & 63);
    }

    static bool queried(const Entry& e, int32_t id) noexcept {
        if (id < 0 || (e.query_bits & id_bit(id)) == 0) return false;
        return std::find(e.targets, e.targets + e.count, id) != e.targets + e.count;
    }

    static bool irrelevant_changes(const Entry& e, const int32_t* ids) noexcept {
        // Compare four IDs at a time. A changed slot is safe only when neither
        // its former ID nor its current ID appears in the requested list.
        uint32_t changes = 0;
        auto revisit = [&](int32_t i) {
            return ++changes > 4 || queried(e, e.ids[i]) || queried(e, ids[i]);
        };
        int32_t i = 0;
        for (; i + 4 <= e.size; i += 4) {
            const auto old_ids = _mm_loadu_si128(reinterpret_cast<const __m128i*>(e.ids + i));
            const auto new_ids = _mm_loadu_si128(reinterpret_cast<const __m128i*>(ids + i));
            const auto equal = static_cast<uint32_t>(
                _mm_movemask_ps(_mm_castsi128_ps(_mm_cmpeq_epi32(old_ids, new_ids))));
            for (uint32_t m = 0xfu ^ equal; m; m &= m - 1) {
                if (revisit(i + std::countr_zero(m))) return false;
            }
        }
        for (; i < e.size; ++i)
            if (e.ids[i] != ids[i] && revisit(i)) return false;
        return true;
    }
};

} // namespace mts::s5
