#pragma once

#include "s5_modifier_lookup.h"

#include <array>
#include <chrono>
#include <cstdio>
#include <vector>

namespace modifier_checks {
using namespace mts::s5;
using namespace mts::s5_daily_rva;

struct Fixture {
    static constexpr int32_t high = 16501;
    std::vector<int32_t> ids;
    std::vector<int64_t> values;
    std::array<int32_t, 32> targets{};
    std::vector<uint8_t> definitions =
        std::vector<uint8_t>(static_cast<size_t>(high + 1) * kModDefStride);

    explicit Fixture(size_t n) : ids(n), values(n * 2) {
        for (size_t i = 0; i < n; ++i) {
            ids[i] = 100 + static_cast<int32_t>(i) * 3;
            values[i * 2] = int64_t(i) * 31 - 102000;
            values[i * 2 + 1] = -1337; // The ID and padding half of the engine record.
        }
        for (uint32_t i = 0; i < targets.size(); ++i) targets[i] = int32_t(100 + 3 * (i * 7 % 52));
        for (int32_t i = 0; i <= high; i += 3) set_clamp(i, true);
    }

    void set_clamp(int32_t id, bool on) {
        const uint32_t flag = on ? 32 : 0;
        std::memcpy(definitions.data() + static_cast<size_t>(id) * kModDefStride + kModDefFlagsOff,
                    &flag, sizeof(flag));
    }

    std::array<int64_t, 32> expected(bool defs) const {
        std::array<int64_t, 32> output{};
        for (size_t t = 0; t < targets.size(); ++t) {
            const auto id = targets[t];
            if (id < 0) continue;
            const auto it = std::find(ids.begin(), ids.end(), id);
            if (it == ids.end()) continue;
            int64_t v = values[static_cast<size_t>(it - ids.begin()) * 2];
            if (defs && (definitions[static_cast<size_t>(id) * kModDefStride + kModDefFlagsOff] & 32))
                v = std::clamp(v, int64_t{0}, kFixedPointOne);
            output[t] = v;
        }
        return output;
    }
};

inline void run(void (*check)(bool, const char*)) {
    ModifierLookup scan;
    ModifierRowCache cache;
    using Result = ModifierRowCache::Result;
    Fixture sample(128);
    sample.targets[29] = sample.targets[0];
    sample.targets[30] = sample.targets[31] = Fixture::high;
    sample.ids[7] = sample.ids[8] = Fixture::high;
    sample.ids[38] = sample.ids[0];
    sample.targets[27] = -1;
    sample.targets[28] = 42; // Missing target.
    auto compare = [&](Fixture& f, bool defs, Result expect) {
        std::array<int64_t, 32> ref{}, got{};
        const auto* d = defs ? f.definitions.data() : nullptr;
        const auto size = static_cast<int32_t>(f.ids.size());
        scan.lookup_multi(f.ids.data(), f.values.data(), size, f.targets.data(), ref.data(), 32, d);
        const auto result = cache.lookup(scan, f.ids.data(), f.values.data(), size,
                                         f.targets.data(), got.data(), 32, d);
        return result == expect && ref == got && got == f.expected(defs);
    };
    check(compare(sample, true, Result::Built) && compare(sample, true, Result::Reused),
          "Warm modifier mapping preserves first matches, missing IDs and duplicate target slots");
    sample.values[0] = 100020;
    sample.values[14] = -425;
    sample.set_clamp(sample.ids[0], true);
    sample.set_clamp(sample.ids[7], true);
    check(compare(sample, true, Result::Reused) && compare(sample, false, Result::Reused),
          "Current modifier values and definition flags are read on a cache hit");
    const auto clone = sample.ids;
    sample.ids = std::vector<int32_t>(clone);
    check(compare(sample, true, Result::Reused), "Equal IDs in a different allocation reuse the mapping");
    sample.ids[126] = 420; // Target filter collision with 100, but absent from the request.
    check(compare(sample, true, Result::Adjusted) && compare(sample, true, Result::Reused),
          "An unrelated in-place ID change keeps positions even when its filter bit collides");
    for (uint32_t i = 112; i < 117; ++i) sample.ids[i] = 999;
    check(compare(sample, true, Result::Built), "Dense layout changes take the full scan");
    sample.ids[6] = sample.ids[0];
    std::swap(sample.ids[0], sample.ids[3]);
    sample.ids[33] = 42;
    check(compare(sample, true, Result::Built) && compare(sample, true, Result::Reused),
          "In-place reorder, new earlier duplicate and formerly missing ID refresh mapping");
    sample.targets[17] = Fixture::high;
    check(compare(sample, true, Result::Built), "A changed target refreshes the mapping");
    sample.ids.resize(64);
    check(compare(sample, true, Result::Built), "Truncation with the same source pointer refreshes mapping");
    sample.ids.resize(63);
    check(compare(sample, true, Result::Bypass), "Small modifiers avoid cache overhead");

    Fixture large(513);
    check(compare(large, false, Result::Bypass), "Oversized modifier arrays use the existing lookup");
    large.ids.pop_back();
    check(compare(large, false, Result::Built) && compare(large, false, Result::Reused),
          "Maximum supported array length reuses positions");
    // Four misses trigger a bounded full-scan period. Then relearn and hit.
    Fixture changing(81);
    ModifierRowCache clean_cache;
    bool throttled = true;
    std::array<int64_t, 32> cooldown_result{};
    constexpr uint32_t retry = 4 + ModifierRowCache::pause_calls;
    for (uint32_t i = 0; i < retry + 2; ++i) {
        if (i < retry) changing.ids[3] = changing.targets[i % 17];
        const auto mode = clean_cache.lookup(scan, changing.ids.data(), changing.values.data(),
            static_cast<int32_t>(changing.ids.size()), changing.targets.data(), cooldown_result.data(),
            32, changing.definitions.data());
        const auto expected_mode = i < 4 || i == retry ? Result::Built :
                                   i < retry ? Result::Throttled : Result::Reused;
        throttled &= mode == expected_mode && cooldown_result == changing.expected(true);
    }
    check(throttled, "Unstable layouts back off and later resume exact reuse");
    bool equal = true;
    uint32_t seed = 2317891u;
    std::array<int64_t, 32> values{};
    for (uint32_t i = 0; i < 4096; ++i) {
        seed = seed * 1664525u + 1013904223u;
        auto& f = (i & 1) != 0 ? large : sample;
        if (i == 900) sample.ids.resize(64, 42);
        const auto index = seed % f.ids.size();
        f.values[index * 2] ^= seed;
        if (i % 7 == 0) f.ids[index] = static_cast<int32_t>(seed % 511 + 50);
        if (i % 13 == 0) f.targets[(seed >> 16) % 32] = f.ids[index];
        const bool defs = (i & 4) != 0;
        if (i % 99 == 0) scan.cur_gen = UINT16_MAX;
        cache.lookup(scan, f.ids.data(), f.values.data(), static_cast<int32_t>(f.ids.size()),
                     f.targets.data(), values.data(), 32, defs ? f.definitions.data() : nullptr);
        equal &= values == f.expected(defs);
    }
    check(equal, "Cache churn and generation wrap match independent first-match scans");
}

template<bool Reuse>
__declspec(noinline) uint64_t measure(ModifierLookup& scan, ModifierRowCache& cache,
                                    Fixture& f, uint32_t calls, uint32_t churn, uint32_t edits,
                                    uint32_t seed, uint32_t& hits, uint32_t& adjustments) {
    uint64_t sum = 0;
    const auto size = static_cast<int32_t>(f.ids.size());
    for (uint32_t i = 0; i < calls; ++i) {
        seed = seed * 1664525u + 1013904223u;
        const uint32_t row = 1 + (seed >> 12) % (size - 3);
        f.values[row * 2] = (seed & 0x7ffffu) - 200000LL;
        if ((seed >> 24) * 100 < churn * 256) {
            // Toggle distinct positions and keep the source allocation.
            for (uint32_t j = 0; j < edits; ++j) {
                const uint32_t index = (row + j * 3) % static_cast<uint32_t>(size);
                f.ids[index] = f.ids[index] == 7001 ? 100 + 3 * static_cast<int32_t>(index) : 7001;
            }
        }
        int64_t output[32];
        if constexpr (Reuse) {
            const auto result = cache.lookup(scan, f.ids.data(), f.values.data(), size, f.targets.data(),
                                             output, 32, f.definitions.data());
            if (result == ModifierRowCache::Result::Reused || result == ModifierRowCache::Result::Adjusted)
                ++hits;
            if (result == ModifierRowCache::Result::Adjusted) ++adjustments;
        } else {
            scan.lookup_multi(f.ids.data(), f.values.data(), size, f.targets.data(), output, 32,
                              f.definitions.data());
        }
        sum += uint64_t(output[(i + 2) % 32]);
        sum += uint64_t(output[(i + 11) % 32]);
    }
    return sum;
}

inline int benchmark() {
    using Clock = std::chrono::steady_clock;
    std::printf("rows,layout_change_pct,edits,round,scan_ns,reuse_ns,hits_pct,adjusted_pct\n");
    for (const uint32_t rows : {64u, 128u, 512u}) {
        for (const uint32_t scenario : {0u, 5u, 25u, 100u, 116u}) {
            const auto churn = (std::min)(scenario, 100u);
            const auto edits = scenario > 100 ? 16u : 1u;
            Fixture scan_fixture(rows), reuse_fixture(rows);
            ModifierLookup scans[2];
            ModifierRowCache cache;
            uint32_t ignored = 0;
            for (uint32_t r = 0; r < 28; ++r) {
                constexpr uint32_t calls = 3000;
                const auto seed = r * 71u + 19u;
                uint64_t sums[2]{};
                double ns[2]{};
                uint32_t hits = 0, adjustments = 0;
                for (uint32_t m = 0; m < 2; ++m) {
                    const uint32_t mode = m ^ (r & 1u);
                    const auto start = Clock::now();
                    if (mode) sums[mode] = measure<true>(scans[mode], cache, reuse_fixture, calls, churn, edits, seed, hits, adjustments);
                    else sums[mode] = measure<false>(scans[mode], cache, scan_fixture, calls, churn, edits, seed, ignored, ignored);
                    ns[mode] = std::chrono::duration<double, std::nano>(Clock::now() - start).count() / calls;
                }
                if (sums[0] != sums[1] || scan_fixture.ids != reuse_fixture.ids) return 2;
                if (r >= 4) std::printf("%u,%u,%u,%u,%.4f,%.4f,%.2f,%.2f\n", rows, churn, edits, r - 4,
                                        ns[0], ns[1], 100.0 * hits / calls, 100.0 * adjustments / calls);
            }
        }
    }
    return 0;
}
} // namespace modifier_checks
