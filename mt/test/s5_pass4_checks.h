#pragma once

#include "s5_pass4_layout.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <vector>

namespace daily_checks {
using namespace mts::pass4;

// Opaque identity tokens. Neither scan dereferences them.
inline void* token(uintptr_t n) { return reinterpret_cast<void*>(n * 256u); }

inline std::vector<S5Pass4SysSnap> make_systems(uint32_t n, uint32_t owners) {
    std::vector<S5Pass4SysSnap> src;
    for (uint32_t i = 0; i < n; ++i) {
        const uint32_t hash = i * 2654435761u;
        const int32_t idx = static_cast<int32_t>(i + i / 7u);
        src.push_back({token(1 + i), token((hash >> 10) % owners), 0xab000000u | uint32_t(idx),
                       idx, i * 11u, static_cast<uint16_t>((hash >> 24) % 6u),
                       static_cast<uint8_t>((hash >> 13) & 1u), static_cast<uint8_t>(i % 19u == 0)});
    }
    return src;
}

template<bool Indexed, bool Cold = true>
__declspec(noinline) void evaluate(std::span<const S5Pass4SysSnap> src, const Columns& columns,
                                   uint32_t country, uint16_t* out, std::vector<void*>* calls) {
    auto visit = [=](const auto& row, void* owner, [[maybe_unused]] const S5Pass4SysSnap& cold) {
        // Exercise hot and infrequent fields with synthetic conditions.
        uint16_t flags = (row.sys_idx % 13u == 0 && owner != token(country)) ? 1 : 0;
        if (row.fleet_cnt && ((row.fleet_off + country) % 3u == 0)) flags |= 2;
        if constexpr (Cold) {
            if (row.has_cloaked_fleet && (cold.sys_handle & 1u)) flags |= 4;
            if (row.sys_idx % 9u == 0 && cold.sys_ptr) flags |= 8;
        }
        if (row.sb_bit4) flags |= 16;
        return flags;
    };
    auto access = [=](void* owner) {
        if (calls) calls->push_back(owner);
        return static_cast<uint8_t>(((reinterpret_cast<uintptr_t>(owner) >> 8) + country) & 63u);
    };
    scan<Indexed>(src, columns, out, visit, access);
}

inline void run(void (*check)(bool, const char*)) {
    Columns columns;
    void* readers[11]{};
    for (unsigned i = 1; i <= 9; ++i) readers[i] = token(i);
    readers[4] = nullptr;
    check(!enough_readers(readers, 1, 9) && enough_readers(readers, 1, 10) &&
          !enough_readers(readers, 2, 11), "Small and sparse country ranges skip the index");
    bool equal = true;
    for (uint32_t n : {1u, 17u, 800u, 5000u}) {
        auto src = make_systems(n, 96u);
        for (int repeat = 0; repeat < 2; ++repeat) {
            if (!columns.build(src)) { equal = false; break; }
            for (uint32_t i = 0; i < n; ++i) {
                const auto& a = columns[i];
                const auto& b = src[i];
                equal &= a.sys_idx == b.sys_idx && a.fleet_cnt == b.fleet_cnt &&
                         a.fleet_off == b.fleet_off && a.sb_bit4 == b.sb_bit4 &&
                         a.has_cloaked_fleet == b.has_cloaked_fleet && columns.owner(a) == b.owner_ptr;
            }
            for (uint32_t country = 0; country < 64; ++country) {
                std::vector<uint16_t> prior(2 * n, 0xaaaa), next = prior;
                std::vector<void*> calls, indexed_calls;
                evaluate<false>(src, columns, country, prior.data(), &calls);
                evaluate<true>(src, columns, country, next.data(), &indexed_calls);
                equal &= prior == next && calls == indexed_calls;
            }
            std::reverse(src.begin(), src.end());
            src.front().owner_ptr = nullptr;
        }
    }
    check(equal, "Pass4 sparse slots, owner identity, first-use call order and snapshot rebuild");
    auto src = make_systems(1, 1);
    src[0].sys_idx = 65534;
    check(columns.build(src) && columns[0].sys_idx == 65534, "Largest supported sparse index");
    src[0].sys_idx = 65535;
    check(!columns.build(src), "Reject out-of-range slot");
    src[0].sys_idx = -1;
    check(!columns.build(src) && !columns.build({}), "Reject negative index and empty snapshot");
    src.clear();
    for (uintptr_t i = 1; i < 100000 && src.size() < 17; ++i) {
        if (S5AccessOwnerCache::hash(token(i)) != 511u) continue;
        src.push_back({nullptr, token(i), 0, static_cast<int32_t>(src.size()), 0, 0, 0, 0});
    }
    check(src.size() == 17 && columns.build(std::span(src).first(16)) && !columns.build(src),
          "Wrapped 16-probe boundary selects the original scan on overflow");
}

template<bool Cold = true>
inline int benchmark() {
    using Clock = std::chrono::steady_clock;
    std::printf("systems,countries,round,original_us,indexed_us\n");
    for (const uint32_t n : {800u, 5000u}) {
        auto src = make_systems(n, 96);
        Columns columns;
        for (const uint32_t countries : {1u, 4u, 8u, 16u, 64u}) {
            std::vector<uint16_t> outputs[2];
            for (auto& v : outputs) v.resize(n * 2u * countries);
            const uint32_t reps = std::clamp(200000u / (n * countries), 2u, 128u);
            for (uint32_t r = 0; r < 27u; ++r) {
                double us[2]{};
                for (uint32_t m = 0; m < 2; ++m) {
                    const uint32_t mode = m ^ (r & 1u);
                    const auto start = Clock::now();
                    for (uint32_t rep = 0; rep < reps; ++rep) {
                        if (mode && !columns.build(src)) return 2;
                        for (uint32_t i = 0; i < countries; ++i) {
                            auto* out = outputs[mode].data() + i * 2u * n;
                            if (mode) evaluate<true, Cold>(src, columns, i + rep + r, out, nullptr);
                            else evaluate<false, Cold>(src, columns, i + rep + r, out, nullptr);
                        }
                    }
                    us[mode] = std::chrono::duration<double, std::micro>(Clock::now() - start).count() / reps;
                }
                if (outputs[0] != outputs[1]) return 3;
                if (r >= 3) std::printf("%u,%u,%u,%.4f,%.4f\n", n, countries, r - 3, us[0], us[1]);
            }
        }
    }
    return 0;
}
} // namespace daily_checks
