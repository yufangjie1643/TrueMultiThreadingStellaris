#pragma once

#include "s5_pass4_delta.h"
#include "s5_pass4_checks.h"

#include <thread>

namespace delta_checks {
using namespace mts::pass4;
using daily_checks::token;
using daily_checks::make_systems;

struct World {
    std::vector<S5Pass4SysSnap> src;
    uint32_t dim;
    std::vector<uint8_t> vis, flags;
    std::vector<uint32_t> blocked, restricted;
    uint32_t day = 0, treaty = 0;
    bool full = false, minimum = false, extra = false, fog = true, absent = false;
    int32_t length;
    explicit World(uint32_t n, uint32_t owners) : src(make_systems(n, owners)),
        dim(uint32_t(src.back().sys_idx) + 2), vis(dim, 4), flags(dim), length(int32_t(dim)) {
        for (auto& s : src) s.fleet_cnt = 0;
    }
    DeltaInputs inputs() const {
        return {absent ? nullptr : vis.data(), length, full, minimum, extra, fog, blocked, restricted};
    }
    void lists() {
        std::fill(flags.begin(), flags.end(), uint8_t{0});
        for (auto h : blocked) if (h < dim) flags[h] |= 1;
        for (auto h : restricted) if (h < dim) flags[h] |= 8;
    }
};

// The mock callbacks depend on external state that is not in the snapshot.
// Trace visible output at callback time as well as final output and order.
template<bool Trace>
bool evaluate(const World& w, const Columns& c, DeltaPlan* plan, uint32_t reader,
              uint32_t handle, uint16_t* out, std::vector<uint64_t>* calls, DeltaStats& stats) {
    const auto in = w.inputs();
    std::memset(out, 0, w.dim * sizeof(*out));
    auto observe = [&]([[maybe_unused]] uint64_t code) {
        if constexpr (Trace) {
            calls->push_back(code);
            uint64_t hash = 0;
            for (uint32_t i = 0; i < w.dim; ++i) hash = hash * 257u + out[i];
            calls->push_back(hash);
        }
    };
    auto visit = [&](const Hot& s, void* owner, const S5Pass4SysSnap& cold) {
        const uint32_t id = s.sys_idx;
        uint16_t result = (s.sb_bit4 ? 16u : 0u) | (w.flags[id] & (owner == token(reader) ? 8u : 9u));
        uint32_t v = 0;
        if (in.length || in.fog) {
            v = in.full ? 4u : (in.visibility && s.sys_idx < in.length ? in.visibility[id] : 0u);
            if (in.minimum_two && v < 2) v = 2;
            if (!v && in.extra) {
                observe(0x100000000ULL | id);
                v = (w.day + id) % 5u;
            }
        }
        if (in.length && ((v > 0 && v < 3) || (v >= 3 && s.fleet_cnt))) {
            observe(0x200000000ULL | cold.sys_handle);
            if ((w.day ^ id ^ reader ^ s.fleet_cnt ^ s.has_cloaked_fleet ^ cold.sys_handle) & 1u)
                result |= 2;
        }
        if (in.fog && !v) result |= 4;
        return result;
    };
    auto access = [&](void* owner) {
        const auto key = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(owner) >> 8);
        observe(0x300000000ULL | key);
        return uint8_t((key + handle + (key == 0 ? w.treaty : 0)) & 63u);
    };
    if (plan && plan->apply(reader, uintptr_t(reader + 1), handle, w.src, c, in, out, visit, access, stats))
        return true;
    scan<true>(w.src, c, out, visit, access);
    return false;
}

inline void run(void (*check)(bool, const char*)) {
    bool masks_ok = true;
    uint8_t bytes[64]{};
    for (uint32_t start = 0; start < 256; ++start) {
        for (uint32_t i = 0; i < 64; ++i) bytes[i] = uint8_t(start + i * 37u);
        for (uint32_t n = 0; n <= 64; ++n) {
            uint64_t low, zero;
            visibility_bits(bytes, n, low, zero);
            for (uint32_t i = 0; i < 64; ++i) {
                masks_ok &= ((low >> i) & 1u) == (i >= n || bytes[i] <= 2);
                masks_ok &= ((zero >> i) & 1u) == (i >= n || bytes[i] == 0);
            }
        }
    }
    check(masks_ok, "Unsigned visibility classification including every SIMD tail and missing data");
    auto plan = std::make_unique<DeltaPlan>();
    Columns c;
    bool equal = true, transitions = true;
    uint32_t matches = 0, warm = 0, cold = 0, fallback = 0, patched = 0, reused = 0;
    for (uint32_t n : {1u, 17u, 56u, 57u, 113u, 270u}) {
        World w(n, 12);
        std::vector<uint16_t> full(w.dim), delta(w.dim);
        for (uint32_t day = 0; day < 160; ++day) {
            w.day = day;
            const uint32_t t = day % 40;
            w.treaty = day / 3;
            w.fog = t != 19;
            w.extra = t == 7 || t == 16 || t == 22;
            w.minimum = t == 6 || t == 14;
            w.full = t == 18;
            w.absent = t == 21 || t == 22;
            w.length = t == 16 || t == 17 ? 0 : t == 20 ? int32_t(w.dim / 2) : int32_t(w.dim);
            std::fill(w.vis.begin(), w.vis.end(), uint8_t(t == 14 ? 1 : 4));
            w.blocked = {0xffdddddd};
            w.restricted.clear();
            for (uint32_t i = 0; i < n; ++i) {
                auto& s = w.src[i];
                const auto id = uint32_t(s.sys_idx);
                if ((i + day) % 41 == 0) w.blocked.push_back(id);
                if ((i + day) % 53 == 0) w.restricted.push_back(id);
                if (i % 29 == 1 && t != 14) w.vis[id] = uint8_t((day / 2) % 5);
                s.fleet_cnt = (i % 31 == 3 && t < 25) ? 1 : 0;
                if ((i + day) % 67 == 0) s.sb_bit4 ^= 1;
                if (t == 8 && i % 23 == 0) s.owner_ptr = token((day + i) % 8);
                if (t == 10 && i % 23 == 0) s.owner_ptr = nullptr;
            }
            if (n > 17 && (t == 26 || t == 27)) w.src[6].sys_idx = t == 26 ? 7 : 6;
            w.lists();
            if (!c.build(w.src) || !plan->prepare(w.src, c, w.dim)) { check(false, "Valid plan"); return; }
            for (uint32_t r = 0; r < 4; ++r) {
                if (r == 1 && t == 11) continue;
                const uint32_t handle = r + (t == 24 ? 1000 : 0);
                std::vector<uint64_t> a, b;
                DeltaStats ref{}, stats{};
                evaluate<true>(w, c, nullptr, r, handle, full.data(), &a, ref);
                const bool applied = evaluate<true>(w, c, plan.get(), r, handle, delta.data(), &b, stats);
                if (!applied) ++fallback;
                else if (stats.cold) ++cold;
                else ++warm;
                if (n >= 56 && ((t == 12 && r == 1) || t == 24 || t == 26)) transitions &= applied && stats.cold;
                if (t == 14 || t == 16 || t == 22) transitions &= !applied;
                patched += stats.patched;
                reused += stats.reused;
                if (a != b || full != delta) {
                    if (equal) std::printf("Delta mismatch n=%u day=%u reader=%u\n", n, day, r);
                    equal = false;
                }
                ++matches;
            }
        }
    }
    std::printf("Delta comparisons=%u warm=%u cold=%u fallback=%u reused=%u patched=%u\n",
                matches, warm, cold, fallback, reused, patched);
    check(equal && matches == 3816 && patched && reused, "Delta output, sparse holes, live callbacks and visible prefixes");
    check(transitions && warm && cold && fallback, "Reader changes, gaps, shape invalidation and dense fallback");
    // Force a rejected dispatch and a recovery after the sampling interval.
    World w(90, 12);
    auto sampled = std::make_unique<DeltaPlan>();
    bool ok = c.build(w.src) && sampled->try_prepare(w.src, c, w.dim);
    for (uint32_t i = 0; i < 7; ++i) ok &= !sampled->try_prepare(w.src, c, w.dim);
    ok &= sampled->try_prepare(w.src, c, w.dim);
    check(ok, "A fully rejected plan skips seven batches and retries");
    std::vector<uint16_t> row(w.dim);
    DeltaStats overflow{};
    check(!evaluate<false>(w, c, sampled.get(), kDeltaReaders, 2, row.data(), nullptr, overflow),
          "Reader capacity overflow takes the indexed fallback");
    // Multiple workers write independent cache rows under one read-only plan.
    uint32_t errors[8]{};
    for (uint32_t d = 0; d < 12; ++d) {
        w.day = d;
        w.treaty = d;
        w.src[d].fleet_cnt = 1;
        w.vis[25] = uint8_t(d & 3u);
        if (!c.build(w.src) || !sampled->prepare(w.src, c, w.dim)) { check(false, "Parallel plan"); return; }
        std::vector<std::thread> threads;
        for (uint32_t j = 0; j < 8; ++j) {
            threads.emplace_back([&, j] {
                std::vector<uint16_t> a(w.dim), b(w.dim);
                for (uint32_t i = (j + d) % 8; i < 64; i += 8) {
                    DeltaStats ref{}, stats{};
                    evaluate<false>(w, c, nullptr, i, i, a.data(), nullptr, ref);
                    bool applied = evaluate<false>(w, c, sampled.get(), i, i, b.data(), nullptr, stats);
                    if (!applied || a != b || (d && stats.cold)) ++errors[j];
                }
            });
        }
        for (auto& t : threads) t.join();
    }
    check(std::all_of(std::begin(errors), std::end(errors), [](auto n) { return !n; }),
          "Eight concurrent workers with rotating country assignments");
    check(c.build(w.src) && !plan->prepare(w.src, c, kDeltaDim + 1) &&
          !plan->prepare(w.src, c, 0) && !plan->prepare(w.src, c, 90), "Invalid dimensions rejected");
    std::swap(w.src[0], w.src[1]);
    check(c.build(w.src) && !plan->prepare(w.src, c, w.dim), "Reordered snapshots use original scan");
    w.src[0] = w.src[1];
    check(c.build(w.src) && !plan->prepare(w.src, c, w.dim), "Duplicate indices use original scan");
}

inline int benchmark() {
    using Clock = std::chrono::steady_clock;
    std::printf("systems,countries,opaque_pct,round,indexed_us,delta_us\n");
    for (uint32_t n : {800u, 5000u}) for (uint32_t readers : {8u, 64u})
    for (uint32_t pct : {0u, 5u, 20u, 75u}) {
        World w(n, 64);
        auto plan = std::make_unique<DeltaPlan>();
        Columns cols[2];
        std::vector<uint16_t> result[2];
        for (auto& v : result) v.resize(readers * w.dim);
        const auto reps = std::clamp(250000u / (n * readers), 2u, 32u);
        for (uint32_t r = 0; r < 28; ++r) {
            double us[2]{};
            for (uint32_t rep = 0; rep < reps; ++rep) {
                const auto day = r * reps + rep;
                w.day = day;
                w.treaty = day / 6;
                w.blocked = {uint32_t(w.src[(day * 13u) % n].sys_idx)};
                w.restricted = {uint32_t(w.src[(day * 37u) % n].sys_idx)};
                w.lists();
                w.src[(day * 43) % n].sb_bit4 ^= 1;
                // A different synthetic day for every timed dispatch. Rotate
                // fleet and low-visibility sets, retaining some overlap.
                for (uint32_t i = 0; i < n; ++i) {
                    auto& s = w.src[i];
                    const auto mix = (((i * 2654435761u) >> 8) + day * 3u) % 100;
                    s.fleet_cnt = mix < pct / 2 ? 1 : 0;
                    w.vis[s.sys_idx] = mix >= pct / 2 && mix < pct ? 2 : 4;
                }
                for (uint32_t m = 0; m < 2; ++m) {
                    const auto mode = m ^ (day & 1u);
                    auto& c = cols[mode];
                    const auto start = Clock::now();
                    if (!c.build(w.src)) return 2;
                    auto* active = mode && plan->try_prepare(w.src, c, w.dim) ? plan.get() : nullptr;
                    for (uint32_t i = 0; i < readers; ++i) {
                        DeltaStats stats{};
                        evaluate<false>(w, c, active, i, i, result[mode].data() + w.dim * i, nullptr, stats);
                    }
                    us[mode] += std::chrono::duration<double, std::micro>(Clock::now() - start).count() / reps;
                }
                if (result[0] != result[1]) return 3;
            }
            if (r >= 4) std::printf("%u,%u,%u,%u,%.4f,%.4f\n", n, readers, pct, r - 4, us[0], us[1]);
        }
    }
    return 0;
}
} // namespace delta_checks
