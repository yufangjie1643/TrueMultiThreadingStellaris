#pragma once

#include "../src/s9a_batch.h"
#include "../src/s9a_worker_pool.h"

#include <array>
#include <chrono>
#include <cstdio>
#include <vector>

namespace batch_checks {

using namespace mts::s9;
using Check = void (*)(bool, const char*);

struct GraphCheck {
    mts::TaskGraph* graph = nullptr;
    S9aWorkerPool* pool = nullptr;
    std::atomic<uint32_t> calls[64]{};
    uint32_t values[64]{};
    std::atomic<bool> failed{false};

    static void execute(void* raw, uint32_t index) noexcept {
        auto& c = *static_cast<GraphCheck*>(raw);
        if (c.calls[index].fetch_add(1) != 0) { c.failed = true; return; }
        if (index < 8) {
            c.values[index] = 1u << index;
        } else if (index < 16) {
            c.values[index] = c.values[index - 8] + c.values[(index - 7) % 8];
        } else {
            for (uint32_t k = 8; k < 16; ++k) c.values[index] += c.values[k];
            if (c.values[index] != 510u || c.graph->run(*c.pool, 1)) c.failed = true;
        }
    }
};

inline void test_graph(S9aWorkerPool& pool, Check check) {
    using Graph = mts::TaskGraph;
    Graph g;
    GraphCheck c;
    c.graph = &g;
    c.pool = &pool;
    check(g.run(pool, 1) && !g.run(pool, 0), "Empty graph succeeds and zero worker requests fail");
    Graph::Token children = 0;
    for (uint32_t i = 0; i < 8; ++i) {
        if (!g.add(&GraphCheck::execute, &c, i)) c.failed = true;
    }
    for (uint32_t i = 0; i < 8; ++i)
        children |= g.add(&GraphCheck::execute, &c, 8 + i, (1ull << i) | (1ull << ((i + 1) % 8)));
    for (uint32_t i = 16; i < 64; ++i)
        if (!g.add(&GraphCheck::execute, &c, i, children)) c.failed = true;
    for (uint32_t round = 0; round < 512; ++round) {
        for (auto& v : c.calls) v = 0;
        for (auto& v : c.values) v = 0;
        if (!g.run(pool, 1u << (round % 4))) c.failed = true;
        for (auto& v : c.calls) if (v.load() != 1) c.failed = true;
    }
    check(!c.failed, "512 graph replays respect fan-in, visibility, reentry and exactly-once execution");
    check(!g.add(&GraphCheck::execute, &c, 0) && !g.run(pool, 4) && !c.failed,
          "Over-capacity graph fails before dispatch");
    Graph invalid, missing;
    check(invalid.add(&GraphCheck::execute, &c, 0) &&
          !invalid.add(&GraphCheck::execute, &c, 1, 2) && !invalid.run(pool, 4) && !c.failed &&
          !missing.add(nullptr, nullptr, 0) && !missing.run(pool, 1),
          "Self-dependencies and null callbacks reject the whole graph");
}

// Baseline shares only the existing score arithmetic. It always checks self
// with the original handle and consumes one global stream in caller order.
inline S9aPickResult serial(S9aPick pick, uint32_t seed, uint32_t start,
                            int64_t* scores, uint8_t* valid, S9aWorkerPool* pool = nullptr,
                            bool slots = false) {
    auto& j = pick.base;
    j.out_scores = scores;
    j.out_valid = valid;
    if (pool && j.count >= 256) {
        pool->run_parallel(s9a_parallel_score_worker, &j,
                           (std::min)(pool->total_threads(), static_cast<uint32_t>(j.count / 128u)));
    } else {
        eval_dense_candidate_range(j, 0, j.count);
    }
    S9aPickResult result;
    const auto key = slots ? (s9a_eval_random_at(seed ^ 0x53394131u, start)
                             ^ (j.attacker_handle * 0x9e3779b9u)) : 0u;
    for (size_t i = 0; i < j.count; ++i) {
        if (!valid[i]) continue;
        const auto r = slots ? s9a_eval_random_at(key, static_cast<uint32_t>(i)) : s9a_eval_random_at(seed, start);
        ++start;
        const int64_t extra = s9a_fixed_mul_exact(pick.jitter, static_cast<int32_t>(r) % 100000);
        int64_t value = s9a_fixed_mul_exact(scores[i], static_cast<int64_t>(
            static_cast<uint64_t>(extra) + 100000u));
        const auto h = j.dense[i].ship_handle;
        if (pick.apply_sticky && h == pick.sticky_handle)
            value = s9a_fixed_mul_exact(value, pick.sticky);
        if (value <= result.score) continue;
        result = {value, h, 0};
    }
    result.next_count = start;
    return result;
}

struct Fixture {
    std::vector<S9aDenseCandidate> dense;
    std::vector<int64_t> scores;
    std::vector<uint8_t> valid;
    std::array<S9aPick, 64> picks{};
    std::array<S9aPickResult, 64> out{}, expected{};
    S9aBatch batch;

    explicit Fixture(uint32_t n) : dense(n), scores(n), valid(n) {
        for (uint32_t i = 0; i < n; ++i) {
            auto& c = dense[i];
            c.sys_ptr = this;
            c.ship_ptr = &c;
            c.flags = static_cast<uint8_t>(1u | ((i * 37u >> 2) & 30u));
            c.ship_handle = i + 1;
            c.pre_size_score = 100000 + i;
            c.target_combat_val = (i * 2654435761u) % 800000;
            c.min_fleet_combat_val = c.target_combat_val / 2;
            c.dist_factor = 80000 + i % 20000;
            c.attr_mult_30 = 100000;
        }
        for (uint32_t i = 0; i < picks.size(); ++i) {
            auto& p = picks[i];
            p.base = {dense.data(), nullptr, nullptr, n, 50000u + i, this, nullptr,
                      220000 + (i % 4) * 13007LL, (i & 1u) != 0, false,
                      100000, 60000, 160000, 90000, 82000};
            p.jitter = 30000;
            p.sticky = 150000;
        }
        batch.begin_slice(dense.data(), n);
    }

    bool compare(S9aWorkerPool& pool, uint32_t width, uint32_t ships, uint32_t seed, uint32_t start) {
        auto cursor = start;
        for (uint32_t i = 0; i < ships; ++i) {
            expected[i] = serial(picks[i], seed, cursor, scores.data(), valid.data());
            cursor = expected[i].next_count;
            out[i] = {42, 42, 42};
        }
        return batch.run(pool, width, {picks.data(), ships}, {out.data(), ships}, seed, start) &&
               std::equal(out.begin(), out.begin() + ships, expected.begin());
    }
};

inline void test_batch(S9aWorkerPool& pool, Check check) {
    Fixture f(1025);
    check(f.compare(pool, 4, 64, 0x12345678, UINT32_MAX - 3) && f.batch.new_rows() == 4,
          "64 requests share four exact rows and cross RNG wrap in caller order");
    f.batch.begin_slice(f.dense.data(), f.dense.size());
    check(f.compare(pool, 4, 1, 37, 81) && f.batch.new_rows() == 1 &&
          f.compare(pool, 8, 1, 98, 777) && f.batch.new_rows() == 0,
          "Synchronous reuse keeps fresh jitter and counter values");
    f.picks[0].base.attacker_handle = 1;
    f.picks[0].apply_sticky = true;
    f.picks[0].sticky_handle = 13;
    f.picks[0].base.attacker_cur_tgt = &f.dense[12];
    f.picks[4].base.c_db0++;
    f.picks[8].base.attacker_sys = nullptr;
    f.picks[12].base.attacker_handle = 65537;
    check(f.compare(pool, 4, 16, 9, 0xfffffff0u) && f.batch.new_rows() >= 4,
          "Self exclusion, low-bit collisions, current target, rules and system stay distinct");
    for (auto& c : f.dense) c.flags = 0;
    f.batch.begin_slice(f.dense.data(), f.dense.size());
    check(f.compare(pool, 4, 16, 8, 321) && f.out[0].next_count == 321 && f.out[0].handle == UINT32_MAX,
          "Same-address rebuild invalidates old rows and empty sets consume zero draws");
    for (auto& c : f.dense) {
        c.flags = kCandAliveActive;
        c.pre_size_score = c.dist_factor = 100000;
        c.target_combat_val = 0;
    }
    f.picks[0].apply_sticky = false;
    f.picks[0].jitter = 0;
    f.batch.begin_slice(f.dense.data(), f.dense.size());
    check(f.compare(pool, 8, 1, 0, 0) && f.out[0].handle == 2 && f.out[0].next_count == 1024,
          "Equal scores across stripes prefer the first non-self candidate");
    auto saved = f.out;
    f.picks[2].base.attacker_extreme = true;
    check(!f.batch.run(pool, 8, f.picks, f.out, 0, 0) && f.out == saved,
          "Extreme attacker rejects the entire batch without partial output");
    f.picks[2].base.attacker_extreme = false;
    f.dense[2].flags |= kCandExtremeValFallback;
    f.batch.begin_slice(f.dense.data(), f.dense.size());
    check(!f.batch.run(pool, 4, f.picks, f.out, 0, 0) && f.out == saved,
          "Extreme candidate cannot enter the pure worker path");
    f.dense[2].flags = kCandAliveActive;
    f.batch.begin_slice(f.dense.data(), f.dense.size());
    check(!f.batch.run(pool, 4, {}, {}, 0, 0) &&
          !f.batch.run(pool, 4, f.picks, {f.out.data(), 1}, 0, 0) &&
          !f.batch.run(pool, 0, f.picks, f.out, 0, 0) && f.out == saved,
          "Malformed requests fail before publishing results");
    f.batch.begin_slice(f.dense.data(), S9aBatch::max_candidates + 1);
    check(!f.batch.run(pool, 4, f.picks, f.out, 0, 0) && f.out == saved,
          "Oversized snapshot rejects before scanning or allocating");
    f.batch.begin_slice(f.dense.data(), f.dense.size());
    f.picks[55].base.count--;
    check(!f.batch.run(pool, 4, f.picks, f.out, 0, 0) && f.out == saved,
          "A mismatched slice in the last group prevents every write");
    bool parity = true;
    uint32_t cases = 0;
    for (uint32_t n : {1u, 127u, 255u, 256u, 257u, 511u, 512u, 1024u, 4097u, 16384u}) {
        Fixture v(n);
        for (size_t i = 0; i < n; i += 3) v.dense[i].flags &= ~kCandAliveActive;
        v.batch.begin_slice(v.dense.data(), n);
        for (uint32_t width : {1u, 2u, 4u, 8u}) {
            for (uint32_t count : {1u, 3u, 17u, 64u}) {
                parity &= v.compare(pool, width, count, cases * 1471u, 0xffffffe0u + cases);
                ++cases;
            }
        }
    }
    check(parity && cases == 160, "160 sparse, odd-size, maximum-size and mixed-width serial comparisons");
}

// Opt-in only. Time score construction and indexed reduction starting with an
// already dense slice. Include slice setup on each new sequence of requests.
inline int benchmark(uint32_t width) {
    using Clock = std::chrono::steady_clock;
    using Results = std::array<S9aPickResult, 64>;
    S9aWorkerPool pool;
    struct Stop {
        S9aWorkerPool& owner;
        ~Stop() { owner.shutdown(false); }
    } stop{pool};
    pool.configure(width, 0);
    pool.ensure_started();
    std::printf("candidates,ships,classes,round,baseline_us,sync_us,batch_us\n");
    for (uint32_t n : {512u, 1024u, 4096u}) {
        for (uint32_t ships : {1u, 16u, 64u}) {
            for (uint32_t groups : {4u, ships}) {
                if (groups > ships) continue;
                Fixture f(n);
                for (uint32_t i = 0; i < ships; ++i)
                    f.picks[i].base.attacker_val = 220000 + (i % groups) * 13007LL;
                auto run = [&](uint32_t variant, uint32_t seed, Results& out) {
                    uint32_t cursor = 0xffffffe0u;
                    if (variant) f.batch.begin_slice(f.dense.data(), n);
                    if (variant == 2)
                        return f.batch.run(pool, width, {f.picks.data(), ships},
                                           {out.data(), ships}, seed, cursor);
                    for (uint32_t i = 0; i < ships; ++i) {
                        if (!variant) {
                            out[i] = serial(f.picks[i], seed, cursor, f.scores.data(),
                                            f.valid.data(), &pool);
                        } else if (!f.batch.run(pool, width, {&f.picks[i], 1}, {&out[i], 1},
                                                seed, cursor)) return false;
                        cursor = out[i].next_count;
                    }
                    return true;
                };
                const uint32_t repeats = std::clamp(65536u / (n * ships), 3u, 64u);
                for (uint32_t round = 0; round < 21; ++round) {
                    Results results[3]{};
                    double us[3]{};
                    for (uint32_t step = 0; step < 3; ++step) {
                        const auto mode = (round + step) % 3;
                        for (uint32_t i = 0; i < 3; ++i)
                            if (!run(mode, i, results[mode])) return 2;
                        const auto t0 = Clock::now();
                        for (uint32_t i = 0; i < repeats; ++i)
                            if (!run(mode, round * 103u + i, results[mode])) return 2;
                        us[mode] = std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / repeats;
                    }
                    if (results[0] != results[1] || results[0] != results[2]) return 3;
                    std::printf("%u,%u,%u,%u,%.5f,%.5f,%.5f\n", n, ships, groups, round,
                                us[0], us[1], us[2]);
                }
            }
        }
    }
    return 0;
}

inline void test_slots(S9aWorkerPool& pool, Check check) {
    using Mode = S9aRandomMode;
    uint32_t comparisons = 0, changed = 0;
    bool good = true;
    for (uint32_t n : {1u, 127u, 255u, 256u, 257u, 513u, 1024u, 4097u, 16384u}) {
        Fixture f(n);
        for (uint32_t i = 0; i < n; i += 5) f.dense[i].flags = 0;
        f.batch.begin_slice(f.dense.data(), n);
        for (uint32_t iter = 0; iter < 32; ++iter) {
            auto p = f.picks[iter];
            if (iter % 7 == 0) p.base.attacker_handle = 4;
            p.apply_sticky = (iter & 1u) == 0;
            p.sticky_handle = 3;
            const uint32_t seed = 0xba573u * (iter + 1);
            const uint32_t start = UINT32_MAX - 13u * iter;
            const auto reference = serial(p, seed, start, f.scores.data(), f.valid.data(), nullptr, true);
            const auto strict = serial(p, seed, start, f.scores.data(), f.valid.data());
            good &= strict.next_count == reference.next_count;
            if (strict.handle != reference.handle) ++changed;
            for (uint32_t width : {1u, 2u, 4u, 8u}) {
                S9aPickResult got;
                good &= f.batch.run(pool, width, {&p, 1}, {&got, 1}, seed, start, Mode::CandidateSlot);
                good &= got == reference;
                ++comparisons;
            }
            S9aPickResult again;
            good &= f.batch.run(pool, 4, {&p, 1}, {&again, 1}, seed, start) && again == strict;
        }
        check(!f.batch.run(pool, 4, f.picks, f.out, 1, 0, Mode::CandidateSlot),
              "Slot RNG accepts one synchronous request at a time");
    }
    check(good && comparisons == 1152 && changed > 0,
          "Slot RNG matches its scalar reference across widths, wraps, empty sets and mode switches");
    // Equal valid scores, including a self entry. Check variation and gross
    // imbalance without relying on real game data or statistically rare events.
    Fixture f(16);
    for (auto& c : f.dense) {
        c.flags = kCandAliveActive;
        c.pre_size_score = c.dist_factor = 100000;
        c.target_combat_val = 0;
    }
    auto p = f.picks[0];
    p.base.attacker_handle = 4;
    f.batch.begin_slice(f.dense.data(), f.dense.size());
    std::array<uint32_t, 17> counts{};
    for (uint32_t i = 0; i < 15000; ++i) {
        S9aPickResult got;
        if (!f.batch.run(pool, 1, {&p, 1}, {&got, 1}, 7, 15u * i, Mode::CandidateSlot) ||
            got.handle > 16 || got.next_count != (i + 1) * 15u) { good = false; break; }
        ++counts[got.handle];
    }
    for (uint32_t i = 1; i <= 16; ++i)
        good &= i == 4 ? counts[i] == 0 : counts[i] > 800 && counts[i] < 1200;
    check(good && !counts[0], "Equal-score RNG smoke test covers all 15 eligible candidates");
    p.jitter = 0;
    S9aPickResult tie;
    check(f.batch.run(pool, 4, {&p, 1}, {&tie, 1}, 42, 0, Mode::CandidateSlot) && tie.handle == 1,
          "Zero jitter preserves first-index tie breaking");
    std::printf("Slot checks=%u changed=%u/288 equal-score trials=15000\n", comparisons, changed);
}

inline int benchmark_slots(uint32_t width) {
    using Clock = std::chrono::steady_clock;
    S9aWorkerPool pool;
    struct Stop {
        S9aWorkerPool& owner;
        ~Stop() { owner.shutdown(false); }
    } stop{pool};
    pool.configure(width, 0);
    pool.ensure_started();
    std::printf("candidates,ships,classes,round,ordered_us,slot_us\n");
    for (uint32_t n : {256u, 512u, 1024u, 4096u}) {
        for (uint32_t ships : {1u, 64u}) {
            for (uint32_t classes : {4u, ships}) {
                if (classes > ships) continue;
                Fixture f(n);
                for (uint32_t i = 0; i < ships; ++i)
                    f.picks[i].base.attacker_val = 220000 + (i % classes) * 13007LL;
                auto run = [&](bool slots, uint32_t seed, uint32_t* draws) {
                    uint32_t cursor = 0xffffffe0u;
                    f.batch.begin_slice(f.dense.data(), n);
                    for (uint32_t i = 0; i < ships; ++i) {
                        if (!f.batch.run(pool, width, {&f.picks[i], 1}, {&f.out[i], 1}, seed, cursor,
                                        slots ? S9aRandomMode::CandidateSlot : S9aRandomMode::Ordered))
                            return false;
                        cursor = f.out[i].next_count;
                    }
                    *draws = cursor;
                    return true;
                };
                const uint32_t reps = std::clamp(65536u / (n * ships), 3u, 64u);
                for (uint32_t r = 0; r < 24u; ++r) {
                    double us[2]{};
                    uint32_t ends[2]{};
                    for (uint32_t m = 0; m < 2; ++m) {
                        const uint32_t mode = m ^ (r & 1u);
                        for (uint32_t j = 0; j < 3; ++j)
                            if (!run(mode != 0, j, &ends[mode])) return 2;
                        const auto t0 = Clock::now();
                        for (uint32_t j = 0; j < reps; ++j)
                            if (!run(mode != 0, 103u * r + j, &ends[mode])) return 2;
                        us[mode] = std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / reps;
                        auto cursor = 0xffffffe0u;
                        for (uint32_t i = 0; i < ships; ++i) {
                            auto ref = serial(f.picks[i], 103u * r + reps - 1, cursor, f.scores.data(),
                                              f.valid.data(), nullptr, mode != 0);
                            if (ref != f.out[i]) return 3;
                            cursor = ref.next_count;
                        }
                    }
                    if (ends[0] != ends[1]) return 4;
                    std::printf("%u,%u,%u,%u,%.4f,%.4f\n", n, ships, classes, r, us[0], us[1]);
                }
            }
        }
    }
    return 0;
}

inline void run(Check check) {
    S9aWorkerPool pool;
    pool.configure(8, 0);
    pool.ensure_started();
    check(pool.active_threads() == 8, "Eight threads available for graph stress");
    test_graph(pool, check);
    test_batch(pool, check);
    test_slots(pool, check);
    pool.shutdown(false);
}

} // namespace batch_checks
