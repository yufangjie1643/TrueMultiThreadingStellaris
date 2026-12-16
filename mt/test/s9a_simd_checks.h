#pragma once

#include "s9a_batch_checks.h"

namespace simd_checks {
using namespace mts::s9;
using batch_checks::Check;
using batch_checks::Fixture;

__declspec(noinline) inline bool compare_lanes() {
    using namespace ordered_avx2;
    uint32_t entropy = 0xab1246ddu;
    const uint32_t old_control = _mm_getcsr();
    bool ok = true;
    // Include directed rounding. All truncations must stay fixed-point exact.
    for (uint32_t rounding : { _MM_ROUND_NEAREST, _MM_ROUND_DOWN, _MM_ROUND_UP, _MM_ROUND_TOWARD_ZERO }) {
        _mm_setcsr((old_control & ~_MM_ROUND_MASK) | rounding);
        for (uint32_t i = 0; i < 8192; ++i) {
            entropy = entropy * 1664525u + 1013904223u;
            const uint32_t seed = entropy;
            const uint32_t start = i & 1 ? UINT32_MAX - (i & 7) : i * 370057u;
            const auto v = draw(_mm256_set1_epi32(int32_t(seed)), _mm256_add_epi32(
                _mm256_set1_epi32(int32_t(start)), _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7)));
            uint32_t random[8];
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(random), v);
            for (uint32_t j = 0; j < 8; ++j) ok &= random[j] == s9a_eval_random_at(seed, start + j);
            const int32_t score = static_cast<int32_t>((entropy & ((1u << 29) - 1)) - uint32_t(score_limit));
            const int64_t weight = i & 4 ? jitter_limit : i & 8 ? -jitter_limit : int64_t(entropy % 800001u) - 400000;
            const int32_t bases[] = {score, int32_t(-score_limit), int32_t(score_limit), -100000};
            // The last two synthetic draws create exact quotient boundaries.
            const uint32_t draws[] = {random[0], random[4], 2100000000u, 2100099999u};
            const auto evaluated = apply_jitter(
                _mm_loadu_si128(reinterpret_cast<const __m128i*>(draws)),
                _mm_loadu_si128(reinterpret_cast<const __m128i*>(bases)), _mm256_set1_pd(double(weight)));
            int32_t result[4];
            _mm_storeu_si128(reinterpret_cast<__m128i*>(result), evaluated);
            for (uint32_t j = 0; j < 4; ++j) {
                const auto delta = s9a_fixed_mul_exact(weight, draws[j] % 100000u);
                ok &= result[j] == s9a_fixed_mul_exact(bases[j], 100000 + delta);
            }
        }
    }
    _mm_setcsr(old_control);
    _mm256_zeroupper();
    return ok;
}

template<bool Compact>
__declspec(noinline) S9aPickResult scalar(const S9aOrderedPick& pick, const int64_t* scores,
    const uint8_t* valid, const uint32_t* handles, const S9aDenseCandidate* dense,
    uint32_t count, uint32_t cursor) {
    S9aPickResult best;
    for (uint32_t i = 0; i < count; ++i) {
        if (!valid[i]) continue;
        const uint32_t handle = Compact ? handles[i] : dense[i].ship_handle;
        s9a_consider_ordered(pick, cursor, handle, scores[i], best);
    }
    best.next_count = cursor;
    return best;
}

inline void run(Check check) {
    if (!s9a_avx2_supported()) {
        std::puts("  [SKIP] AVX2 reducer parity requires AVX2 and OS YMM state");
        return;
    }
    check(compare_lanes(), "AVX2 draws and signed truncation match scalar in all four rounding modes");
    std::vector<int64_t> base(1026);
    std::vector<uint8_t> valid(1026);
    std::vector<uint32_t> handles(1026);
    const S9aOrderedPick test_pick{567u, 33001, 100000, 4u, false};
    for (uint32_t i = 0; i < 8; ++i) {
        base[i] = 11111 + i;
        valid[i] = 1;
        handles[i] = i;
    }
    const auto saved = _mm_getcsr();
    const auto clean = (saved | _MM_MASK_MASK) & ~_MM_EXCEPT_MASK;
    const auto unmasked = clean & ~_MM_MASK_INEXACT;
    _mm_setcsr(clean);
    uint32_t vector = 0;
    const auto masked_result = s9a_reduce_avx2(test_pick, base.data(), valid.data(), handles.data(), 8, 0, vector);
    const bool preserved = _mm_getcsr() == clean && vector == 1;
    _mm_setcsr(unmasked);
    uint32_t fallback = 0;
    const auto unmasked_result = s9a_reduce_avx2(test_pick, base.data(), valid.data(), handles.data(), 8, 0, fallback);
    const bool protected_mode = _mm_getcsr() == unmasked && fallback == 0;
    _mm_setcsr(saved);
    check(preserved && protected_mode && masked_result == unmasked_result,
          "SIMD preserves floating-point control and status and falls back for unmasked exceptions");
    bool equal = true;
    uint32_t tiles = 0, comparisons = 0;
    uint32_t rng = 0x42537u;
    for (uint32_t mask = 0; mask < 258; ++mask) {
        for (uint32_t n : {0u, 1u, 7u, 8u, 9u, 19u, 256u, 1025u}) {
            for (uint32_t i = 0; i < n; ++i) {
                rng = rng * 1664525u + 1013904223u;
                valid[i + 1] = uint8_t(mask < 256 ? (mask >> (i & 7)) & 1 : rng >> 31);
                base[i + 1] = mask & 2 ? 100000 : (rng & 0x3ffffu) - 200000LL;
                handles[i + 1] = n - i;
            }
            if ((mask & 7) == 3 && n) base[n / 2 + 1] = INT64_MAX;
            if ((mask & 7) == 5 && n) base[n / 2 + 1] = INT64_MIN;
            for (int64_t weight : {0LL, -400000LL, 400000LL, 400001LL}) {
                const S9aOrderedPick pick{rng, weight, -180000, n > 10 ? 9u : 2u, (mask & 3) == 1};
                const auto cursor = UINT32_MAX - (mask & 7);
                const auto want = scalar<true>(pick, base.data() + 1, valid.data() + 1, handles.data() + 1,
                                                nullptr, n, cursor);
                const auto got = s9a_reduce_avx2(pick, base.data() + 1, valid.data() + 1,
                                                 handles.data() + 1, n, cursor, tiles);
                equal &= want == got;
                ++comparisons;
            }
        }
    }
    check(equal && tiles != 0 && comparisons == 8256,
          "Ordered AVX2 reducer handles all validity masks, sticky scores, outliers, ties, tails and wrap");
    std::printf("  SIMD reducer comparisons=%u vector_tiles=%u\n", comparisons, tiles);
    S9aWorkerPool pool;
    pool.configure(8, 0);
    pool.ensure_started();
    Fixture f(1025);
    for (uint32_t width : {1u, 2u, 4u, 8u}) {
        f.batch.begin_slice(f.dense.data(), f.dense.size(), true);
        check(f.compare(pool, width, 64, 0xfb7381u, UINT32_MAX - 19) && f.batch.vector_tiles(),
              "AVX2 reducer in graph preserves ordered multi-request results");
    }
    const auto& p = f.picks[0];
    f.batch.begin_slice(f.dense.data(), f.dense.size(), true);
    const auto want = batch_checks::serial(p, 23u, 45u, f.scores.data(), f.valid.data());
    S9aPickResult pick;
    check(f.batch.run(pool, 4, {&p, 1}, {&pick, 1}, 23u, 45u) &&
          pick == want && !f.batch.vector_tiles() &&
          f.batch.run(pool, 4, {&p, 1}, {&pick, 1}, 23u, 45u) &&
          pick == want && f.batch.vector_tiles(), "First synchronous pick avoids packing and second reuses the slice");
    for (uint32_t i = 0; i < f.dense.size(); ++i)
        if (i % 4 != 0) f.dense[i].flags &= ~kCandAliveActive;
    f.batch.begin_slice(f.dense.data(), f.dense.size(), true);
    const auto sparse = batch_checks::serial(p, 23u, 45u, f.scores.data(), f.valid.data());
    check(f.batch.run(pool, 4, {&p, 1}, {&pick, 1}, 23u, 45u) && pick == sparse &&
          f.batch.run(pool, 4, {&p, 1}, {&pick, 1}, 23u, 45u) && pick == sparse &&
          !f.batch.vector_tiles(), "Sparse stripes retain scalar ordered scoring");
    pool.shutdown(false);
}

inline int bench_reduce() {
    using Clock = std::chrono::steady_clock;
    if (!s9a_avx2_supported()) return 5;
    std::printf("candidates,picks,invalid_pct,round,aos_us,packed_us,avx2_us,tiles\n");
    for (const uint32_t n : {256u, 1024u, 4096u}) for (const uint32_t picks : {1u, 8u, 64u})
    for (const uint32_t missing : {0u, 25u, 75u}) {
        Fixture f(n);
        std::vector<uint32_t> handles(n);
        for (uint32_t i = 0; i < n; ++i) {
            const uint32_t x = i * 2654435761u;
            f.scores[i] = 40000 + x % 812349;
            f.valid[i] = (x >> 16) % 100 >= missing;
        }
        const auto reps = std::clamp(95000u / (n * picks), 2u, 128u);
        std::array<S9aPickResult, 64> results[3]{};
        for (uint32_t r = 0; r < 27; ++r) {
            double us[3]{};
            uint32_t tiles = 0;
            for (uint32_t k = 0; k < 3; ++k) {
                const uint32_t mode = (r + k) % 3;
                const auto start = Clock::now();
                for (uint32_t rep = 0; rep < reps; ++rep) {
                    if (mode) s9a_pack_handles(f.dense, handles.data());
                    uint32_t cursor = UINT32_MAX - rep;
                    for (uint32_t i = 0; i < picks; ++i) {
                        const S9aOrderedPick pick{r * 299u + i, 30000, 150000, n / 2, (i & 1) != 0};
                        auto& out = results[mode][i];
                        if (mode == 2)
                            out = s9a_reduce_avx2(pick, f.scores.data(), f.valid.data(), handles.data(), n, cursor, tiles);
                        else if (mode)
                            out = scalar<true>(pick, f.scores.data(), f.valid.data(), handles.data(), nullptr, n, cursor);
                        else
                            out = scalar<false>(pick, f.scores.data(), f.valid.data(), nullptr, f.dense.data(), n, cursor);
                        cursor = out.next_count;
                    }
                }
                us[mode] = std::chrono::duration<double, std::micro>(Clock::now() - start).count() / reps;
            }
            if (results[0] != results[1] || results[0] != results[2]) return 2;
            if (r >= 3) std::printf("%u,%u,%u,%u,%.5f,%.5f,%.5f,%u\n", n, picks, missing, r - 3,
                                    us[0], us[1], us[2], tiles / reps);
        }
    }
    return 0;
}

inline int bench_integrated(uint32_t width) {
    using Clock = std::chrono::steady_clock;
    if (!s9a_avx2_supported()) return 5;
    S9aWorkerPool pool;
    struct Stop { S9aWorkerPool& pool; ~Stop() { pool.shutdown(false); } } stop{pool};
    pool.configure(width, 0);
    pool.ensure_started();
    std::printf("candidates,picks,classes,round,scalar_us,avx2_us,tiles\n");
    for (const uint32_t n : {256u, 1024u, 4096u}) for (const uint32_t picks : {1u, 64u})
    for (const uint32_t classes : {4u, picks}) {
        if (classes > picks) continue;
        Fixture f(n);
        S9aBatch other;
        for (uint32_t i = 0; i < picks; ++i) {
            auto& p = f.picks[i];
            p.base.attacker_val = 220000 + (i % classes) * 13193LL;
            p.sticky_handle = n / 2;
            p.apply_sticky = (i & 1) != 0;
        }
        const auto reps = std::clamp(55000u / (n * picks), 3u, 64u);
        std::array<S9aPickResult, 64> results[2]{};
        for (uint32_t r = 0; r < 27; ++r) {
            double us[2]{};
            uint32_t tiles = 0;
            for (uint32_t k = 0; k < 2; ++k) {
                const auto mode = k ^ (r & 1u);
                auto& batch = mode ? other : f.batch;
                const auto start = Clock::now();
                for (uint32_t rep = 0; rep < reps; ++rep) {
                    batch.begin_slice(f.dense.data(), n, mode != 0);
                    uint32_t cursor = UINT32_MAX - rep;
                    for (uint32_t i = 0; i < picks; ++i) {
                        auto& out = results[mode][i];
                        if (!batch.run(pool, width, {f.picks.data() + i, 1}, {&out, 1}, r * 729u, cursor))
                            return 2;
                        cursor = out.next_count;
                        if (mode) tiles += batch.vector_tiles();
                    }
                }
                us[mode] = std::chrono::duration<double, std::micro>(Clock::now() - start).count() / reps;
            }
            if (results[0] != results[1]) return 3;
            if (r >= 3) std::printf("%u,%u,%u,%u,%.5f,%.5f,%u\n", n, picks, classes, r - 3,
                                    us[0], us[1], tiles / reps);
        }
    }
    return 0;
}
} // namespace simd_checks
