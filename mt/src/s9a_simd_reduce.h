#pragma once

#include "opt_s9a_phase4_fleet.h"

#include <bit>
#include <cstring>
#include <immintrin.h>
#include <intrin.h>

namespace mts::s9 {

struct S9aPickResult {
    int64_t score = -s9a_rva::kFixedPointScale;
    uint32_t handle = UINT32_MAX;
    uint32_t next_count = 0;
    bool operator==(const S9aPickResult&) const = default;
};

struct S9aOrderedPick {
    uint32_t seed;
    int64_t jitter, sticky;
    uint32_t sticky_handle;
    bool apply_sticky;
};

inline void s9a_consider_ordered(const S9aOrderedPick& pick, uint32_t& counter, uint32_t handle,
                                 int64_t base, S9aPickResult& best) noexcept {
    const uint32_t rnd = s9a_eval_random_at(pick.seed, counter++);
    const auto jitter = s9a_fixed_mul_exact(pick.jitter, rnd % 100000u);
    const auto factor = static_cast<int64_t>(static_cast<uint64_t>(jitter) + s9a_rva::kFixedPointScale);
    auto value = s9a_fixed_mul_exact(base, factor);
    if (pick.apply_sticky && handle == pick.sticky_handle) value = s9a_fixed_mul_exact(value, pick.sticky);
    if (value > best.score) { best.score = value; best.handle = handle; }
}

inline bool s9a_avx2_supported() noexcept {
    int info[4]{};
    __cpuid(info, 0);
    if (info[0] < 7) return false;
    __cpuid(info, 1);
    constexpr int state = (1 << 27) | (1 << 28);
    if ((info[2] & state) != state || (_xgetbv(0) & 6u) != 6u) return false;
    __cpuidex(info, 7, 0);
    return (info[1] & (1 << 5)) != 0;
}

namespace ordered_avx2 {

inline constexpr int64_t score_limit = 1 << 28;
inline constexpr int64_t jitter_limit = 400000;
inline constexpr uint32_t tile_width = 8;

inline __m256i draw(__m256i seed, __m256i counter) noexcept {
    auto x = _mm256_sub_epi32(seed, _mm256_mullo_epi32(counter, _mm256_set1_epi32(0x4ad685b3)));
    x = _mm256_add_epi32(_mm256_xor_si256(_mm256_srli_epi32(x, 8), x), _mm256_set1_epi32(0x68e31da4));
    x = _mm256_mullo_epi32(_mm256_xor_si256(_mm256_slli_epi32(x, 8), x), _mm256_set1_epi32(0x1b56c4e9));
    x = _mm256_mullo_epi32(_mm256_xor_si256(_mm256_srli_epi32(x, 8), x), _mm256_set1_epi32(int32_t(0x92d68ca2u)));
    return _mm256_and_si256(_mm256_xor_si256(_mm256_srli_epi32(x, 8), x), _mm256_set1_epi32(INT32_MAX));
}

inline __m128i trunc_scale(__m256d products) noexcept {
    // Products in this kernel are exact integers with magnitude <= 2^28*500000.
    // The positive rounded reciprocal sits above 1/100000. If the true
    // quotient is an integer, rounding cannot cross it toward zero. For a
    // non-integer the distance to either integer is >= 1e-5 and the total
    // rounding error here is below 4e-7. CVTTPD therefore truncates exactly.
    return _mm256_cvttpd_epi32(_mm256_mul_pd(products, _mm256_set1_pd(1e-5)));
}

inline __m128i apply_jitter(__m128i draws, __m128i base, __m256d weight) noexcept {
    const auto quot = trunc_scale(_mm256_cvtepi32_pd(draws));
    const auto rem = _mm_sub_epi32(draws, _mm_mullo_epi32(quot, _mm_set1_epi32(100000)));
    const auto extra = trunc_scale(_mm256_mul_pd(_mm256_cvtepi32_pd(rem), weight));
    const auto factor = _mm_add_epi32(extra, _mm_set1_epi32(100000));
    return trunc_scale(_mm256_mul_pd(_mm256_cvtepi32_pd(base), _mm256_cvtepi32_pd(factor)));
}

// Validity bytes have the values 0 or 1. Assign each active lane the number
// of preceding active lanes, in original order including unsigned wrap.
inline __m256i offsets(__m256i active, uint32_t& consumed) noexcept {
    auto prefix = _mm256_add_epi32(active, _mm256_slli_si256(active, 4));
    prefix = _mm256_add_epi32(prefix, _mm256_slli_si256(prefix, 8));
    const auto low_total = _mm256_permutevar8x32_epi32(prefix, _mm256_set1_epi32(3));
    prefix = _mm256_add_epi32(prefix, _mm256_blend_epi32(_mm256_setzero_si256(), low_total, 0xf0));
    consumed = static_cast<uint32_t>(_mm256_extract_epi32(prefix, 7));
    return _mm256_sub_epi32(prefix, active);
}

inline bool out_of_range(__m256i values) noexcept {
    const auto too_big = _mm256_cmpgt_epi64(values, _mm256_set1_epi64x(score_limit));
    const auto too_low = _mm256_cmpgt_epi64(_mm256_set1_epi64x(-score_limit), values);
    return _mm256_movemask_epi8(_mm256_or_si256(too_big, too_low)) != 0;
}

inline __m128i low_dwords(__m256i qwords) noexcept {
    return _mm256_castsi256_si128(_mm256_permutevar8x32_epi32(qwords, _mm256_setr_epi32(0, 2, 4, 6, 0, 0, 0, 0)));
}

inline int32_t best_score(__m256i scores) noexcept {
    auto best = _mm_max_epi32(_mm256_castsi256_si128(scores), _mm256_extracti128_si256(scores, 1));
    best = _mm_max_epi32(best, _mm_shuffle_epi32(best, 0x4e));
    best = _mm_max_epi32(best, _mm_shuffle_epi32(best, 0xb1));
    return _mm_cvtsi128_si32(best);
}

} // namespace ordered_avx2

// Callers gate on CPUID and XCR0. A tile with a sticky target, an outlier score
// or a tail uses the exact scalar arithmetic. Invalid scores need not be initialized.
__declspec(noinline) inline S9aPickResult s9a_reduce_avx2(
    const S9aOrderedPick& pick, const int64_t* scores, const uint8_t* valid,
    const uint32_t* handles, uint32_t count, uint32_t cursor, uint32_t& tiles) noexcept {
    using namespace ordered_avx2;
    S9aPickResult best;
    auto scalar = [&](uint32_t begin, uint32_t end) {
        _mm256_zeroupper();
        for (auto i = begin; i < end; ++i)
            if (valid[i]) s9a_consider_ordered(pick, cursor, handles[i], scores[i], best);
    };
    uint32_t i = 0;
    const uint32_t mxcsr = _mm_getcsr();
    if ((mxcsr & _MM_MASK_MASK) == _MM_MASK_MASK &&
        pick.jitter >= -jitter_limit && pick.jitter <= jitter_limit) {
        const auto seed = _mm256_set1_epi32(int32_t(pick.seed));
        const auto weight = _mm256_set1_pd(double(pick.jitter));
        for (; i + tile_width <= count; i += tile_width) {
            uint64_t bits;
            std::memcpy(&bits, valid + i, sizeof(bits));
            if (!bits) continue;
            const bool full = bits == 0x0101010101010101ULL;
            const auto active = _mm256_cvtepu8_epi32(_mm_cvtsi64_si128(int64_t(bits)));
            const auto active_mask = _mm256_sub_epi32(_mm256_setzero_si256(), active);
            if (pick.apply_sticky) {
                const auto h = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(handles + i));
                const auto sticky_mask = _mm256_cmpeq_epi32(h, _mm256_set1_epi32(int32_t(pick.sticky_handle)));
                if (!_mm256_testz_si256(sticky_mask, active_mask)) {
                    scalar(i, i + tile_width);
                    continue;
                }
            }

            const auto a = full ? _mm256_loadu_si256(reinterpret_cast<const __m256i*>(scores + i))
                : _mm256_maskload_epi64(scores + i, _mm256_cvtepi32_epi64(_mm256_castsi256_si128(active_mask)));
            const auto b = full ? _mm256_loadu_si256(reinterpret_cast<const __m256i*>(scores + i + 4))
                : _mm256_maskload_epi64(scores + i + 4, _mm256_cvtepi32_epi64(_mm256_extracti128_si256(active_mask, 1)));
            if (out_of_range(a) || out_of_range(b)) {
                scalar(i, i + tile_width);
                continue;
            }
            uint32_t consumed = tile_width;
            const auto rank = full ? _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7) : offsets(active, consumed);
            const auto draws = draw(seed, _mm256_add_epi32(_mm256_set1_epi32(int32_t(cursor)), rank));
            const auto x = apply_jitter(_mm256_castsi256_si128(draws), low_dwords(a), weight);
            const auto y = apply_jitter(_mm256_extracti128_si256(draws, 1), low_dwords(b), weight);
            auto result = _mm256_set_m128i(y, x);
            if (!full) result = _mm256_blendv_epi8(_mm256_set1_epi32(INT32_MIN), result, active_mask);
            const auto score = best_score(result);
            if (score > best.score) {
                const auto ties = _mm256_cmpeq_epi32(result, _mm256_set1_epi32(score));
                const auto winners = static_cast<uint32_t>(_mm256_movemask_ps(_mm256_castsi256_ps(ties)));
                best.score = score;
                best.handle = handles[i + std::countr_zero(winners)];
            }
            cursor += consumed;
            ++tiles;
        }
        // Division via floating point may set exception status flags. Restore
        // the caller's state, even though the bounded quotients are exact.
        _mm_setcsr(mxcsr);
    }
    scalar(i, count);
    best.next_count = cursor;
    return best;
}

} // namespace mts::s9
