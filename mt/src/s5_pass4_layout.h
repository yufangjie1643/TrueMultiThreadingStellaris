#pragma once

#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <span>
#include <type_traits>

namespace mts::pass4 {

struct S5Pass4SysSnap {
    void*    sys_ptr;
    void*    owner_ptr;
    uint32_t sys_handle;
    int32_t  sys_idx;
    uint32_t fleet_off;
    uint16_t fleet_cnt;
    uint8_t  sb_bit4;
    uint8_t  has_cloaked_fleet;
};
static_assert(sizeof(S5Pass4SysSnap) == 32);

struct S5AccessOwnerCache {
    static constexpr size_t kCap  = 512u;
    static constexpr size_t kMask = kCap - 1u;
    void*   keys[kCap];
    uint8_t masks[kCap];
    uint8_t used[kCap];

    static size_t hash(void* owner) noexcept {
        return (reinterpret_cast<uintptr_t>(owner) * 11400714819323198485ULL) >> (64 - 9);
    }

    void clear() noexcept { std::memset(used, 0, sizeof(used)); }

    inline bool lookup(void* owner, uint8_t* out_mask) const noexcept {
        const size_t slot = hash(owner);
        for (size_t p = 0; p < 16u; ++p) {
            const size_t idx = (slot + p) & kMask;
            if (!used[idx]) return false;
            if (keys[idx] == owner) { *out_mask = masks[idx]; return true; }
        }
        return false;
    }

    inline void insert(void* owner, uint8_t mask) noexcept {
        const size_t slot = hash(owner);
        for (size_t p = 0; p < 16u; ++p) {
            const size_t idx = (slot + p) & kMask;
            if (!used[idx] || keys[idx] == owner) {
                keys[idx] = owner; masks[idx] = mask; used[idx] = 1u;
                return;
            }
        }
    }
};

// Leave full handles and pointers in the source snapshot for rare engine
// callbacks. The shared owner column is indexed once per dispatch. Each
// country still computes its own six access bits at first use, in source order.
struct Hot {
    uint32_t fleet_off;
    uint16_t sys_idx;
    uint16_t owner_slot;
    uint16_t fleet_cnt;
    uint8_t sb_bit4;
    uint8_t has_cloaked_fleet;
};
static_assert(sizeof(Hot) == 12);

class Columns {
public:
    bool build(std::span<const S5Pass4SysSnap> src) noexcept {
        if (src.empty() || src.size() > 65535u) return false;
        if (capacity_ < src.size()) {
            auto* rows = new (std::nothrow) Hot[src.size()];
            if (!rows) return false;
            hot_.reset(rows);
            capacity_ = src.size();
        }
        // Match the original probe limit. If any owner cannot be cached,
        // use the original loop for the whole dispatch, preserving its misses.
        bool used[S5AccessOwnerCache::kCap]{};
        for (size_t i = 0; i < src.size(); ++i) {
            const auto& s = src[i];
            if (s.sys_idx < 0 || s.sys_idx >= 65535) return false;
            size_t slot = S5AccessOwnerCache::hash(s.owner_ptr);
            for (size_t p = 0; used[slot] && owners_[slot] != s.owner_ptr; ++p) {
                if (p == 15u) return false;
                slot = (slot + 1) & S5AccessOwnerCache::kMask;
            }
            owners_[slot] = s.owner_ptr;
            used[slot] = true;
            hot_[i] = {s.fleet_off, static_cast<uint16_t>(s.sys_idx), static_cast<uint16_t>(slot),
                       s.fleet_cnt, s.sb_bit4, s.has_cloaked_fleet};
        }
        return true;
    }

    const Hot& operator[](size_t i) const noexcept { return hot_[i]; }
    void* owner(const Hot& row) const noexcept { return owners_[row.owner_slot]; }

private:
    void* owners_[S5AccessOwnerCache::kCap]{};
    std::unique_ptr<Hot[]> hot_;
    size_t capacity_ = 0;
};

// The extra pass to build the shared index needs several actual readers.
// Stop counting as soon as there are enough, even in sparse country lists.
inline bool enough_readers(void* const* countries, int32_t begin, int32_t end) noexcept {
    constexpr unsigned min_readers = 8;
    unsigned readers = 0;
    for (int32_t i = begin; i < end; ++i)
        if (countries[i] && ++readers == min_readers) return true;
    return false;
}

struct IndexedMasks {
    uint8_t values[S5AccessOwnerCache::kCap];
    void clear() noexcept { std::memset(values, 0xff, sizeof(values)); }
};

// The caller owns the source and the optional matching index until all
// workers join. No country-dependent results are cached across calls.
template<bool Indexed, class Visit, class Access>
void scan(std::span<const S5Pass4SysSnap> src, const Columns& columns,
          uint16_t* out, Visit visit, Access access) {
    std::conditional_t<Indexed, IndexedMasks, S5AccessOwnerCache> cache;
    cache.clear();
    for (size_t i = 0; i < src.size(); ++i) {
        const auto& row = [&]() -> const auto& {
            if constexpr (Indexed) return columns[i];
            else return src[i];
        }();
        void* owner;
        if constexpr (Indexed) owner = columns.owner(row);
        else owner = row.owner_ptr;
        const uint16_t flags = visit(row, owner, src[i]);
        uint8_t mask;
        if constexpr (Indexed) {
            mask = cache.values[row.owner_slot];
            if (mask == 0xffu) cache.values[row.owner_slot] = mask = access(owner);
        } else if (!cache.lookup(owner, &mask)) {
            mask = access(owner);
            cache.insert(owner, mask);
        }
        out[row.sys_idx] = static_cast<uint16_t>(flags | (static_cast<uint16_t>(mask) << 8));
    }
}

} // namespace mts::pass4
