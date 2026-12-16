#pragma once

#include <atomic>
#include <bit>
#include <cstdint>
#include <intrin.h>
#include <windows.h>

namespace mts {

// Allocation-free DAG for short, synchronous jobs. Add nodes in topological
// order and OR their tokens to form a dependency set. Only previously added
// nodes are legal parents, so cycles and forward references fail at build time.
// One owner builds and runs the graph. Jobs must not dispatch back into the
// same pool or wait for sibling jobs. Buffers must live through run().
class TaskGraph {
public:
    using Token = uint64_t;
    using Callback = void (*)(void*, uint32_t) noexcept;
    static constexpr uint32_t capacity = 64;

    [[nodiscard]] Token add(Callback fn, void* context, uint32_t index,
                            Token parents = 0) noexcept {
        if (!fn || size_ == capacity || (parents & ~members_) != 0 || !valid_) {
            valid_ = false;
            return 0;
        }
        const Token bit = Token{1} << size_;
        nodes_[size_++] = {fn, context, index, static_cast<uint32_t>(std::popcount(parents)), 0};
        members_ |= bit;
        if (!parents) roots_ |= bit;
        while (parents) {
            nodes_[std::countr_zero(parents)].children |= bit;
            parents &= parents - 1;
        }
        return bit;
    }

    // The pool supplies a synchronous run_parallel(fn, context, width).
    // No dedicated threads. A smaller pool or a serial fallback also works.
    template<class Pool>
    [[nodiscard]] bool run(Pool& pool, uint32_t width) noexcept {
        if (!valid_ || !width || running_.test_and_set(std::memory_order_acquire)) return false;
        if (size_) {
            for (uint32_t i = 0; i < size_; ++i)
                pending_[i].store(nodes_[i].parents, std::memory_order_relaxed);
            remaining_.store(size_, std::memory_order_relaxed);
            ready_.store(roots_, std::memory_order_release);
            pool.run_parallel(&drain, this, width < size_ ? width : size_);
        }
        running_.clear(std::memory_order_release);
        return true;
    }

private:
    struct Node {
        Callback fn;
        void* context;
        uint32_t index;
        uint32_t parents;
        Token children;
    };

    static void drain(void* raw, uint32_t, uint32_t) noexcept {
        auto& g = *static_cast<TaskGraph*>(raw);
        uint32_t spins = 0;
        for (;;) {
            Token ready = g.ready_.load(std::memory_order_acquire);
            if (!ready) {
                if (!g.remaining_.load(std::memory_order_acquire)) return;
                if (++spins < 512u) _mm_pause();
                else { SwitchToThread(); spins = 0; }
                continue;
            }
            const auto id = std::countr_zero(ready);
            if (!g.ready_.compare_exchange_weak(ready, ready & (ready - 1),
                                                std::memory_order_acquire)) continue;
            spins = 0;
            const Node& n = g.nodes_[id];
            n.fn(n.context, n.index);
            // The last predecessor acquires all earlier writes before
            // publishing the ready bit to whichever worker claims the child.
            Token released = 0;
            for (Token children = n.children; children; children &= children - 1) {
                const auto next = std::countr_zero(children);
                if (g.pending_[next].fetch_sub(1, std::memory_order_acq_rel) == 1)
                    released |= Token{1} << next;
            }
            if (released) g.ready_.fetch_or(released, std::memory_order_release);
            if (g.remaining_.fetch_sub(1, std::memory_order_acq_rel) == 1) return;
        }
    }

    Node nodes_[capacity];
    std::atomic<uint32_t> pending_[capacity];
    std::atomic<Token> ready_{0};
    std::atomic<uint32_t> remaining_{0};
    std::atomic_flag running_ = ATOMIC_FLAG_INIT;
    Token members_ = 0;
    Token roots_ = 0;
    uint32_t size_ = 0;
    bool valid_ = true;
};

} // namespace mts
