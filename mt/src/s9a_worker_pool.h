#pragma once

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <intrin.h>
#include <new>
#include <vector>
#include <windows.h>

namespace mts::s9 {

// ============================================================================
// Topology-Aware Persistent Helper Worker Pool (Lazy Start, 0 Static TLS)
// ============================================================================

class S9aWorkerPool {
public:
    using TaskFn = void (*)(void* ctx, uint32_t worker_idx, uint32_t num_workers) noexcept;

    void configure(uint32_t total_threads, uint64_t affinity_mask) noexcept {
        total_threads_ = std::clamp(total_threads, 1u, kMaxThreads);
        affinity_mask_ = affinity_mask;
    }

    uint32_t total_threads() const noexcept { return total_threads_; }

    uint32_t active_threads() const noexcept {
        return started_.load(std::memory_order_acquire) ? active_total_ : total_threads_;
    }

    void ensure_started() noexcept {
        if (started_.load(std::memory_order_acquire)) return;
        AcquireSRWLockExclusive(&lock_);
        if (!started_.load(std::memory_order_relaxed) && !stopping_.load(std::memory_order_acquire)) {
            const uint32_t bg_count = (total_threads_ > 1u) ? (total_threads_ - 1u) : 0u;
            workers_.reserve(bg_count);
            for (uint32_t i = 0; i < bg_count; ++i) {
                auto* arg = new (std::nothrow) WorkerArg{ this, i + 1u };
                if (!arg) break;
                HANDLE h = CreateThread(nullptr, 65536u, &S9aWorkerPool::thread_proc, arg, 0, nullptr);
                if (!h) {
                    delete arg;
                    break;
                }
                if (affinity_mask_ != 0) {
                    SetThreadAffinityMask(h, static_cast<DWORD_PTR>(affinity_mask_));
                }
                workers_.push_back(h);
            }
            active_total_ = static_cast<uint32_t>(workers_.size()) + 1u;
            started_.store(true, std::memory_order_release);
        }
        ReleaseSRWLockExclusive(&lock_);
    }

    void run_parallel(TaskFn fn, void* ctx, uint32_t max_workers) noexcept {
        if (max_workers <= 1u || total_threads_ <= 1u) {
            fn(ctx, 0u, 1u);
            return;
        }
        ensure_started();
        const uint32_t n = (active_total_ < max_workers) ? active_total_ : max_workers;
        if (n <= 1u) {
            fn(ctx, 0u, 1u);
            return;
        }

        // The scratch lock serializes submitters. Publish width and generation as
        // one ticket. An excluded helper can skip any number of jobs without
        // reading their stack contexts or acknowledging a later job by mistake.
        job_fn_  = fn;
        job_ctx_ = ctx;
        const uint64_t next = (ticket_.load(std::memory_order_relaxed) & ~kWidthMask) + kStep;

        const uint64_t ticket = next | n;
        AcquireSRWLockExclusive(&lock_);
        ticket_.store(ticket, std::memory_order_release);
        // The lock pairs this publication with the final check before sleeping.
        if (sleeping_mask_ != 0u) {
            for (uint32_t i = 1u; i < n; ++i) {
                if (sleeping_mask_ & (1u << i)) WakeConditionVariable(&wake_[i - 1u]);
            }
        }
        ReleaseSRWLockExclusive(&lock_);

        // Main thread runs slice 0 concurrently with background workers 1..n-1
        fn(ctx, 0u, n);

        uint32_t spin = 0u;
        for (uint32_t i = 1u; i < n; ++i) {
            while (done_[i - 1u].value.load(std::memory_order_acquire) != ticket) {
                if (spin < 512u) {
                    _mm_pause();
                    ++spin;
                } else {
                    SwitchToThread();
                }
            }
        }
    }

    void shutdown(bool process_terminating) noexcept {
        if (process_terminating || !started_.load(std::memory_order_acquire)) return;
        AcquireSRWLockExclusive(&lock_);
        stopping_.store(true, std::memory_order_release);
        for (uint32_t i = 1u; i < active_total_; ++i) {
            WakeConditionVariable(&wake_[i - 1u]);
        }
        ReleaseSRWLockExclusive(&lock_);
        for (HANDLE h : workers_) {
            WaitForSingleObject(h, 2000u);
            CloseHandle(h);
        }
        workers_.clear();
        ticket_.store(0u, std::memory_order_relaxed);
        for (auto& slot : done_) slot.value.store(0u, std::memory_order_relaxed);
        started_.store(false, std::memory_order_release);
        stopping_.store(false, std::memory_order_release);
        active_total_ = 1u;
    }

private:
    static constexpr uint32_t kMaxThreads = 16u;
    static constexpr uint64_t kStep = 32u; // Low five bits hold the total width (1..16).
    static constexpr uint64_t kWidthMask = kStep - 1u;

    static_assert(kMaxThreads <= kWidthMask && kMaxThreads <= 32u);

    struct WorkerArg {
        S9aWorkerPool* self;
        uint32_t       idx;
    };

    static DWORD WINAPI thread_proc(LPVOID lp) {
        auto* arg  = static_cast<WorkerArg*>(lp);
        auto* self = arg->self;
        const uint32_t my_idx = arg->idx;
        delete arg;

        uint64_t seen = 0u;
        const auto has_work = [my_idx, &seen](uint64_t ticket) {
            return ticket != seen && my_idx < (ticket & kWidthMask);
        };
        for (;;) {
            uint64_t ticket = self->ticket_.load(std::memory_order_acquire);
            // Spinning through a run of narrower jobs must still lead to parking.
            for (uint32_t s = 0u; !has_work(ticket) && s < 1024u; ++s) {
                _mm_pause();
                ticket = self->ticket_.load(std::memory_order_acquire);
            }
            if (!has_work(ticket)) {
                AcquireSRWLockExclusive(&self->lock_);
                self->sleeping_mask_ |= 1u << my_idx;
                ticket = self->ticket_.load(std::memory_order_acquire);
                while (!has_work(ticket) && !self->stopping_.load(std::memory_order_acquire)) {
                    SleepConditionVariableSRW(&self->wake_[my_idx - 1u], &self->lock_, INFINITE, 0);
                    ticket = self->ticket_.load(std::memory_order_acquire);
                }
                self->sleeping_mask_ &= ~(1u << my_idx);
                ReleaseSRWLockExclusive(&self->lock_);
            }
            if (self->stopping_.load(std::memory_order_acquire)) break;
            seen = ticket;
            self->job_fn_(self->job_ctx_, my_idx, static_cast<uint32_t>(ticket & kWidthMask));
            self->done_[my_idx - 1u].value.store(ticket, std::memory_order_release);
        }
        return 0;
    }

    std::atomic<uint64_t> ticket_{ 0u };
    TaskFn                job_fn_          = nullptr;
    void*                 job_ctx_         = nullptr;
    std::atomic<bool>     stopping_{ false };
    std::atomic<bool>     started_{ false };
    uint32_t              total_threads_   = 4u;
    uint32_t              active_total_    = 1u;
    uint64_t              affinity_mask_   = 0u;
    std::vector<HANDLE>   workers_;
    SRWLOCK               lock_            = SRWLOCK_INIT;
    uint32_t              sleeping_mask_   = 0u; // protected by lock_
    CONDITION_VARIABLE    wake_[kMaxThreads - 1u]{};

    // Each helper writes its own completion stamp. Keep independent writers on
    // separate cache lines so the last helper never queues on an atomic decrement.
    struct Completion {
        std::atomic<uint64_t> value{ 0u };
        uint8_t padding[64 - sizeof(value)]{};
    };
    Completion done_[kMaxThreads - 1u];
};

} // namespace mts::s9
