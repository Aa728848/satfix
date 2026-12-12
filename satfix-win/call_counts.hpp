#pragma once
#include <atomic>
#include <cstdint>

namespace satfix {
// Per-thread cache lines, with safe sharing after slot wrap. No TLS destructor,
// no heap allocations and no lost counts when an engine thread exits.
template<unsigned N> class CallCounts {
    static_assert(N>0 && sizeof(std::atomic<uint64_t>)==8);
    struct alignas(64) Slot { std::atomic<uint64_t> count[((N+7)/8)*8]{}; };
    static constexpr unsigned capacity=64;
    Slot slots[capacity]{};
    std::atomic_flag seen[N]{};
    static unsigned index() noexcept {
        static std::atomic<unsigned> next{0};
        thread_local const unsigned id=next.fetch_add(1,std::memory_order_relaxed)%capacity;
        return id;
    }
public:
    bool add(unsigned key) noexcept { return add(key, 1); }
    bool add(unsigned key, uint64_t n) noexcept {
        if (!n) return false;
        const auto prev=slots[index()].count[key].fetch_add(n,std::memory_order_relaxed);
        return prev==0 && !seen[key].test_and_set(std::memory_order_relaxed);
    }
    uint64_t sum(unsigned key) const noexcept {
        uint64_t n=0;
        for (auto& slot:slots) n+=slot.count[key].load(std::memory_order_relaxed);
        return n;
    }
    uint64_t load() const noexcept {
        uint64_t n=0;
        for (unsigned i=0;i<N;++i) n+=sum(i);
        return n;
    }
};
} // namespace satfix
