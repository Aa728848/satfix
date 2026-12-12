#pragma once

// Immutable undirected snapshot, no game objects or engine calls.
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace satfix::galaxy {
struct Lane { unsigned a, b; int64_t weight; };
using Cost = std::pair<int64_t, unsigned>; // shortest distance, then fewest jumps
constexpr int64_t infinity = (std::numeric_limits<int64_t>::max)();
constexpr Cost missing{infinity, 65535}; // internal marker, not an engine encoding

struct Matrix {
    std::vector<int64_t> distance;
    std::vector<uint16_t> jumps;
    static size_t row(size_t n, size_t i) { return i * (2 * n - i - 1) / 2; }
};

// Four children fit in one 64-byte cache line worth of nodes. Tie by hops
// only; node identity does not affect the distance/hop result.
struct Node {
    int64_t dist; unsigned hops, vertex;
    bool operator<(const Node& other) const noexcept {
        return dist<other.dist || (dist==other.dist && hops<other.hops);
    }
};
class Frontier {
    std::vector<Node> data;
public:
    explicit Frontier(unsigned n) { data.reserve(n); }
    bool empty() const noexcept { return data.empty(); }
    void clear() noexcept { data.clear(); }
    void push(Node x) {
        size_t i=data.size();
        data.push_back(x);
        while (i) {
            size_t parent=(i-1)/4;
            if (!(x<data[parent])) break;
            data[i]=data[parent]; i=parent;
        }
        data[i]=x;
    }
    Node pop() noexcept {
        const Node top=data.front(), last=data.back();
        data.pop_back();
        size_t i=0;
        const size_t n=data.size();
        while (4*i+1<n) {
            size_t a=4*i+1, b=a;
            const auto end=(std::min)(a+4,n);
            for (++a;a<end;++a) if (data[a]<data[b]) b=a;
            if (!(data[b]<last)) break;
            data[i]=data[b]; i=b;
        }
        if (n) data[i]=last;
        return top;
    }
};

// Count only reachable targets strictly above each source in the triangle.
inline std::vector<unsigned> remaining_targets(unsigned n,const std::vector<Lane>& lanes) {
    std::vector<unsigned> parent(n), size(n,1), remaining(n);
    for (unsigned i=0;i<n;++i) parent[i]=i;
    auto root=[&](unsigned a) {
        while (parent[a]!=a) { parent[a]=parent[parent[a]]; a=parent[a]; }
        return a;
    };
    for (const auto& lane:lanes) {
        auto a=root(lane.a),b=root(lane.b);
        if (a==b) continue;
        if (size[a]<size[b]) std::swap(a,b);
        parent[b]=a; size[a]+=size[b];
    }
    for (unsigned i=0;i<n;++i) remaining[i]=--size[root(i)];
    return remaining;
}

inline Matrix solve(unsigned n, const std::vector<Lane>& lanes, unsigned workers) {
    if (n < 2 || n > 32767 || !workers) throw std::invalid_argument("invalid dimensions");
    // Two-pass CSR: no per-system allocations or pointer chasing during relaxation.
    std::vector<size_t> offsets(n+1);
    for (auto [a, b, w] : lanes) {
        // A settled simple path plus one relaxation uses at most n edges.
        if (a >= n || b >= n || w < 0 || w > (infinity - 1) / n)
            throw std::invalid_argument("invalid lane");
        ++offsets[a+1];
        ++offsets[b+1];
    }
    for (unsigned i=1; i<=n; ++i) offsets[i]+=offsets[i-1];
    std::vector<std::pair<unsigned,int64_t>> adj(offsets.back());
    {
        auto cursor=offsets;
        for (auto [a,b,w] : lanes) {
            adj[cursor[a]++]={b,w};
            adj[cursor[b]++]={a,w};
        }
    }
    Matrix result;
    const auto entries = Matrix::row(n, n - 1);
    const auto targets=remaining_targets(n,lanes);
    result.distance.assign(entries,infinity);
    result.jumps.assign(entries,static_cast<uint16_t>(missing.second));
    std::atomic<unsigned> next{0};
    std::atomic<bool> failed{false};
    auto run = [&] {
        try {
            Frontier heap(n);
            std::vector<Cost> best(n);
            std::vector<unsigned> stamp(n);
            while (!failed.load(std::memory_order_relaxed)) {
                const auto src = next.fetch_add(1, std::memory_order_relaxed);
                if (src >= n - 1) break;
                auto left=targets[src];
                if (!left) continue;
                const auto generation=src+1;
                const auto base=Matrix::row(n,src);
                stamp[src]=generation;
                best[src]={0,0};
                heap.clear();
                heap.push({0,0,src});
                while (!heap.empty()) {
                    auto [d,h,u]=heap.pop();
                    if (best[u]!=Cost{d,h}) continue;
                    if (u>src) {
                        const auto pos=base+(u-src-1);
                        result.distance[pos]=d;
                        result.jumps[pos]=static_cast<uint16_t>(h);
                        if (!--left) break;
                    }
                    for (auto k=offsets[u]; k<offsets[u+1]; ++k) {
                        const auto [v,w]=adj[k];
                        const Cost candidate{d+w,h+1};
                        if (stamp[v]==generation && candidate>=best[v]) continue;
                        stamp[v]=generation;
                        best[v]=candidate;
                        heap.push({candidate.first,candidate.second,v});
                    }
                }
            }
        } catch (...) { failed.store(true, std::memory_order_relaxed); }
    };
    {
        std::vector<std::jthread> pool;
        for (unsigned i = 1; i < (std::min)({workers, n - 1, 64u}); ++i)
            pool.emplace_back(run);
        run();
    } // Join before checking failure or moving result.
    if (failed.load()) throw std::runtime_error("matrix worker failed");
    return result;
}
// Both inputs are validated, sorted, unique undirected lanes (a<b).
// A single added/cheaper edge can occur at most once on an optimal simple path.
// Other changes, including deletions, need a full solve.
inline bool update_one(unsigned n, const Matrix& old, const std::vector<Lane>& before,
                       const std::vector<Lane>& after, Matrix& out) {
    if (n<2 || n>32767 || &old==&out || old.distance.size()!=Matrix::row(n,n-1) ||
        old.jumps.size()!=old.distance.size()) return false;
    const Lane* change=nullptr;
    size_t i=0;
    for (const auto& e:after) {
        if (e.a>=e.b || e.b>=n || e.weight<0 || e.weight>(infinity-1)/n) return false;
        if (i<before.size() && before[i].a==e.a && before[i].b==e.b) {
            const auto w=before[i++].weight;
            if (w==e.weight) continue;
            if (w<e.weight) return false;
        }
        if (change) return false;
        change=&e;
    }
    if (i!=before.size() || !change) return false;
    const auto [a,b,w]=*change;
    auto get=[&](unsigned u,unsigned v)->Cost {
        if (u==v) return {0,0};
        if (u>v) std::swap(u,v);
        const auto k=Matrix::row(n,u)+(v-u-1);
        const auto d=old.distance[k];
        return d<0 ? missing : Cost{d,old.jumps[k]};
    };
    std::vector<Cost> da(n),db(n);
    for (unsigned v=0;v<n;++v) { da[v]=get(v,a); db[v]=get(v,b); }
    auto via=[w](Cost x,Cost y)->Cost {
        if (x.first>=infinity-w || y.first>=infinity-w-x.first) return missing;
        return {x.first+w+y.first,x.second+1+y.second};
    };
    out=old;
    for (unsigned u=0;u<n-1;++u) {
        if (via(da[u],{0,0})>=db[u] && via(db[u],{0,0})>=da[u]) continue;
        size_t k=Matrix::row(n,u);
        for (unsigned v=u+1;v<n;++v,++k) {
            const Cost best=(std::min)(via(da[u],db[v]),via(db[u],da[v]));
            if (best==missing || best>=get(u,v)) continue;
            out.distance[k]=best.first;
            out.jumps[k]=static_cast<uint16_t>(best.second);
        }
    }
    return true;
}
} // namespace satfix::galaxy
