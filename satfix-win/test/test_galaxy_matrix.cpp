#include "../call_counts.hpp"
#include "../display_guard.hpp"
#include "../modifier_batch.hpp"
#include "../galaxy_matrix.hpp"
#include <cassert>
#include <chrono>
#include <cstring>
#include <cstdio>
#include <random>
using namespace satfix::galaxy;

// Independent Floyd-Warshall reference; traverse the triangle without row().
static void check(unsigned n, const std::vector<Lane>& lanes) {
    std::vector<std::vector<Cost>> d(n, std::vector<Cost>(n, missing));
    for (unsigned i = 0; i < n; ++i) d[i][i] = {0, 0};
    for (auto [a,b,w] : lanes) d[a][b] = d[b][a] = std::min(d[a][b], Cost{w, 1});
    for (unsigned k = 0; k < n; ++k)
        for (unsigned i = 0; i < n; ++i)
            for (unsigned j = 0; j < n; ++j) {
                auto [x,h] = d[i][k]; auto [y,g] = d[k][j];
                if (x != infinity && y != infinity)
                    d[i][j] = std::min(d[i][j], Cost{x+y, h+g});
            }
    for (auto workers : {1u, 4u}) {
        auto m = solve(n, lanes, workers);
        size_t p = 0;
        for (unsigned i = 0; i < n; ++i)
            for (unsigned j = i+1; j < n; ++j, ++p)
                assert(d[i][j] == Cost(m.distance.at(p), m.jumps.at(p)));
        assert(p == m.distance.size() && p == m.jumps.size());
    }
}

// Fixed workloads and full serial/parallel equality, not timings of game loads.
static int stress() {
    for (unsigned n : {1000u,2500u,5000u,10000u}) {
        std::mt19937 rng(42);
        std::vector<Lane> edges;
        for (unsigned i=0; i<n; ++i) {
            edges.push_back({i,(i+1)%n,1});
            edges.push_back({i,unsigned(rng()%n),int64_t(rng()%20+1)});
        }
        Matrix ref;
        for (unsigned workers : {1u,16u}) {
            auto start=std::chrono::steady_clock::now();
            auto got=solve(n,edges,workers);
            double ms=std::chrono::duration<double,std::milli>(std::chrono::steady_clock::now()-start).count();
            if (workers==1) ref=std::move(got);
            else if (ref.distance!=got.distance || ref.jumps!=got.jumps) return 3;
            // Order-sensitive fingerprint also permits comparing separate builds.
            uint64_t hash=14695981039346656037ULL;
            for (size_t i=0;i<ref.distance.size();++i) {
                hash=(hash^uint64_t(ref.distance[i]))*1099511628211ULL;
                hash=(hash^ref.jumps[i])*1099511628211ULL;
            }
            printf("n=%u workers=%u %.2f ms pairs=%zu hash=%016llx\n",n,workers,ms,ref.distance.size(),
                   static_cast<unsigned long long>(hash));
        }
    }
    return 0;
}

static void check_updates() {
    std::mt19937 rng(731);
    for (unsigned n=3;n<=66;++n) {
        std::vector<Lane> lanes;
        for (unsigned u=0;u<n;++u) for (unsigned v=u+1;v<n;++v)
            if ((u!=0 || v!=1) && rng()%9==0) lanes.push_back({u,v,int64_t(rng()%30)});
        auto old=solve(n,lanes,1);
        auto more=lanes; more.insert(more.begin(),Lane{0,1,30});
        auto cheaper=more; cheaper.front().weight=0;
        Matrix next,ignored;
        assert(update_one(n,old,lanes,more,next));
        auto ref=solve(n,more,1);
        assert(ref.distance==next.distance && ref.jumps==next.jumps);
        assert(!update_one(n,ref,more,lanes,ignored));
        assert(!update_one(n,ref,more,more,ignored));
        for (auto& d:ref.distance) if (d==infinity) d=-100000;
        assert(update_one(n,ref,more,cheaper,next));
        auto expected=solve(n,cheaper,1);
        assert(!update_one(n,expected,cheaper,more,ignored));
        for (auto& d:expected.distance) if (d==infinity) d=-100000;
        assert(expected.distance==next.distance && expected.jumps==next.jumps);
    }
    puts("incremental: 128 full comparisons + deletion/increase/no-op fallback OK");
}

int main(int argc, char** argv) {
    check_updates();
    using namespace satfix::display;
    static_assert(!extreme(-45283) && !extreme(-110693) && !extreme(-360386));
    static_assert(!extreme(-magnitude_limit) && !extreme(magnitude_limit));
    static_assert(extreme(INT64_MIN) && extreme(INT64_MAX));
    static_assert(extreme(-magnitude_limit-1) && extreme(magnitude_limit+1));
    satfix::modifiers::Queries query{{1,2,3,4},{21,22,23,24},4,0};
    for (int id : {1,22,22,5}) query.observe(id);
    assert(!query.absent(1) && !query.absent(2) && query.absent(3) && query.absent(4));
    assert(!query.absent(5));
    satfix::CallCounts<2> counts;
    std::atomic<unsigned> first{0};
    {
        std::vector<std::jthread> workers;
        for (unsigned i=0;i<80;++i) workers.emplace_back([&]{
            for (unsigned k=0;k<1000;++k) if (counts.add(k%2)) ++first;
        });
    }
    assert(first==2 && counts.sum(0)==40000 && counts.sum(1)==40000 && counts.load()==80000);
    check(6, {{0,1,1},{1,2,1},{0,2,2},{2,3,0},{3,2,4},{3,3,0}});
    for (Lane e : std::vector<Lane>{{0,2,0},{0,1,-1},{0,1,infinity}}) {
        try { solve(2, {e}, 2); return 1; } catch (const std::invalid_argument&) {}
    }
    std::mt19937 rng(42);
    for (unsigned n = 2; n <= 65; ++n) {
        std::vector<Lane> edges;
        for (unsigned i = 0; i < n*2; ++i)
            edges.push_back({unsigned(rng()%n), unsigned(rng()%n), int64_t(rng()%11)});
        check(n, edges);
    }
    puts("galaxy matrix: 65 graphs x serial/parallel vs Floyd + invalid lanes OK");
    if (argc == 1) return 0;
    if (std::strcmp(argv[1],"stress")==0) return stress();
    constexpr unsigned n = 2000;
    std::vector<Lane> edges;
    for (unsigned i = 0; i < n; ++i) {
        edges.push_back({i, (i+1)%n, 1});
        edges.push_back({i, unsigned(rng()%n), int64_t(rng()%20+1)});
    }
    Matrix baseline;
    for (auto count : {1u, 4u, 8u, 12u, 16u}) {
        using clock = std::chrono::steady_clock;
        auto start = clock::now();
        auto m = solve(n, edges, count);
        printf("synthetic n=%u workers=%u %.1f ms\n", n, count,
            std::chrono::duration<double,std::milli>(clock::now()-start).count());
        if (count == 1) baseline = std::move(m);
        else if (baseline.distance != m.distance || baseline.jumps != m.jumps) return 2;
    }
}
