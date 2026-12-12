// Included inside sat_guard_win.cpp. Windows 4.6.2 only.
namespace galaxy_rt {
using namespace satfix::galaxy;
using Ptr = uintptr_t;
struct Array { Ptr vtable, data; int capacity, count; };
struct Table { Array values, offsets; };
struct Task { Ptr distances, scratch, jumps, systems, source; };
struct Edge { Ptr vtable; unsigned target, pad; int64_t cost; Ptr tail; };
static_assert(sizeof(Array)==24 && sizeof(Edge)==32 && sizeof(Task)==40);
using Build = void (*)(Ptr, Ptr);
using Row = void (*)(Ptr, Ptr, unsigned, Ptr);
whk::TypedHook<Build> build;
whk::TypedHook<Row> row;
std::atomic<unsigned> mode{0};
std::atomic_flag busy = ATOMIC_FLAG_INIT;
struct Snapshot {
    std::vector<unsigned> handles;
    std::vector<std::tuple<unsigned,unsigned,int64_t>> arcs;
    bool operator==(const Snapshot&) const = default;
};
struct State {
    bool attempted = false, hit = false, ready = false;
    unsigned n = 0, rows = 0;
    Table d{}, h{};
    Snapshot graph;
    std::vector<Lane> lanes;
    bool incremental=false;
    Matrix result;
    double solve_ms = 0;
};
// Access serialized by busy. No engine pointers retained between builds.
Snapshot verified;
std::vector<Lane> verified_lanes;
Matrix cached;
double now_ms() {
    LARGE_INTEGER t,f; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t);
    return 1000.0*double(t.QuadPart)/double(f.QuadPart);
}
thread_local State* current = nullptr;

template<typename T> bool read(Ptr p, T& v) {
    return p && whk::safe_read(&v, reinterpret_cast<const void*>(p), sizeof v);
}
template<typename T> bool copy_array(Array a, unsigned n, std::vector<T>& out) {
    if (!a.data || a.count != int(n) || a.capacity < a.count || !n) return false;
    out.resize(n);
    return whk::safe_read(out.data(), reinterpret_cast<const void*>(a.data), n*sizeof(T));
}
bool layout(Ptr addr, Table& t, unsigned n) {
    std::vector<unsigned> offsets;
    if (!read(addr,t) || !t.values.data || t.values.count != int(Matrix::row(n,n-1)) ||
        t.values.capacity < t.values.count || !copy_array(t.offsets,n-1,offsets)) return false;
    for (unsigned i=0;i<n-1;++i) if (offsets[i]!=Matrix::row(n,i)) return false;
    return true;
}
bool prepare(State& s, const Task& task) {
    Array systems{};
    if (task.distances!=whk::image_base()+0x2a7da98 || task.jumps!=whk::image_base()+0x2a7dac8 ||
        !read(task.systems,systems) || systems.count<64 || systems.count>5000) return false;
    const unsigned n=s.n=unsigned(systems.count);
    std::vector<Ptr> objects;
    if (!copy_array(systems,n,objects) || !layout(task.distances,s.d,n) || !layout(task.jumps,s.h,n)) return false;
    s.graph.handles.resize(n,0xffffffffu);
    for (unsigned i=0;i<n;++i) {
        if (!objects[i]) continue;
        auto& id=s.graph.handles[i];
        if (!read(objects[i]+8,id) || (id&0xffffff)!=i) return false;
    }
    s.graph.arcs.reserve(4u*n);
    std::vector<Edge> edges;
    for (unsigned i=0;i<n;++i) {
        if (!objects[i]) continue;
        Array a{};
        if (!read(objects[i]+0x648,a)) return false;
        if (!a.count) continue;
        if (a.count<0 || a.count>4096 || !copy_array(a,unsigned(a.count),edges)) return false;
        for (auto e:edges) {
            const unsigned j=e.target&0xffffff;
            if (j>=n || !objects[j] || s.graph.handles[j]!=e.target || i==j || e.cost<0 ||
                e.cost>(infinity-1)/n || s.graph.arcs.size()>=500000) return false;
            s.graph.arcs.emplace_back(i,j,e.cost);
        }
    }
    // Only accept an exact snapshot, not a hash, count or pointer identity.
    if (mode.load()==2 && s.graph==verified) {
        s.hit=true;
        return true;
    }
    auto& arcs=s.graph.arcs;
    auto sorted=arcs;
    std::sort(sorted.begin(),sorted.end());
    auto& lanes=s.lanes;
    lanes.reserve(sorted.size()/2);
    for (size_t i=0;i<sorted.size();++i) {
        auto [u,v,w]=sorted[i];
        if (i && std::get<0>(sorted[i-1])==u && std::get<1>(sorted[i-1])==v) return false;
        if (!std::binary_search(sorted.begin(),sorted.end(),std::make_tuple(v,u,w))) return false;
        if (u<v) lanes.push_back({u,v,w});
    }
    const auto start=now_ms();
    const unsigned threads=(std::clamp)(std::thread::hardware_concurrency(),1u,16u);
    s.incremental=mode.load()==2 && verified.handles==s.graph.handles &&
        update_one(n,cached,verified_lanes,lanes,s.result);
    if (!s.incremental) s.result=solve(n,lanes,threads);
    for (auto& d:s.result.distance) if (d==infinity) d=-100000;
    s.solve_ms=now_ms()-start;
    return true;
}

template<typename T> size_t differences(const Array& a,const std::vector<T>& expected) {
    constexpr size_t batch=16384/sizeof(T);
    T block[batch];
    size_t bad=0;
    for (size_t i=0;i<expected.size();i+=batch) {
        const size_t count=(std::min)(batch,expected.size()-i);
        if (!whk::safe_read(block,reinterpret_cast<void*>(a.data+i*sizeof(T)),count*sizeof(T))) return SIZE_MAX;
        if (std::memcmp(block,expected.data()+i,count*sizeof(T))==0) continue;
        for (size_t j=0;j<count;++j) bad+=block[j]!=expected[i+j];
    }
    return bad;
}
// At B508AC vanilla checks the distance sentinel before computing each pair.
// Publish hops first, then aligned distances. Untouched entries still take the
// original path. Both original functions always run, including nearest bypass.
bool prime(const State& s) {
    const size_t count=cached.distance.size();
    if (count!=size_t(s.d.values.count) || count!=cached.jumps.size() ||
        (s.d.values.data&7) || (s.h.values.data&1)) return false;
    auto* dist=reinterpret_cast<volatile int64_t*>(s.d.values.data);
    auto* hops=reinterpret_cast<volatile uint16_t*>(s.h.values.data);
    const auto* src_d=cached.distance.data();
    const auto* src_h=cached.jumps.data();
    __try {
        for (size_t i=0;i<count;++i)
            if (dist[i]!=-100000 || hops[i]!=65535) return false;
        for (size_t i=0;i<count;++i) {
            if (src_d[i]==-100000) continue;
            hops[i]=src_h[i];
            dist[i]=src_d[i];
        }
        return true;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
}
} // namespace galaxy_rt

extern "C" void satfix_stub_galaxy_build(uintptr_t,uintptr_t);
extern "C" void satfix_stub_galaxy_row(uintptr_t,uintptr_t,unsigned,uintptr_t);
extern "C" void detour_galaxy_row(uintptr_t p,uintptr_t b,unsigned len,uintptr_t d) {
    using namespace galaxy_rt;
    if (auto* s=current) {
        ++s->rows;
        if (!s->attempted) {
            s->attempted=true;
            Task task{};
            try { s->ready=read(p,task) && prepare(*s,task); }
            catch (...) { s->ready=false; }
            if (s->ready && s->hit && !prime(*s)) {
                s->ready=false; mode.store(1);
                logf("GALAXY cache rejected; shadow only");
            }
        }
    }
    row.call(p,b,len,d);
}
extern "C" void detour_galaxy_build(uintptr_t a,uintptr_t b) {
    using namespace galaxy_rt;
    if (!mode.load() || busy.test_and_set()) { build.call(a,b); return; }
    struct Release { ~Release(){ current=nullptr; busy.clear(); } } release;
    State s;
    const auto start=now_ms();
    current=&s;
    build.call(a,b);
    current=nullptr;
    const auto built=now_ms();
    if (!s.ready) { logf("GALAXY fallback rows=%u n=%u",s.rows,s.n); return; }
    const Matrix& expected=s.hit ? cached : s.result;
    const auto dbad=differences(s.d.values,expected.distance);
    const auto hbad=differences(s.h.values,expected.jumps);
    logf("GALAXY %s n=%u rows=%u pairs=%zu distance_bad=%zu jumps_bad=%zu solve_ms=%.2f build_ms=%.2f total_ms=%.2f",
         s.hit ? "cache" : (s.incremental ? "incremental-shadow" : "shadow"),
         s.n,s.rows,expected.distance.size(),dbad,hbad,s.solve_ms,built-start,now_ms()-start);
    if (dbad || hbad) {
        mode.store(1); verified={}; verified_lanes={}; cached={};
        logf("GALAXY mismatch; shadow only until restart");
    } else if (!s.hit && mode.load()==2) {
        verified_lanes=std::move(s.lanes);
        verified=std::move(s.graph); cached=std::move(s.result);
    }
}

void install_galaxy(unsigned requested) {
    using namespace galaxy_rt;
    if constexpr (SATFIX_WIN_EXE_TIMESTAMP!=0x6B12A621u) return;
    if constexpr (!SATFIX_REPLACE) requested=1;
    void* addresses[2]{};
    for (unsigned i=0;i<2;++i) {
        const auto& h=kGalaxyHooks[i];
        addresses[i]=whk::image_base_plus(h.rva);
        if (!verify_signature(addresses[i],h.sig,SATFIX_WIN_SIG_LEN)) {
            logf("GALAXY signature mismatch: %s",h.key); return;
        }
    }
    if (!row.install(addresses[1],&satfix_stub_galaxy_row) ||
        !build.install(addresses[0],&satfix_stub_galaxy_build)) { logf("GALAXY disabled"); return; }
    mode.store(requested);
    logf("hooked galaxy_build @ %p; hooked galaxy_row @ %p",addresses[0],addresses[1]);
}
