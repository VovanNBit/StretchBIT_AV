// SPDX-License-Identifier: MIT
// Diagnostic-only requested-byte accounting, NOT OS commit or allocator overhead.
#include "allocation_profile.hpp"
#ifdef SBIT_ALLOCATION_PROFILE
#include <malloc.h>
#include <new>
#include <cstddef>
#include <cstring>

namespace sbit {
thread_local AllocationPhase allocation_phase=AllocationPhase::other;
struct Counters {
    std::atomic_uint64_t allocations=0,bytes=0,live=0,peak=0;
};
static Counters counters[unsigned(AllocationPhase::count)],total;
struct Header {size_t size,offset;unsigned phase;};
static void add(Counters& c,size_t size) {
    ++c.allocations;c.bytes+=size;
    auto live=c.live.fetch_add(size)+size,peak=c.peak.load();
    while (live>peak&&!c.peak.compare_exchange_weak(peak,live)) {}
}
static void* allocate(size_t size,size_t alignment) {
    alignment=std::max(alignment,alignof(std::max_align_t));
    size_t offset=(sizeof(Header)+alignment-1)&~(alignment-1);
    if (size>SIZE_MAX-offset) throw std::bad_alloc();
    void* base=_aligned_malloc(offset+std::max(size,size_t(1)),alignment);
    if (!base) throw std::bad_alloc();
    auto pointer=static_cast<char*>(base)+offset;
    auto header=reinterpret_cast<Header*>(pointer)-1;
    *header={size,offset,unsigned(allocation_phase)};
    add(counters[header->phase],size);add(total,size);
    return pointer;
}
void profile_free(void* pointer) {
    if (!pointer) return;
    auto header=reinterpret_cast<Header*>(pointer)-1;
    counters[header->phase].live-=header->size;total.live-=header->size;
    _aligned_free(static_cast<char*>(pointer)-header->offset);
}
void* profile_malloc(size_t size) {
    try {return allocate(size,alignof(std::max_align_t));} catch (const std::bad_alloc&) {return nullptr;}
}
void* profile_realloc(void* pointer,size_t size) {
    if (!size) {profile_free(pointer);return nullptr;}
    void* next=profile_malloc(size);
    if (next&&pointer) {
        std::memcpy(next,pointer,std::min(size,(reinterpret_cast<Header*>(pointer)-1)->size));
        profile_free(pointer);
    }return next;
}
J allocation_report() {
    // Capture counters before allocating the JSON report itself.
    constexpr const char* names[]={"other","ipc","base64","transaction","json","xml",
        "normalization","correlation","projection","serialization"};
    uint64_t snapshot[unsigned(AllocationPhase::count)+1][4]{};
    for (unsigned n=0;n<=unsigned(AllocationPhase::count);++n) {
        auto& c=n==unsigned(AllocationPhase::count)?total:counters[n];
        snapshot[n][0]=c.allocations.load();snapshot[n][1]=c.bytes.load();
        snapshot[n][2]=c.live.load();snapshot[n][3]=c.peak.load();
    }
    J out=O({});
    for (unsigned n=0;n<=unsigned(AllocationPhase::count);++n)
        out[n==unsigned(AllocationPhase::count)?"total":names[n]]=O({
            {"allocations",snapshot[n][0]},{"requested_bytes",snapshot[n][1]},
            {"live_requested_bytes",snapshot[n][2]},{"peak_requested_bytes",snapshot[n][3]}});
    return out;
}
}
void* operator new(size_t size) {return sbit::allocate(size,alignof(std::max_align_t));}
void* operator new[](size_t size) {return ::operator new(size);}
void operator delete(void* p) noexcept {sbit::profile_free(p);}
void operator delete[](void* p) noexcept {sbit::profile_free(p);}
void operator delete(void* p,size_t) noexcept {sbit::profile_free(p);}
void operator delete[](void* p,size_t) noexcept {sbit::profile_free(p);}
void* operator new(size_t size,std::align_val_t align) {return sbit::allocate(size,size_t(align));}
void* operator new[](size_t size,std::align_val_t align) {return ::operator new(size,align);}
void operator delete(void* p,std::align_val_t) noexcept {sbit::profile_free(p);}
void operator delete[](void* p,std::align_val_t) noexcept {sbit::profile_free(p);}
void operator delete(void* p,size_t,std::align_val_t) noexcept {sbit::profile_free(p);}
void operator delete[](void* p,size_t,std::align_val_t) noexcept {sbit::profile_free(p);}
#endif
