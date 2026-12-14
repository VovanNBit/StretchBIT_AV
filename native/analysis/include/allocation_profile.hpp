// SPDX-License-Identifier: MIT
#pragma once
#include "value.hpp"

namespace sbit {
enum class AllocationPhase : unsigned {
    other, ipc, base64, transaction, json, xml, normalization, correlation,
    projection, serialization, count
};
#ifdef SBIT_ALLOCATION_PROFILE
extern thread_local AllocationPhase allocation_phase;
struct AllocationScope {
    AllocationPhase before;
    explicit AllocationScope(AllocationPhase phase) : before(allocation_phase) { allocation_phase=phase; }
    ~AllocationScope() { allocation_phase=before; }
};
void* profile_malloc(size_t size);
void* profile_realloc(void* pointer,size_t size);
void profile_free(void* pointer);
J allocation_report();
#else
struct AllocationScope {
    explicit AllocationScope(AllocationPhase) {}
};
#endif
}
