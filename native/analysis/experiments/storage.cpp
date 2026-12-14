// SPDX-License-Identifier: MIT
// Standalone synthetic storage benchmark. No worker dispatcher or IPC model import.
#ifndef SBIT_STORAGE_EXPERIMENT
#error This executable requires the separate experimental build profile.
#endif
#include "model.hpp"
#include "process_security.hpp"
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <psapi.h>

namespace sbit {
static auto started=std::chrono::steady_clock::now();
static void line(J value) {
    PROCESS_MEMORY_COUNTERS_EX p{};p.cb=sizeof(p);
    if (!GetProcessMemoryInfo(GetCurrentProcess(),reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&p),sizeof(p)))
        throw Error("Cannot query memory counters","internal-error");
    value["private_bytes"]=uint64_t(p.PrivateUsage);
    value["peak_pagefile_bytes"]=uint64_t(p.PeakPagefileUsage);
    value["peak_working_set_bytes"]=uint64_t(p.PeakWorkingSetSize);
    double ms=std::chrono::duration<double,std::milli>(std::chrono::steady_clock::now()-started).count();
    char text[64];auto end=std::to_chars(text,text+sizeof(text),ms).ptr;
    value["elapsed_ms"]=parse(std::string_view(text,size_t(end-text)));
    auto raw=canonical(value)+"\n";DWORD written=0;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),raw.data(),DWORD(raw.size()),&written,nullptr)||written!=raw.size())
        throw Error("Experiment output closed","protocol-error");
}
static J original(uint64_t index) {
    return index%11?J(index):unknown("synthetic unknown retained");
}
static std::string confidence(const J& value) {return value.object()?"unknown":"reported";}
int storage() {
    security_check();
    char text[64]{};DWORD received=0;
    if (!ReadFile(GetStdHandle(STD_INPUT_HANDLE),text,63,&received,nullptr))
        throw Error("Missing experiment size");
    uint64_t count=0;auto read=std::from_chars(text,text+received,count);
    if (read.ec!=std::errc{}||read.ptr+1!=text+received||*read.ptr!='\n'||
        (count!=100000&&count!=500000&&count!=1000000))
        throw Error("Only 100k/500k/1M experimental sizes are allowed");
    Budget budget{nullptr,started+std::chrono::seconds(120)};
    active_budget=&budget;
    line(O({{"phase","started"},{"target_facts",count},{"fact_limit",uint64_t(fact_limit)},
        {"sizeof_fact",uint64_t(sizeof(Fact))},{"profile","standalone-storage-v1"}}));
    Model model(O({{"binary_sha256",std::string(64,'a')},{"architecture","x86"},{"bits",64},{"byte_order","little"}}));
    auto source=model.source("scale",sha256("scale-storage-v1"),"experiment","synthetic-only","native-storage-v1");
    std::vector<std::string> subjects;
    for (uint64_t group=0;group<(count+63)/64;++group)
        subjects.push_back(model.entity("function","image",O({{"scale_group",group}})));
    auto observe=[&](uint64_t index,J value,const std::string& revision) {
        return model.observe(subjects[size_t(index/64)],"slot"+std::to_string(index%64),value,
            {source,"/facts/"+std::to_string(index)},confidence(value),{"scale-input"},revision);
    };
    for (uint64_t index=0;index<count;++index) {
        auto id=observe(index,original(index),"r0");
        if (index%97==0) observe(index,J(index+1),"r0"); // Conflicting claim, not a selected winner.
        if (index%4096==0) model.issue("scale-diagnostic",{subjects[size_t(index/64)]},"r0",
            "Synthetic coverage marker",{id},"discrepancy","info");
        if (index&&index%100000==0)
        {
            line(O({{"phase","ingest-progress"},{"facts",uint64_t(model.facts.size())}}));
            budget.remaining=20000000; // Bounded 100k batch; overall deadline/Job unchanged.
        }
    }
    budget.remaining=20000000; // A separate bounded phase, with the SAME process deadline.
    for (uint64_t index=0;index<count;index+=8)
        observe(index,index%16?original(index):J(index+2),"r1");
    line(O({{"phase","ingested"},{"facts",uint64_t(model.facts.size())},
        {"entities",uint64_t(model.entities.size())},{"issues",uint64_t(model.issues.size())}}));
    budget.remaining=20000000;model.validate();
    line(O({{"phase","validated"},{"facts",uint64_t(model.facts.size())}}));
    budget.remaining=20000000;
    // Per-record fingerprint: covers every fact/history/claim/evidence. It does NOT
    // pretend a >128MiB document can pass the standard worker's output limit.
    Sha256Stream fingerprint;
    size_t rows=0;
    for (auto& [id,fact]:model.facts) {
        fingerprint.update(canonical(fact.json()));fingerprint.update("\n");
        if (++rows%100000==0) budget.remaining=20000000;
    }
    line(O({{"phase","complete"},{"facts",uint64_t(model.facts.size())},
        {"fact_rows_sha256",fingerprint.finish()}}));
    active_budget=nullptr;return 0;
}
}
int main() {
    try {return sbit::storage();}
    catch (const sbit::Error& e) {
        sbit::active_budget=nullptr;
        sbit::line(sbit::O({{"phase","error"},{"category",e.type},{"message",e.what()}}));return 2;
    } catch (const std::bad_alloc&) {
        sbit::active_budget=nullptr;
        sbit::line(sbit::O({{"phase","error"},{"category","resource-limit"},{"message","Allocation failed"}}));return 3;
    }
}
