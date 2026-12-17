// SPDX-License-Identifier: MIT
#include "importer.hpp"
#include "allocation_profile.hpp"
#include "process_security.hpp"
#include "decoder_observer.hpp"
#include "semantic_analysis.hpp"
#include "engine_refinement.hpp"
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#include <exception>
#include <charconv>
#include <memory>
#include <mutex>
#include <thread>

#ifndef SBIT_BUILD_ID
#define SBIT_BUILD_ID "unrecorded"
#endif
namespace sbit {
constexpr size_t frame_limit=16*1024*1024;
static std::mutex output_lock;
static void write_all(HANDLE h,std::string_view data) {
    while (!data.empty()) {
        DWORD written=0;
        if (!WriteFile(h,data.data(),DWORD(std::min(data.size(),size_t(65536))),&written,nullptr)||!written)
            throw Error("IPC output closed","protocol-error");
        data.remove_prefix(written);
    }
}
static void send(const J& value) {
    AllocationScope scope(AllocationPhase::ipc);
    std::string raw=canonical(value);
    if (raw.size()>frame_limit) throw Error("IPC output frame limit","protocol-error");
    uint32_t size=uint32_t(raw.size());
    std::string header(4,'\0');
    for (size_t n=0;n<4;++n) header[n]=char(size>>(8*n));
    std::lock_guard lock(output_lock);
    write_all(GetStdHandle(STD_OUTPUT_HANDLE),header);
    write_all(GetStdHandle(STD_OUTPUT_HANDLE),raw);
}
static bool read_exact(HANDLE h,char* target,size_t size,bool header=false) {
    size_t read=0;
    while (read<size) {
        DWORD n=0;
        if (!ReadFile(h,target+read,DWORD(std::min(size-read,size_t(65536))),&n,nullptr)||!n) {
            if (header&&!read) return false;
            throw Error("Truncated IPC frame","protocol-error");
        }read+=n;
    }return true;
}
static J memory() {
    PROCESS_MEMORY_COUNTERS_EX p{};p.cb=sizeof(p);
    if (!GetProcessMemoryInfo(GetCurrentProcess(),reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&p),sizeof(p)))
        throw Error("Cannot query memory counters","internal-error");
    J result=O({{"peak_working_set_bytes",uint64_t(p.PeakWorkingSetSize)},
        {"private_commit_bytes",uint64_t(p.PrivateUsage)},{"peak_pagefile_bytes",uint64_t(p.PeakPagefileUsage)}});
#ifdef SBIT_ALLOCATION_PROFILE
    result["allocation_profile"]=allocation_report();
#endif
    return result;
}
#ifdef SBIT_STORAGE_EXPERIMENT
#error The experimental storage profile must never be linked into the IPC worker.
#endif
static double milliseconds(std::chrono::steady_clock::time_point from) {
    return std::chrono::duration<double,std::milli>(std::chrono::steady_clock::now()-from).count();
}
static J real(double value) {
    char buffer[64];auto end=std::to_chars(buffer,buffer+sizeof(buffer),value).ptr;
    return parse(std::string_view(buffer,size_t(end-buffer)));
}
#include "home_slots.inc"

class Worker {
    std::unique_ptr<Model> model;
public:
    J perform(const J& request) {
        auto op=request.at("op").str();
        if (op=="ping") {
            if (canonical(request.get("value")).size()>1024*1024) throw Error("Ping limit");
            return request.get("value");
        }
        if (op=="canonical") {
            auto text=canonical(request.at("value"));
            if (text.size()>1024*1024) throw Error("Canonical diagnostic limit");
            return O({{"canonical",text},{"sha256",sha256(text)}});
        }
        if (op=="begin") {
            auto next=std::make_unique<Model>(request.at("context"));
            model=std::move(next);return O({{"schema",schema}});
        }
        if (op=="restore") {
            auto next=std::make_unique<Model>(Model::restore(request.at("model")));
            model=std::move(next);return O({{"schema",schema}});
        }
        if (op=="memory") return memory();
        if (!model) throw Error("No active observation model");
        if (op=="gui_home_slots") return gui_home_slots(model->context,request);
        if (op=="gui_stack_bindings") return gui_home_slots(model->context,request,true);
        if (op=="observe_x86") {
            auto revision=request.at("revision").str();
            if (revision.empty()||revision.size()>128) throw Error("Invalid revision");
            auto next=std::make_unique<Model>(*model);
            J result=observe_x86(*next,request.at("address").u64(),revision);
            tick();model=std::move(next);return result;
        }
        if (op=="analyze_semantics") {
            auto revision=request.at("revision").str();
            if (revision.empty()||revision.size()>128) throw Error("Invalid revision");
            if (request.has("trace")&&!request.at("trace").boolean()) throw Error("trace must be boolean");
            auto next=std::make_unique<Model>(*model);
            auto result=analyze_semantics(*next,revision,request.get("trace")==J(true));
            tick();model=std::move(next);return result;
        }
        if (op=="plan_refinement"&&request.get("policy")==J("native-nonfp-address-v2"))
            return plan_nonfp_refinement(*model,request.at("address").u64(),request.at("revision").str(),
                                         request.at("engine_context"));
        if (op=="plan_refinement")
            return plan_engine_refinement(*model,request.at("address").u64(),request.at("revision").str(),
                                          request.at("engine_context"));
        if (op=="verify_refinement"&&request.at("plan").get("policy")==J("native-nonfp-address-v2"))
            return verify_nonfp_refinement(*model,request.at("plan"),request.at("revision").str());
        if (op=="verify_refinement")
            return verify_engine_refinement(*model,request.at("plan"),request.at("revision").str());
        if (op=="normalize") {
            AllocationScope scope(AllocationPhase::base64);
            if (request.has("context")&&request.at("context")!=model->context)
                throw Error("Cannot merge different image contexts");
            auto address=request.at("address").u64();
            auto revision=request.at("revision").str();
            if (revision.empty()||revision.size()>128) throw Error("Invalid revision");
            auto& rows=request.at("artifacts").arr();
            if (rows.size()>4096) throw Error("Artifact count budget exceeded","resource-limit");
            std::vector<Artifact> artifacts;size_t total=0;
            for (auto& row:rows) {
                tick();
                for (auto& [key,v]:row.obj()) if (key!="channel"&&key!="command"&&key!="raw_b64"&&
                    key!="locator"&&key!="producer"&&key!="complete") throw Error("Unknown artifact envelope field");
                if (!row.at("complete").boolean()) throw Error("complete must be boolean");
                Artifact a{row.at("channel").str(),row.at("command").str(),base64_decode(row.at("raw_b64").str()),
                    row.at("locator").str(),row.at("producer").str(),row.at("complete").truth()};
                total+=a.raw.size();
                if (total>16*1024*1024) throw Error("Function artifact byte budget exceeded","resource-limit");
                artifacts.push_back(std::move(a));
            }
            // Transactional commit: cancellation/limits cannot corrupt the live revision.
            AllocationScope transaction_scope(AllocationPhase::transaction);
            auto next=std::make_unique<Model>(*model);
            {
                AllocationScope normalize_scope(AllocationPhase::normalization);
                normalize(*next,address,std::move(artifacts),revision,request.get("nonfp")==J(true));
            }
            tick();model=std::move(next);
            return O({{"entities",uint64_t(model->entities.size())},{"facts",uint64_t(model->facts.size())}});
        }
        if (op=="validate") {model->validate();return O({{"valid",true}});}
        throw Error("Unknown operation");
    }
    size_t snapshot(const J& request,std::function<void(std::string_view)> sink) const {
        if (!model) throw Error("No active observation model");
        CanonicalWriter writer(std::move(sink));
        if (request.at("op")==J("export")) model->write_json(writer);
        else model->write_semantic(writer,request.at("revision").str());
        writer.finish();return writer.size();
    }
};
int run() {
    security_check();
    send(O({{"protocol",1},{"id",0},{"status","ready"},{"schema",schema},{"build_id",SBIT_BUILD_ID},
        {"standard","C++23"},{"pid",uint64_t(GetCurrentProcessId())},{"mode","replay"},
        {"max_frame_bytes",uint64_t(frame_limit)},{"max_facts",uint64_t(fact_limit)},
        {"decoders",decoder_versions()},
        {"semantic_analysis","semantic-types-v1"},
        {"semantic_flow","ssa-address-provenance-v5"},{"semantic_trace","bounded-semantic-trace-v1"},
        {"engine_refinement","rizin-parameter-unlock-v3"},
        {"nonfp_refinement","ordered-ssa-v2"},
        {"gui_home_slots","unused-win64-v1"},
        {"gui_stack_bindings","rejected-proto-v1"},
        {"privilege","non-elevated-non-SYSTEM"}}));
    Worker worker;
    std::jthread task;
    std::atomic_bool busy=false,cancelled=false,output_failed=false;
    uint64_t active=0,last_id=0;
    try {
        while (true) {
            char header[4];
            if (!read_exact(GetStdHandle(STD_INPUT_HANDLE),header,4,true)) break;
            uint32_t size=0;for (size_t n=0;n<4;++n) size|=uint32_t(uint8_t(header[n]))<<(8*n);
            if (!size||size>frame_limit) throw Error("Invalid IPC frame size","protocol-error");
            AllocationScope ipc_scope(AllocationPhase::ipc);
            std::string raw(size,'\0');read_exact(GetStdHandle(STD_INPUT_HANDLE),raw.data(),size);
            J request=parse(raw,1500000,256);
            if (request.at("protocol")!=J(1)) throw Error("Unsupported IPC version","protocol-error");
            uint64_t id=request.at("id").u64();
            if (!id||id<=last_id) throw Error("Non-monotonic request identity","protocol-error");
            last_id=id;auto op=request.at("op").str();
            if (output_failed) throw Error("IPC output failed","protocol-error");
            if (op=="cancel") {
                if (busy&&request.at("target").u64()==active) cancelled=true;
                send(O({{"protocol",1},{"id",id},{"status","complete"},{"result",O({{"cancel_requested",true}})}}));
                continue;
            }
            if (op=="close") {
                cancelled=true;if (task.joinable()) task.join();
                send(O({{"protocol",1},{"id",id},{"status","complete"},{"result",nullptr}}));break;
            }
            if (busy) {
                send(O({{"protocol",1},{"id",id},{"status","error"},{"category","busy"},{"message","An operation is already active"}}));
                continue;
            }
            if (task.joinable()) task.join();
            auto timeout=request.at("timeout_ms").u64();
            if (!timeout||timeout>120000) throw Error("Invalid operation deadline","protocol-error");
            busy=true;cancelled=false;active=id;
            task=std::jthread([&,request=std::move(request),id,timeout] {
                Budget budget{&cancelled,std::chrono::steady_clock::now()+std::chrono::milliseconds(timeout)};
                active_budget=&budget;auto started=std::chrono::steady_clock::now();
                try {
                    if (request.at("op")==J("export")||request.at("op")==J("semantic")) {
                        // Project one row at a time; hash and page the same canonical bytes.
                        // No full generic model snapshot or full serialized byte buffer.
                        AllocationScope scope(AllocationPhase::serialization);
                        Sha256Stream hash;std::string page;page.reserve(256*1024);
                        size_t sequence=0;double transport_ms=0;
                        auto flush=[&] {
                            tick();auto sending=std::chrono::steady_clock::now();
                            send(O({{"protocol",1},{"id",id},{"status","chunk"},{"sequence",uint64_t(sequence++)},
                                {"data_b64",base64_encode(page)}}));
                            transport_ms+=milliseconds(sending);page.clear();
                        };
                        size_t bytes=worker.snapshot(request,[&](std::string_view part) {
                            hash.update(part);page.append(part);
                            if (page.size()==256*1024) flush();
                        });
                        if (!page.empty()) flush();
                        auto digest=hash.finish();auto serial=milliseconds(started)-transport_ms;
                        active_budget=nullptr;busy=false;
                        send(O({{"protocol",1},{"id",id},{"status","complete"},
                            {"result",O({{"bytes",uint64_t(bytes)},{"chunks",uint64_t(sequence)},{"sha256",digest}})},
                            {"metrics",O({{"compute_ms",real(0)},{"serialize_ms",real(serial)},{"memory",memory()}})}}));
                    } else {
                        J result=worker.perform(request);
                        auto compute=milliseconds(started);
                        active_budget=nullptr;busy=false;
                        send(O({{"protocol",1},{"id",id},{"status","complete"},{"result",std::move(result)},
                            {"metrics",O({{"compute_ms",real(compute)},{"memory",memory()}})}}));
                    }
                } catch (const Error& e) {
                    active_budget=nullptr;busy=false;
                    try {send(O({{"protocol",1},{"id",id},{"status","error"},{"category",e.type},{"message",e.what()}}));}
                    catch (...) {output_failed=true;}
                } catch (const std::bad_alloc&) {
                    active_budget=nullptr;busy=false;
                    try {send(O({{"protocol",1},{"id",id},{"status","error"},{"category","resource-limit"},{"message","Allocation failed"}}));}
                    catch (...) {output_failed=true;}
                } catch (const std::exception&) {
                    active_budget=nullptr;busy=false;
                    try {send(O({{"protocol",1},{"id",id},{"status","error"},{"category","internal-error"},{"message","Unhandled native exception"}}));}
                    catch (...) {output_failed=true;}
                }
                active_budget=nullptr;busy=false;
            });
        }
    } catch (...) {
        cancelled=true;if (task.joinable()) task.join();throw;
    }
    cancelled=true;if (task.joinable()) task.join();return 0;
}
}
int main() {
    try {return sbit::run();}
    catch (const std::exception& e) {
        std::string message=std::string("analysis-worker: ")+e.what()+"\n";
        DWORD written=0;WriteFile(GetStdHandle(STD_ERROR_HANDLE),message.data(),DWORD(message.size()),&written,nullptr);
        return 2;
    }
}
