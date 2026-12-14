// SPDX-License-Identifier: MIT
#include "importer.hpp"
#include "allocation_profile.hpp"
namespace sbit {
void correlate(Importer& i) {
    AllocationScope scope(AllocationPhase::correlation);
    auto& m=i.m;
    Artifact artifact{"observer","","native-correlation-v1","","native-observer-v1"};
    auto evidence=i.evidence(artifact);
    auto claims=[&](const std::string& subject,std::string_view pred,std::string_view channel="") {
        return m.claims(subject,pred,i.revision,channel);
    };
    auto one=[&](const std::string& subject,std::string_view pred,std::string_view channel="")->J {
        std::map<std::string,J> values;for (auto& [id,v]:claims(subject,pred,channel)) values[canonical(v)]=v;
        return values.size()==1?values.begin()->second:J();
    };
    auto proof=[&](const std::string& subject,std::initializer_list<std::string_view> predicates) {
        std::vector<std::string> facts;
        for (auto pred:predicates) for (auto& [id,v]:claims(subject,pred)) facts.push_back(id);
        return facts;
    };
    auto join=[](std::vector<std::string> a,const std::vector<std::string>& b) {
        a.insert(a.end(),b.begin(),b.end());return a;
    };
    auto derived=[&](const std::string& subject,std::string pred,J value,std::vector<std::string> facts,std::string rule) {
        facts.push_back(rule);std::sort(facts.begin(),facts.end());
        facts.erase(std::unique(facts.begin(),facts.end()),facts.end());
        i.emit(subject,pred,value,evidence,"derived",facts);
    };
    auto issue=[&](std::string code,std::vector<std::string> subjects,std::vector<std::string> facts,
                   std::string message,std::string kind="contradiction",std::string severity="warning") {
        m.issue(code,subjects,i.revision,message,facts,kind,severity);
    };
    auto link=[&](const std::string& l,const std::string& r,std::string relation,std::vector<std::string> facts) {
        auto key=m.entity("correlation",i.function,O({{"left",l},{"right",r},{"relation",relation}}));
        derived(key,"relation",O({{"left",l},{"right",r},{"relation",relation},{"semantic_equivalence",nullptr}}),
                facts,"structural-correspondence-only");
    };
    struct Range {uint64_t start,end;std::string instruction;std::vector<std::string> proof;};
    std::vector<Range> ranges;
    for (auto& [address,instruction]:i.instructions) {
        J size=integer(one(instruction,"size","aoj")),raw=one(instruction,"bytes","aoj");
        auto pr=proof(instruction,{"size","bytes"});
        if (!size.null()&&!std::get<Number>(size.data).text.starts_with('-')&&size.truth()) {
            ranges.push_back({address,add_integer(J(address),size.u64()).u64(),instruction,pr});
            if (raw.string()) {
                size_t digits=0;bool valid=true;
                for (auto c:raw.str()) {
                    if (c==' '||c=='\n'||c=='\r'||c=='\t'||c=='\f'||c=='\v') {if (digits%2) valid=false;continue;}
                    if (std::string_view("0123456789abcdefABCDEF").find(c)==std::string_view::npos) valid=false;
                    ++digits;
                }
                if (!valid||digits%2) issue("instruction-bytes-invalid",{instruction},pr,
                    "aoj bytes are not a hexadecimal byte sequence","incomplete");
                else if (digits/2!=size.u64()) issue("instruction-length-disagreement",{instruction},pr,
                    "aoj size does not match byte count","contradiction","error");
            }
        }
    }
    for (auto& [start,block]:i.blocks) {
        J span=one(block,"range","afbj");
        if (!span.truth()||span.get("end_exclusive").null()) continue;
        uint64_t end=span.at("end_exclusive").u64();auto pr=proof(block,{"range"});
        std::vector<Range> members;J list=A();auto facts=pr;
        for (auto& r:ranges) if (start<=r.start&&r.start<end) {
            members.push_back(r);list.arr().push_back(r.instruction);facts=join(std::move(facts),r.proof);
        }
        derived(block,"instructions",list,facts,"address-membership-not-reachability");
        for (auto& r:members) if (r.end>end) issue("instruction-crosses-block-end",{block,r.instruction},join(pr,r.proof),
            "Instruction extends past the Rizin byte range","contradiction","error");
        auto reported=integer(one(block,"instruction_count","afbj"));
        if (!members.empty()&&!reported.null()&&reported!=J(uint64_t(members.size())))
            issue("block-instruction-count-disagreement",{block},pr,"afbj and observed aoj counts differ");
    }
    std::vector<Entity> entities;std::set<std::string> pblocks;
    for (auto& [id,e]:m.entities) {
        entities.push_back(e);
        if (e.kind=="block"&&e.scope==i.function&&e.anchor.get("dialect")==J("ghidra-optimized-ssa")) pblocks.insert(id);
    }
    for (auto& entity:entities) {
        tick();auto& id=entity.id;
        if (entity.kind=="pcode-op"&&pblocks.contains(entity.scope)) {
            auto addr=integer(one(id,"machine_address","pdgx"));
            auto ins=addr.null()?i.instructions.end():i.instructions.find(addr.u64());
            if (ins!=i.instructions.end()) link(id,ins->second,"machine-address",
                join(proof(id,{"machine_address"}),proof(ins->second,{"bytes"})));
            else if (!addr.null()) issue("pcode-address-not-in-rizin-sample",{id},proof(id,{"machine_address"}),
                "P-code may include transformed/tail-call code outside the sampled Rizin body","discrepancy","info");
        }
        if (entity.kind=="edge"&&entity.scope==i.function) {
            auto rel=one(id,"relation","afbj");
            if (rel.truth()) {
                std::expected<uint64_t,std::string> target=std::unexpected("outside machine address space");
                try {target=rel.at("target_address").u64();} catch (const Error&) {}
                if (!target) continue;  // literal retained, cannot be inside a uint64 instruction interval
                for (auto& r:ranges) if (r.start<*target&&*target<r.end) issue("edge-into-instruction",{id,r.instruction},
                    join(r.proof,proof(id,{"relation"})),"CFG target is inside a decoded instruction","contradiction","error");
            }
        }
        if (entity.kind=="block"&&entity.scope==i.function) {
            auto cr=one(id,"code_ranges","pdgx");
            if (cr.array()) for (auto& [addr,block]:i.blocks) {
                auto interval=one(block,"range","afbj");
                if (!interval.truth()||interval.get("end_exclusive").null()) continue;
                bool common=false;
                for (auto& [pc,instruction]:i.instructions) {
                    for (auto& r:cr.arr()) if (r.get("space")==J("ram")&&!r.get("first").null()&&!r.get("last_instruction_address").null()&&
                        r.at("first").u64()<=pc&&pc<=r.at("last_instruction_address").u64()&&
                        interval.at("start").u64()<=pc&&pc<interval.at("end_exclusive").u64()) common=true;
                }
                if (common) link(id,block,"shared-instruction-addresses",join(proof(id,{"code_ranges"}),proof(block,{"range"})));
            }
        }
        if (entity.kind=="text-span"&&entity.scope==i.function) {
            auto addr=integer(one(id,"machine_address","pdgj"));
            if (!addr.null()&&i.instructions.contains(addr.u64())) link(id,i.instructions.at(addr.u64()),
                "code-annotation-address",proof(id,{"machine_address"}));
        }
    }
    for (auto& left:i.rizin_variables) {
        auto lname=one(left,"name","afvlj"),loc=one(left,"storage","afvlj");
        for (auto& right:i.pcode_variables) {
            auto rname=one(right,"name","pdgx"),rloc=one(right,"storage","pdgx");
            bool same=loc.object()&&loc.get("type")==J("stack")&&rloc.object()&&rloc.get("space")==J("stack")&&
                !loc.get("stack").null()&&loc.get("stack")==rloc.get("offset");
            if (same||(lname.string()&&lname==rname)) link(left,right,same?"stack-location-candidate":"variable-name-candidate",
                join(proof(left,{"storage","name"}),proof(right,{"storage","name"})));
        }
    }
    auto sizes=claims(i.function,"reported_size_bytes");
    auto entries=claims(i.function,"entry");auto requested=claims(i.function,"requested_entry");
    entries.insert(entries.end(),requested.begin(),requested.end());
    std::set<std::string> values;std::vector<std::string> facts;
    for (auto& [id,v]:entries) {if (v.integer()) values.insert(canonical(v));facts.push_back(id);}
    if (values.size()>1) issue("function-entry-disagreement",{i.function},facts,
        "Tool entry addresses disagree with the observation context","contradiction","error");
    facts.clear();bool mismatch=false;
    for (auto& [id,v]:claims(i.function,"bits")) {
        facts.push_back(id);if (!m.context.get("bits").null()&&v.integer()&&v!=m.context.get("bits")) mismatch=true;
    }
    if (mismatch) issue("architecture-bits-disagreement",{i.function},facts,
        "Reported function bits differ from image context","contradiction","error");
    values.clear();facts.clear();
    for (auto& [id,v]:sizes) {if (!v.null()) values.insert(canonical(v));facts.push_back(id);}
    if (values.size()>1) issue("function-extent-disagreement",{i.function},facts,
        "Rizin and decompiler reported sizes differ; transformed code is not automatically wrong","discrepancy","info");
    auto signature=one(i.function,"prototype.rizin","afsj");
    if (signature.object()) for (auto& arg:signature.at("arguments").arr()) for (auto& variable:i.rizin_variables) {
        if (arg.at("name")!=one(variable,"name","afvlj")) continue;
        auto loc=one(variable,"storage","afvlj"),cc=arg.at("reported_cc_location");
        if (loc.object()&&loc.get("type")==J("reg")&&cc.truth()&&loc.get("reg")!=cc)
            issue("argument-location-disagreement",{i.function,variable},
                join(proof(variable,{"storage"}),proof(i.function,{"prototype.rizin"})),
                "afsj CC location differs from afvlj register storage; no ABI winner selected","discrepancy");
    }
    m.conflicts(i.revision);
}
}
