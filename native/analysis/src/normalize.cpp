// SPDX-License-Identifier: MIT
#include "importer.hpp"
namespace sbit {
Importer::Importer(Model& model,uint64_t entry,std::string rev):m(model),address(entry),revision(std::move(rev)) {
    function=m.entity("function","image",O({{"address",entry},{"space","image-va"}}));
}
Evidence Importer::evidence(const Artifact& a,std::string selector) {
    if (a.source_id.empty()) a.source_id=m.source(a.channel,sha256(a.raw),a.locator,a.command,a.producer);
    return {a.source_id,std::move(selector)};
}
std::string Importer::emit(const std::string& subject,std::string predicate,J value,Evidence e,
                          std::string confidence,std::vector<std::string> basis) {
    return m.observe(subject,std::move(predicate),std::move(value),std::move(e),
                     std::move(confidence),std::move(basis),revision);
}
void Importer::problem(std::string code,Evidence e,std::string message,std::string subject,
                       std::string kind,std::string severity) {
    if (subject.empty()) subject=function;
    auto fact=emit(subject,"import."+code,unknown(message),e,"unknown",{"import-limitation"});
    m.issue(code,{subject},revision,message,{fact},kind,severity);
}
J Importer::type_text(const J& text,Evidence e) {
    if (!text.truth()) return unknown("type spelling unavailable");
    J description=O({{"format","c-spelling"},{"spelling",text},{"size_bytes",nullptr},{"alignment_bytes",nullptr}});
    auto id=m.entity("type","rizin-types",description);
    emit(id,"description",description,e,"inferred",{"rizin-type-spelling-not-layout-proof"});
    return id;
}
static void require(bool condition,const std::string& message) {if (!condition) throw Error(message);}
void Importer::artifact(const Artifact& a) {
    auto e=evidence(a);
    emit(function,"availability."+a.channel,O({{"complete",a.complete}}),e,"reported",{"artifact-envelope"});
    if (!a.complete) {problem("partial-artifact",e,"Partial artifact is not treated as complete data");return;}
    if (a.raw.size()>16*1024*1024) {problem("artifact-limit",e,"Artifact exceeds 16 MiB");return;}
    try {
        if (a.channel=="pdgx") {import_pdgx(*this,a);return;}
        J value=parse(a.raw);
        if (a.channel=="afij") info(value,a);
        else if (a.channel=="afbj") cfg(value,a);
        else if (a.channel=="aoj") ops(value,a);
        else if (a.channel=="afvlj") variables(value,a);
        else if (a.channel=="afsj") signature(value,a);
        else if (a.channel=="afxj") xrefs(value,a);
        else if (a.channel=="pdgj") annotations(value,a);
        else problem("unsupported-artifact",e,a.channel);
    } catch (const Error& error) {
        if (error.type!="ValueError"&&error.type!="JSONDecodeError"&&error.type!="TypeError"&&
            error.type!="KeyError"&&error.type!="UnicodeEncodeError") throw;
        problem("invalid-artifact",e,a.channel+": "+error.type+": "+error.what());
    }
}
void Importer::info(const J& value,const Artifact& a) {
    require(value.array(),"afij must be an array");
    for (size_t index=0;index<value.arr().size();++index) {
        auto& row=value.arr()[index];require(row.object(),"Expected afij object");
        auto e=evidence(a,"/"+std::to_string(index));
        for (auto [key,target]:std::vector<std::pair<std::string,std::string>>{
             {"offset","entry"},{"name","name"},{"bits","bits"},{"size","reported_size_bytes"},
             {"stackframe","stackframe_bytes"},{"calltype","calling_convention"},{"noreturn","noreturn"}})
            if (row.has(key)) emit(function,target,row.get(key),e,"inferred");
        if (!row.get("offset").null()&&row.get("offset")!=J(address))
            problem("entry-mismatch",e,"afij entry differs from requested function","","contradiction","error");
        for (std::string key:{"callrefs","codexrefs","datarefs","dataxrefs"}) if (row.get(key).array()) {
            bool objects=std::ranges::all_of(row.get(key).arr(),[](auto& x){return x.object();});
            if (objects) xrefs(row.get(key),a,"/"+std::to_string(index)+"/"+key);
            else emit(function,"reference_targets."+key,row.get(key),e,"inferred",{"reference-targets-without-invented-origin"});
        }
    }
}
void Importer::cfg(const J& value,const Artifact& a) {
    require(value.array(),"afbj must be an array");
    for (size_t index=0;index<value.arr().size();++index) {
        auto& row=value.arr()[index];require(row.object(),"Expected afbj object");
        auto e=evidence(a,"/"+std::to_string(index));
        J addr=integer(row.get("addr")),size=integer(row.get("size"));
        if (addr.null()) {problem("block-address-unknown",e,"No afbj block address");continue;}
        auto start=addr.u64();
        auto block=m.entity("block",function,O({{"dialect","rizin-cfg"},{"start",addr}}));
        blocks[start]=block;
        bool positive=!size.null()&&!std::get<Number>(size.data).text.starts_with('-');
        J end=positive?add_integer(addr,size.u64()):J();
        emit(block,"range",O({{"space","image-va"},{"start",addr},{"end_exclusive",end},{"unit","byte"}}),e,"inferred");
        emit(block,"owner",function,e);
        emit(block,"instruction_count",field(row,"ninstr",unknown("not reported")),e);
        if (!size.null()&&(!positive||!size.truth()))
            problem("invalid-block-size",e,"Non-positive block size",block,"contradiction","error");
        for (std::string label:{"jump","fail"}) {
            J target=integer(row.get(label));
            if (!target.null()&&target!=J(-1)&&target!=J(UINT64_MAX)) {
                auto edge=m.entity("edge",function,O({{"dialect","rizin-cfg"},{"from",addr},{"to",target},{"label",label}}));
                emit(edge,"relation",O({{"source",block},{"target_address",target},{"label",label}}),e,"inferred");
            }
        }
        J sw=row.get("switch_op").truth()?row.get("switch_op"):row.get("switchop");
        if (sw.truth()) {
            emit(block,"switch",sw,e,"inferred");
            if (sw.object()) for (auto& c:field(sw,"cases",A()).arr()) {
                auto target=integer(c.get("jump"));
                if (!c.object()||target.null()) {problem("switch-target-unknown",e,"Switch case has no target",block);continue;}
                auto edge=m.entity("edge",function,O({{"dialect","rizin-cfg"},{"from",addr},{"to",target},{"case_value",c.get("value")}}));
                emit(edge,"relation",O({{"source",block},{"target_address",target},{"label","switch-case"},
                                       {"case_value",c.get("value")}}),e,"inferred");
            }
        }
    }
}
void Importer::ops(const J& value,const Artifact& a) {
    require(value.array(),"aoj must be an array");
    for (size_t index=0;index<value.arr().size();++index) {
        auto& row=value.arr()[index];require(row.object(),"Expected aoj object");
        auto e=evidence(a,"/"+std::to_string(index));J addr=integer(row.get("addr"));
        if (addr.null()) {problem("instruction-address-unknown",e,"No aoj instruction address");continue;}
        auto instruction=m.entity("instruction","image",O({{"space","image-va"},{"address",addr}}));
        instructions[addr.u64()]=instruction;
        for (std::string key:{"size","bytes","mnemonic","opcode","type","opex","jump","fail"})
            if (row.has(key)) emit(instruction,key,row.get(key),e,"reported",{"aoj-field-preserved"});
        emit(instruction,"observed_in",function,e,"reported",{"aoj-function-context"});
        for (std::string dialect:{"rzil","esil"}) {
            auto ir=m.entity("ir",instruction,O({{"dialect",dialect},{"phase","instruction-effects"}}));
            auto ast=row.get(dialect);
            bool unavailable=ast.null()||ast==J("")||ast.get("opcode")==J("empty")||ast.get("opcode")==J("unimplemented");
            emit(ir,"representation",O({{"dialect",dialect},{"phase","instruction-effects"},
                {"ast",unavailable?unknown("lifter unavailable; NOT a no-op"):ast},{"semantics_verified",false}}),
                e,unavailable?"unknown":"reported",{"separate-ir-dialects","no-cross-ir-equivalence-assumed"});
            emit(instruction,dialect,ir,e);
        }
        if (row.has("stackptr")) emit(instruction,"rizin_stack_metadata",
            O({{"operation",row.get("stack")},{"raw_stackptr",row.get("stackptr")},{"sp_delta",nullptr}}),
            e,"inferred",{"rizin-stackptr-is-not-assumed-to-be-sp-delta"});
    }
}
void Importer::variables(const J& value,const Artifact& a) {
    require(value.object(),"afvlj must be an object");
    std::map<std::string,uint64_t> duplicates;
    for (auto& [category,rows]:value.obj()) {
        if (!rows.array()) continue;
        require(std::ranges::all_of(rows.arr(),[](auto& x){return x.object();}),"Expected afvlj variable objects");
        std::vector<size_t> order;for (size_t n=0;n<rows.arr().size();++n) order.push_back(n);
        auto key=[&](size_t n){auto& row=rows.arr()[n];return canonical(A({row.get("storage"),row.get("arg"),row.get("name")}));};
        std::stable_sort(order.begin(),order.end(),[&](size_t l,size_t r){return key(l)<key(r);});
        for (auto index:order) {
            auto& row=rows.arr()[index];auto e=evidence(a,"/"+category+"/"+std::to_string(index));
            J storage=row.get("storage").truth()?row.get("storage"):unknown("variable storage not reported");
            auto identity=canonical(A({storage,row.get("arg")}));
            auto variable=m.entity("variable",function,O({{"dialect","rizin"},{"storage",storage},
                {"argument",row.get("arg")},{"duplicate",duplicates[identity]++}}));
            rizin_variables.push_back(variable);
            emit(variable,"storage",storage,e,"inferred");
            emit(variable,"name",field(row,"name",unknown("no name")),e,"inferred");
            emit(variable,"argument",field(row,"arg",unknown("not reported")),e,"inferred");
            emit(variable,"type",type_text(row.get("type"),e),e,"inferred");
            emit(variable,"owner",function,e);
        }
    }
}
void Importer::signature(const J& value,const Artifact& a) {
    require(value.object(),"afsj must be an object");
    auto e=evidence(a);auto args=field(value,"args",A());
    require(args.array()&&std::ranges::all_of(args.arr(),[](auto& x){return x.object();}),"Expected afsj argument objects");
    J ret=type_text(value.get("ret"),e),arguments=A();
    for (auto& arg:args.arr()) arguments.arr().push_back(O({{"name",arg.get("name")},
        {"type",type_text(arg.get("type"),e)},{"reported_cc_location",arg.get("cc")}}));
    emit(function,"prototype.rizin",O({{"return_type",ret},{"calling_convention",value.get("cc")},
        {"arguments",std::move(arguments)},{"variadic",nullptr}}),e,"inferred",{"afsj-is-not-an-abi-proof"});
}
void Importer::xrefs(const J& value,const Artifact& a,std::string selector) {
    require(value.array(),"xrefs must be an array");
    for (size_t index=0;index<value.arr().size();++index) {
        auto& row=value.arr()[index];require(row.object(),"Expected xref objects");
        auto e=evidence(a,selector+"/"+std::to_string(index));
        J from=integer(row.get("from")),to=integer(row.get("to"));
        if (from.null()||to.null()) {problem("xref-endpoint-unknown",e,"Unresolved xref endpoints");continue;}
        J desc=O({{"from",from},{"to",to},{"kind",row.get("type")},{"space","image-va"}});
        auto id=m.entity("xref","image",desc);emit(id,"relation",desc,e,"inferred");
    }
}
void Importer::annotations(const J& value,const Artifact& a) {
    require(value.object(),"pdgj must be an object");auto e=evidence(a);
    if (value.get("errors").truth()) problem("decompiler-errors",e,canonical(value.get("errors")));
    auto code=value.get("code");
    if (!code.string()) {problem("code-unavailable",e,"pdgj code unavailable");return;}
    auto& text=code.str();require_utf8_scalar(text);
    emit(function,"code.utf8_sha256",sha256(text),e);
    auto rows=field(value,"annotations",A());
    for (size_t index=0;index<rows.arr().size();++index) {
        auto& row=rows.arr()[index];require(row.object(),"Expected annotation object");
        auto ev=evidence(a,"/annotations/"+std::to_string(index));
        J start=integer(row.get("start")),end=integer(row.get("end"));bool valid=false;uint64_t s=0,t=0;
        try {s=start.u64();t=end.u64();valid=s<=t&&t<=text.size();} catch (const Error&) {}
        if (!valid) {problem("annotation-range-invalid",ev,"Invalid UTF-8 byte span","","contradiction","error");continue;}
        auto split=[&](uint64_t pos){return pos<text.size()&&(uint8_t(text[size_t(pos)])&0xc0)==0x80;};
        if (split(s)||split(t)) {problem("annotation-range-invalid",ev,"Span splits a UTF-8 code point","","contradiction","error");continue;}
        auto span=m.entity("text-span",function,O({{"start_byte",start},{"end_byte",end},{"kind",row.get("type")}}));
        J annotation=row;annotation.obj().erase("offset");emit(span,"annotation",std::move(annotation),ev);
        if (row.has("offset")) emit(span,"machine_address",integer(row.get("offset")),ev,"reported",
                                    {"pdgj-location-not-semantic-equivalence"});
    }
}
void normalize(Model& m,uint64_t addr,std::vector<Artifact> artifacts,const std::string& rev,bool nonfp) {
    Importer i(m,addr,rev);std::set<std::string> channels;for (auto& a:artifacts) channels.insert(a.channel);
    Artifact inventory{"observer-input","",canonical(O({{"function_address",addr},
        {"available_channels",strings(std::vector<std::string>(channels.begin(),channels.end()))}})),"","native-observer-v1"};
    i.nonfp=nonfp;
    auto e=i.evidence(inventory);
    i.emit(i.function,"requested_entry",addr,e,"reported",{"observation-input-not-engine-proof"});
    for (std::string channel:{"afbj","aoj","pdgj","pdgx"}) if (!channels.contains(channel))
        i.emit(i.function,"availability."+channel,unknown("not collected"),e,"unknown",{"missing-input-not-negative-evidence"});
    const std::map<std::string,int> priorities={{"afij",0},{"afbj",1},{"aoj",2},{"afvlj",3},{"afsj",4},{"afxj",5},{"pdgj",6},{"pdgx",7}};
    auto key=[&](auto& a){return std::tuple(priorities.contains(a.channel)?priorities.at(a.channel):99,a.command,a.locator);};
    std::stable_sort(artifacts.begin(),artifacts.end(),[&](auto& l,auto& r){return key(l)<key(r);});
    for (auto& a:artifacts) i.artifact(a);
    correlate(i);
}
}
