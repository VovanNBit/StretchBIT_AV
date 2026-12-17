// SPDX-License-Identifier: MIT
#include "semantic_analysis.hpp"
#include <optional>

namespace sbit {
namespace {
// Limited engine type vocabulary, not a C parser or a replacement type engine.
J spelling(std::string text) {
    std::string cleaned;bool space=false;
    for (unsigned char c:text) {
        if (std::isspace(c)) {space=true;continue;}
        if (space&&!cleaned.empty()&&c!='*'&&cleaned.back()!='*') cleaned+=' ';
        cleaned+=char(c);space=false;
    }
    if (cleaned.empty()||cleaned.size()>256) return J();
    if (cleaned.ends_with('*')) {
        auto base=spelling(cleaned.substr(0,cleaned.size()-1));
        return base.string()?J(base.str()+"*"):J();
    }
    if (cleaned.starts_with("const ")) {
        auto base=spelling(cleaned.substr(6));return base.string()?J("const "+base.str()):J();
    }
    static const std::map<std::string,std::string> aliases={
        {"void","void"},{"int","int32"},{"int32_t","int32"},{"uint32_t","uint32"},
        {"unsigned int","uint32"},{"unsigned","uint32"},{"int64_t","int64"},{"uint64_t","uint64"},
        {"long long","int64"},{"long long int","int64"},{"long long unsigned int","uint64"},
        {"unsigned long long","uint64"},{"unsigned long long int","uint64"},
        {"float","float32"},{"double","float64"},{"unsigned char","uint8"},{"uint8_t","uint8"},
        {"int8_t","int8"},{"int16_t","int16"},{"uint16_t","uint16"}};
    auto it=aliases.find(cleaned);return it==aliases.end()?J():J(it->second);
}
J ghidra_type(const J& desc,size_t depth=0) {
    tick();if (depth>16) return J();
    auto a=desc.get("attributes"),kind=a.get("metatype"),children=desc.get("children");
    if (desc.get("encoding")==J("void")||kind==J("void")) return J("void");
    if (kind==J("ptr")) {
        if (!children.array()||children.arr().size()!=1) return J();
        auto base=ghidra_type(children.arr()[0],depth+1);
        return base.string()?J(base.str()+"*"):J();
    }
    auto name=a.get("name");
    if (name.string()) {
        auto known=spelling(name.str());if (!known.null()) return known;
    }
    // Unknown/undefinedN is not an unsigned integer; typeref IDs aren't layouts.
    auto size=a.get("size");
    if (!size.integer()||std::get<Number>(size.data).text.size()>1) return J();
    if (size.u64()>8) return J();
    auto bits=size.u64()*8;
    if (bits!=8&&bits!=16&&bits!=32&&bits!=64) return J();
    if (kind==J("int")) return J("int"+std::to_string(bits));
    if (kind==J("uint")) return J("uint"+std::to_string(bits));
    if (kind==J("float")&&(bits==32||bits==64)) return J("float"+std::to_string(bits));
    return J();
}
// Extended engine representation is separate from the historical scalar score.
// Typeref names alone do not prove a struct layout or a callback signature.
J structured_type(const J& desc,size_t depth=0) {
    tick();if (depth>16) return J();
    auto old=ghidra_type(desc,depth);if (!old.null()) return old;
    auto a=desc.get("attributes"),children=desc.get("children"),kind=a.get("metatype");
    if (!children.array()) return J();
    if (kind==J("struct")&&a.get("name").string()) {
        auto name=a.at("name").str();
        if (!name.empty()&&name.size()<=128&&
            std::ranges::all_of(name,[](unsigned char c){return std::isalnum(c)||c=='_';})&&
            !std::isdigit(static_cast<unsigned char>(name[0]))) return J("struct "+name);
    }
    if (kind==J("ptr")&&children.arr().size()==1) {
        auto child=children.arr()[0];
        if (child.get("attributes").get("metatype")==J("code")) {
            J proto;
            if (!child.get("children").array()) return J();
            for (auto& p:child.at("children").arr()) if (p.get("encoding")==J("prototype")) proto=p;
            if (proto.null()||proto.get("attributes").get("dotdotdot")!=J("false")) return J();
            if (proto.get("unparsed_child_tags").array()&&!proto.at("unparsed_child_tags").arr().empty()) return J();
            J result,list;
            if (!proto.get("children").array()) return J();
            for (auto& p:proto.at("children").arr()) {
                if (p.get("encoding")==J("returnsym")) result=p;
                if (p.get("encoding")==J("internallist")) list=p;
            }
            auto nested=[&](const J& item)->J {
                if (!item.get("children").array()) return J();
                J type;bool seen=false;
                for (auto& n:item.at("children").arr()) {
                    if (n.get("encoding")==J("type")||n.get("encoding")==J("typeref")||n.get("encoding")==J("void")) {
                        if (seen) return J();
                        seen=true;
                        type=structured_type(n,depth+1);
                    }
                }
                return type;
            };
            auto ret=nested(result);if (!ret.string()||!list.get("children").array()) return J();
            std::string text="fnptr(";size_t n=0;
            for (auto& p:list.at("children").arr()) {
                if (++n>256||p.get("encoding")!=J("param")) return J();
                auto type=nested(p);if (!type.string()) return J();
                if (n>1) text+=",";
                text+=type.str();
            }
            return J(text+")->"+ret.str());
        }
        auto base=structured_type(child,depth+1);if (base.string()) return J(base.str()+"*");
    }
    if (kind==J("float")&&a.get("size")==J(10)) return J("float80");
    return J();
}
struct Reader {
    Model& m;const std::string& revision;
    std::vector<std::string> proof;
    J inputs=A();
    J one(const std::string& subject,std::string_view predicate,std::string_view channel) {
        std::map<std::string,J> values;
        for (auto& [id,v]:m.claims(subject,predicate,revision,channel)) {
            tick();proof.push_back(id);inputs.arr().push_back(O({{"fact",id},{"value",v}}));
            values[canonical(v)]=v;
        }
        return values.size()==1?values.begin()->second:J();
    }
    J type(const J& id,const std::string& channel) {
        if (!id.string()) return J();
        auto desc=one(id.str(),"description",channel);
        if (desc.get("format")==J("c-spelling")&&desc.get("spelling").string())
            return spelling(desc.at("spelling").str());
        if (desc.get("format")==J("ghidra-type")) return ghidra_type(desc.get("description"));
        return J();
    }
    J rich_type(const J& id,const std::string& channel) {
        if (!id.string()) return J();
        auto desc=one(id.str(),"description",channel);
        if (desc.get("format")==J("ghidra-type")) return structured_type(desc.get("description"));
        return type(id,channel);
    }
};
J consensus(const J& left,const J& right) {
    bool conflict=!left.null()&&!right.null()&&left!=right;
    return O({{"value",conflict?J():left.null()?right:left},
        {"state",conflict?"conflict":left.null()&&right.null()?"unknown":"supported"}});
}

// Constraints describe machine uses, not declarations. In particular integer
// arithmetic cannot prove signedness, pointee layout or source constness.
constexpr unsigned integral=1,floating=2,pointer=4,all_classes=7;
// Ghidra x86 ia.sinc: XMMn overlays ZMMn, whose bank stride is 0x40.
// The XMM/YMM high aliases inside that stride are NOT further argument slots.
constexpr uint64_t xmm_base=0x1200,xmm_stride=0x40;
struct Domain {
    unsigned classes=all_classes;
    std::set<uint64_t> widths;
    std::set<std::string> proof,candidates;
};
struct FlowOp {std::string id,fn,block,out;uint64_t code=0;std::vector<std::string> in;};
struct SemanticTrace {
    bool enabled=false;J events=A();uint64_t dropped=0;
    std::set<std::string> seen;
    void record(const std::string& fn,const std::string& subject,std::string reason,J detail=O({})) {
        if (!enabled) return;
        auto key=subject+"|"+reason;if (seen.contains(key)) return;
        if (events.arr().size()>=2048) {++dropped;return;}
        seen.insert(key);
        if (canonical(detail).size()>2048) detail=O({{"detail_omitted","size-limit"}});
        events.arr().push_back(O({{"function",fn},{"subject",subject},{"reason",std::move(reason)},{"detail",detail}}));
    }
    J json() const {return O({{"events",events},{"dropped_attempts",dropped},{"event_limit",2048},
        {"scope","first-event-per-subject-and-reason; diagnostics-only"}});}
};
struct Address {
    // bottom -> rooted/exact -> rooted/dynamic -> unknown. No type equality.
    unsigned state=0;
    std::string root,kind,reason;
    int64_t constant=0;
    bool exact=true;
    std::map<std::string,int64_t> terms;
    std::set<std::string> proof;
    bool operator==(const Address&) const = default;
};
std::string value_id(const J& x) {
    return x.get("kind")==J("value")&&x.get("id").string()?x.at("id").str():"";
}
std::optional<uint64_t> small_unsigned(const J& x,uint64_t maximum=UINT64_MAX) {
    if (!x.integer()) return {};
    auto text=std::get<Number>(x.data).text;uint64_t n=0;
    auto [end,error]=std::from_chars(text.data(),text.data()+text.size(),n);
    if (error!=std::errc()||end!=text.data()+text.size()||n>maximum) return {};
    return n;
}
unsigned type_class(const std::string& t) {
    if (t.ends_with('*')||t.starts_with("fnptr(")) return pointer;
    if (t.starts_with("float")) return floating;
    if (t.starts_with("int")||t.starts_with("uint")) return integral;
    return 0;
}
uint64_t type_width(const std::string& t,uint64_t bits) {
    if (t.ends_with('*')||t.starts_with("fnptr(")) return bits/8;
    for (uint64_t n:{8,16,32,64,80}) if (t.ends_with(std::to_string(n))) return n/8;
    return 0;
}
struct Flow {
    Model& m;const std::string& revision;Reader r;
    SemanticTrace trace;
    std::map<std::string,Domain> domains;
    std::map<std::string,J> storage,signatures;
    std::map<std::string,J> extended_signatures;
    std::map<std::string,std::string> owners,variables;
    std::map<std::string,std::vector<std::string>> parameters,returns,blocks;
    std::map<std::string,bool> complete,abi_valid;
    std::map<std::string,std::set<std::string>> definitions,uses,successors,predecessors;
    std::map<std::string,std::set<std::string>> entries_by_function,reachable_by_function;
    std::map<std::string,std::vector<std::string>> definitions_of,uses_of;
    std::map<std::string,std::vector<std::pair<std::string,std::string>>> links;
    std::map<std::string,J> limitations;
    std::set<std::string> input_values;
    std::set<std::string> current_values;
    std::vector<FlowOp> ops;
    std::vector<J> calls;
    std::vector<std::tuple<std::string,std::string,std::string>> call_links;
    std::map<std::string,std::set<uint64_t>> narrow_uses;
    std::set<std::string> full_integer_uses;
    std::map<std::string,std::set<std::string>> signed_uses,unsigned_uses;
    std::map<std::string,Address> addresses;
    std::set<std::string> address_demand;
    std::map<std::string,J> address_coverage;
    std::map<std::string,J> summary_stack,summary_memory;
    std::map<std::string,std::string> abi_replacements;
    std::map<std::string,J> abi_slot_observations;
    uint64_t bits=0,transfers=0,address_transfers=0,summary_transfers=0,summary_rows=0,abi_recovered=0;
    Flow(Model& model,const std::string& rev,bool tracing):m(model),revision(rev),r{model,rev,{},A()},trace{tracing} {
        bits=small_unsigned(m.context.get("bits"),64).value_or(0);
    }
    std::string ret(const std::string& fn) {return fn+":return";}
    void constrain(const std::string& id,unsigned mask,const std::string& proof) {
        if (id.empty()) return;
        domains[id].classes&=mask;domains[id].proof.insert(proof);
    }
    bool link(const std::string& a,const std::string& b,const std::string& proof) {
        if (a.empty()||b.empty()) return false;
        if (a==b) return true;
        // Partial-register values aren't type equalities.
        auto& x=domains[a];auto& y=domains[b];
        if (!x.widths.empty()&&!y.widths.empty()&&x.widths!=y.widths) return false;
        links[a].push_back({b,proof});links[b].push_back({a,proof});
        return true;
    }
    void propose(const std::string& id,const J& type) {
        if (type.string()) domains[id].candidates.insert(type.str());
    }
    bool abi_location(const J& loc,size_t index,const J& prototype,const J& type,uint64_t stack_offset) {
        auto model=prototype.get("model");
        if (m.context.get("architecture")!=J("x86")) return false;
        if (bits==64&&model==J("__fastcall")) {
            if (index<4) {
                constexpr uint64_t regs[]={8,16,128,136};
                bool fp=type.string()&&type_class(type.str())==floating;
                bool known=type.string()&&type_class(type.str())!=0;
                auto expected=fp?xmm_base+xmm_stride*index:regs[index];
                return loc.get("space")==J("register")&&(loc.get("offset")==J(expected)||
                    (!known&&loc.get("offset")==J(xmm_base+xmm_stride*index)));
            }
            return loc.get("space")==J("stack")&&loc.get("basis")==J("function-entry-sp")&&
                loc.get("offset")==J(uint64_t(40+8*(index-4)));
        }
        if (bits==32&&(model==J("__cdecl")||model==J("__stdcall")))
            return loc.get("space")==J("stack")&&loc.get("basis")==J("function-entry-sp")&&
                loc.get("offset")==J(stack_offset);
        return false;
    }
    void collect() {
        for (auto& [id,e]:m.entities) {
            tick();
            if (e.kind=="function") {
                auto a=r.one(id,"availability.pdgx","pdgx");
                complete[id]=a.get("complete")==J(true);
                if (!complete[id]) trace.record(id,id,"partial-or-missing-pdgx-not-used",a);
                signatures[id]=r.one(id,"semantics.signature","semantic-analysis");
                auto sig=signatures[id];auto gh=sig.get("ghidra"),rz=sig.get("rizin");
                propose(ret(id),gh.get("return_type"));propose(ret(id),rz.get("return_type"));
                auto proto=r.one(id,"prototype.ghidra","pdgx");
                J rich_args=A();auto rich_return=r.rich_type(proto.get("return_type"),"pdgx");
                propose(ret(id),rich_return);
                if (gh.get("arguments").array()) {
                    for (auto& arg:gh.at("arguments").arr()) {
                        auto n=small_unsigned(arg.get("index"),255);if (!n) continue;
                        if (parameters[id].size()<=*n) parameters[id].resize(*n+1);
                        if (!arg.get("variable").string()) continue;
                        auto v=arg.at("variable").str();parameters[id][*n]=v;
                        propose(v,arg.get("type"));
                        auto rich=r.rich_type(r.one(v,"type","pdgx"),"pdgx");
                        propose(v,rich);rich_args.arr().push_back(O({{"index",*n},{"type",rich}}));
                        if (rz.get("argument_count")==gh.get("argument_count")&&rz.get("arguments").array()&&
                            *n<rz.at("arguments").arr().size()) propose(v,rz.at("arguments").arr()[*n].get("type"));
                    }
                }
                extended_signatures[id]=O({{"return_type",rich_return},{"arguments",rich_args},
                    {"argument_count",gh.get("argument_count")}});
                bool valid=complete[id]&&!gh.get("argument_count").null();
                valid=valid&&m.context.get("architecture")==J("x86")&&
                    ((bits==64&&proto.get("model")==J("__fastcall"))||
                     (bits==32&&(proto.get("model")==J("__cdecl")||proto.get("model")==J("__stdcall"))));
                uint64_t stack_offset=4;
                for (size_t n=0;n<parameters[id].size();++n) {
                    auto v=parameters[id][n];
                    auto type=r.rich_type(r.one(v,"type","pdgx"),"pdgx");
                    bool position=!v.empty()&&abi_location(r.one(v,"storage","pdgx"),n,proto,type,stack_offset);
                    valid=valid&&position;
                    if (!position) {
                        if (!limitations.contains(id)) limitations[id]=A();
                        limitations[id].arr().push_back(O({{"parameter",v},{"reason","parameter-location-or-register-class-mismatch"}}));
                    }
                    if (bits==32) {
                        auto width=type.string()?type_width(type.str(),bits):0;
                        // Unknown/aggregate by-value size cannot justify later positions.
                        if (!width&&n+1<parameters[id].size()) {
                            valid=false;
                            if (!limitations.contains(id)) limitations[id]=A();
                            limitations[id].arr().push_back(O({{"parameter",v},{"reason","unknown-stack-argument-width"}}));
                        }
                        else stack_offset+=((width+3)/4)*4;
                    }
                }
                abi_valid[id]=valid;
            }
            if (e.kind=="block"&&e.anchor.get("dialect")==J("ghidra-optimized-ssa")) {
                auto ranges=r.one(id,"code_ranges","pdgx");
                if (ranges.array()) blocks[e.scope].push_back(id);
            }
            if (e.kind=="pcode-value"||e.kind=="variable") {
                auto channel=e.kind=="pcode-value"||e.anchor.get("dialect")==J("ghidra-optimized-ssa")?"pdgx":"afvlj";
                storage[id]=r.one(id,"storage",channel);owners[id]=e.scope;
                if (!m.claims(id,"storage",revision,channel).empty()) current_values.insert(id);
                auto width=small_unsigned(storage[id].get("size_bytes"),16);
                if (width&&*width) domains[id].widths.insert(*width);
                propose(id,r.type(r.one(id,"type",channel),channel));
                propose(id,r.rich_type(r.one(id,"type",channel),channel));
                if (e.kind=="pcode-value") {
                    if (r.one(id,"input","pdgx")==J(true)) input_values.insert(id);
                    auto v=r.one(id,"variable","pdgx");
                    if (v.string()&&m.entities.contains(v.str())&&
                        m.entities.at(v.str()).kind=="variable"&&m.entities.at(v.str()).scope==e.scope)
                        variables[id]=v.str();
                }
            }
        }
        for (auto& [id,e]:m.entities) if (e.kind=="pcode-op"&&m.entities.contains(e.scope)) {
            auto fn=m.entities.at(e.scope).scope;
            if (!complete[fn]) continue;
            auto data=r.one(id,"operation","pdgx");
            auto code=small_unsigned(data.get("opcode_number"),1000);if (!code||!data.get("inputs").array()) continue;
            FlowOp op{id,fn,e.scope,value_id(data.get("output")),*code,{}};
            for (auto& in:data.at("inputs").arr()) op.in.push_back(value_id(in));
            bool well_formed=true;auto n=op.in.size();
            if (*code==1||*code==17||*code==18||*code==24||*code==25||*code==37||*code==46||*code==64||
                (*code>=51&&*code<=59)) well_formed=n==1;
            if (*code==2||(*code>=11&&*code<=16)||*code==19||*code==20||
                (*code>=21&&*code<=23)||(*code>=26&&*code<=36)||(*code>=38&&*code<=40)||
                (*code>=41&&*code<=44)||(*code>=47&&*code<=50)||*code==66) well_formed=n==2;
            if (*code==3||*code==65) well_formed=n==3;
            if (*code==60||*code==7||*code==8) well_formed=n>=1;
            if (*code==61) well_formed=n==2&&data.at("inputs").arr()[1].get("kind")==J("operation-reference");
            if (*code==10) well_formed=n==1||n==2;
            if (*code==1||*code==60||*code==61||*code==64||(*code>=11&&*code<=59)||*code==2||*code==65||*code==66)
                well_formed=well_formed&&!op.out.empty();
            for (size_t i=0;i<n;++i)
                if (!(((*code==2||*code==3)&&i==0)||(*code==61&&i==1))&&op.in[i].empty()) well_formed=false;
            auto local_value=[&](const std::string& value) {
                return value.empty()||(m.entities.contains(value)&&m.entities.at(value).kind=="pcode-value"&&
                    m.entities.at(value).scope==fn);
            };
            if (!local_value(op.out)) well_formed=false;
            for (auto& in:op.in) if (!local_value(in)) well_formed=false;
            if (!well_formed) {
                if (!limitations.contains(fn)) limitations[fn]=A();
                limitations[fn].arr().push_back(O({{"operation",id},{"reason","malformed-or-unresolved-operands"}}));
                trace.record(fn,id,"malformed-or-unresolved-operands",data);
                continue;
            }
            ops.push_back(std::move(op));
        }
        for (auto& [v,var]:variables) if (complete[owners[v]]) {
            // Width information flows from SSA to symbols only if unambiguous.
            domains[var].widths.insert(domains[v].widths.begin(),domains[v].widths.end());
        }
        for (auto& [v,var]:variables) if (complete[owners[v]]) link(v,var,"ssa-high-symbol-binding");
        // A synthesized GPR symbol is not evidence that an unbound XMM input
        // belongs to it. Flag the inconsistent bank, do not silently remap it.
        if (bits==64&&m.context.get("architecture")==J("x86"))
            for (auto& id:input_values) {
                auto fn=owners[id];auto loc=storage[id];auto offset=small_unsigned(loc.get("offset"));
                if (!complete[fn]) continue;
                if (!offset||loc.get("space")!=J("register")||*offset<xmm_base||
                    *offset>xmm_base+3*xmm_stride||(*offset-xmm_base)%xmm_stride) continue;
                auto n=(*offset-xmm_base)/xmm_stride;
                if (n>=parameters[fn].size()) continue;
                auto symbol=parameters[fn][n];
                if (r.one(symbol,"storage","pdgx").get("offset")==loc.get("offset")) continue;
                abi_valid[fn]=false;
                if (!limitations.contains(fn)) limitations[fn]=A();
                limitations[fn].arr().push_back(O({{"value",id},{"parameter",symbol},
                    {"reason","x64-unbound-xmm-input-versus-parameter-bank"}}));
            }
        for (auto& [id,e]:m.entities) if (e.kind=="edge"&&e.anchor.get("dialect")==J("ghidra-optimized-ssa")) {
            auto relation=r.one(id,"relation","pdgx");
            auto s=relation.get("source"),t=relation.get("target");
            if (s.string()&&t.string()&&m.entities.contains(s.str())&&m.entities.contains(t.str())&&
                m.entities.at(s.str()).scope==e.scope&&m.entities.at(t.str()).scope==e.scope) {
                successors[s.str()].insert(t.str());predecessors[t.str()].insert(s.str());
            }
        }
    }
    void reachability() {
        for (auto& [fn,bs]:blocks) {
            auto address=m.entities.at(fn).anchor.get("address");
            auto& entries=entries_by_function[fn];auto& reached=reachable_by_function[fn];
            for (auto& b:bs) {
                auto ranges=r.one(b,"code_ranges","pdgx");
                for (auto& range:ranges.arr()) if (range.get("first")==address) entries.insert(b);
            }
            if (entries.size()!=1) continue;
            std::vector<std::string> pending(entries.begin(),entries.end());
            while (!pending.empty()) {
                tick();auto b=pending.back();pending.pop_back();
                if (!reached.insert(b).second) continue;
                for (auto& s:successors[b]) pending.push_back(s);
            }
        }
        std::erase_if(ops,[&](auto& op) {
            return entries_by_function[op.fn].size()==1&&!reachable_by_function[op.fn].contains(op.block);
        });
        for (auto& op:ops) {
            if (!op.out.empty()) {
                definitions[op.block].insert(op.out);definitions_of[op.out].push_back(op.id);
            }
            for (auto& in:op.in) if (!in.empty()) uses_of[in].push_back(op.id);
            if (op.code==10&&op.in.size()==2) {
                auto& widths=domains[op.in[1]].widths;
                domains[ret(op.fn)].widths.insert(widths.begin(),widths.end());
            }
            if (op.code==63&&op.in.size()==2&&storage[op.in[1]].get("space")==J("const")&&
                storage[op.in[1]].get("offset")==J(0)) {
                auto width=small_unsigned(storage[op.out].get("size_bytes"),16);
                auto from=small_unsigned(storage[op.in[0]].get("size_bytes"),16);
                if (width&&from&&*width<*from) narrow_uses[op.in[0]].insert(*width);
            }
            if ((op.code>=13&&op.code<=18)||(op.code>=19&&op.code<=36)||op.code==54) {
                for (auto& in:op.in) if (!in.empty()) full_integer_uses.insert(in);
            }
            bool signed_op=op.code==13||op.code==14||op.code==18||op.code==31||op.code==34||op.code==36||op.code==54;
            bool unsigned_op=op.code==15||op.code==16||op.code==17||op.code==30||op.code==33||op.code==35;
            for (auto& in:op.in) {
                if (signed_op) signed_uses[in].insert(op.id);
                if (unsigned_op) unsigned_uses[in].insert(op.id);
            }
        }
    }
    void rules() {
        std::map<std::string,std::vector<std::string>> functions_by_address;
        for (auto& [id,e]:m.entities) if (e.kind=="function")
            functions_by_address[canonical(e.anchor.get("address"))].push_back(id);
        for (auto& [value,defs]:definitions_of) if (defs.size()>1)
            constrain(value,0,"multiple-ssa-definitions");
        for (auto& op:ops) {
            tick();
            auto input=[&](size_t n){return n<op.in.size()?op.in[n]:std::string();};
            if ((op.code==1||op.code==60)&&!op.out.empty())
                for (auto& in:op.in) link(op.out,in,op.id);
            if (op.code==2||op.code==3) constrain(input(1),pointer,op.id);
            if (op.code==65||op.code==66) {
                constrain(op.out,pointer,op.id);constrain(input(0),pointer,op.id);
            }
            // INT_ADD/SUB may be address arithmetic. Never guess which operand is a pointer.
            if (op.code==19||op.code==20) {
                constrain(op.out,integral|pointer,op.id);
                if (op.in.size()==2&&storage[input(1)].get("space")==J("const"))
                    link(op.out,input(0),op.id);
            } else if (op.code>=11&&op.code<=16) {
                for (auto& in:op.in) constrain(in,integral|pointer,op.id);
                constrain(op.out,integral,op.id);
            } else if ((op.code>=17&&op.code<=18)||(op.code>=21&&op.code<=40)) {
                for (auto& in:op.in) constrain(in,integral,op.id);
                constrain(op.out,integral,op.id);
            }
            // Ghidra CPUI_FLOAT_* (41..59); conversions have different input domains.
            if (op.code>=41&&op.code<=59&&op.code!=45) {
                if (op.code==54) {
                    constrain(input(0),integral,op.id);constrain(op.out,floating,op.id);
                } else if (op.code==56) {
                    constrain(input(0),floating,op.id);constrain(op.out,integral,op.id);
                } else {
                    for (auto& in:op.in) constrain(in,floating,op.id);
                    constrain(op.out,op.code<=44||op.code==46?integral:floating,op.id);
                }
            }
            if (op.code==10) {
                // Input0 is the return target, NOT a returned value.
                returns[op.fn].push_back(op.id);
                if (op.in.size()==2&&!input(1).empty()) link(ret(op.fn),input(1),op.id);
            }
            for (auto& in:op.in) if (!in.empty()&&
                (!definitions[op.block].contains(in)||op.code==60)) uses[op.block].insert(in);
            if (op.code!=7&&op.code!=8) continue;
            J target=storage[input(0)];
            std::string callee;uint64_t linked=0;
            if (op.code==7&&target.get("space")==J("ram")) {
                auto matches=functions_by_address.find(canonical(target.get("offset")));
                if (matches!=functions_by_address.end()&&matches->second.size()==1) callee=matches->second[0];
            }
            // CALL inputs are explicit optimized-SSA operands in callee order.
            // A caller can use another calling convention or have incomplete
            // own parameter metadata; neither invalidates this call's operands.
            bool eligible=!callee.empty()&&abi_valid[callee]&&op.in.size()==parameters[callee].size()+1;
            if (eligible) {
                for (size_t n=0;n<parameters[callee].size();++n)
                    if (!input(n+1).empty()) {
                        call_links.emplace_back(input(n+1),parameters[callee][n],op.id);++linked;
                    }
                if (!op.out.empty()&&!domains[ret(callee)].widths.empty()) {
                    call_links.emplace_back(op.out,ret(callee),op.id);++linked;
                }
            }
            if (!eligible) trace.record(op.fn,op.id,op.code==8?"indirect-target-not-resolved":
                callee.empty()?"callee-not-in-current-model":!abi_valid[callee]?"callee-abi-not-supported":
                "call-operand-count-mismatch",O({{"callee",callee.empty()?J():J(callee)},
                    {"actual_count",uint64_t(op.in.size()-1)}}));
            calls.push_back(O({{"operation",op.id},{"caller",op.fn},{"callee",callee.empty()?J():J(callee)},
                {"propagation",linked!=0},{"linked_slots",linked},{"indirect",op.code==8},
                {"memory_summary_eligible",eligible},{"memory_effects","partial-may-access-summary-not-alias-complete"}}));
        }
    }
    void solve() {
        // Monotone finite lattice. Proof sets are propagated as well as constraints.
        std::set<std::string> pending;
        for (auto& [id,d]:domains) pending.insert(id);
        while (!pending.empty()) {
            tick();auto id=*pending.begin();pending.erase(pending.begin());
            for (auto& [other,proof]:links[id]) {
                tick();if (++transfers>2000000) throw Error("Semantic constraint budget","resource-limit");
                auto& a=domains[id];auto& b=domains[other];
                auto mask=b.classes&a.classes;auto before=b.proof.size(),widths=b.widths.size();
                b.proof.insert(a.proof.begin(),a.proof.end());b.proof.insert(proof);
                b.widths.insert(a.widths.begin(),a.widths.end());
                if (mask!=b.classes||before!=b.proof.size()||widths!=b.widths.size()) pending.insert(other);
                b.classes=mask;
            }
        }
    }
    void propagate_usage() {
        // Only local equal-carrier links. Usage is not a declaration constraint.
        bool changed=true;
        while (changed) {
            tick();changed=false;
            for (auto& [id,edges]:links) for (auto& [other,p]:edges) {
                tick();
                auto before=narrow_uses[other].size();
                narrow_uses[other].insert(narrow_uses[id].begin(),narrow_uses[id].end());
                if (before!=narrow_uses[other].size()) changed=true;
                if (full_integer_uses.contains(id)&&full_integer_uses.insert(other).second) changed=true;
                before=signed_uses[other].size();
                signed_uses[other].insert(signed_uses[id].begin(),signed_uses[id].end());
                if (before!=signed_uses[other].size()) changed=true;
                before=unsigned_uses[other].size();
                unsigned_uses[other].insert(unsigned_uses[id].begin(),unsigned_uses[id].end());
                if (before!=unsigned_uses[other].size()) changed=true;
            }
        }
    }
    std::string signature_subject(const std::string& variable) {
        return abi_replacements.contains(variable)?abi_replacements.at(variable):variable;
    }
    void recover_abi_slots() {
        for (auto& [fn,sig]:signatures) {
            abi_slot_observations[fn]=A();
            if (!complete[fn]||bits!=64||m.context.get("architecture")!=J("x86")||
                r.one(fn,"prototype.ghidra","pdgx").get("model")!=J("__fastcall")) continue;
            constexpr uint64_t gpr[]={8,16,128,136};
            for (size_t n=0;n<4;++n) {
                std::vector<std::string> fp_inputs;bool gpr_used=false;
                for (auto& id:input_values) if (owners[id]==fn&&definitions_of[id].empty()&&
                    storage[id].get("space")==J("register")) {
                    if (storage[id].get("offset")==J(gpr[n])) gpr_used=true;
                    if (storage[id].get("offset")==J(xmm_base+xmm_stride*n)&&
                        (storage[id].get("size_bytes")==J(4)||storage[id].get("size_bytes")==J(8))&&
                        domains[id].classes==floating&&!domains[id].proof.empty()) fp_inputs.push_back(id);
                }
                if (fp_inputs.empty()) continue;
                if (fp_inputs.size()!=1||gpr_used) {
                    trace.record(fn,fn+":abi-slot:"+std::to_string(n),"abi-slot-multiple-bank-or-width-inputs",
                        O({{"index",uint64_t(n)},{"gpr_input_used",gpr_used},{"fp_inputs",strings(fp_inputs)}}));continue;
                }
                auto input=fp_inputs[0];auto width=storage[input].at("size_bytes").u64();
                J observed=O({{"index",uint64_t(n)},{"value","float"+std::to_string(width*8)},
                    {"ssa_input",input},{"basis","windows-x64-positional-scalar-fp-input"},
                    {"source_arity_proven",false}});
                auto& ps=parameters[fn];
                if (n<ps.size()&&!ps[n].empty()) {
                    auto variable=ps[n];auto node=fn+":abi-slot:"+std::to_string(n);
                    auto original=result(variable);
                    domains[node].candidates=domains[variable].candidates;
                    domains[node].widths.insert(width);domains[node].classes=floating;
                    domains[node].proof.insert(input);
                    link(node,input,"windows-x64-positional-scalar-fp-input");
                    abi_replacements[variable]=node;
                    observed["engine_symbol"]=variable;observed["engine_symbol_value"]=original.get("value");
                    if (original.get("value")!=observed.at("value")) {
                        ++abi_recovered;
                        trace.record(fn,node,"abi-fp-slot-recovered-without-symbol-reassignment",observed);
                    }
                } else trace.record(fn,input,"abi-fp-input-without-engine-symbol-slot",observed);
                abi_slot_observations[fn].arr().push_back(observed);
            }
        }
    }
    J result(const std::string& id) {
        auto& d=domains[id];J accepted=A(),rejected=A();
        for (auto& t:d.candidates) {
            auto width=type_width(t,bits);auto cls=type_class(t);
            // An integer ABI carrier may be wider than its declaration. Widening
            // is not evidence that an int32 source parameter was int64.
            bool width_fits=d.widths.empty()||(d.widths.size()==1&&
                (width==*d.widths.begin()||(cls==integral&&width&&width<*d.widths.begin())));
            bool fits=cls&&(cls&d.classes)&&
                width_fits;
            (fits?accepted:rejected).arr().push_back(t);
        }
        J value;std::string state="unknown";
        if (d.classes==0||d.widths.size()>1) state="conflict";
        else if (d.classes==floating&&d.widths.size()==1&&
            (*d.widths.begin()==4||*d.widths.begin()==8)) {
            value="float"+std::to_string(*d.widths.begin()*8);state="operation-supported";
        } else if (accepted.arr().size()==1&&!d.proof.empty()) {
            value=accepted.arr()[0];state="constraint-supported";
        } else if (accepted.arr().size()>1) state="ambiguous";
        if (value.string()&&type_class(value.str())==integral&&
            !narrow_uses[id].empty()&&!full_integer_uses.contains(id)&&
            type_width(value.str(),bits)>*narrow_uses[id].rbegin()) {
            value=J();state="source-width-underdetermined";
        }
        if (value.null()) trace.record(owners.contains(id)?owners[id]:id,id,"type-"+state,
            O({{"candidates",strings(std::vector<std::string>(d.candidates.begin(),d.candidates.end()))},
               {"rejected",rejected},{"classes",uint64_t(d.classes)},{"carrier_bytes",numbers(d.widths)}}));
        return O({{"value",value},{"state",state},{"class_mask",uint64_t(d.classes)},
            {"widths",numbers(d.widths)},{"accepted_candidates",accepted},{"rejected_candidates",rejected},
            {"low_part_use_bytes",numbers(narrow_uses[id])},{"declared_source_width",nullptr},
            {"signed_operations",strings(std::vector<std::string>(signed_uses[id].begin(),signed_uses[id].end()))},
            {"unsigned_operations",strings(std::vector<std::string>(unsigned_uses[id].begin(),unsigned_uses[id].end()))},
            {"proof",strings(std::vector<std::string>(d.proof.begin(),d.proof.end()))}});
    }
    J numbers(const std::set<uint64_t>& values) {
        J out=A();for (auto n:values) out.arr().push_back(n);return out;
    }
    J cfg(const std::string& fn) {
        auto& entries=entries_by_function[fn];auto& reachable=reachable_by_function[fn];
        std::map<std::string,std::set<std::string>> live_in,live_out;
        std::set<std::string> pending(blocks[fn].begin(),blocks[fn].end());
        while (!pending.empty()) {
            tick();auto b=*pending.begin();pending.erase(pending.begin());
            auto out=live_out[b],in=uses[b];
            for (auto& s:successors[b]) out.insert(live_in[s].begin(),live_in[s].end());
            for (auto& v:out) if (!definitions[b].contains(v)) in.insert(v);
            if (in!=live_in[b]) for (auto& p:predecessors[b]) pending.insert(p);
            live_in[b]=std::move(in);live_out[b]=std::move(out);
        }
        J rows=A();
        for (auto& b:blocks[fn]) rows.arr().push_back(O({{"block",b},
            {"reachable",entries.size()==1?J(reachable.contains(b)):J()},
            {"live_in",strings(std::vector<std::string>(live_in[b].begin(),live_in[b].end()))},
            {"live_out",strings(std::vector<std::string>(live_out[b].begin(),live_out[b].end()))}}));
        return O({{"blocks",rows},{"entry_unique",entries.size()==1},
            {"liveness","conservative-ssa-phi-input-union"},{"path_feasibility",nullptr}});
    }
    std::optional<int64_t> signed_offset(const J& x) {
        if (!x.integer()) return {};
        auto text=std::get<Number>(x.data).text;int64_t n=0;
        auto [end,error]=std::from_chars(text.data(),text.data()+text.size(),n);
        if (error==std::errc()&&end==text.data()+text.size()) {
            if (bits==32&&n>INT32_MAX&&uint64_t(n)<=UINT32_MAX) return n-int64_t(1ull<<32);
            return n;
        }
        auto u=small_unsigned(x);
        if (!u||bits!=64) return {};
        if (*u==(1ull<<63)) return INT64_MIN;
        if (*u>(1ull<<63)) return -int64_t(UINT64_MAX-*u+1);
        return {};
    }
    std::optional<int64_t> add_offset(int64_t a,int64_t b) {
        if ((b>0&&a>INT64_MAX-b)||(b<0&&a<INT64_MIN-b)) return {};
        return a+b;
    }
    std::optional<int64_t> multiply_offset(int64_t a,int64_t b) {
        if (!a||!b) return 0;
        if ((a>0&&((b>0&&a>INT64_MAX/b)||(b<0&&b<INT64_MIN/a)))||
            (a<0&&((b>0&&a<INT64_MIN/b)||(b<0&&a<INT64_MAX/b)))) return {};
        return a*b;
    }
    bool address_width(const std::string& id) {
        return (bits==32||bits==64)&&storage[id].get("size_bytes")==J(bits/8);
    }
    Address unknown_address(std::string reason) {
        Address a;a.state=2;a.reason=std::move(reason);return a;
    }
    Address join_address(Address a,const Address& b) {
        if (!a.state) return b;
        if (!b.state) return a;
        if (a.state==2||b.state==2) {
            if (a.state!=2) a=unknown_address(b.reason);
            return a;
        }
        a.proof.insert(b.proof.begin(),b.proof.end());
        if (a.root!=b.root||a.kind!=b.kind) return unknown_address("ambiguous-address-roots");
        if (!a.exact||!b.exact||a.constant!=b.constant||a.terms!=b.terms) {
            a.exact=false;a.constant=0;a.terms.clear();
        }
        return a;
    }
    J address_json(const Address& a) {
        J terms=A();for (auto& [id,scale]:a.terms) terms.arr().push_back(O({{"value",id},{"scale_bytes",scale}}));
        return O({{"root",a.state==1?J(a.root):J()},{"root_kind",a.state==1?J(a.kind):J()},
            {"offset",a.state==1&&a.exact&&a.terms.empty()?J(a.constant):J()},
            {"constant_offset",a.state==1&&a.exact?J(a.constant):J()},
            {"index_terms",terms},{"expression_exact",a.state==1&&a.exact},
            {"reason",a.state==1?J():J(a.state==0?"unresolved-ssa-cycle":a.reason)},
            {"proof",strings(std::vector<std::string>(a.proof.begin(),a.proof.end()))},
            {"type_equality_asserted",false},{"object_bounds",nullptr}});
    }
    Address displace(Address a,const std::string& index,int64_t scale,const FlowOp& op) {
        if (a.state!=1) return a;
        a.proof.insert(op.id);
        if (!a.exact||!scale) return a;
        std::optional<int64_t> value;
        if (storage[index].get("space")==J("const")) value=signed_offset(storage[index].get("offset"));
        if (value) {
            auto delta=multiply_offset(*value,scale);
            auto sum=delta?add_offset(a.constant,*delta):std::optional<int64_t>{};
            if (sum) {a.constant=*sum;return a;}
        } else if (storage[index].get("space")!=J("const")) {
            auto sum=add_offset(a.terms[index],scale);
            if (sum&&a.terms.size()<=8) {
                if (*sum) a.terms[index]=*sum;else a.terms.erase(index);
                return a;
            }
        }
        a.exact=false;a.constant=0;a.terms.clear();
        trace.record(op.fn,op.id,"address-displacement-overflow-or-term-limit");
        return a;
    }
    Address evaluate_address(const FlowOp& op) {
        auto unknown=[&](std::string reason) {
            trace.record(op.fn,op.id,reason,O({{"opcode",op.code},{"inputs",strings(op.in)},{"output",op.out}}));
            return unknown_address(std::move(reason));
        };
        auto input=[&](size_t n){return n<op.in.size()?op.in[n]:std::string();};
        if (!address_width(op.out)) return unknown("address-output-width-not-pointer-width");
        if (op.code==1||op.code==64) {
            if (op.in.size()!=1||!address_width(input(0))) return unknown("address-copy-or-cast-width-change");
            auto a=addresses[input(0)];
            if (a.state==1) {
                a.proof.insert(op.id);
                if (op.code==64) trace.record(op.fn,op.id,"cast-preserves-address-bits-not-types",
                    O({{"input",input(0)},{"output",op.out},{"root",a.root}}));
            }
            return a;
        }
        if (op.code==60) {
            Address a;
            for (auto& in:op.in) {
                if (!address_width(in)) return unknown("phi-address-width-disagreement");
                a=join_address(std::move(a),addresses[in]);
            }
            if (a.state==1) {
                a.proof.insert(op.id);
                if (!a.exact) trace.record(op.fn,op.id,"phi-offset-widened-root-preserved");
            } else if (a.state==2) trace.record(op.fn,op.id,"phi-"+a.reason,O({{"inputs",strings(op.in)}}));
            return a;
        }
        if ((op.code==19||op.code==20||op.code==66||op.code==65)&&op.in.size()>=2) {
            size_t base=0,index=1;int64_t scale=op.code==20?-1:1;
            if (op.code==19) {
                auto a=addresses[input(0)],b=addresses[input(1)];
                if (a.state==1&&b.state==1) {
                    if (a.kind=="stack"&&b.kind!="stack") base=0;
                    else if (b.kind=="stack"&&a.kind!="stack") base=1;
                    else return unknown("addition-has-ambiguous-address-roots");
                } else if (b.state==1) base=1;
                else if (a.state!=1) {
                    if (!a.state||!b.state) return Address{};
                    return unknown("addition-without-address-root");
                }
                index=1-base;
            }
            auto a=addresses[input(base)];
            if (!a.state) return a;
            if (a.state!=1) return unknown("address-base-unresolved");
            if (!address_width(input(base))) return unknown("address-base-width-change");
            if (op.code==20&&addresses[input(index)].state==1)
                return unknown("subtraction-of-address-roots");
            if (op.code==65) {
                auto s=op.in.size()==3&&storage[input(2)].get("space")==J("const")?
                    small_unsigned(storage[input(2)].get("offset"),INT64_MAX):std::optional<uint64_t>{};
                if (!s) {
                    a.exact=false;a.constant=0;a.terms.clear();a.proof.insert(op.id);
                    trace.record(op.fn,op.id,"dynamic-pointer-scale-root-preserved");return a;
                }
                scale=int64_t(*s);
            }
            return displace(std::move(a),input(index),scale,op);
        }
        return unknown(op.code==61?"indirect-effect-address-barrier":
            op.code==7||op.code==8?"call-return-address-not-proven":"unsupported-address-operation");
    }
    void analyze_addresses() {
        std::map<std::string,size_t> by_id;
        for (size_t n=0;n<ops.size();++n) by_id[ops[n].id]=n;
        std::vector<std::string> need;
        for (auto& op:ops) {
            if ((op.code==2||op.code==3)&&op.in.size()>=2) need.push_back(op.in[1]);
            if (op.code==7||op.code==8) for (size_t n=1;n<op.in.size();++n) need.push_back(op.in[n]);
        }
        while (!need.empty()) {
            tick();auto id=need.back();need.pop_back();
            if (id.empty()||!address_demand.insert(id).second) continue;
            for (auto& def:definitions_of[id]) if (by_id.contains(def)) {
                auto& op=ops[by_id.at(def)];
                if (op.code==1||op.code==64||op.code==60||op.code==19||op.code==20||op.code==65||op.code==66)
                    for (auto& in:op.in) need.push_back(in);
            }
        }
        for (auto& id:current_values) if (m.entities.at(id).kind=="pcode-value"&&complete[owners[id]]) {
            auto& a=addresses[id];
            if (definitions_of[id].size()>1) a=unknown_address("multiple-ssa-definitions");
            else if (definitions_of[id].empty()) {
                a=unknown_address("unbound-input-or-missing-definition");
                if (!input_values.contains(id)||!address_width(id)) continue;
                if (m.context.get("architecture")==J("x86")&&storage[id].get("space")==J("register")&&
                    storage[id].get("offset")==J(bits==64?32:16)) {
                    a=Address{};a.state=1;a.root=owners[id];a.kind="stack";a.proof.insert(id);
                } else if (variables.contains(id)) {
                    auto var=variables[id];auto& ps=parameters[owners[id]];
                    if (std::ranges::find(ps,var)!=ps.end()) {
                        a=Address{};a.state=1;a.root=var;a.kind="parameter";a.proof.insert(id);
                    }
                }
            }
        }
        std::set<size_t> pending;
        for (size_t n=0;n<ops.size();++n) if (address_demand.contains(ops[n].out)) pending.insert(n);
        while (!pending.empty()) {
            tick();if (++address_transfers>200000) throw Error("Address provenance budget","resource-limit");
            auto n=*pending.begin();pending.erase(pending.begin());auto& op=ops[n];
            auto next=join_address(addresses[op.out],evaluate_address(op));
            if (next==addresses[op.out]) continue;
            addresses[op.out]=std::move(next);
            for (auto& use:uses_of[op.out]) if (by_id.contains(use)&&address_demand.contains(ops[by_id.at(use)].out))
                pending.insert(by_id.at(use));
        }
        for (auto& [fn,sig]:signatures) address_coverage[fn]=O({{"memory_operations",0},{"stack",0},
            {"parameter",0},{"unresolved",0},{"constant_offsets",0},{"symbolic_offsets",0},{"widened_offsets",0}});
        for (auto& op:ops) if ((op.code==2||op.code==3)&&op.in.size()>=2) {
            auto& a=addresses[op.in[1]];auto& c=address_coverage[op.fn];
            auto count=[&](const std::string& name){c[name]=c.at(name).u64()+1;};
            count("memory_operations");
            if (a.state==1) {
                count(a.kind);count(!a.exact?"widened_offsets":a.terms.empty()?"constant_offsets":"symbolic_offsets");
            } else {
                count("unresolved");
                trace.record(op.fn,op.id,"memory-address-unresolved",
                    O({{"address_value",op.in[1]},{"origin",address_json(a)}}));
            }
        }
    }
    void propagate_memory_summaries() {
        struct Cell {Address address;std::string origin,origin_fn,access;J size;std::set<std::string> calls;};
        std::map<std::string,std::map<std::string,Cell>> cells;
        std::map<std::string,const FlowOp*> op_by_id;
        auto key=[](const Cell& c){return c.address.kind+"|"+c.address.root+"|"+c.origin+"|"+c.access;};
        for (auto& op:ops) {
            op_by_id[op.id]=&op;
            if ((op.code!=2&&op.code!=3)||op.in.size()<2||addresses[op.in[1]].state!=1) continue;
            auto value=op.code==2?op.out:op.in.size()==3?op.in[2]:"";
            Cell c{addresses[op.in[1]],op.id,op.fn,op.code==2?"read":"write",storage[value].get("size_bytes"),{}};
            auto k=key(c);cells[op.fn].emplace(k,std::move(c));
        }
        bool changed=true;
        while (changed) {
            tick();changed=false;
            for (auto& call:calls) {
                if (call.get("memory_summary_eligible")!=J(true)) continue;
                auto& op=*op_by_id.at(call.at("operation").str());
                auto callee=call.at("callee").str();
                // Snapshot also makes recursive insertion/merging well-defined.
                std::vector<Cell> pending;
                for (auto& [k,c]:cells[callee]) if (c.address.kind=="parameter") pending.push_back(c);
                for (auto c:pending) {
                    tick();if (++summary_transfers>200000) throw Error("Call memory summary budget","resource-limit");
                    auto& formals=parameters[callee];
                    auto found=std::ranges::find(formals,c.address.root);
                    if (found==formals.end()) continue;
                    auto n=size_t(found-formals.begin());auto actual=op.in[n+1];
                    auto a=addresses[actual];
                    if (a.state!=1) {
                        trace.record(op.fn,op.id,"call-memory-actual-address-unresolved",
                            O({{"actual",actual},{"origin",address_json(a)}}));continue;
                    }
                    auto relative=c.address;
                    a.proof.insert(relative.proof.begin(),relative.proof.end());a.proof.insert(op.id);
                    if (!a.exact||!relative.exact) {a.exact=false;a.constant=0;a.terms.clear();}
                    else {
                        auto sum=add_offset(a.constant,relative.constant);
                        if (!sum) {a.exact=false;a.constant=0;a.terms.clear();}
                        else a.constant=*sum;
                        for (auto& [index,scale]:relative.terms) {
                            std::string replacement;
                            if (variables.contains(index)) {
                                auto at=std::ranges::find(formals,variables[index]);
                                if (at!=formals.end()&&input_values.contains(index))
                                    replacement=op.in[size_t(at-formals.begin())+1];
                            }
                            if (replacement.empty()) {
                                a.exact=false;a.constant=0;a.terms.clear();
                                trace.record(op.fn,op.id,"callee-local-index-not-substitutable");break;
                            }
                            a=displace(std::move(a),replacement,scale,op);
                        }
                    }
                    c.address=std::move(a);c.calls.insert(op.id);
                    trace.record(op.fn,op.id,"call-memory-summary-instantiated",
                        O({{"actual",actual},{"callee_memory_operation",c.origin},{"root_kind",c.address.kind}}));
                    auto k=key(c);auto& dst=cells[op.fn];
                    if (!dst.contains(k)) {
                        if (++summary_rows>4096) throw Error("Call memory summary row limit","resource-limit");
                        dst.emplace(k,std::move(c));changed=true;
                    } else {
                        auto& before=dst.at(k);
                        auto joined=join_address(before.address,c.address);
                        if (before.address.exact&&!joined.exact)
                            trace.record(op.fn,op.id,"call-memory-offset-widened");
                        auto count=before.calls.size();
                        before.calls.insert(c.calls.begin(),c.calls.end());
                        if (joined!=before.address||count!=before.calls.size()) changed=true;
                        before.address=std::move(joined);
                    }
                }
            }
        }
        for (auto& [fn,sig]:signatures) {summary_stack[fn]=A();summary_memory[fn]=A();}
        for (auto& [fn,rows]:cells) for (auto& [k,c]:rows) if (!c.calls.empty()) {
            auto row=address_json(c.address);
            row["operation"]=c.origin;row["origin_function"]=c.origin_fn;
            row["source_kind"]="interprocedural-summary";row["direct_observation"]=false;
            row["may_access"]=true;
            row["via_calls"]=strings(std::vector<std::string>(c.calls.begin(),c.calls.end()));
            row["access"]=c.access;row["size_bytes"]=c.size;
            row["pointee_type"]=J();row["struct_layout"]=J();
            if (c.address.kind=="stack") {
                row["basis"]="function-entry-sp";summary_stack[fn].arr().push_back(row);
            } else {
                row["parameter"]=c.address.root;row["root_is_address_use_not_declared_pointer"]=true;
                summary_memory[fn].arr().push_back(row);
            }
        }
    }
    std::map<std::string,J> stack_analysis() {
        std::map<std::string,J> rows,accesses;
        for (auto& [fn,sig]:signatures) {rows[fn]=A();accesses[fn]=A();}
        for (auto& [id,loc]:storage) if (loc.get("space")==J("stack")&&
            loc.get("basis")==J("function-entry-sp")&&complete[owners[id]]) {
            auto offset=signed_offset(loc.get("offset"));
            if (!offset) continue;
            auto width=small_unsigned(loc.get("size_bytes"),16);
            if (!width&&domains[id].widths.size()==1) width=*domains[id].widths.begin();
            rows[owners[id]].arr().push_back(O({{"entity",id},{"offset",*offset},
                {"size_bytes",width?J(*width):J()},{"basis",loc.get("basis")},
                {"type",result(id)},{"use_operations",strings(uses_of[id])},{"lifetime",nullptr}}));
        }
        for (auto& op:ops) if ((op.code==2||op.code==3)&&op.in.size()>=2&&
            addresses[op.in[1]].state==1&&addresses[op.in[1]].kind=="stack") {
            auto value=op.code==2?op.out:op.in.size()==3?op.in[2]:"";
            auto row=address_json(addresses[op.in[1]]);
            row["operation"]=op.id;row["address_value"]=op.in[1];row["basis"]="function-entry-sp";
            row["size_bytes"]=storage[value].get("size_bytes");row["access"]=op.code==2?"read":"write";
            row["direct_observation"]=true;
            accesses[op.fn].arr().push_back(row);
        }
        for (auto& [fn,effects]:summary_stack)
            accesses[fn].arr().insert(accesses[fn].arr().end(),effects.arr().begin(),effects.arr().end());
        std::map<std::string,J> out;
        for (auto& [fn,sig]:signatures) {
            J overlap=A();bool truncated=false;
            auto& slots=rows[fn].arr();
            for (size_t i=0;i<slots.size();++i) for (size_t j=i+1;j<slots.size();++j) {
                tick();
                if (overlap.arr().size()>=4096) {truncated=true;break;}
                auto a=signed_offset(slots[i].get("offset")),b=signed_offset(slots[j].get("offset"));
                auto aw=small_unsigned(slots[i].get("size_bytes"),16),bw=small_unsigned(slots[j].get("size_bytes"),16);
                if (!a||!b||!aw||!bw) continue;
                auto ae=add_offset(*a,int64_t(*aw)),be=add_offset(*b,int64_t(*bw));
                if (ae&&be&&*a<*be&&*b<*ae)
                    overlap.arr().push_back(A({slots[i].get("entity"),slots[j].get("entity")}));
            }
            out[fn]=O({{"slots",rows[fn]},{"memory_accesses",accesses[fn]},{"overlapping_regions",overlap},
                {"overlap_list_truncated",truncated},{"alias_policy","no-memory-type-propagation-across-overlap-or-calls"},
                {"dynamic_offsets",nullptr},{"lifetimes",nullptr},{"rizin_frame_rebasing",nullptr}});
        }
        return out;
    }
    std::map<std::string,J> memory_analysis() {
        // Access shapes are evidence about uses, not inferred struct layouts.
        std::map<std::string,J> rows;
        for (auto& [fn,sig]:signatures) rows[fn]=A();
        for (auto& op:ops) if ((op.code==2||op.code==3)&&op.in.size()>=2&&
            addresses[op.in[1]].state==1&&addresses[op.in[1]].kind=="parameter") {
            auto value=op.code==2?op.out:op.in.size()==3?op.in[2]:"";
            auto row=address_json(addresses[op.in[1]]);
            row["parameter"]=addresses[op.in[1]].root;
            row["address_value"]=op.in[1];row["root_is_address_use_not_declared_pointer"]=true;
            row["operation"]=op.id;row["access"]=op.code==2?"read":"write";
            row["size_bytes"]=storage[value].get("size_bytes");
            row["direct_observation"]=true;
            row["pointee_type"]=J();row["struct_layout"]=J();
            rows[op.fn].arr().push_back(row);
        }
        for (auto& [fn,effects]:summary_memory)
            rows[fn].arr().insert(rows[fn].arr().end(),effects.arr().begin(),effects.arr().end());
        return rows;
    }
    J run() {
        collect();reachability();rules();propagate_usage();solve();
        recover_abi_slots();
        if (!abi_replacements.empty()) solve();
        std::map<std::string,J> local_results;
        for (auto& [fn,sig]:signatures) {
            local_results[ret(fn)]=result(ret(fn));
            for (auto& p:parameters[fn]) local_results[p]=result(signature_subject(p));
        }
        std::map<std::string,uint64_t> linked_calls;
        for (auto& [a,b,op]:call_links) if (link(a,signature_subject(b),op)) ++linked_calls[op];
        for (auto& call:calls) {
            auto n=linked_calls[call.at("operation").str()];
            call["linked_slots"]=n;call["propagation"]=n!=0;
        }
        solve();
        analyze_addresses();
        propagate_memory_summaries();
        auto stacks=stack_analysis(),memory=memory_analysis();std::map<std::string,J> cfgs;
        for (auto& [fn,sig]:signatures) cfgs[fn]=cfg(fn);
        // Ограниченная сводка только для явно собранного non-FP наблюдения.
        // Используем уже проверенные прямые связи ABI. Неполные вызовы остаются unknown.
        std::map<std::string,J> observed;
        for (auto& [fn,sig]:signatures) if (!m.claims(fn,"nonfp.observer",revision,"pdgx").empty())
            observed[fn]=r.one(fn,"nonfp.observer","pdgx");
        for (auto& call:calls) {
            if (!observed.contains(call.at("caller").str())||!call.at("memory_summary_eligible").truth()) continue;
            auto callee=call.at("callee").str();
            if (!observed.contains(callee)||callee==call.at("caller").str()) continue;
            auto& target=observed.at(callee);
            if (target.get("status")!=J("bounded")||!target.get("calls").array()||
                !target.at("calls").arr().empty()||!target.get("returns").array()) continue;
            J widths=A();bool incomplete=false;
            for (auto& retrow:target.at("returns").arr()) {
                if (!retrow.get("width").integer()) incomplete=true;
                else widths.arr().push_back(retrow.at("width"));
            }
            auto& callee_rows=memory.at(callee);
            auto coverage=address_coverage.at(callee);
            call["callee_observation"]=O({{"complete_effects",false},
                {"return_width_bytes",!incomplete&&!widths.arr().empty()&&
                    std::ranges::all_of(widths.arr(),[&](const J& w){return w==widths.arr().front();})?
                    widths.arr().front():J()},
                {"unresolved_memory",coverage.get("unresolved")},
                {"parameter_access_count",uint64_t(callee_rows.arr().size())}});
        }
        // All consumed inputs are hashed, including operation/edge/type facts.
        auto source=m.source("semantic-flow",sha256(canonical(r.inputs)),"model:ssa-constraints",
            "analyze-ssa-abi-cfg","semantic-flow-v5");
        std::sort(r.proof.begin(),r.proof.end());r.proof.erase(std::unique(r.proof.begin(),r.proof.end()),r.proof.end());
        auto emit=[&](const std::string& id,std::string pred,J value) {
            std::set<std::string> proof;
            if (domains.contains(id)) proof=domains[id].proof;
            for (auto& [fact,v]:m.claims(id,"storage",revision,"pdgx")) proof.insert(fact);
            if (signatures.contains(id)) {
                for (auto& [fact,v]:m.claims(id,"semantics.signature",revision,"semantic-analysis")) proof.insert(fact);
                for (auto& op:ops) if (op.fn==id) proof.insert(op.id);
            }
            proof.insert("ssa-abi-constraints-not-engine-vote");
            m.observe(id,std::move(pred),std::move(value),{source,"/entities/"+id},"derived",
                std::vector<std::string>(proof.begin(),proof.end()),revision);
        };
        uint64_t proven=0;
        for (auto& [id,d]:domains) if (current_values.contains(id)&&complete[owners[id]]) {
            auto value=result(id);if (!value.get("value").null()) ++proven;
            if (m.entities.at(id).kind=="pcode-value") {
                value["definitions"]=strings(definitions_of[id]);value["uses"]=strings(uses_of[id]);
                value["storage"]=storage[id];
                emit(id,"semantics.def_use",value);
            }
        }
        uint64_t changed_slots=0,gained_types=0,lost_types=0;
        for (auto& [fn,sig]:signatures) {
            bool effect=false;
            auto with_local=[&](const std::string& id) {
                auto subject=signature_subject(id);
                auto current=result(subject),before=local_results[id];
                if (subject!=id) {
                    current["binding"]="windows-x64-abi-slot";current["engine_symbol"]=id;
                }
                current["local_value"]=before.get("value");
                if (before.get("value").null()&&!current.get("value").null()&&
                    current.get("state")==J("constraint-supported")&&
                    before.get("class_mask")==current.get("class_mask")&&
                    before.get("accepted_candidates")==current.get("accepted_candidates")) {
                    // A call edge/proof or a wider carrier alone isn't new
                    // evidence for the sole metadata type, especially unused args.
                    current["value"]=J();current["state"]="call-proof-without-new-type-constraint";
                    trace.record(fn,id,"call-proof-without-new-type-constraint",
                        O({{"local_widths",before.get("widths")},{"propagated_widths",current.get("widths")},
                            {"candidates",current.get("accepted_candidates")}}));
                }
                bool changed=current.get("value")!=before.get("value")||current.get("class_mask")!=before.get("class_mask");
                current["interprocedural_effect"]=changed;effect=effect||changed;
                if (changed) ++changed_slots;
                if (before.get("value").null()&&!current.get("value").null()) ++gained_types;
                if (!before.get("value").null()&&current.get("value").null()) ++lost_types;
                return current;
            };
            J args=A();for (auto& p:parameters[fn]) args.arr().push_back(p.empty()?result(fn+":missing"):with_local(p));
            auto ret_result=with_local(ret(fn));
            bool all_void=!returns[fn].empty();
            for (auto& op:ops) if (op.fn==fn&&op.code==10&&op.in.size()!=1) all_void=false;
            // No-value RETURN is not proof of void (tail/indirect calls may carry a result).
            ret_result["all_returns_without_value"]=all_void;
            bool opaque=false;for (auto& op:ops) if (op.fn==fn&&
                (op.code==7||op.code==8||op.code==9||op.code==6)) opaque=true;
            if (complete[fn]&&all_void&&!opaque&&sig.get("rizin").get("return_type")==J("void")&&
                sig.get("ghidra").get("return_type")==J("void")) {
                ret_result["value"]="void";ret_result["state"]="metadata-supported-leaf-void";
            }
            J arity=abi_valid[fn]?sig.get("ghidra").get("argument_count"):J();
            emit(fn,"semantics.refined_signature",O({{"return_type",ret_result},{"arguments",args},
                {"argument_count",arity},{"abi_validated",abi_valid[fn]},
                {"interprocedural_effect",effect},{"ghidra_extended",extended_signatures[fn]},
                {"argument_count_basis","abi-consistent-symbol-list-not-proof-of-unused-parameters"},
                {"variadic",nullptr},{"applied_to_decompiler",false}}));
            emit(fn,"semantics.cfg",cfgs[fn]);
            emit(fn,"semantics.stack",stacks[fn]);
            emit(fn,"semantics.memory_uses",memory[fn]);
            emit(fn,"semantics.address_coverage",address_coverage[fn]);
            emit(fn,"semantics.abi_slots",abi_slot_observations[fn]);
            J fn_calls=A();for (auto& call:calls) if (call.get("caller")==J(fn)) fn_calls.arr().push_back(call);
            emit(fn,"semantics.calls",fn_calls);
            emit(fn,"semantics.flow_limitations",limitations.contains(fn)?limitations[fn]:A());
            if (trace.enabled&&limitations.contains(fn)) for (auto& limitation:limitations[fn].arr()) {
                auto subject=limitation.get("operation").string()?limitation.at("operation").str():
                    limitation.get("parameter").string()?limitation.at("parameter").str():fn;
                trace.record(fn,subject,limitation.at("reason").str(),limitation);
            }
        }
        J stats=O({{"constraint_transfers",transfers},{"address_transfers",address_transfers},
            {"memory_summary_transfers",summary_transfers},{"memory_summary_rows_added",summary_rows},
            {"abi_fp_slots_recovered",abi_recovered},
            {"typed_values",proven},{"calls",uint64_t(calls.size())},
            {"interprocedural_changed_slots",changed_slots},{"interprocedural_gained_types",gained_types},
            {"interprocedural_lost_types",lost_types},
            {"propagated_calls",uint64_t(std::ranges::count_if(calls,[](auto& c){return c.get("propagation")==J(true);}))}});
        if (trace.enabled) stats["trace"]=trace.json();
        return stats;
    }
};
}

J analyze_semantics(Model& m,const std::string& revision,bool tracing) {
    if (std::ranges::find(m.revisions,revision)==m.revisions.end()) throw Error("Unknown revision");
    std::vector<Entity> functions;std::map<std::string,std::vector<Entity>> variables;
    for (auto& [id,e]:m.entities) {
        tick();if (e.kind=="function") functions.push_back(e);
        if (e.kind=="variable") variables[e.scope].push_back(e);
    }
    uint64_t count=0,conflicts=0,stack=0;
    for (auto& function:functions) {
        tick();Reader r{m,revision,{},A()};
        auto rz=r.one(function.id,"prototype.rizin","afsj");
        auto gh=r.one(function.id,"prototype.ghidra","pdgx");
        auto availability=r.one(function.id,"availability.pdgx","pdgx");
        bool ga=gh.object()&&availability.get("complete")==J(true);
        J ra=A(),args=A(),locals=A();std::map<uint64_t,J> by_index;
        bool contiguous=ga;uint64_t max_index=0;
        if (rz.get("arguments").array()) {
            uint64_t n=0;
            for (auto& a:rz.at("arguments").arr()) {
                if (n>=256) throw Error("Semantic parameter budget","resource-limit");
                ra.arr().push_back(O({{"index",n++},{"type",r.type(a.get("type"),"afsj")},
                    {"reported_location",a.get("reported_cc_location")}}));
            }
        }
        for (auto& v:variables[function.id]) {
            tick();
            auto channel=v.anchor.get("dialect")==J("ghidra-optimized-ssa")?"pdgx":"afvlj";
            auto storage=r.one(v.id,"storage",channel),argument=r.one(v.id,"argument",channel);
            auto index=r.one(v.id,"parameter_index",channel),type=r.type(r.one(v.id,"type",channel),channel);
            if (channel==std::string_view("pdgx")&&argument==J(true)) {
                if (!index.integer()||std::get<Number>(index.data).text.size()>3||
                    std::get<Number>(index.data).text.starts_with('-')||index.u64()>=256)
                    contiguous=false;
                else {
                    auto n=index.u64();max_index=std::max(max_index,n+1);
                    J row=O({{"index",n},{"type",type},{"storage",storage},{"variable",v.id}});
                    if (by_index.contains(n)) contiguous=false;else by_index[n]=row;
                }
            }
            bool is_stack=storage.get("space")==J("stack")||storage.get("type")==J("stack");
            if (is_stack) ++stack;
            locals.arr().push_back(O({{"variable",v.id},{"channel",channel},{"type",type},
                {"argument",argument},{"parameter_index",index},{"storage",storage},
                {"stack",is_stack},{"lifetime",nullptr}}));
        }
        contiguous=contiguous&&by_index.size()==max_index;
        for (auto& [index,row]:by_index) args.arr().push_back(row);
        J rv=O({{"available",rz.object()},{"return_type",r.type(rz.get("return_type"),"afsj")},
            {"arguments",ra},{"argument_count",rz.object()?J(uint64_t(ra.arr().size())):J()}});
        J gv=O({{"available",ga},{"return_type",ga?r.type(gh.get("return_type"),"pdgx"):J()},
            {"arguments",args},{"argument_count",contiguous?J(max_index):J()}});
        J result_args=A();size_t maximum=std::max(ra.arr().size(),size_t(max_index));
        for (size_t n=0;n<maximum;++n) {
            J a=n<ra.arr().size()?ra.arr()[n].get("type"):J();
            J b=by_index.contains(n)&&ga?by_index.at(n).get("type"):J();
            // Mismatched arity/order does not justify aligning argument positions.
            if (!rv.get("argument_count").null()&&rv.get("argument_count")==gv.get("argument_count"))
                result_args.arr().push_back(consensus(a,b));
            else result_args.arr().push_back(O({{"value",nullptr},{"state","unknown"}}));
        }
        auto ret=consensus(rv.get("return_type"),gv.get("return_type"));
        auto arity=consensus(rv.get("argument_count"),gv.get("argument_count"));
        if (ret.get("state")==J("conflict")||arity.get("state")==J("conflict")||
            std::ranges::any_of(result_args.arr(),[](auto& a){return a.get("state")==J("conflict");})) ++conflicts;
        J result=O({{"rizin",rv},{"ghidra",gv},{"consensus",O({{"return_type",ret},
            {"argument_count",arity},{"arguments",result_args}})},{"variadic",nullptr},{"applied_to_decompiler",false}});
        std::sort(r.proof.begin(),r.proof.end());
        r.proof.erase(std::unique(r.proof.begin(),r.proof.end()),r.proof.end());
        auto source=m.source("semantic-analysis",sha256(canonical(r.inputs)),"model:"+function.id,
            "analyze-existing-engine-types","semantic-types-v1");
        auto basis=r.proof;basis.push_back("engine-type-evidence-not-source-contract");
        m.observe(function.id,"semantics.signature",result,{source,"/signature"},"derived",basis,revision);
        // Keep SP-entry and Rizin frame-relative storage separate; no guessed rebasing/lifetimes.
        m.observe(function.id,"semantics.variables",locals,{source,"/variables"},"derived",basis,revision);
        ++count;
    }
    auto flow=Flow(m,revision,tracing).run();
    return O({{"functions",count},{"signature_conflicts",conflicts},{"stack_observations",stack},
        {"flow",flow},{"applied_to_decompiler",false},{"scope","ssa-abi-cfg-constraints"}});
}
}
