// SPDX-License-Identifier: MIT
#include "engine_refinement.hpp"
#include <optional>

namespace sbit {
namespace {
constexpr const char* profile="rizin-semantic-experimental-v1";
struct View {
    const Model& model;const std::string& revision;
    std::set<std::string> proof;
    J one(const std::string& subject,std::string_view predicate,std::string_view channel) {
        std::map<std::string,J> values;
        for (auto& [id,value]:model.claims(subject,predicate,revision,channel)) {
            tick();proof.insert(id);values[canonical(value)]=value;
        }
        return values.size()==1?values.begin()->second:J();
    }
};
bool identifier(const J& value) {
    if (!value.string()||value.str().empty()||value.str().size()>64) return false;
    auto alpha=[](char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||c=='_';};
    if (!alpha(value.str()[0])) return false;
    return std::ranges::all_of(value.str(),[&](char c){return alpha(c)||(c>='0'&&c<='9');});
}
std::string function_at(const Model& model,uint64_t address) {
    std::string result;
    for (auto& [id,e]:model.entities) {
        tick();if (e.kind!="function"||e.anchor.get("address")!=J(address)) continue;
        if (!result.empty()) throw Error("Ambiguous function identity");
        result=id;
    }
    return result;
}
std::string variable_type(View& view,const std::string& id) {
    auto type=view.one(id,"type","afvlj");
    if (!type.string()) return "";
    auto desc=view.one(type.str(),"description","afvlj");
    return desc.get("spelling").string()?desc.at("spelling").str():"";
}
J locals(View& view,const std::string& fn) {
    J result=A();
    for (auto& [id,e]:view.model.entities) if (e.kind=="variable"&&e.scope==fn&&e.anchor.get("dialect")==J("rizin")) {
        auto argument=view.one(id,"argument","afvlj");
        if (argument!=J(false)) continue;
        auto name=view.one(id,"name","afvlj"),storage=view.one(id,"storage","afvlj");
        if (!name.null()&&!storage.null()) result.arr().push_back(O({{"name",name},{"storage",storage},
            {"type",variable_type(view,id)}}));
    }
    sort_canonical(result.arr());return result;
}
J return_contract(View& view,const std::string& fn) {
    auto prototype=view.one(fn,"prototype.ghidra","pdgx");
    auto type=prototype.get("return_type");
    return O({{"model",prototype.get("model")},{"extrapop_bytes",prototype.get("extrapop_bytes")},
        {"storage",prototype.get("return_storage")},{"type",type.string()?
            view.one(type.str(),"description","pdgx"):J()}});
}
// Ограниченная проверка равенства bit-vector DAG, не algebra/SMT и не type solver.
// Только entry cells, constants и известные чистые integer P-code operations.
struct ExpressionKeys {
    View& view;const std::string& fn;
    std::map<std::string,std::vector<J>> definitions;
    std::map<std::string,std::string> memo;
    std::map<std::string,J> nodes;
    std::set<std::string> active;
    size_t visited=0;bool supported=true;
    ExpressionKeys(View& v,const std::string& f):view(v),fn(f) {
        for (auto& [id,e]:view.model.entities) if (e.kind=="pcode-op"&&
            view.model.entities.contains(e.scope)&&view.model.entities.at(e.scope).scope==fn) {
            auto op=view.one(id,"operation","pdgx");
            auto out=op.get("output");
            if (out.get("kind")==J("value")&&out.get("id").string())
                definitions[out.at("id").str()].push_back(op);
        }
    }
    static std::optional<uint64_t> unsigned_number(const J& value) {
        if (!value.integer()) return {};
        try {return value.u64();} catch (const Error&) {return {};}
    }
    std::string intern(J node) {
        auto key=sha256(canonical(node));
        if (nodes.contains(key)&&nodes.at(key)!=node) {supported=false;return "";}
        nodes[key]=std::move(node);return key;
    }
    std::string fail() {supported=false;return "";}
    std::string value(const std::string& id,size_t depth=0) {
        tick();if (!supported) return "";
        if (depth>32||++visited>256) return fail();
        if (memo.contains(id)) return memo.at(id);
        if (!view.model.entities.contains(id)) return fail();
        auto& e=view.model.entities.at(id);
        if (e.kind!="pcode-value"||e.scope!=fn||!active.insert(id).second) return fail();
        auto storage=view.one(id,"storage","pdgx");
        auto bytes=unsigned_number(storage.get("size_bytes"));
        if (!bytes||!*bytes||*bytes>8) return fail();
        auto& defs=definitions[id];std::string key;
        if (defs.empty()&&storage.get("space")==J("const")) {
            auto number=unsigned_number(storage.get("offset"));if (!number) return fail();
            uint64_t bits=*number;if (*bytes<8) bits&=(uint64_t(1)<<(*bytes*8))-1;
            key=intern(O({{"kind","constant"},{"bytes",*bytes},{"bits",bits}}));
        } else if (defs.empty()&&view.one(id,"input","pdgx")==J(true)) {
            if (storage.get("space")!=J("register")&&storage.get("space")!=J("stack")) return fail();
            if (!storage.get("offset").integer()||
                (storage.get("space")==J("stack")&&storage.get("basis")!=J("function-entry-sp")))
                return fail();
            if (storage.get("space")==J("register")&&
                (!unsigned_number(storage.get("offset"))||!storage.get("basis").null())) return fail();
            if (storage.get("space")==J("stack")) (void)storage.at("offset").i64();
            key=intern(O({{"kind","entry-cell"},{"space",storage.at("space")},
                {"offset",storage.at("offset")},{"bytes",*bytes},{"basis",storage.get("basis")}}));
        } else if (defs.size()==1&&view.one(id,"input","pdgx")==J(false)) {
            auto op=defs[0];auto code=unsigned_number(op.get("opcode_number"));
            auto inputs=op.get("inputs");
            if (!code||!inputs.array()||inputs.arr().empty()||inputs.arr().size()>2) return fail();
            J children=A();
            for (auto& in:inputs.arr()) {
                if (in.get("kind")!=J("value")||!in.get("id").string()) return fail();
                auto child=value(in.at("id").str(),depth+1);
                if (child.empty()) return fail();
                children.arr().push_back(child);
            }
            auto first=nodes.at(children.arr()[0].str());
            auto inbytes=unsigned_number(first.get("bytes"));if (!inbytes) return fail();
            if ((*code==1||*code==64)&&children.arr().size()==1&&*inbytes==*bytes)
                key=children.arr()[0].str(); // COPY/CAST сохраняют bits, не source types.
            else if (*code==63&&children.arr().size()==2) {
                auto offset=nodes.at(children.arr()[1].str());
                if (offset.get("kind")!=J("constant")) return fail();
                auto start=unsigned_number(offset.get("bits"));
                if (!start||*start>*inbytes||*bytes>*inbytes-*start) return fail();
                // SUBPIECE entry register/stack cell в little endian — точный byte slice.
                if (first.get("kind")==J("entry-cell")) {
                    if (first.get("space")==J("register")) {
                        auto loc=unsigned_number(first.get("offset"));
                        if (!loc||*loc>UINT64_MAX-*start) return fail();
                        first["offset"]=*loc+*start;
                    } else {
                        int64_t loc=first.at("offset").i64();
                        if (loc>INT64_MAX-int64_t(*start)) return fail();
                        first["offset"]=loc+int64_t(*start);
                    }
                    first["bytes"]=*bytes;key=intern(first);
                } else key=intern(O({{"kind","operation"},{"opcode",*code},{"bytes",*bytes},{"inputs",children}}));
            } else {
                bool extend=(*code==17||*code==18)&&children.arr().size()==1&&*inbytes<*bytes;
                bool unary=(*code==24||*code==25)&&children.arr().size()==1&&*inbytes==*bytes;
                bool binary=(*code==19||*code==20||(*code>=26&&*code<=32))&&children.arr().size()==2&&
                    *inbytes==*bytes;
                if (binary) {
                    auto other=unsigned_number(nodes.at(children.arr()[1].str()).get("bytes"));
                    if (!other||((*code<29||*code>31)&&*other!=*bytes)) binary=false;
                }
                if (!extend&&!unary&&!binary) return fail();
                key=intern(O({{"kind","operation"},{"opcode",*code},{"bytes",*bytes},{"inputs",children}}));
            }
        } else return fail();
        active.erase(id);memo[id]=key;return key;
    }
    J fingerprint(const std::string& id) {
        auto key=value(id);if (!supported) return J();
        std::set<std::string> reachable;std::vector<std::string> pending={key};J descriptions=A();
        while (!pending.empty()) {
            tick();auto current=pending.back();pending.pop_back();
            if (!reachable.insert(current).second) continue;
            auto node=nodes.at(current);descriptions.arr().push_back(O({{"key",current},{"node",node}}));
            if (node.get("inputs").array())
                for (auto& child:node.at("inputs").arr()) pending.push_back(child.str());
        }
        sort_canonical(descriptions.arr());
        return O({{"root",key},{"nodes",descriptions}});
    }
    J parameter(const std::string& variable) {
        std::set<std::string> roots;
        for (auto& [id,e]:view.model.entities) if (e.kind=="pcode-value"&&e.scope==fn&&
            view.one(id,"input","pdgx")==J(true)&&view.one(id,"variable","pdgx")==J(variable)&&
            view.one(id,"storage","pdgx").get("size_bytes")==J(8)) roots.insert(id);
        if (roots.size()!=1) {fail();return J();}
        return fingerprint(*roots.begin());
    }
};
J memory_contract(View& view,const std::string& fn) {
    ExpressionKeys expressions(view,fn);
    auto project=[&](J rows) {
        if (!rows.array()) {expressions.fail();return J();}
        for (auto& row:rows.arr()) {
            if (!row.object()) {expressions.fail();continue;}
            if (row.get("root_kind")==J("parameter")&&row.get("root").string()) {
                auto root=expressions.parameter(row.at("root").str());
                row["root"]=root;row["parameter"]=root;
            } else if (row.get("root_kind")==J("stack")&&row.get("root")==J(fn)) {
                row["root"]=O({{"kind","function-entry-stack"}});
            } else expressions.fail();
            if (!row.get("index_terms").array()) expressions.fail();
            else {
                for (auto& term:row["index_terms"].arr()) {
                    if (!term.get("value").string()) {expressions.fail();continue;}
                    term["value"]=expressions.fingerprint(term.at("value").str());
                }
                sort_canonical(row["index_terms"].arr());
            }
            if (!row.get("operation").string()) expressions.fail();
            else {
                auto site=view.one(row.at("operation").str(),"machine_address","pdgx");
                if (!site.integer()) expressions.fail();
                row["machine_address"]=site;
            }
            row.obj().erase("proof");row.obj().erase("operation");row.obj().erase("address_value");
        }
        sort_canonical(rows.arr());return rows;
    };
    auto stack=view.one(fn,"semantics.stack","semantic-flow");
    auto result=O({{"schema","bounded-bitvector-expression-v1"},
        {"coverage",view.one(fn,"semantics.address_coverage","semantic-flow")},
        {"parameter_accesses",project(view.one(fn,"semantics.memory_uses","semantic-flow"))},
        {"stack_accesses",project(stack.get("memory_accesses"))}});
    result["expressions_supported"]=expressions.supported;
    return result;
}
}
J plan_engine_refinement(const Model& model,uint64_t address,const std::string& revision,const J& context) {
    if (std::ranges::find(model.revisions,revision)==model.revisions.end()) throw Error("Unknown revision");
    View v{model,revision,{}};
    J plan=O({{"schema","native-engine-refinement-v1"},{"profile",profile},
        {"policy","rizin-parameter-unlock-v3"},
        {"binary_sha256",model.context.get("binary_sha256")},{"address",address},{"revision",revision},
        {"engine_context",context},{"actions",A()},{"required_fp_slots",A()},{"status","abstain"},{"reasons",A()}});
    auto abstain=[&](const char* reason) {plan["reasons"].arr().push_back(reason);return plan;};
    auto fn=function_at(model,address);if (fn.empty()) return abstain("function-not-observed");
    plan["function"]=fn;
    auto signature=v.one(fn,"semantics.signature","semantic-analysis");
    plan["engine_signature_before"]=signature.get("ghidra");
    plan["function_name_before"]=v.one(fn,"name","afij");
    if (context.get("binary_sha256")!=model.context.get("binary_sha256")||
        model.context.get("architecture")!=J("x86")||model.context.get("bits")!=J(64)||
        model.context.get("byte_order")!=J("little")||
        context.get("format")!=J("pe")||context.get("language")!=J("x86:LE:64:default:windows")||
        context.get("calling_convention")!=J("ms")||context.get("fresh_baseline")!=J(true)||
        context.get("pdb_loaded")!=J(false)) return abstain("unsupported-or-untrusted-engine-context");
    if (v.one(fn,"availability.pdgx","pdgx").get("complete")!=J(true))
        return abstain("incomplete-ghidra-snapshot");
    if (signature.get("rizin").get("return_type")!=J("void"))
        return abstain("nondefault-rizin-prototype-preserved");
    plan["return_contract_before"]=return_contract(v,fn);
    if (!plan.at("return_contract_before").get("type").object())
        return abstain("return-contract-not-observed");
    plan["required_return"]=signature.get("ghidra").get("return_type");
    auto slots=v.one(fn,"semantics.abi_slots","semantic-flow");
    if (!slots.array()) return abstain("no-proven-abi-slots");
    for (auto& slot:slots.arr()) {
        if (!slot.get("index").integer()||slot.at("index").u64()>=4||
            slot.get("basis")!=J("windows-x64-positional-scalar-fp-input")||
            (slot.get("value")!=J("float32")&&slot.get("value")!=J("float64"))) continue;
        plan["required_fp_slots"].arr().push_back(O({{"index",slot.at("index")},{"type",slot.at("value")}}));
    }
    if (plan.at("required_fp_slots").arr().empty()) return abstain("no-proven-abi-slots");
    // First integration is deliberately leaf-only; do not unlock callee/caller
    // prototypes or turn an incomplete callgraph into a source signature.
    for (auto& [id,e]:model.entities) if (e.kind=="pcode-op"&&model.entities.contains(e.scope)&&
        model.entities.at(e.scope).scope==fn) {
        auto code=v.one(id,"operation","pdgx").get("opcode_number");
        if (code==J(6)||code==J(7)||code==J(8)||code==J(9)) return abstain("non-leaf-function-not-supported");
    }
    std::set<std::string> names,registers;
    std::set<std::string> source_hashes;
    for (auto& [id,e]:model.entities) if (e.kind=="variable"&&e.scope==fn&&e.anchor.get("dialect")==J("rizin")&&
        v.one(id,"argument","afvlj")==J(true)) {
        auto name=v.one(id,"name","afvlj"),storage=v.one(id,"storage","afvlj");
        auto type=variable_type(v,id);
        auto reg=storage.get("reg");
        bool supported=storage.get("type")==J("reg")&&
            (reg==J("rcx")||reg==J("rdx")||reg==J("r8")||reg==J("r9"))&&
            (type=="int64_t"||type=="uint64_t"||type=="long long unsigned int"||type=="long long");
        if (!identifier(name)||!names.insert(name.str()).second||!supported)
            return abstain("binding-not-a-supported-auto-integer-register-argument");
        if (!registers.insert(canonical(storage)).second||names.size()>4) return abstain("ambiguous-register-bindings");
        for (auto& [fact,value]:model.claims(id,"storage",revision,"afvlj")) {
            for (auto& version:model.facts.at(fact).versions()) if (version.revision==revision)
                for (auto& claim:version.claims) for (auto& evidence:claim.evidence)
                    source_hashes.insert(model.sources.at(evidence.source.str()).at("raw_sha256").str());
        }
        plan["actions"].arr().push_back(O({{"kind","unlock-auto-parameter-binding"},{"name",name},
            {"storage",storage},{"type",type},{"variable",id}}));
    }
    if (plan.at("actions").arr().empty()) return abstain("no-parameter-bindings-to-unlock");
    if (source_hashes.size()!=1||!context.get("afvlj_sha256").string()||
        *source_hashes.begin()!=context.at("afvlj_sha256").str()) return abstain("variable-snapshot-hash-mismatch");
    // Require a genuine conflicting/missing binding for at least one proven FP
    // slot; otherwise retain already compatible engine metadata.
    bool conflict=false;
    for (auto& slot:slots.arr()) if (slot.get("engine_symbol").string()&&slot.get("ssa_input").string()) {
        auto reported=v.one(slot.at("engine_symbol").str(),"storage","pdgx");
        auto actual=v.one(slot.at("ssa_input").str(),"storage","pdgx");
        if (reported.get("space")!=actual.get("space")||reported.get("offset")!=actual.get("offset")) conflict=true;
    }
    if (!conflict) return abstain("no-abi-binding-conflict");
    plan["locals_before"]=locals(v,fn);
    plan["memory_contract_before"]=memory_contract(v,fn);
    auto coverage=plan.at("memory_contract_before").get("coverage");
    if (!coverage.object()||coverage.get("unresolved")!=J(0)) return abstain("unresolved-memory-effects");
    if (plan.at("memory_contract_before").get("expressions_supported")!=J(true))
        return abstain("unsupported-memory-expression");
    J machine=A();
    for (auto& [id,e]:model.entities) if (e.kind=="instruction"&&v.one(id,"observed_in","aoj")==J(fn)) {
        auto bytes=v.one(id,"bytes","aoj"),size=v.one(id,"size","aoj");
        if (!bytes.string()||bytes.str().empty()||!size.integer()) return abstain("incomplete-machine-byte-observation");
        machine.arr().push_back(O({{"instruction",id},{"bytes",bytes},{"size",size}}));
    }
    if (machine.arr().empty()) return abstain("missing-machine-byte-observations");
    plan["machine_before"]=machine;
    plan["proof"]=strings(std::vector<std::string>(v.proof.begin(),v.proof.end()));
    plan["status"]="candidate";
    plan["source_arity_asserted"]=false;
    plan["plan_sha256"]=sha256(canonical(plan));
    return plan;
}
J verify_engine_refinement(const Model& model,const J& plan,const std::string& revision) {
    if (std::ranges::find(model.revisions,revision)==model.revisions.end()) throw Error("Unknown revision");
    View v{model,revision,{}};J checks=A();
    auto fail=[&](const char* reason){return O({{"accepted",false},{"reason",reason},{"checks",checks}});};
    if (plan.get("schema")!=J("native-engine-refinement-v1")||plan.get("status")!=J("candidate")||
        plan.get("binary_sha256")!=model.context.get("binary_sha256")||!plan.get("address").integer()||
        !plan.get("revision").string()||!plan.get("required_fp_slots").array()||
        plan.at("required_fp_slots").arr().empty()||plan.at("required_fp_slots").arr().size()>4)
        return fail("invalid-plan-or-image");
    auto expected=plan_engine_refinement(model,plan.at("address").u64(),plan.at("revision").str(),plan.get("engine_context"));
    if (expected.get("status")!=J("candidate")||expected!=plan) return fail("plan-does-not-match-original-evidence");
    auto fn=function_at(model,plan.at("address").u64());if (fn.empty()) return fail("function-not-observed");
    if (v.one(fn,"availability.pdgx","pdgx").get("complete")!=J(true)) return fail("incomplete-engine-result");
    if (v.one(fn,"name","afij")!=plan.get("function_name_before")) return fail("function-name-changed");
    if (return_contract(v,fn)!=plan.get("return_contract_before")) return fail("return-contract-changed");
    if (memory_contract(v,fn)!=plan.get("memory_contract_before")) return fail("memory-observations-changed");
    for (auto& item:plan.at("machine_before").arr()) {
        auto id=item.at("instruction").str();
        if (v.one(id,"bytes","aoj")!=item.at("bytes")||v.one(id,"size","aoj")!=item.at("size")||
            v.one(id,"observed_in","aoj")!=J(fn)) return fail("machine-byte-observations-changed");
    }
    auto gh=v.one(fn,"semantics.signature","semantic-analysis").get("ghidra");
    if (gh.get("return_type")!=plan.get("required_return")||!gh.get("arguments").array())
        return fail("floating-return-or-arguments-not-preserved");
    for (auto& slot:plan.at("required_fp_slots").arr()) {
        bool bound=false;
        auto location=O({{"space","register"},
            {"offset",0x1200+0x40*slot.at("index").u64()},
            {"size_bytes",slot.at("type")==J("float64")?8:4},{"basis",nullptr}});
        for (auto& arg:gh.at("arguments").arr()) if (arg.get("index")==slot.get("index")&&
            arg.get("type")==slot.at("type")&&arg.get("storage").get("space")==location.get("space")&&
            arg.get("storage").get("offset")==location.get("offset")&&
            arg.get("storage").get("basis")==location.get("basis")&&
            arg.get("variable").string()) {
            auto variable=arg.at("variable").str();
            for (auto& [id,e]:model.entities) if (e.kind=="pcode-value"&&e.scope==fn&&
                v.one(id,"input","pdgx")==J(true)&&v.one(id,"variable","pdgx")==J(variable)) {
                auto storage=v.one(id,"storage","pdgx");
                if (storage==location) bound=true;
            }
        }
        checks.arr().push_back(O({{"slot",slot.get("index")},{"storage",location},
            {"type",slot.at("type")},{"ssa_input_bound_to_parameter",bound}}));
        if (!bound) return fail("fp-slot-not-bound-to-real-ssa-input");
    }
    if (locals(v,fn)!=plan.get("locals_before")) return fail("unrelated-local-metadata-changed");
    return O({{"accepted",true},{"checks",checks},{"source_equivalence_proven",false},
        {"engine_signature_after",gh},{"scope","engine-fp-parameter-binding-not-text-substitution"}});
}
namespace {
// Неизвестная ширина в typeref разрешена только для явно известных имён.
bool carrier_type(View& v,const J& arg) {
    if (!arg.get("variable").string()) return false;
    auto storage=arg.get("storage"),size=storage.get("size_bytes");
    if (storage.get("space")!=J("register")||(!size.null()&&size!=J(8))) return false;
    auto type=v.one(arg.at("variable").str(),"type","pdgx");
    if (!type.string()) return false;
    auto desc=v.one(type.str(),"description","pdgx").get("description");
    auto attrs=desc.get("attributes"),bytes=attrs.get("size"),kind=attrs.get("metatype");
    if (!bytes.null()&&bytes!=J(8)) return false;
    if (kind==J("ptr")) {
        auto children=desc.get("children");
        if (bytes!=J(8)||!children.array()||children.arr().size()!=1) return false;
        auto base=children.arr()[0].get("attributes");
        // RizinArchitecture::buildTypegrp регистрирует undefined как TYPE_UNKNOWN, 1 байт.
        return children.arr()[0].get("encoding")==J("typeref")&&base.get("name")==J("undefined")&&
            base.get("metatype").null()&&(base.get("size").null()||base.get("size")==J(1));
    }
    if (!kind.null()&&kind!=J("int")&&kind!=J("uint")&&kind!=J("unknown")) return false;
    return arg.get("type")==J("uint64")||arg.get("type")==J("int64")||
        attrs.get("name")==J("undefined8");
}
J nonfp_surface(View& v,const std::string& fn) {
    J rows=A();
    for (auto& [id,fact]:v.model.facts) {
        tick();
        if (fact.channel!="aoj"&&fact.channel!="afbj"&&fact.channel!="afvlj"&&fact.channel!="afsj") continue;
        auto entity=v.model.entities.find(fact.subject.str());
        if (entity==v.model.entities.end()) continue;
        bool instruction=entity->second.kind=="instruction"&&
            v.one(entity->first,"observed_in","aoj")==J(fn);
        if (entity->second.scope!=fn&&entity->first!=fn&&!instruction) continue;
        if (v.model.claims(fact.subject.str(),fact.predicate,v.revision,fact.channel).empty()) continue;
        auto value=v.one(fact.subject.str(),fact.predicate,fact.channel);
        rows.arr().push_back(O({{"subject",fact.subject.str()},{"predicate",fact.predicate},
            {"channel",fact.channel},{"value",value}}));
    }
    sort_canonical(rows.arr());return rows;
}
}
J plan_nonfp_refinement(const Model& model,uint64_t address,const std::string& revision,const J& context) {
    if (std::ranges::find(model.revisions,revision)==model.revisions.end()) throw Error("Unknown revision");
    View v{model,revision,{}};
    J plan=O({{"schema","native-nonfp-refinement-v2"},{"policy","native-nonfp-address-v2"},
        {"binary_sha256",model.context.get("binary_sha256")},{"address",address},{"revision",revision},
        {"engine_context",context},{"status","abstain"},{"actions",A()},{"reasons",A()}});
    auto stop=[&](const char* reason){plan["reasons"].arr().push_back(reason);return plan;};
    auto fn=function_at(model,address);if (fn.empty()) return stop("function-not-observed");
    if (context.get("binary_sha256")!=model.context.get("binary_sha256")||
        model.context.get("architecture")!=J("x86")||model.context.get("bits")!=J(64)||
        model.context.get("byte_order")!=J("little")||context.get("format")!=J("pe")||
        context.get("language")!=J("x86:LE:64:default:windows")||
        context.get("calling_convention")!=J("ms")||context.get("fresh_baseline")!=J(true)||
        context.get("pdb_loaded")!=J(false)) return stop("unsupported-or-untrusted-engine-context");
    if (v.one(fn,"availability.pdgx","pdgx").get("complete")!=J(true))
        return stop("incomplete-ghidra-snapshot");
    auto signature=v.one(fn,"semantics.signature","semantic-analysis");
    if (signature.get("rizin").get("return_type")!=J("void")) return stop("nondefault-prototype-preserved");
    for (auto& [id,e]:model.entities) if (e.kind=="pcode-op"&&model.entities.contains(e.scope)&&
        model.entities.at(e.scope).scope==fn) {
        auto code=v.one(id,"operation","pdgx").get("opcode_number");
        if (code==J(6)||code==J(7)||code==J(8)||code==J(9)) return stop("non-leaf-or-opaque-function");
    }
    auto memory=v.one(fn,"semantics.memory_uses","semantic-flow");
    auto coverage=v.one(fn,"semantics.address_coverage","semantic-flow");
    if (!coverage.object()||coverage.get("unresolved")!=J(0)) return stop("unresolved-memory-effects");
    if (!memory.array()||memory.arr().empty()) return stop("no-proven-parameter-address-use");
    plan["memory_before"]=memory_contract(v,fn);
    if (plan.at("memory_before").get("expressions_supported")!=J(true))
        return stop("unsupported-memory-expression");
    std::set<std::string> roots;
    for (auto& row:memory.arr()) {
        if (row.get("direct_observation")!=J(true)||row.get("expression_exact")!=J(true)||
            row.get("root_is_address_use_not_declared_pointer")!=J(true)||
            !row.get("parameter").string()) return stop("inexact-or-indirect-address-evidence");
        roots.insert(row.at("parameter").str());
    }
    uint64_t mask=0;std::set<std::string> hashes;
    auto args=signature.get("ghidra").get("arguments");
    if (!args.array()) return stop("missing-engine-arguments");
    for (auto& root:roots) {
        J input;
        for (auto& [id,e]:model.entities) if (e.kind=="pcode-value"&&e.scope==fn&&
            v.one(id,"input","pdgx")==J(true)&&v.one(id,"variable","pdgx")==J(root)) {
            auto storage=v.one(id,"storage","pdgx");
            if (storage.get("space")==J("register")&&storage.get("size_bytes")==J(8)) {
                if (!input.null()) return stop("ambiguous-input-carrier");
                input=storage;
            }
        }
        if (input.null()) return stop("missing-pointer-width-entry-carrier");
        static const std::vector<std::pair<std::string,uint64_t>> regs={{"rcx",8},{"rdx",16},{"r8",128},{"r9",136}};
        std::string reg;uint64_t bit=0;
        for (size_t i=0;i<regs.size();++i) if (input.get("offset")==J(regs[i].second)) {reg=regs[i].first;bit=uint64_t(1)<<i;}
        if (reg.empty()) return stop("non-abi-register-carrier");
        bool matched=false;
        for (auto& [id,e]:model.entities) if (e.kind=="variable"&&e.scope==fn&&
            e.anchor.get("dialect")==J("rizin")&&v.one(id,"argument","afvlj")==J(true)) {
            auto storage=v.one(id,"storage","afvlj");
            if (storage.get("type")!=J("reg")||storage.get("reg")!=J(reg)) continue;
            auto name=v.one(id,"name","afvlj");auto type=variable_type(v,id);
            if (matched||!identifier(name)||(type!="int64_t"&&type!="uint64_t"&&
                type!="long long unsigned int"&&type!="long long")) return stop("unsupported-auto-binding");
            size_t bound=0;
            for (auto& arg:args.arr()) if (arg.get("variable")==J(root)&&
                arg.get("storage").get("offset")==input.get("offset")) {
                if (!carrier_type(v,arg)) return stop("argument-carrier-type-mismatch");
                ++bound;
            }
            if (bound!=1) return stop("engine-symbol-not-bound-to-entry-carrier");
            for (auto& [fact,value]:model.claims(id,"storage",revision,"afvlj"))
                for (auto& version:model.facts.at(fact).versions()) if (version.revision==revision)
                    for (auto& claim:version.claims) for (auto& evidence:claim.evidence)
                        hashes.insert(model.sources.at(evidence.source.str()).at("raw_sha256").str());
            plan["actions"].arr().push_back(O({{"kind","byte-address-carrier"},
                {"name",name},{"storage",storage},{"type",type},{"engine_variable",root}}));
            matched=true;mask|=bit;
        }
        if (!matched) return stop("no-matching-auto-binding");
    }
    if (hashes.size()!=1||!context.get("afvlj_sha256").string()||
        *hashes.begin()!=context.at("afvlj_sha256").str()) return stop("variable-snapshot-hash-mismatch");
    size_t instructions=0;
    for (auto& [id,e]:model.entities) if (e.kind=="instruction"&&v.one(id,"observed_in","aoj")==J(fn)) {
        auto bytes=v.one(id,"bytes","aoj"),size=v.one(id,"size","aoj");
        if (!bytes.string()||bytes.str().empty()||!size.integer()) return stop("incomplete-machine-bytes");
        ++instructions;
    }
    if (!instructions) return stop("missing-machine-bytes");
    auto effects=v.one(fn,"nonfp.effects","pdgx");
    if (!effects.object()) return stop("unsupported-or-missing-ordered-ssa");
    plan["effects_sha256"]=sha256(canonical(effects));
    plan["mask"]=mask;plan["return_before"]=return_contract(v,fn);
    if (!plan.at("return_before").get("type").object()) return stop("return-contract-not-observed");
    plan["arguments_before"]=args;plan["surface_before"]=nonfp_surface(v,fn);
    plan["locals_before"]=locals(v,fn);
    plan["function_name_before"]=v.one(fn,"name","afij");
    plan["source_type_asserted"]=false;plan["source_arity_asserted"]=false;
    plan["proof"]=strings(std::vector<std::string>(v.proof.begin(),v.proof.end()));
    plan["status"]="candidate";plan["plan_sha256"]=sha256(canonical(plan));return plan;
}
J verify_nonfp_refinement(const Model& model,const J& plan,const std::string& revision) {
    View v{model,revision,{}};
    auto fail=[](const char* reason){return O({{"accepted",false},{"reason",reason}});};
    if (plan.get("schema")!=J("native-nonfp-refinement-v2")||plan.get("status")!=J("candidate")||
        !plan.get("address").integer()||!plan.get("revision").string()) return fail("invalid-plan");
    auto expected=plan_nonfp_refinement(model,plan.at("address").u64(),plan.at("revision").str(),plan.get("engine_context"));
    if (expected!=plan) return fail("plan-does-not-match-original-evidence");
    if (revision==plan.at("revision").str()) return fail("distinct-candidate-revision-required");
    auto fn=function_at(model,plan.at("address").u64());
    if (fn.empty()||v.one(fn,"availability.pdgx","pdgx").get("complete")!=J(true))
        return fail("incomplete-engine-result");
    if (v.one(fn,"name","afij")!=plan.get("function_name_before")) return fail("function-name-changed");
    if (nonfp_surface(v,fn)!=plan.get("surface_before")) return fail("machine-cfg-or-rizin-metadata-changed");
    if (return_contract(v,fn)!=plan.get("return_before")) return fail("return-contract-changed");
    if (memory_contract(v,fn)!=plan.get("memory_before")) return fail("memory-contract-changed-or-unsupported");
    if (locals(v,fn)!=plan.get("locals_before")) return fail("locals-changed");
    auto before=plan.get("arguments_before");
    auto after=v.one(fn,"semantics.signature","semantic-analysis").get("ghidra").get("arguments");
    if (!after.array()||after.arr().size()!=before.arr().size()) return fail("argument-count-changed");
    for (size_t i=0;i<before.arr().size();++i) {
        auto a=after.arr()[i],b=before.arr()[i];bool selected=false;
        for (auto& action:plan.at("actions").arr()) if (action.get("engine_variable")==b.get("variable")) selected=true;
        if (selected) {
            if (!carrier_type(v,a)) return fail("argument-carrier-type-mismatch");
            a.obj().erase("type");b.obj().erase("type");
        }
        if (a!=b) return fail("argument-storage-or-unselected-type-changed");
    }
    auto effects=v.one(fn,"nonfp.effects","pdgx");
    if (!effects.object()||J(sha256(canonical(effects)))!=plan.get("effects_sha256"))
        return fail("effects-changed-or-unsupported");
    auto again=plan_nonfp_refinement(model,plan.at("address").u64(),revision,plan.at("engine_context"));
    if (again.get("status")!=J("candidate")||again.get("actions")!=plan.get("actions")||
        again.get("mask")!=plan.get("mask")) return fail("candidate-no-longer-eligible");
    return O({{"accepted",true},{"source_equivalence_proven",false},
        {"scope","address-carrier-ordered-ssa-and-bounded-memory-v2"}});
}
}
