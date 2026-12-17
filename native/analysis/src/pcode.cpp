// SPDX-License-Identifier: MIT
#include "importer.hpp"
#include "allocation_profile.hpp"
#include "expat.h"
#include <memory>

namespace sbit {
namespace {
constexpr const char* dialect="ghidra-optimized-ssa";
struct Node {
    std::string tag;
    J attrs=O({});
    std::vector<std::unique_ptr<Node>> children;
    J get(std::string_view name) const {return attrs.get(name);}
    Node* find(std::string_view path) const {
        auto slash=path.find('/');
        auto name=path.substr(0,slash);
        for (auto& c:children) if (c->tag==name)
            return slash==std::string_view::npos?c.get():c->find(path.substr(slash+1));
        return nullptr;
    }
    std::vector<Node*> all(std::string_view path) const {
        std::vector<Node*> result;auto slash=path.find('/');auto name=path.substr(0,slash);
        for (auto& c:children) if (c->tag==name) {
            if (slash==std::string_view::npos) result.push_back(c.get());
            else {auto more=c->all(path.substr(slash+1));result.insert(result.end(),more.begin(),more.end());}
        }return result;
    }
};
struct Xml {
#ifdef SBIT_ALLOCATION_PROFILE
    static XML_Parser create() {
        XML_Memory_Handling_Suite hooks{profile_malloc,profile_realloc,profile_free};
        return XML_ParserCreate_MM(nullptr,&hooks,"}");
    }
    XML_Parser parser=create();
#else
    XML_Parser parser=XML_ParserCreateNS(nullptr,'}');
#endif
    std::unique_ptr<Node> root;
    std::vector<Node*> stack;
    size_t nodes=0;
    std::exception_ptr error;
    Xml() {if (!parser) throw std::bad_alloc();}
    ~Xml() {XML_ParserFree(parser);}
    void fail() {error=std::current_exception();XML_StopParser(parser,XML_FALSE);}
    static std::string name(const char* x) {
        std::string s=x;if (s.find('}')!=std::string::npos) s="{"+s;return s;
    }
    static void XMLCALL start(void* user,const char* tag,const char** attrs) noexcept {
        auto& self=*static_cast<Xml*>(user);
        try {
            tick();
            if (self.stack.size()>128||++self.nodes>150000) throw Error("pdgx XML budget exceeded");
            auto node=std::make_unique<Node>();node->tag=name(tag);
            for (size_t n=0;attrs[n];n+=2) node->attrs[name(attrs[n])]=attrs[n+1];
            auto ptr=node.get();
            if (self.stack.empty()) self.root=std::move(node);
            else self.stack.back()->children.push_back(std::move(node));
            self.stack.push_back(ptr);
        } catch (...) {self.fail();}
    }
    static void XMLCALL end(void* user,const char*) noexcept {
        auto& self=*static_cast<Xml*>(user);
        if (!self.stack.empty()) self.stack.pop_back();
    }
    static void XMLCALL doctype(void* user,const char*,const char*,const char*,int) noexcept {
        auto& self=*static_cast<Xml*>(user);
        try {throw Error("DTD/entities are not allowed in observation XML");} catch (...) {self.fail();}
    }
    std::unique_ptr<Node> parse_xml(const std::string& raw) {
        AllocationScope scope(AllocationPhase::xml);
        // Also recognize ASCII declaration tokens in UTF-16/32 before Expat's
        // encoding negotiation. Conservative rejection is intentional for DTDs.
        std::string upper;upper.reserve(raw.size());
        for (unsigned char c:raw) if (c) upper+=char(std::toupper(c));
        if (upper.find("<!DOCTYPE")!=std::string::npos||upper.find("<!ENTITY")!=std::string::npos)
            throw Error("DTD/entities are not allowed in observation XML");
        XML_SetUserData(parser,this);XML_SetElementHandler(parser,start,end);
        XML_SetStartDoctypeDeclHandler(parser,doctype);
        XML_SetParamEntityParsing(parser,XML_PARAM_ENTITY_PARSING_NEVER);
        // Feed bounded pieces so cancellation/deadlines also interrupt long text nodes.
        for (size_t offset=0;offset<raw.size()||offset==0;offset+=4096) {
            tick();size_t size=std::min(size_t(4096),raw.size()-offset);
            auto ok=XML_Parse(parser,raw.data()+offset,int(size),offset+size==raw.size());
            if (error) std::rethrow_exception(error);
            if (!ok) {
                std::string msg=XML_ErrorString(XML_GetErrorCode(parser));
                throw Error("pdgx XML: "+msg+": line "+std::to_string(XML_GetCurrentLineNumber64(parser))+
                            ", column "+std::to_string(XML_GetCurrentColumnNumber64(parser)));
            }if (offset+size==raw.size()) break;
        }return std::move(root);
    }
};
J attr(Node* n,std::string_view key) {return n?n->get(key):J();}
std::string ref(const J& value) {return canonical(value);}
J storage(Node* n,const J& bits) {
    if (!n) return unknown("storage unavailable");
    J space=n->get("space"),offset=integer(n->get("offset"));
    if (space==J("stack")&&!offset.null()&&(bits==J(32)||bits==J(64))) {
        // Ghidra encodes signed stack offsets as image-width unsigned addresses.
        if (!std::get<Number>(offset.data).text.starts_with('-')) {
            uint64_t x=offset.u64(),width=bits.u64();
            if (width==32&&x>=(1ull<<31))
                offset=x>=(1ull<<32)?J(x-(1ull<<32)):J(-int64_t((1ull<<32)-x));
            if (width==64&&x>=(1ull<<63))
                offset=Number{"-"+std::to_string(UINT64_MAX-x+1),false};
        }
    }
    return O({{"space",space},{"offset",space==J("unique")?J():offset},
              {"size_bytes",integer(n->get("size"))},{"basis",space==J("stack")?J("function-entry-sp"):J()}});
}
J ranges(Node* n) {
    J result=A();
    if (n) for (auto r:n->all("range")) result.arr().push_back(O({{"space",r->get("space")},
        {"first",integer(r->get("first"))},{"last_instruction_address",integer(r->get("last"))}}));
    sort_canonical(result.arr());return result;
}
#include "nonfp_graph.inc"
struct Pcode {
    Importer& i;const Artifact& a;Model& m;
    std::map<std::string,std::string> block_ids,op_ids,var_ids,symbol_ids,locations;
    std::map<const Node*,std::string> paths;
    std::map<std::string,J> value_locations;
    struct Operation {std::string id;Node* node;J machine;};
    Pcode(Importer& importer,const Artifact& artifact):i(importer),a(artifact),m(i.m) {}
    std::string path(Node* n,std::string fallback) const {
        auto p=paths.find(n);return p==paths.end()?fallback:p->second;
    }
    Evidence evidence(std::string selector) {return i.evidence(a,std::move(selector));}
    std::string emit(const std::string& subject,std::string pred,J value,std::string selector,
                     std::vector<std::string> basis={"pdgx-field-preserved"}) {
        if (!selector.starts_with("/result"))
            selector=(locations.contains(subject)?locations.at(subject):selector)+"::"+pred;
        return i.emit(subject,std::move(pred),std::move(value),evidence(selector),"inferred",std::move(basis));
    }
    J description(Node* node) {
        tick();J attrs=O({}),children=A();std::set<std::string> unparsed;
        for (std::string key:{"name","metatype","space","size","arraysize","offset","align","model","dotdotdot"})
            if (node->attrs.has(key))
                attrs[key]=(key=="size"||key=="arraysize"||key=="offset"||key=="align")?
                    integer(node->get(key)):node->get(key);
        for (auto& child:node->children) {
            if (child->tag=="type"||child->tag=="typeref"||child->tag=="field"||child->tag=="addr"||child->tag=="void"||
                child->tag=="prototype"||child->tag=="returnsym"||child->tag=="internallist"||child->tag=="param")
                children.arr().push_back(description(child.get()));
            else unparsed.insert(child->tag);
        }
        return O({{"encoding",node->tag},{"attributes",std::move(attrs)},{"children",std::move(children)},
                  {"unparsed_child_tags",strings(std::vector<std::string>(unparsed.begin(),unparsed.end()))}});
    }
    J type(Node* parent,std::string selector) {
        Node* element=nullptr;
        if (parent) for (auto& n:parent->children)
            if (n->tag=="type"||n->tag=="typeref"||n->tag=="void") {element=n.get();break;}
        if (!element) return unknown("pdgx type unavailable");
        J desc=O({{"format","ghidra-type"},{"description",description(element)},
            {"size_bytes",integer(element->get("size"))},{"alignment_bytes",integer(element->get("align"))}});
        auto id=m.entity("type","ghidra-types",desc);
        emit(id,"description",desc,path(element,selector),{"type-ids-are-not-type-layouts"});return id;
    }
    void index(Node* n,const std::string& selector) {
        tick();paths[n]=selector;std::map<std::string,size_t> counts;
        for (auto& c:n->children) {
            auto number=counts[c->tag]++;
            index(c.get(),selector+"/"+c->tag+"["+std::to_string(number)+"]");
        }
    }
    std::string shape(Node* block) {
        J sequence=A();
        for (auto op:block->all("op")) sequence.arr().push_back(A({op->get("code"),attr(op->find("seqnum"),"offset")}));
        return canonical(A({ranges(block->find("rangelist")),sequence}));
    }
    void values(Node* ast,const std::vector<Operation>& operations) {
        std::map<std::string,J::Array> uses;std::map<std::string,std::string> definitions;
        for (auto& op:operations) {
            size_t n=0;
            for (auto& e:op.node->children) if (e->tag!="seqnum") {
                if (e->tag=="addr"&&!e->get("ref").null()) {
                    auto key=ref(e->get("ref"));uses[key].push_back(A({op.id,uint64_t(n)}));
                    if (!n) definitions[key]=op.id;
                }++n;
            }
        }
        uint64_t unbound=0;
        for (auto e:ast->all("varnodes/addr")) {
            auto key=ref(e->get("ref"));
            if (!uses.contains(key)) {++unbound;continue;}
            J loc=storage(e,m.context.get("bits")),anchor=O({{"dialect",dialect}});
            if (definitions.contains(key)) anchor["definition"]=definitions[key];
            else {
                auto list=uses.at(key);
                std::sort(list.begin(),list.end(),[](auto& l,auto& r) {
                    if (l.arr()[0]!=r.arr()[0]) return l.arr()[0].str()<r.arr()[0].str();
                    return l.arr()[1].u64()<r.arr()[1].u64();
                });
                anchor["storage"]=loc;anchor["uses"]=list;anchor["input"]=e->get("input")==J("true");
            }
            auto id=m.entity("pcode-value",i.function,anchor);locations[id]=paths.at(e);
            var_ids[key]=id;value_locations[id]=loc;
            emit(id,"storage",loc,"/ast/varnodes/addr");
            emit(id,"input",e->get("input")==J("true"),"/ast/varnodes/addr");
        }
        emit(i.function,"pcode.unbound_varnode_count",unbound,"/ast/varnodes",
             {"unreferenced-storage-retained-in-raw-artifact-only"});
    }
    J operand(Node* e,std::string selector) {
        if (e->tag=="void") return O({{"kind","void"}});
        if (e->tag=="spaceid") return O({{"kind","address-space"},{"name",e->get("name")}});
        if (e->tag=="addr"&&var_ids.contains(ref(e->get("ref"))))
            return O({{"kind","value"},{"id",var_ids.at(ref(e->get("ref")))}});
        if (e->tag=="iop"&&op_ids.contains(ref(e->get("value"))))
            return O({{"kind","operation-reference"},{"id",op_ids.at(ref(e->get("value")))}});
        i.problem("pcode-operand-unresolved",evidence(selector),
                  "Unresolved "+e->tag+" operand; raw reference is dump-local");
        return unknown("unresolved "+e->tag+" operand");
    }
    void symbols(Node* function) {
        struct Item {std::string key;J anchor;Node *map,*symbol;};
        std::vector<Item> items;
        for (auto ms:function->all("localdb/scope/symbollist/mapsym")) {
            auto symbol=ms->find("symbol");if (!symbol) continue;
            J use=ranges(ms->find("rangelist"));
            for (auto& r:use.arr()) {
                r["last_inclusive"]=r.at("last_instruction_address");r.obj().erase("last_instruction_address");
                r["role"]="symbol-usepoint-range";
            }
            J anchor=O({{"dialect",dialect},{"storage",storage(ms->find("addr"),m.context.get("bits"))},
                         {"use_ranges",use},{"argument",symbol->get("cat")==J("0")}});
            items.push_back({canonical(anchor),anchor,ms,symbol});
        }
        std::stable_sort(items.begin(),items.end(),[](auto& l,auto& r) {
            return std::pair(l.key,field(l.symbol->attrs,"name","").str())<
                   std::pair(r.key,field(r.symbol->attrs,"name","").str());
        });
        std::map<std::string,uint64_t> duplicate;
        for (auto& item:items) {
            item.anchor["duplicate"]=duplicate[item.key]++;
            auto id=m.entity("variable",i.function,item.anchor);locations[id]=paths.at(item.map);
            symbol_ids[ref(item.symbol->get("id"))]=id;i.pcode_variables.push_back(id);
            emit(id,"storage",storage(item.map->find("addr"),m.context.get("bits")),"/localdb/mapsym");
            emit(id,"name",field(item.symbol->attrs,"name",unknown("no name")),"/localdb/mapsym/symbol");
            emit(id,"argument",item.symbol->get("cat")==J("0"),"/localdb/mapsym/symbol");
            emit(id,"parameter_index",integer(item.symbol->get("index")),"/localdb/mapsym/symbol");
            emit(id,"type",type(item.symbol,"/localdb/mapsym/symbol"),"/localdb/mapsym/symbol");
            emit(id,"owner",i.function,"/localdb/mapsym");
        }
    }
    void run(Node* function) {
        index(function,"/result/function[0]/function[0]");locations[i.function]=paths.at(function);
        emit(i.function,"name",field(function->attrs,"name",unknown("no function name")),"/function");
        auto address=function->find("addr");
        emit(i.function,"entry",address?integer(address->get("offset")):unknown("no entry"),"/function/addr");
        emit(i.function,"reported_size_bytes",integer(function->get("size")),"/function");
        auto ast=function->find("ast");
        if (!ast) {i.problem("pcode-unavailable",evidence("/function"),"No optimized SSA AST");return;}
        auto blocks=ast->all("block");
        if (i.nonfp) {
            NonfpGraph graph;
            graph.read(ast,m.context.get("bits"));
            emit(i.function,"nonfp.effects",graph.effects(),"/ast",{"ordered-ssa-v2"});
            emit(i.function,"nonfp.observer",graph.observe(),"/ast",{"bounded-may-paths-v1"});
        }
        std::stable_sort(blocks.begin(),blocks.end(),[&](auto l,auto r){return shape(l)<shape(r);});
        std::map<std::string,uint64_t> duplicate;std::vector<Operation> operations;
        for (auto b:blocks) {
            J span=ranges(b->find("rangelist"));auto key=shape(b);auto ordinal=duplicate[key]++;
            auto bid=m.entity("block",i.function,O({{"dialect",dialect},{"ranges",span},{"shape",key},{"duplicate",ordinal}}));
            locations[bid]=paths.at(b);block_ids[ref(b->get("index"))]=bid;
            emit(bid,"code_ranges",span,"/ast/block");emit(bid,"owner",i.function,"/ast/block");
            if (!span.truth()||ordinal) i.problem("pcode-block-identity-ambiguous",evidence(paths.at(b)),
                "No unique address/shape anchor; identity is structural-occurrence-local",bid);
            std::map<std::string,uint64_t> sequence_counts;
            for (auto op:b->all("op")) {
                auto seq=op->find("seqnum");J machine=integer(attr(seq,"offset"));
                auto position=sequence_counts[canonical(machine)]++;
                auto oid=m.entity("pcode-op",bid,O({{"machine_address",machine},{"ordinal",position}}));
                locations[oid]=paths.at(op);if (seq) op_ids[ref(seq->get("uniq"))]=oid;
                operations.push_back({oid,op,machine});
                emit(oid,"block",bid,"/ast/block/op");emit(oid,"machine_address",machine,"/ast/block/op/seqnum");
                emit(oid,"dialect",O({{"name",dialect},{"phase","optimized-ssa"},{"semantics_verified",false}}),
                     "/ast/block/op",{"no-rzil-pcode-equivalence-assumed"});
            }
        }
        values(ast,operations);
        const std::map<uint64_t,std::string> names={{1,"COPY"},{2,"LOAD"},{3,"STORE"},{4,"BRANCH"},{5,"CBRANCH"},
            {6,"BRANCHIND"},{7,"CALL"},{8,"CALLIND"},{9,"CALLOTHER"},{10,"RETURN"},{60,"MULTIEQUAL"},{61,"INDIRECT"},
            {62,"PIECE"},{63,"SUBPIECE"},{64,"CAST"},{65,"PTRADD"},{66,"PTRSUB"}};
        for (auto& op:operations) {
            J vals=A();size_t index=0;
            for (auto& e:op.node->children) if (e->tag!="seqnum")
                vals.arr().push_back(operand(e.get(),paths.at(op.node)+"/operand["+std::to_string(index++)+"]"));
            auto number=integer(op.node->get("code"));J name;
            if (!number.null()&&!std::get<Number>(number.data).text.starts_with('-')&&names.contains(number.u64())) name=names.at(number.u64());
            J inputs=A();if (!vals.arr().empty()) inputs.arr().assign(vals.arr().begin()+1,vals.arr().end());
            emit(op.id,"operation",O({{"opcode_number",number},{"opcode_name",name},
                {"output",vals.truth()?vals.arr()[0]:unknown("no output slot")},{"inputs",std::move(inputs)}}),"/ast/block/op");
            if (number==J(7)&&vals.arr().size()>1&&vals.arr()[1].get("kind")==J("value")) {
                auto loc=value_locations.at(vals.arr()[1].at("id").str());
                if (!op.machine.null()&&loc.get("space")==J("ram")&&!loc.get("offset").null()) {
                    J desc=O({{"from",op.machine},{"to",loc.get("offset")},{"kind","CALL"},{"space","image-va"}});
                    auto xref=m.entity("xref","image",desc);
                    emit(xref,"relation",desc,paths.at(op.node),{"explicit-pcode-call-address-only"});
                }
            }
        }
        for (auto group:ast->all("blockedge")) for (auto edge:group->all("edge")) {
            auto t=block_ids.find(ref(group->get("index"))),s=block_ids.find(ref(edge->get("end")));
            if (s==block_ids.end()||t==block_ids.end()) {
                i.problem("pcode-edge-unresolved",evidence("/ast/blockedge"),"Incoming edge refers to a missing block");continue;
            }
            J slot=integer(edge->get("rev"));
            auto id=m.entity("edge",i.function,O({{"dialect",dialect},{"source",s->second},{"target",t->second},{"slot",slot}}));
            locations[id]=paths.at(edge);
            emit(id,"relation",O({{"source",s->second},{"target",t->second},{"outgoing_slot",slot},{"condition",nullptr}}),
                "/ast/blockedge/edge",{"ghidra-incoming-edge-reverse-slot-schema"});
        }
        symbols(function);
        for (auto high:function->all("highlist/high")) {
            std::set<std::string> vals;
            for (auto e:high->all("addr")) if (var_ids.contains(ref(e->get("ref")))) vals.insert(var_ids.at(ref(e->get("ref"))));
            auto type_id=type(high,"/highlist/high");auto symbol=symbol_ids.find(ref(high->get("symref")));
            for (auto& value:vals) {
                emit(value,"type",type_id,paths.at(high));
                if (symbol!=symbol_ids.end()) emit(value,"variable",symbol->second,paths.at(high));
            }
        }
        auto prototype=function->find("prototype");
        if (prototype) emit(i.function,"prototype.ghidra",O({{"model",prototype->get("model")},
            {"extrapop_bytes",integer(prototype->get("extrapop"))},{"return_type",type(prototype->find("returnsym"),"/prototype/returnsym")},
            {"return_storage",storage(prototype->find("returnsym/addr"),m.context.get("bits"))},{"variadic",nullptr}}),"/prototype");
        for (auto table:function->all("jumptablelist/jumptable")) {
            J destinations=A();
            for (auto d:table->all("dest")) destinations.arr().push_back(O({{"space",d->get("space")},
                {"address",integer(d->get("offset"))},{"label",integer(d->get("label"))}}));
            emit(i.function,"pcode.jump_table",O({{"instruction_address",storage(table->find("addr"),m.context.get("bits"))},
                {"destinations",std::move(destinations)}}),paths.at(table));
        }
    }
};
}
void import_pdgx(Importer& importer,const Artifact& artifact) {
    Xml parser;auto root=parser.parse_xml(artifact.raw);auto fn=root?root->find("function/function"):nullptr;
    if (!fn) throw Error("pdgx has no result/function/function");
    Pcode p(importer,artifact);p.run(fn);
}
}
