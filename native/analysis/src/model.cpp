// SPDX-License-Identifier: MIT
#include "model.hpp"
#include "allocation_profile.hpp"
namespace sbit {
static const std::set<std::string> kinds={"function","block","instruction","variable","type","xref",
    "edge","ir","pcode-op","pcode-value","correlation","text-span"};
static const std::set<std::string> confidence_levels={"reported","inferred","derived","unknown"};
static std::string_view confidence_text(std::string_view value) {
    for (auto text:{"reported","inferred","derived","unknown"}) if (value==text) return text;
    throw Error("Every claim requires qualitative confidence and a basis");
}
std::string Claim::signature() const {return canonical(A({value,confidence,strings(basis)}));}
J Claim::json(bool provenance) const {
    J out=O({{"value",value},{"confidence",confidence},{"basis",strings(basis)}});
    if (provenance) {
        out["evidence"]=A();
        for (auto& e:evidence) out["evidence"].arr().push_back(O({{"source",e.source.str()},{"selector",e.selector}}));
    }return out;
}
J Version::json() const {
    J c=A();for (auto& claim:claims) c.arr().push_back(claim.json());
    return O({{"revision",revision},{"claims",std::move(c)},{"change",change}});
}
J Fact::json() const {
    J h=A();for (auto& v:versions()) h.arr().push_back(v.json());
    return O({{"id",id},{"subject",subject.str()},{"predicate",predicate},{"channel",channel},{"history",std::move(h)}});
}
J Entity::json() const {return O({{"id",id},{"kind",kind},{"scope",scope},{"anchor",anchor}});}
Model::Model(J image):context(std::move(image)) {
    if (!context.object()||context.obj().size()!=4||!context.get("binary_sha256").string()||
        !context.get("architecture").string()||!context.has("bits")||!context.has("byte_order"))
        throw Error("Invalid image context");
    auto hash=context.get("binary_sha256").str();
    if (hash.size()!=64||hash.find_first_not_of("0123456789abcdef")!=std::string::npos)
        throw Error("Invalid binary SHA-256");
    if (!context.get("bits").null() && (!context.get("bits").integer()||
        !context.get("bits").u64()||context.get("bits").u64()>1024))
        throw Error("Unsupported image bits");
}
Model::Model(const Model& other):context(other.context),entities(other.entities),
    sources(other.sources),issues(other.issues),facts(other.facts),
    subject_names(other.subject_names),source_names(other.source_names),revisions(other.revisions) {
    // facts is already ID-sorted, so each subject's pointer vector is sorted too.
    for (auto& [id,fact]:facts) by_subject[fact.subject.str()].push_back(&fact);
}
static InternedText intern(std::map<std::string,std::shared_ptr<const std::string>>& pool,
                           const std::string& value) {
    auto found=pool.find(value);
    if (found==pool.end()) found=pool.emplace(value,std::make_shared<const std::string>(value)).first;
    return {found->second};
}
InternedText Model::intern_subject(const std::string& subject) {return intern(subject_names,subject);}
InternedText Model::intern_source(const std::string& source) {
    if (!sources.contains(source)) throw Error("Invalid fact evidence");
    return intern(source_names,source);
}
void Model::index_fact(const Fact& fact) {
    auto& index=by_subject[fact.subject.str()];
    auto position=std::lower_bound(index.begin(),index.end(),fact.id,
        [](const Fact* stored,const std::string& id){return stored->id<id;});
    index.insert(position,&fact);
}
std::string Model::entity(std::string kind,std::string scope,J anchor) {
    tick();
    if (!kinds.contains(kind)) throw Error("Unknown entity kind: "+kind);
    auto id=kind+":"+content_id(A({schema,context,kind,scope,anchor}));
    if (!entities.contains(id)) {
        if (entities.size()>=150000) throw Error("Observation entity budget exceeded","resource-limit");
        entities.emplace(id,Entity{id,std::move(kind),std::move(scope),std::move(anchor)});
    }return id;
}
std::string Model::source(std::string channel,std::string raw_hash,std::string locator,
                         std::string command,std::string producer) {
    J value=O({{"channel",channel},{"raw_sha256",raw_hash},{"locator",locator},
               {"command",command},{"producer",producer}});
    auto id="source:"+content_id(value);
    if (sources.size()>=100000&&!sources.contains(id)) throw Error("Source budget exceeded","resource-limit");
    value["id"]=id;sources[id]=std::move(value);return id;
}
std::string Model::observe(const std::string& subject,std::string predicate,J value,Evidence e,
                          std::string confidence,std::vector<std::string> basis,const std::string& rev) {
    tick();
    if (!entities.contains(subject)||!sources.contains(e.source)) throw Error("Unregistered subject/evidence");
    if (!confidence_levels.contains(confidence)||basis.empty()) throw Error("Every claim requires qualitative confidence and a basis");
    if (std::ranges::find(revisions,rev)!=revisions.end()&&rev!=revisions.back())
        throw Error("Past fact revisions are immutable");
    auto channel=sources.at(e.source).at("channel").str();
    auto id="fact:"+content_id(A({subject,predicate,channel}));
    if (!facts.contains(id)) {
        if (facts.size()>=fact_limit) throw Error("Fact budget exceeded","resource-limit");
        auto found=facts.emplace(id,Fact{id,intern_subject(subject),std::move(predicate),channel}).first;
        index_fact(found->second);
    }
    auto& fact=facts.at(id);
    auto& history=fact.edit_history();
    if (std::ranges::find(revisions,rev)==revisions.end()) {
        if (revisions.size()>=128) throw Error("Revision budget exceeded","resource-limit");
        revisions.push_back(rev);
    }
    auto ver=std::ranges::find_if(history,[&](auto& v){return v.revision==rev;});
    if (ver==history.end()) {
        history.push_back(Version{rev});ver=std::prev(history.end());
    }
    std::sort(basis.begin(),basis.end());
    Claim candidate{std::move(value),confidence_text(confidence),std::move(basis),{}};
    auto sig=candidate.signature();
    auto claim=std::ranges::find_if(ver->claims,[&](auto& c){return c.signature()==sig;});
    if (claim==ver->claims.end()) {
        if (ver->claims.size()>=256) throw Error("Claim budget exceeded","resource-limit");
        ver->claims.push_back(std::move(candidate));
        if (ver->claims.size()==1) claim=ver->claims.begin();
        else {
            std::sort(ver->claims.begin(),ver->claims.end(),[](auto& a,auto& b){return a.signature()<b.signature();});
            claim=std::ranges::find_if(ver->claims,[&](auto& c){return c.signature()==sig;});
        }
    }
    if (std::ranges::find_if(claim->evidence,[&](auto& stored) {
        return stored.source.str()==e.source&&stored.selector==e.selector;
    })==claim->evidence.end()) {
        if (claim->evidence.size()>=4096) throw Error("Evidence budget exceeded","resource-limit");
        claim->evidence.push_back({intern_source(e.source),std::move(e.selector)});
        std::sort(claim->evidence.begin(),claim->evidence.end(),[](auto& a,auto& b) {
            return std::tie(a.source.str(),a.selector)<std::tie(b.source.str(),b.selector);
        });
    }
    if (ver!=history.begin()) {
        auto& before=std::prev(ver)->claims;
        bool same=before.size()==ver->claims.size();
        for (size_t i=0;same&&i<before.size();++i) same=before[i].signature()==ver->claims[i].signature();
        ver->change=same?"unchanged":"changed";
    }return id;
}
std::vector<std::pair<std::string,J>> Model::claims(const std::string& subject,std::string_view pred,
                  const std::string& rev,std::string_view channel) const {
    tick();std::vector<std::pair<std::string,J>> out;
    auto ids=by_subject.find(subject);
    if (ids==by_subject.end()) return out;
    for (auto pointer:ids->second) {
        auto& f=*pointer;
        if (f.predicate!=pred||(!channel.empty()&&f.channel!=channel)) continue;
        for (auto& v:f.versions()) if (v.revision==rev) for (auto& c:v.claims) out.emplace_back(f.id,c.value);
    }return out;
}
std::string Model::issue(std::string code,std::vector<std::string> subjects,std::string rev,
                  std::string message,std::vector<std::string> proof,std::string kind,std::string severity) {
    std::sort(subjects.begin(),subjects.end());std::sort(proof.begin(),proof.end());
    proof.erase(std::unique(proof.begin(),proof.end()),proof.end());
    J value=O({{"code",code},{"subjects",strings(subjects)},{"revision",rev},{"kind",kind},
               {"severity",severity},{"message",message},{"facts",strings(proof)}});
    auto id="issue:"+content_id(value);
    if (issues.size()>=150000&&!issues.contains(id)) throw Error("Issue budget exceeded","resource-limit");
    value["id"]=id;issues[id]=std::move(value);return id;
}
void Model::conflicts(const std::string& rev) {
    static const std::set<std::string> predicates={"entry","bits","size","bytes","range","storage","type",
        "instruction_count","reported_size_bytes","description","operation","representation"};
    for (auto& [id,f]:facts) {
        tick();if (!predicates.contains(f.predicate)) continue;
        std::set<std::string> values;
        for (auto& v:f.versions()) if (v.revision==rev) for (auto& c:v.claims)
            if (c.value.get("state")!=J("unknown")) values.insert(canonical(c.value));
        if (values.size()>1) issue("inconsistent-source-claims",{f.subject.str()},rev,
            "Different "+f.predicate+" claims in "+f.channel,{id},"contradiction","error");
    }
}
J Model::json() const {
    J e=A(),s=A(),f=A(),i=A();
    for (auto& [id,x]:entities) e.arr().push_back(x.json());
    for (auto& [id,x]:sources) s.arr().push_back(x);
    for (auto& [id,x]:facts) f.arr().push_back(x.json());
    for (auto& [id,x]:issues) i.arr().push_back(x);
    return O({{"schema",schema},{"context",context},{"revisions",strings(revisions)},
              {"entities",std::move(e)},{"sources",std::move(s)},{"facts",std::move(f)},{"issues",std::move(i)}});
}
J Model::semantic(const std::string& rev) const {
    J e=A(),f=A(),issues_out=A();std::set<std::string> subjects;
    for (auto& [id,fact]:facts) {
        tick();
        for (auto& v:fact.versions()) if (v.revision==rev) {
            subjects.insert(fact.subject.str());J c=A();for (auto& x:v.claims) c.arr().push_back(x.json(false));
            f.arr().push_back(O({{"id",id},{"subject",fact.subject.str()},{"predicate",fact.predicate},
                                {"channel",fact.channel},{"claims",std::move(c)}}));break;
        }
    }
    for (auto& id:subjects) e.arr().push_back(entities.at(id).json());
    for (auto& [id,x]:issues) if (x.at("revision")==J(rev)) {
        J copy=x;copy.obj().erase("id");copy.obj().erase("revision");issues_out.arr().push_back(std::move(copy));
    }
    sort_canonical(issues_out.arr());
    return O({{"schema",schema},{"context",context},{"entities",std::move(e)},
              {"facts",std::move(f)},{"issues",std::move(issues_out)}});
}
void Model::write_json(CanonicalWriter& out) const {
    // Field order is the canonical lexicographic order, independent of insertion.
    out+="{\"context\":";out.value(context,1);
    auto rows=[&](std::string_view name,const auto& values,auto project) {
        out+=name;bool comma=false;
        for (auto& [id,value]:values) {
            tick();if (comma) out+=',';comma=true;
            AllocationScope scope(AllocationPhase::projection);
            out.value(project(value),2);
        }out+=']';
    };
    rows(",\"entities\":[",entities,[](auto& e){return e.json();});
    rows(",\"facts\":[",facts,[](auto& f){return f.json();});
    rows(",\"issues\":[",issues,[](auto& i){return i;});
    out+=",\"revisions\":";out.value(strings(revisions),1);
    out+=",\"schema\":";out.value(schema,1);
    rows(",\"sources\":[",sources,[](auto& s){return s;});
    out+='}';
}
void Model::write_semantic(CanonicalWriter& out,const std::string& rev) const {
    std::set<std::string_view> subjects;
    for (auto& [id,f]:facts) {
        tick();
        if (std::ranges::any_of(f.versions(),[&](auto& v){return v.revision==rev;})) subjects.insert(f.subject.str());
    }
    out+="{\"context\":";out.value(context,1);out+=",\"entities\":[";
    bool comma=false;
    for (auto subject:subjects) {
        tick();if (comma) out+=',';comma=true;
        out.value(entities.at(std::string(subject)).json(),2);
    }
    out+="],\"facts\":[";comma=false;
    for (auto& [id,f]:facts) for (auto& v:f.versions()) if (v.revision==rev) {
        tick();if (comma) out+=',';comma=true;
        J claims_out=A();
        {
            AllocationScope scope(AllocationPhase::projection);
            for (auto& c:v.claims) claims_out.arr().push_back(c.json(false));
        }
        out.value(O({{"id",id},{"subject",f.subject.str()},{"predicate",f.predicate},
            {"channel",f.channel},{"claims",std::move(claims_out)}}),2);break;
    }
    J issues_out=A();
    for (auto& [id,i]:issues) if (i.at("revision")==J(rev)) {
        tick();J copy=i;copy.obj().erase("id");copy.obj().erase("revision");
        issues_out.arr().push_back(std::move(copy));
    }
    sort_canonical(issues_out.arr());
    out+="],\"issues\":";out.value(issues_out,1);out+=",\"schema\":";out.value(schema,1);out+='}';
}
Model Model::restore(const J& data) {
    if (data.at("schema")!=J(schema)) throw Error("Unsupported observation schema");
    Model m(data.at("context"));m.revisions=string_list(data.at("revisions"));
    if (data.at("entities").arr().size()>150000||data.at("facts").arr().size()>fact_limit||
        data.at("sources").arr().size()>100000||m.revisions.size()>128)
        throw Error("Restored model budget exceeded","resource-limit");
    for (auto& e:data.at("entities").arr()) {
        Entity ent{e.at("id").str(),e.at("kind").str(),e.at("scope").str(),e.at("anchor")};
        if (!m.entities.emplace(ent.id,ent).second) throw Error("Duplicate entity identity");
    }
    for (auto& s:data.at("sources").arr()) if (!m.sources.emplace(s.at("id").str(),s).second)
        throw Error("Duplicate source identity");
    for (auto& f:data.at("facts").arr()) {
        Fact fact{f.at("id").str(),m.intern_subject(f.at("subject").str()),f.at("predicate").str(),f.at("channel").str()};
        if (f.at("history").arr().size()>128) throw Error("History budget exceeded","resource-limit");
        for (auto& v:f.at("history").arr()) {
            Version ver{v.at("revision").str(),v.at("change").str(),{}};
            if (v.at("claims").arr().size()>256) throw Error("Claim budget exceeded","resource-limit");
            for (auto& c:v.at("claims").arr()) {
                Claim cl{c.at("value"),confidence_text(c.at("confidence").str()),string_list(c.at("basis")),{}};
                if (c.at("evidence").arr().size()>4096) throw Error("Evidence budget exceeded","resource-limit");
                for (auto& e:c.at("evidence").arr())
                    cl.evidence.push_back({m.intern_source(e.at("source").str()),e.at("selector").str()});
                ver.claims.push_back(std::move(cl));
            }fact.edit_history().push_back(std::move(ver));
        }
        if (!m.facts.emplace(fact.id,std::move(fact)).second) throw Error("Duplicate fact identity");
    }
    for (auto& i:data.at("issues").arr()) if (!m.issues.emplace(i.at("id").str(),i).second)
        throw Error("Duplicate issue identity");
    for (auto& [id,fact]:m.facts) m.by_subject[fact.subject.str()].push_back(&fact);
    m.validate();return m;
}
void Model::validate() const {
    std::set<std::string> revs(revisions.begin(),revisions.end());
    if (entities.size()>150000||facts.size()>fact_limit||revs.size()!=revisions.size()) throw Error("Invalid model budget/revisions");
    size_t indexed=0;
    for (auto& [subject,index]:by_subject) {
        std::string_view previous;
        for (auto pointer:index) {
            tick();
            if (!pointer||pointer->subject.str()!=subject||(!previous.empty()&&pointer->id<=previous)||
                &facts.at(pointer->id)!=pointer) throw Error("Invalid subject index");
            previous=pointer->id;++indexed;
        }
    }
    if (indexed!=facts.size()) throw Error("Incomplete subject index");
    for (auto& [id,e]:entities) {
        if (!kinds.contains(e.kind)||id!=e.kind+":"+content_id(A({schema,context,e.kind,e.scope,e.anchor})))
            throw Error("Invalid entity identity");
    }
    for (auto& [id,s]:sources) {
        J copy=s;copy.obj().erase("id");
        if (id!="source:"+content_id(copy)) throw Error("Invalid source identity");
    }
    for (auto& [id,f]:facts) {
        if (!entities.contains(f.subject.str())||id!="fact:"+content_id(A({f.subject.str(),f.predicate,f.channel})))
            throw Error("Invalid fact identity");
        std::set<std::string> seen;size_t position=0;
        for (auto& v:f.versions()) {
            if (!revs.contains(v.revision)||!seen.insert(v.revision).second) throw Error("Missing/duplicate fact revision");
            auto index=size_t(std::ranges::find(revisions,v.revision)-revisions.begin());
            if (seen.size()>1&&index<=position) throw Error("Invalid revision order");
            position=index;
            for (auto& c:v.claims) {
                if (c.basis.empty()||c.evidence.empty()||!confidence_levels.contains(std::string(c.confidence)))
                    throw Error("Missing fact provenance/confidence");
                for (auto& ev:c.evidence) {
                    if (!sources.contains(ev.source.str())||sources.at(ev.source.str()).at("channel")!=J(f.channel))
                        throw Error("Invalid fact evidence");
                }canonical(c.value);
            }
        }
    }
    for (auto& [id,i]:issues) {
        for (auto& s:i.at("subjects").arr()) if (!entities.contains(s.str())) throw Error("Invalid issue evidence");
        for (auto& f:i.at("facts").arr()) if (!facts.contains(f.str())) throw Error("Invalid issue evidence");
        J copy=i;copy.obj().erase("id");
        if (id!="issue:"+content_id(copy)) throw Error("Invalid issue identity");
    }
}
}
