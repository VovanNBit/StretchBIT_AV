// SPDX-License-Identifier: MIT
#pragma once
#include "value.hpp"

namespace sbit {
constexpr const char* schema="native-observation-v1";
#ifdef SBIT_STORAGE_EXPERIMENT
constexpr size_t fact_limit=1000000; // Standalone, no IPC dispatcher or GUI integration.
#else
constexpr size_t fact_limit=500000;
#endif
struct Evidence {
    std::string source, selector;
    bool operator==(const Evidence&) const = default;
};
struct InternedText {
    std::shared_ptr<const std::string> value;
    const std::string& str() const {return *value;}
};
struct Provenance {
    InternedText source;
    std::string selector;
};
struct Claim {
    J value;
    std::string_view confidence; // Only the four process-lifetime literals below are stored.
    std::vector<std::string> basis;
    std::vector<Provenance> evidence;
    std::string signature() const;
    J json(bool provenance=true) const;
};
struct Version {
    std::string revision, change="added";
    std::vector<Claim> claims;
    J json() const;
};
struct Fact {
    std::string id;
    InternedText subject;
    std::string predicate,channel;
    // Transactions share immutable histories; only an observed fact detaches.
    std::shared_ptr<std::vector<Version>> history=std::make_shared<std::vector<Version>>();
    const std::vector<Version>& versions() const {return *history;}
    std::vector<Version>& edit_history() {
        if (history.use_count()!=1) history=std::make_shared<std::vector<Version>>(*history);
        return *history;
    }
    J json() const;
};
struct Entity {std::string id,kind,scope;J anchor;J json() const;};
struct Model {
    J context;
    std::map<std::string,Entity> entities;
    std::map<std::string,J> sources,issues;
    std::map<std::string,Fact> facts;
    // Pointers to this model's stable map nodes, rebuilt on transaction copies.
    std::map<std::string,std::vector<const Fact*>> by_subject;
    std::map<std::string,std::shared_ptr<const std::string>> subject_names,source_names;
    std::vector<std::string> revisions;
    explicit Model(J image);
    Model(const Model& other);
    Model(Model&&) noexcept=default;
    Model& operator=(const Model&)=delete;
    Model& operator=(Model&&) noexcept=default;
    InternedText intern_subject(const std::string& subject);
    InternedText intern_source(const std::string& source);
    void index_fact(const Fact& fact);
    std::string entity(std::string kind,std::string scope,J anchor);
    std::string source(std::string channel,std::string raw_hash,std::string locator,
                       std::string command,std::string producer);
    std::string observe(const std::string& subject,std::string predicate,J value,Evidence evidence,
                        std::string confidence,std::vector<std::string> basis,const std::string& revision);
    std::vector<std::pair<std::string,J>> claims(const std::string& subject,std::string_view predicate,
                         const std::string& revision,std::string_view channel="") const;
    std::string issue(std::string code,std::vector<std::string> subjects,std::string revision,
                      std::string message,std::vector<std::string> proof,
                      std::string kind="contradiction",std::string severity="warning");
    void conflicts(const std::string& revision);
    J json() const;
    J semantic(const std::string& revision) const;
    void write_json(CanonicalWriter& output) const;
    void write_semantic(CanonicalWriter& output,const std::string& revision) const;
    static Model restore(const J& data);
    void validate() const;
};
}
