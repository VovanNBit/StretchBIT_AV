// SPDX-License-Identifier: MIT
#pragma once
#include "model.hpp"
namespace sbit {
struct Artifact {
    std::string channel,command,raw,locator,producer="unspecified";
    bool complete=true;
    mutable std::string source_id;
};
inline J field(const J& row,std::string_view name,J fallback) {
    return row.has(name)?row.get(name):std::move(fallback);
}
struct Importer {
    Model& m;
    uint64_t address;
    std::string revision,function;
    bool nonfp=false;
    std::map<uint64_t,std::string> instructions,blocks;
    std::vector<std::string> rizin_variables,pcode_variables;
    Importer(Model& model,uint64_t entry,std::string rev);
    Evidence evidence(const Artifact& artifact,std::string selector="");
    std::string emit(const std::string& subject,std::string predicate,J value,Evidence evidence,
                     std::string confidence="reported",std::vector<std::string> basis={"field-preserved"});
    void problem(std::string code,Evidence evidence,std::string message,std::string subject="",
                 std::string kind="incomplete",std::string severity="warning");
    J type_text(const J& text,Evidence evidence);
    void artifact(const Artifact& artifact);
    void info(const J& data,const Artifact& a);
    void cfg(const J& data,const Artifact& a);
    void ops(const J& data,const Artifact& a);
    void variables(const J& data,const Artifact& a);
    void signature(const J& data,const Artifact& a);
    void xrefs(const J& data,const Artifact& a,std::string selector="");
    void annotations(const J& data,const Artifact& a);
};
void normalize(Model& model,uint64_t address,std::vector<Artifact> artifacts,const std::string& revision,
               bool nonfp=false);
void import_pdgx(Importer& importer,const Artifact& artifact);
void correlate(Importer& importer);
}
