// SPDX-License-Identifier: MIT
// Включается внутри pcode.cpp. Только явный режим nonfp, пока доступны порядок
// входов PHI и порядок эффектов в блоке. Идентификаторы XML между запусками нестабильны.
struct NonfpGraph {
    struct Op {
        uint64_t code;
        J site,block;
        std::string out;
        std::vector<std::string> in;
    };
    struct Cell { J location; bool entry; };
    std::map<std::string,Cell> cells;
    std::vector<Op> ops;
    std::map<std::string,size_t> defs;
    std::map<std::string,J> incoming;
    J blocks=A();
    bool valid=true;
    uint64_t word=0;
    static uint64_t number(const J& j) {
        if (j.integer()) try {return j.u64();} catch (const Error&) {}
        return UINT64_MAX;
    }
    uint64_t width(const std::string& id) const {
        return cells.contains(id)?number(cells.at(id).location.get("size_bytes")):0;
    }
    void read(Node* ast,const J& bits) {
        word=bits==J(64)?8:4;
        for (auto v:ast->all("varnodes/addr")) {
            tick();
            if (cells.size()>=8192||v->get("ref").null()||
                !cells.emplace(ref(v->get("ref")),Cell{storage(v,bits),v->get("input")==J("true")}).second)
                {valid=false;return;}
        }
        for (auto b:ast->all("block")) {
            auto index=b->get("index");
            if (index.null()||!incoming.emplace(ref(index),A()).second) {valid=false;return;}
            blocks.arr().push_back(A({index,ranges(b->find("rangelist"))}));
            for (auto o:b->all("op")) {
                tick();
                if (ops.size()>=2048) {valid=false;return;}
                Op op{number(integer(o->get("code"))),integer(attr(o->find("seqnum"),"offset")),index,{},{}};
                bool first=true;
                for (auto& x:o->children) {
                    if (x->tag=="seqnum") continue;
                    if (first&&x->tag=="void") {first=false;continue;}
                    std::string id=ref(x->get("ref"));
                    if (x->tag=="spaceid"&&x->get("name")==J("ram")&&!first) id="@ram";
                    else if (x->tag!="addr"||!cells.contains(id)) {valid=false;return;}
                    if (first) {
                        if (cells.at(id).entry||!defs.emplace(id,ops.size()).second) {valid=false;return;}
                        op.out=id;
                    } else op.in.push_back(id);
                    first=false;
                }
                if (first||op.in.size()>64||!op.site.integer()) {valid=false;return;}
                ops.push_back(std::move(op));
            }
        }
        std::set<std::string> slots;
        for (auto g:ast->all("blockedge")) for (auto e:g->all("edge")) {
            auto dest=ref(g->get("index"));auto src=e->get("end"),slot=e->get("rev");
            auto pair=A({src,slot});
            if (!incoming.contains(dest)||!incoming.contains(ref(src))||slot.null()||
                !slots.insert(canonical(pair)).second) {valid=false;return;}
            incoming.at(dest).arr().push_back(pair);
        }
        for (auto& op:ops) if (op.code==60&&
            (op.in.empty()||op.in.size()!=incoming.at(ref(op.block)).arr().size())) valid=false;
    }
    // Учитываем только смещение без переполнения и явный постоянный шаг.
    uint64_t displacement(const Op& op) const {
        auto constant=[&](const std::string& id) {
            if (!cells.contains(id)||defs.contains(id)||cells.at(id).entry) return UINT64_MAX;
            auto& loc=cells.at(id).location;
            return loc.get("space")==J("const")?number(loc.get("offset")):UINT64_MAX;
        };
        auto stride=op.code==65?constant(op.in[2]):uint64_t(1);
        auto index=constant(op.in[1]);
        if (!stride||stride>0x7fffffff||index>0x7fffffff/stride) return UINT64_MAX;
        return index*stride;
    }
    // Сравниваем всю упорядоченную SSA, включая цели переходов, условия,
    // ширины, входы RETURN/STORE и порядок предшественников PHI.
    J effects() const {
        if (!valid||ops.empty()) return J();
        J edges=A(),rows=A();
        for (auto& [block,values]:incoming) edges.arr().push_back(A({block,values}));
        std::map<std::string,J> outputs;
        std::map<std::string,std::string> aliases;
        size_t ordinal=0;
        for (auto& op:ops) {
            if (op.code==64||op.code==1) {
                if (op.in.size()!=1||!width(op.out)||width(op.out)>8||width(op.in[0])!=width(op.out))
                    return J();
                aliases[op.out]=op.in[0];continue;
            }
            if (!op.out.empty()) outputs[op.out]=J(uint64_t(ordinal));
            ++ordinal;
        }
        bool returned=false;
        for (auto& op:ops) {
            tick();auto code=op.code;
            if (code==1||code==64) continue;
            size_t n=op.in.size();
            if (code==10) {if (n!=1&&n!=2) return J();returned=true;}
            else if (code==2||code==3) {
                if (n!=code||op.in[0]!="@ram"||width(op.in[1])!=word) return J();
            } else if (code==60) {
                if (!n||n!=incoming.at(ref(op.block)).arr().size()) return J();
                for (auto& id:op.in) if (width(id)!=width(op.out)) return J();
            } else if (code==4||code==17||code==18||code==24||code==25) {
                if (n!=1) return J();
            } else if (code==5||(code>=11&&code<=16)||code==19||code==20||
                       (code>=26&&code<=32)||code==63) {
                if (n!=2) return J();
            } else if (code==65||code==66) {
                // На x64 шаг в один байт и смещение в байтах дают тот же INT_ADD.
                if (n!=(code==65?3u:2u)||width(op.out)!=word||width(op.in[0])!=word||
                    width(op.in[1])!=word) return J();
                if (code==65) {
                    if (!cells.contains(op.in[2])||defs.contains(op.in[2])) return J();
                    auto loc=cells.at(op.in[2]).location;
                    if (loc.get("space")!=J("const")||loc.get("offset")!=J(1)) return J();
                }
                code=19;n=2;
            } else return J();
            bool no_output=code==3||code==4||code==5||code==10;
            if (no_output!=op.out.empty()||(!no_output&&(!width(op.out)||width(op.out)>8))) return J();
            J inputs=A();
            for (size_t j=0;j<n;++j) {
                auto id=op.in[j];
                if (id=="@ram"&&j==0&&(code==2||code==3)) {inputs.arr().push_back("ram");continue;}
                for (size_t k=0;aliases.contains(id);++k) {
                    if (k>=32) return J();
                    id=aliases.at(id);
                }
                if (!width(id)||width(id)>8) return J();
                if (outputs.contains(id)) inputs.arr().push_back(outputs.at(id));
                else {
                    auto& cell=cells.at(id);auto space=cell.location.get("space");
                    if (!cell.location.get("offset").integer()) return J();
                    if (cell.entry ? (space!=J("register")&&space!=J("stack")) :
                        (space!=J("const")&&!(space==J("ram")&&j==0&&(code==4||code==5)))) return J();
                    inputs.arr().push_back(cell.location);
                }
            }
            rows.arr().push_back(A({op.block,op.site,code,width(op.out),inputs}));
        }
        if (!returned) return J();
        return O({{"blocks",blocks},{"incoming",edges},{"ordered_ssa",rows}});
    }
    // Диагностика, не основание применять подсказку. Путь состоит из корневого
    // входа и байтовых смещений. Каждый переход к следующему смещению — LOAD.
    struct Path {
        std::string root;
        std::vector<uint64_t> offsets;
        auto operator<=>(const Path&) const = default;
    };
    struct Domain {
        std::set<Path> paths;
        bool unknown=false;
        bool merge(const Domain& other) {
            auto n=paths.size();bool before=unknown;
            unknown|=other.unknown;
            for (auto& path:other.paths) {
                if (paths.contains(path)) continue;
                if (paths.size()>=8) {unknown=true;break;}
                paths.insert(path);
            }
            return n!=paths.size()||before!=unknown;
        }
    };
    J observe() const {
        if (!valid) return O({{"status","unsupported-graph"}});
        std::map<std::string,Domain> state;
        std::set<std::string> reads;
        for (auto& op:ops) for (auto& id:op.in) reads.insert(id);
        for (auto& [id,c]:cells) {
            tick();
            if (c.entry&&width(id)==word&&(c.location.get("space")==J("register")||
                c.location.get("space")==J("stack"))&&c.location.get("offset").integer())
                state[id].paths.insert({id,{0}});
            else if (!defs.contains(id)) state[id].unknown=true;
        }
        // Монотонная итерация по SSA, включая обратные рёбра PHI.
        bool changed=true,seeded=false;size_t rounds=0;
        while (changed&&rounds<32) {
            changed=false;++rounds;
            for (auto& op:ops) {
                tick();if (op.out.empty()||width(op.out)!=word) continue;
                Domain next;
                if (op.code==60&&!op.in.empty()) {
                    for (auto& id:op.in) {
                        if (width(id)!=word) next.unknown=true;
                        else next.merge(state[id]);
                    }
                } else if ((op.code==1||op.code==64)&&op.in.size()==1&&width(op.in[0])==word)
                    next=state[op.in[0]];
                else if (op.code==2&&op.in.size()==2&&op.in[0]=="@ram"&&width(op.in[1])==word) {
                    auto& base=state[op.in[1]];next.unknown=base.unknown;
                    for (auto path:base.paths) {
                        if (path.offsets.size()>=4) {next.unknown=true;continue;}
                        path.offsets.push_back(0);next.paths.insert(std::move(path));
                    }
                } else if (((op.code==65&&op.in.size()==3)||
                    ((op.code==19||op.code==66)&&op.in.size()==2))&&
                    width(op.in[0])==word&&width(op.in[1])==word) {
                    auto delta=displacement(op);
                    auto& base=state[op.in[0]];next.unknown=base.unknown;
                    for (auto path:base.paths) {
                        if (delta>0x7fffffff-path.offsets.back()) {next.unknown=true;continue;}
                        path.offsets.back()+=delta;next.paths.insert(std::move(path));
                    }
                } else next.unknown=true;
                changed|=state[op.out].merge(next);
            }
            if (!changed&&!seeded) {
                // Цикл без входа может участвовать в другом PHI. Его нельзя
                // исключать из объединения как пустое множество.
                seeded=true;
                for (auto& [id,domain]:state) if (!domain.unknown&&domain.paths.empty()) {
                    domain.unknown=true;changed=true;
                }
            }
        }
        J memory=A(),returns=A(),calls=A(),entries=A(),phis=A(),regions=A();
        std::map<std::string,size_t> intervals;
        auto paths=[&](const std::string& id) {
            J list=A();auto& domain=state[id];
            for (auto& path:domain.paths) {
                J offsets=A();for (auto offset:path.offsets) offsets.arr().push_back(offset);
                list.arr().push_back(O({{"entry",cells.at(path.root).location},{"byte_offsets",offsets}}));
            }
            return O({{"paths",list},{"unknown",changed||domain.unknown||domain.paths.empty()},
                      {"ambiguous",domain.paths.size()>1}});
        };
        for (auto& [id,c]:cells) if (c.entry)
            entries.arr().push_back(O({{"storage",c.location},{"read",reads.contains(id)},
                {"source_argument_proven",false}}));
        for (auto& op:ops) {
            tick();auto row=O({{"site",op.site},{"block",op.block},{"opcode",op.code}});
            if ((op.code==2||op.code==3)&&op.in.size()==op.code&&op.in[0]=="@ram") {
                row["address"]=paths(op.in[1]);row["width"]=width(op.code==2?op.out:op.in[2]);
                auto address=row.at("address");
                auto bytes=number(row.at("width"));
                if (!address.at("unknown").truth()&&!address.at("ambiguous").truth()&&bytes&&bytes<=16) {
                    auto path=address.at("paths").arr()[0];
                    auto key=canonical(A({path,bytes}));
                    if (!intervals.contains(key)) {
                        intervals[key]=regions.arr().size();
                        auto end=path.at("byte_offsets").arr().back().u64()+bytes;
                        regions.arr().push_back(O({{"path",path},{"end_exclusive",end},
                            {"sites",A()},{"layout_proven",false}}));
                    }
                    regions.arr()[intervals.at(key)]["sites"].arr().push_back(A({op.site,op.code}));
                }
                memory.arr().push_back(row);
            } else if (op.code==60) {
                row["result"]=paths(op.out);phis.arr().push_back(row);
            } else if (op.code==10) {
                if (op.in.size()==2) {
                    auto id=op.in[1];row["width"]=width(id);
                    for (size_t depth=0;depth<32&&defs.contains(id);++depth) {
                        auto& def=ops.at(defs.at(id));
                        if (def.in.size()!=1) break;
                        if (def.code==17||def.code==18) {
                            row["extension"]=def.code==17?"zero":"sign";
                            row["from_bytes"]=width(def.in[0]);break;
                        }
                        if (def.code!=1&&def.code!=64) break;
                        id=def.in[0];
                    }
                }
                returns.arr().push_back(row);
            } else if (op.code>=6&&op.code<=9) {
                if (op.code==7&&!op.in.empty()&&cells.contains(op.in[0])) {
                    auto loc=cells.at(op.in[0]).location;
                    if (loc.get("space")==J("ram")) row["target"]=loc.get("offset");
                }
                J actuals=A();
                for (size_t j=1;j<op.in.size();++j) actuals.arr().push_back(paths(op.in[j]));
                row["actuals"]=actuals;row["callee_effects"]="unknown";
                calls.arr().push_back(row);
            }
        }
        return O({{"status",changed?"round-limit":"bounded"},{"rounds",rounds},{"entries",entries},
            {"memory",memory},{"phis",phis},{"returns",returns},{"calls",calls},{"regions",regions},
            {"applied",false}});
    }
};
