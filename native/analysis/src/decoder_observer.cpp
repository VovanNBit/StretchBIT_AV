// SPDX-License-Identifier: MIT
#include "decoder_observer.hpp"
#include <Zydis/Zydis.h>
#include <capstone/capstone.h>
#include <cctype>
#include <limits>

namespace sbit {
namespace {
constexpr const char* zproducer="Zydis-4.1.1:a2278f1d254e492f6a6b39f6cb5d1f5d515659dc";
constexpr const char* cproducer="Capstone-5.0.9:022575848782a4801fd150fdbc927effcbca0864";
struct Capstone {
    csh handle=0;
    cs_insn* instruction=nullptr;
    explicit Capstone(unsigned bits) {
        auto status=cs_open(CS_ARCH_X86,bits==64?CS_MODE_64:CS_MODE_32,&handle);
        if (status!=CS_ERR_OK) throw Error("Capstone initialization failed: "+name_status(status),
            status==CS_ERR_MEM?"resource-limit":"internal-error");
        if (cs_option(handle,CS_OPT_DETAIL,CS_OPT_ON)!=CS_ERR_OK) {cs_close(&handle);throw Error("Capstone detail unavailable");}
        instruction=cs_malloc(handle);
        if (!instruction) {cs_close(&handle);throw Error("Capstone allocation failed","resource-limit");}
    }
    ~Capstone() {if (instruction) cs_free(instruction,1);if (handle) cs_close(&handle);}
    static std::string name_status(cs_err status) {return cs_strerror(status);}
};
static_assert(sizeof(uint64_t)==8);
std::string name(const char* value) {return value?value:"";}
std::string hex(std::string_view bytes) {
    std::string out;out.reserve(bytes.size()*2);
    for (unsigned char c:bytes) {out+="0123456789abcdef"[c>>4];out+="0123456789abcdef"[c&15];}
    return out;
}
std::string unhex(const J& value) {
    if (!value.string()) throw Error("Instruction bytes unavailable");
    std::string result;int high=-1;
    for (unsigned char c:value.str()) {
        if (std::isspace(c)) {if (high>=0) throw Error("Split hexadecimal byte");continue;}
        int n=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:-1;
        if (n<0) throw Error("Invalid hexadecimal instruction bytes");
        if (high<0) high=n;else {result+=char(high*16+n);high=-1;}
    }
    if (high>=0||result.empty()||result.size()>16*1024*1024) throw Error("Instruction byte budget/encoding");
    return result;
}
J reg(const char* text) {auto s=name(text);return s.empty()||s=="none"||s=="invalid"?J():J(s);}
J memory(J base,J index,int64_t displacement,int scale,J segment,unsigned bits,bool dereference,J reported_segment) {
    return O({{"kind","mem"},{"bits",int(bits)},{"base",base},{"index",index},
        {"scale",index.null()?J(1):J(scale)},{"displacement",displacement},
        {"segment",segment},{"reported_segment",reported_segment},{"dereference",dereference}});
}
J raw_prefixes(std::string_view bytes,unsigned bits) {
    J out=A();
    for (unsigned char c:bytes) {
        if (c==0xf0||c==0xf2||c==0xf3||c==0x66||c==0x67||c==0x26||c==0x2e||
            c==0x36||c==0x3e||c==0x64||c==0x65||(bits==64&&c>=0x40&&c<=0x4f))
            out.arr().push_back(int(c));
        else break;
    }return out;
}
J explicit_segment(const J& prefixes) {
    J result;
    for (auto& p:prefixes.arr()) {
        switch (p.u64()) {
            case 0x26:result="es";break;case 0x2e:result="cs";break;case 0x36:result="ss";break;
            case 0x3e:result="ds";break;case 0x64:result="fs";break;case 0x65:result="gs";break;
        }
    }return result;
}
J zdecode(ZydisDecoder& decoder,std::string_view bytes,uint64_t address,unsigned bits) {
    ZydisDecodedInstruction ins{};ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
    auto status=ZydisDecoderDecodeFull(&decoder,bytes.data(),bytes.size(),&ins,operands);
    if (!ZYAN_SUCCESS(status)) return O({{"state","unknown"},{"reason","invalid-truncated-or-unsupported"},
        {"decoder_status",uint64_t(status)}});
    J prefix_bytes=raw_prefixes(bytes.substr(0,ins.length),bits),ops=A(),implicit=A(),prefix_roles=A();
    J segment=explicit_segment(prefix_bytes),target,reads=A(),writes=A();
    for (unsigned n=0;n<ins.raw.prefix_count;++n) prefix_roles.arr().push_back(O({
        {"byte",int(ins.raw.prefixes[n].value)},{"role",
        ins.raw.prefixes[n].type==ZYDIS_PREFIX_TYPE_MANDATORY?"mandatory":
        ins.raw.prefixes[n].type==ZYDIS_PREFIX_TYPE_IGNORED?"ignored":"effective"}}));
    for (unsigned n=0;n<ins.operand_count;++n) {
        auto& op=operands[n];J value;
        switch (op.type) {
            case ZYDIS_OPERAND_TYPE_REGISTER:
                value=O({{"kind","reg"},{"register",reg(ZydisRegisterGetString(op.reg.value))},{"bits",int(op.size)}});
                if (op.actions&ZYDIS_OPERAND_ACTION_MASK_READ) reads.arr().push_back(value.at("register"));
                if (op.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE) writes.arr().push_back(value.at("register"));
                break;
            case ZYDIS_OPERAND_TYPE_MEMORY:
                value=memory(reg(ZydisRegisterGetString(op.mem.base)),reg(ZydisRegisterGetString(op.mem.index)),
                    op.mem.disp.has_displacement?op.mem.disp.value:0,op.mem.scale,segment,op.size,
                    op.mem.type!=ZYDIS_MEMOP_TYPE_AGEN,reg(ZydisRegisterGetString(op.mem.segment)));
                if (!value.get("base").null()) reads.arr().push_back(value.at("base"));
                if (!value.get("index").null()) reads.arr().push_back(value.at("index"));
                if (!segment.null()) reads.arr().push_back(segment);
                break;
            case ZYDIS_OPERAND_TYPE_IMMEDIATE: {
                if (op.imm.is_relative) {
                    ZyanU64 absolute=0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins,&op,address,&absolute)))
                        target=bits==32?J(absolute&0xffffffffull):J(uint64_t(absolute));
                }
                value=O({{"kind","imm"},{"bits",int(op.size)},
                    {"value",op.imm.is_signed?J(int64_t(op.imm.value.s)):J(uint64_t(op.imm.value.u))},
                    {"relative",bool(op.imm.is_relative)}});break;
            }
            case ZYDIS_OPERAND_TYPE_POINTER:
                value=O({{"kind","far-pointer"},{"segment",int(op.ptr.segment)},{"offset",uint64_t(op.ptr.offset)}});break;
            default:value=unknown("unmapped Zydis operand");
        }
        value["read"]=bool(op.actions&ZYDIS_OPERAND_ACTION_MASK_READ);
        value["write"]=bool(op.actions&ZYDIS_OPERAND_ACTION_MASK_WRITE);
        value["visibility"]=op.visibility==ZYDIS_OPERAND_VISIBILITY_EXPLICIT?"explicit":
            op.visibility==ZYDIS_OPERAND_VISIBILITY_IMPLICIT?"implicit":"hidden";
        (op.visibility==ZYDIS_OPERAND_VISIBILITY_EXPLICIT?ops:implicit).arr().push_back(std::move(value));
    }
    bool repeat=(ins.attributes&(ZYDIS_ATTRIB_HAS_REP|ZYDIS_ATTRIB_HAS_REPE|ZYDIS_ATTRIB_HAS_REPNE))!=0;
    const char* flow=ins.meta.category==ZYDIS_CATEGORY_CALL?"call":
        ins.meta.category==ZYDIS_CATEGORY_COND_BR?"conditional-branch":
        ins.meta.category==ZYDIS_CATEGORY_UNCOND_BR?"unconditional-branch":
        ins.meta.category==ZYDIS_CATEGORY_RET?"return":"other";
    return O({{"state","decoded"},{"length",int(ins.length)},{"mnemonic",name(ZydisMnemonicGetString(ins.mnemonic))},
        {"operands",ops},{"implicit_operands",implicit},{"branch_target",target},{"prefix_bytes",prefix_bytes},
        {"prefix_roles",prefix_roles},{"repeat",repeat},{"lock",bool(ins.attributes&ZYDIS_ATTRIB_HAS_LOCK)},
        {"address_bits",int(ins.address_width)},
        {"flow",flow},{"register_reads",reads},{"register_writes",writes}});
}
J cdecode(Capstone& decoder,std::string_view bytes,uint64_t address,unsigned bits) {
    auto code=reinterpret_cast<const uint8_t*>(bytes.data());size_t size=bytes.size();uint64_t pc=address;
    if (!cs_disasm_iter(decoder.handle,&code,&size,&pc,decoder.instruction)) {
        if (cs_errno(decoder.handle)==CS_ERR_MEM) throw Error("Capstone allocation failed","resource-limit");
        return unknown("invalid-truncated-or-unsupported");
    }
    auto& ins=*decoder.instruction;auto& detail=ins.detail->x86;J ops=A(),target;
    auto prefix_bytes=raw_prefixes(bytes.substr(0,ins.size),bits);J segment=explicit_segment(prefix_bytes);
    bool control=cs_insn_group(decoder.handle,&ins,CS_GRP_JUMP)||cs_insn_group(decoder.handle,&ins,CS_GRP_CALL);
    for (unsigned n=0;n<detail.op_count;++n) {
        auto& op=detail.operands[n];J value;
        switch (op.type) {
            case X86_OP_REG:value=O({{"kind","reg"},{"register",reg(cs_reg_name(decoder.handle,op.reg))},
                {"bits",int(op.size)*8}});break;
            case X86_OP_MEM:value=memory(reg(cs_reg_name(decoder.handle,op.mem.base)),
                reg(cs_reg_name(decoder.handle,op.mem.index)),op.mem.disp,op.mem.scale,segment,
                unsigned(op.size)*8,ins.id!=X86_INS_LEA,reg(cs_reg_name(decoder.handle,op.mem.segment)));break;
            case X86_OP_IMM:
                value=O({{"kind","imm"},{"bits",int(op.size)*8},{"value",int64_t(op.imm)},
                    {"relative",control}});
                if (control) target=bits==32?J(uint64_t(op.imm)&0xffffffffull):J(uint64_t(op.imm));
                break;
            default:value=unknown("unmapped Capstone operand");
        }
        value["read"]=op.access?J(bool(op.access&CS_AC_READ)):unknown("access metadata unavailable");
        value["write"]=op.access?J(bool(op.access&CS_AC_WRITE)):unknown("access metadata unavailable");
        ops.arr().push_back(std::move(value));
    }
    J reads=A(),writes=A();cs_regs read_regs{},write_regs{};uint8_t read_count=0,write_count=0;
    if (cs_regs_access(decoder.handle,&ins,read_regs,&read_count,write_regs,&write_count)==CS_ERR_OK) {
        for (unsigned n=0;n<read_count;++n) reads.arr().push_back(reg(cs_reg_name(decoder.handle,read_regs[n])));
        for (unsigned n=0;n<write_count;++n) writes.arr().push_back(reg(cs_reg_name(decoder.handle,write_regs[n])));
    }
    std::string mnemonic=ins.mnemonic;
    // Printer can prepend REP/LOCK. Preserve text while exposing the instruction token separately.
    auto token=mnemonic.substr(mnemonic.find_last_of(' ')==std::string::npos?0:mnemonic.find_last_of(' ')+1);
    const char* flow=cs_insn_group(decoder.handle,&ins,CS_GRP_CALL)?"call":
        cs_insn_group(decoder.handle,&ins,CS_GRP_RET)?"return":
        cs_insn_group(decoder.handle,&ins,CS_GRP_JUMP)?(ins.id==X86_INS_JMP?"unconditional-branch":"conditional-branch"):"other";
    return O({{"state","decoded"},{"length",int(ins.size)},{"mnemonic",token},{"printed_mnemonic",mnemonic},
        {"operands",ops},{"branch_target",target},{"prefix_bytes",prefix_bytes},
        {"repeat",detail.prefix[0]==0xf2||detail.prefix[0]==0xf3},{"address_bits",int(detail.addr_size)*8},
        {"lock",detail.prefix[0]==0xf0},{"prefix_roles",unknown("Capstone API omits mandatory/ignored prefix roles")},
        {"register_reads",reads},{"register_writes",writes},{"flow",flow}});
}
std::string mnemonic_key(std::string s) {
    static const std::map<std::string,std::string> aliases={{"jz","je"},{"jnz","jne"},{"jc","jb"},{"jnc","jae"},
        {"retn","ret"},{"sal","shl"},{"cmovz","cmove"},{"cmovnz","cmovne"}};
    auto found=aliases.find(s);return found==aliases.end()?s:found->second;
}
std::string register_key(std::string s) {
    if (s.starts_with("st(")&&s.size()==5&&s.back()==')') return "st"+s.substr(3,1);
    if (s=="eflags"||s=="rflags"||s=="flags") return "flags";
    return s;
}
std::string register_family(std::string s) {
    static const std::vector<std::vector<std::string>> families={
        {"rax","eax","ax","al","ah"},{"rbx","ebx","bx","bl","bh"},{"rcx","ecx","cx","cl","ch"},
        {"rdx","edx","dx","dl","dh"},{"rsp","esp","sp","spl"},{"rbp","ebp","bp","bpl"},
        {"rsi","esi","si","sil"},{"rdi","edi","di","dil"},{"rip","eip","ip"}};
    s=register_key(s);
    for (auto& f:families) if (std::ranges::find(f,s)!=f.end()) return f.front();
    for (unsigned n=8;n<16;++n) {
        auto base="r"+std::to_string(n);
        if (s==base||s==base+"d"||s==base+"w"||s==base+"b") return base;
    }return s;
}
J compare(const J& left,const J& right) {
    J fields=O({});bool conflict=false,representation=false,unavailable=false;
    auto result=[&](std::string key,std::string kind) {
        conflict|=kind=="contradiction";representation|=kind=="representation";unavailable|=kind=="unsupported";
        fields[key]=kind;
    };
    if (left.get("state")!=J("decoded")||right.get("state")!=J("decoded"))
        return O({{"classification","unsupported"},{"fields",O({{"decode","unsupported"}})}});
    result("length",!left.get("length").integer()||!right.get("length").integer()?"unsupported":
        left.get("length")==right.get("length")?"agreement":"contradiction");
    result("repeat",!left.get("repeat").boolean()||!right.get("repeat").boolean()?"unsupported":
        left.get("repeat")==right.get("repeat")?"agreement":"contradiction");
    result("lock",!left.get("lock").boolean()||!right.get("lock").boolean()?"unsupported":
        left.get("lock")==right.get("lock")?"agreement":"contradiction");
    auto lt=left.get("branch_target"),rt=right.get("branch_target");
    bool branch=left.get("flow")==J("call")||left.get("flow")==J("conditional-branch")||
        left.get("flow")==J("unconditional-branch");
    result("branch_target",lt.null()&&rt.null()?(branch?"unsupported":"not-applicable"):
        lt.null()||rt.null()?"unsupported":lt==rt?"agreement":"contradiction");
    auto lm=left.at("mnemonic").str(),rm=right.at("mnemonic").str();
    result("mnemonic",lm==rm?"agreement":mnemonic_key(lm)==mnemonic_key(rm)?"representation":"unsupported");
    auto& lo=left.at("operands").arr();auto& ro=right.at("operands").arr();
    if (lo.size()!=ro.size()) result("operands","representation"); // Explicit vs synthesized/implicit operands.
    else {
        bool bad=false,repr=false,missing=false;
        for (size_t n=0;n<lo.size();++n) {
            auto& a=lo[n];auto& b=ro[n];
            if (!a.has("kind")||!b.has("kind")) {missing=true;continue;}
            if (a.get("kind")!=b.get("kind")) {repr=true;continue;}
            if (a.get("kind")==J("reg")) {
                if (!a.get("register").string()||!b.get("register").string()) missing=true;
                else {
                    auto x=register_key(a.at("register").str()),y=register_key(b.at("register").str());
                    if (x!=y) {
                        if (register_family(x)==register_family(y)&&a.get("bits")!=b.get("bits")) repr=true;
                        else bad=true;
                    } else repr|=a.get("register")!=b.get("register");
                }
            }
            else if (a.get("kind")==J("mem")) {
                for (auto key:{"base","index","scale","displacement","segment","dereference"})
                    bad|=a.get(key)!=b.get(key);
                repr|=a.get("reported_segment")!=b.get("reported_segment");
            } else if (a.get("kind")==J("imm")) {
                // Width/sign-extension/encoded-relative vs absolute representations are not semantic contradictions.
                repr|=a.get("bits")!=b.get("bits")||a.get("value")!=b.get("value");
                if (a.get("relative")==J(false)&&b.get("relative")==J(false)&&
                    a.get("bits")==b.get("bits")&&a.get("bits").integer()&&
                    a.get("value").integer()&&b.get("value").integer()) {
                    auto width=a.at("bits").u64();
                    auto pattern=[](const J& number) {
                        auto& text=std::get<Number>(number.data).text;
                        return text.starts_with('-')?uint64_t(number.i64()):number.u64();
                    };
                    if (width>0&&width<=64) {
                        auto mask=width==64?UINT64_MAX:(uint64_t(1)<<width)-1;
                        bad|=(pattern(a.at("value"))&mask)!=(pattern(b.at("value"))&mask);
                    }
                }
            } else missing=true;
            repr|=a.get("bits")!=b.get("bits");
            for (auto key:{"read","write"}) {
                if (!a.get(key).boolean()||!b.get(key).boolean()) missing=true;
                else repr|=a.get(key)!=b.get(key); // Metadata is not an executable effects oracle.
            }
        }
        result("operands",bad?"contradiction":missing?"unsupported":repr?"representation":"agreement");
    }
    result("prefix_inventory",left.get("prefix_bytes")==right.get("prefix_bytes")?"agreement":"contradiction");
    bool register_difference=false,register_missing=false;
    for (auto key:{"register_reads","register_writes"}) {
        if (!left.get(key).array()||!right.get(key).array()) {register_missing=true;continue;}
        std::set<std::string> a,b;
        for (auto& r:left.at(key).arr()) if (r.string()) a.insert(register_key(r.str()));
        for (auto& r:right.at(key).arr()) if (r.string()) b.insert(register_key(r.str()));
        register_difference|=a!=b;
    }
    // Implicit/default architectural state exposure differs across decoder APIs.
    result("register_metadata",register_missing?"unsupported":register_difference?"representation":"agreement");
    return O({{"classification",conflict?"contradiction":unavailable?"unsupported":
        representation?"representation":"agreement"},{"fields",fields}});
}
J rzdecode(const Model& m,const std::string& instruction,const std::string& revision,unsigned bits) {
    auto one=[&](std::string_view predicate) {
        std::map<std::string,J> values;
        for (auto& [id,value]:m.claims(instruction,predicate,revision,"aoj")) values[canonical(value)]=value;
        return values.size()==1?values.begin()->second:J();
    };
    auto mnemonic=one("mnemonic"),opex=one("opex"),size=one("size"),raw=one("bytes");
    if (!mnemonic.string()||!opex.get("operands").array()||!size.integer()||!raw.string())
        return unknown("aoj comparable fields unavailable or conflicting");
    auto prefix=raw_prefixes(unhex(raw),bits);J segment=explicit_segment(prefix),ops=A();
    for (auto& op:opex.at("operands").arr()) {
        J value;auto type=op.get("type");
        if (type==J("reg")) value=O({{"kind","reg"},{"register",op.get("value")},{"bits",op.get("nbits")}});
        else if (type==J("mem")) value=memory(op.get("base"),op.get("index"),
            op.has("disp")?op.at("disp").i64():0,op.has("scale")?int(op.at("scale").i64()):1,
            segment,op.has("nbits")?unsigned(op.at("nbits").u64()):0,
            mnemonic!=J("lea"),op.get("segment"));
        else if (type==J("imm")) value=O({{"kind","imm"},{"value",op.get("value")},{"bits",op.get("nbits")},
            {"relative",unknown("aoj relative encoding not assumed")}});
        else value=unknown("unmapped aoj operand");
        value["read"]=op.has("read")?op.at("read"):unknown("access not reported");
        value["write"]=op.has("write")?op.at("write"):unknown("access not reported");
        ops.arr().push_back(std::move(value));
    }
    return O({{"state","decoded"},{"length",size},{"mnemonic",mnemonic},{"operands",ops},
        {"branch_target",one("jump")},{"prefix_bytes",prefix},{"repeat",unknown("aoj prefix flags not assumed")}});
}
}
J decoder_versions() {
    int major=0,minor=0;cs_version(&major,&minor);
    if (ZydisGetVersion()!=ZYDIS_VERSION||major!=CS_API_MAJOR||minor!=CS_API_MINOR||
        !cs_support(CS_ARCH_X86)||cs_support(CS_SUPPORT_DIET))
        throw Error("Decoder ABI/version/features mismatch","internal-error");
    return O({{"zydis",zproducer},{"capstone",cproducer},{"architecture","x86-32/64"},
        {"mode","observation-only"},{"skipdata",false}});
}
J observe_x86(Model& m,uint64_t address,const std::string& revision) {
    auto versions=decoder_versions();Importer importer(m,address,revision);
    std::map<uint64_t,unsigned char> bytes;std::set<uint64_t> ambiguous;std::vector<std::string> input_facts;
    struct InputSpan {uint64_t start,end;std::string fact;};
    std::vector<InputSpan> inputs;
    std::map<uint64_t,std::string> instruction_ids;
    for (auto& [id,entity]:m.entities) {
        tick();if (entity.kind!="instruction") continue;
        auto owners=m.claims(id,"observed_in",revision,"aoj");
        if (std::ranges::none_of(owners,[&](auto& p){return p.second==J(importer.function);})) continue;
        instruction_ids[entity.anchor.at("address").u64()]=id;
        for (auto& [fact,value]:m.claims(id,"bytes",revision,"aoj")) {
            input_facts.push_back(fact);auto data=unhex(value);auto start=entity.anchor.at("address").u64();
            if (data.size()>UINT64_MAX-start) throw Error("Observer address overflow");
            inputs.push_back({start,start+data.size(),fact});
            for (size_t n=0;n<data.size();++n) {
                tick();
                auto [it,inserted]=bytes.emplace(start+n,uint8_t(data[n]));
                if (!inserted&&it->second!=uint8_t(data[n])) ambiguous.insert(start+n);
                if (bytes.size()>1024*1024) throw Error("Observer byte budget exceeded","resource-limit");
            }
        }
    }
    for (auto pc:ambiguous) bytes.erase(pc); // Preserve conflicting claims, do not choose input bytes.
    std::sort(input_facts.begin(),input_facts.end());
    J regions=A();std::string data;uint64_t start=0,previous=0;
    for (auto& [pc,byte]:bytes) {
        if (!data.empty()&&pc!=previous+1) {regions.arr().push_back(O({{"address",start},{"hex",hex(data)}}));data.clear();}
        if (data.empty()) start=pc;
        data+=char(byte);previous=pc;
    }
    if (!data.empty()) regions.arr().push_back(O({{"address",start},{"hex",hex(data)}}));
    J envelope=O({{"entry",address},{"regions",regions},{"input_facts",strings(input_facts)},{"decoders",versions}});
    auto digest=sha256(canonical(envelope));
    auto zs=m.source("zydis",digest,"model:"+importer.function,"decode-existing-byte-regions",zproducer);
    auto cs=m.source("capstone",digest,"model:"+importer.function,"decode-existing-byte-regions",cproducer);
    auto ds=m.source("decoder-comparison",digest,"model:"+importer.function,"compare-no-refinement","x86-observer-v1");
    auto emit=[&](const std::string& subject,const std::string& predicate,J value,const std::string& source,
                  const std::string& selector,std::vector<std::string> basis) {
        std::string confidence=value.get("state")==J("unknown")?"unknown":
            source==ds&&predicate!="decoder.availability"?"derived":"reported";
        return m.observe(subject,predicate,value,{source,selector},confidence,basis,revision);
    };
    bool supported=m.context.get("architecture")==J("x86")&&(m.context.get("bits")==J(32)||m.context.get("bits")==J(64));
    auto availability=emit(importer.function,"decoder.availability",O({{"supported",supported},{"sampled_bytes",uint64_t(bytes.size())},
        {"regions",uint64_t(regions.arr().size())},{"coverage","aoj-byte-seeded-not-global-code-discovery"},
        {"ambiguous_bytes",uint64_t(ambiguous.size())},{"input_facts",strings(input_facts)},
        {"decoders",versions}}),ds,"/availability",{"explicit-observer-request"});
    if (!ambiguous.empty()) {
        auto proof=input_facts;proof.push_back(availability);
        m.issue("observer-input-byte-conflict",{importer.function},revision,
            "Conflicting byte claims excluded from decoding; no winner selected",proof,"contradiction","error");
    }
    if (!supported||bytes.empty()) return O({{"supported",supported},{"instructions",0},{"regions",0}});
    unsigned bits=unsigned(m.context.at("bits").u64());ZydisDecoder zd{};
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&zd,bits==64?ZYDIS_MACHINE_MODE_LONG_64:ZYDIS_MACHINE_MODE_LEGACY_32,
        bits==64?ZYDIS_STACK_WIDTH_64:ZYDIS_STACK_WIDTH_32))) throw Error("Zydis init failed");
    Capstone cap(bits);
    std::map<uint64_t,J> zrows,crows;std::map<uint64_t,std::string> zfacts,cfacts;
    uint64_t count=0;
    for (auto& region:regions.arr()) {
        auto block=unhex(region.at("hex"));auto base=region.at("address").u64();
        for (unsigned engine=0;engine<2;++engine) {
            size_t offset=0;
            while (offset<block.size()) {
                tick();if (++count>100000) throw Error("Observer instruction budget exceeded","resource-limit");
                auto pc=base+offset;auto row=engine?cdecode(cap,std::string_view(block).substr(offset),pc,bits):
                    zdecode(zd,std::string_view(block).substr(offset),pc,bits);
                row["address"]=pc;
                auto instruction=m.entity("instruction","image",O({{"space","image-va"},{"address",pc}}));
                auto selector="/regions/"+std::to_string(base)+"/instruction/"+std::to_string(pc);
                auto length=row.at("state")==J("decoded")?row.at("length").u64():
                    std::min(uint64_t(15),uint64_t(block.size()-offset));
                if (!length||length>15||length>block.size()-offset)
                    throw Error("Decoder returned an invalid instruction length","internal-error");
                std::vector<std::string> basis={"independent-native-decoder","byte-regions-from-model"};
                for (auto& input:inputs) if (input.start<pc+length&&pc<input.end) basis.push_back(input.fact);
                auto fact=emit(instruction,"decoder.instruction",row,engine?cs:zs,selector,basis);
                (engine?crows:zrows)[pc]=row;(engine?cfacts:zfacts)[pc]=fact;
                if (row.at("state")!=J("decoded")) break; // No invented skipdata/resynchronization.
                offset+=size_t(row.at("length").u64());
            }
        }
    }
    J counts=O({{"agreement",0},{"representation",0},{"contradiction",0},{"unsupported",0}});
    std::set<uint64_t> addresses;for (auto& [pc,row]:zrows) addresses.insert(pc);for (auto& [pc,row]:crows) addresses.insert(pc);
    for (auto pc:addresses) {
        tick();J z=zrows.contains(pc)?zrows.at(pc):unknown("no instruction boundary at address");
        J c=crows.contains(pc)?crows.at(pc):unknown("no instruction boundary at address");
        auto comparison=compare(z,c);auto classification=comparison.at("classification").str();
        auto interior=[&](const std::map<uint64_t,J>& rows) {
            auto it=rows.upper_bound(pc);
            if (it==rows.begin()) return false;
            --it;
            return it->first<pc&&it->second.get("state")==J("decoded")&&
                pc-it->first<it->second.at("length").u64();
        };
        if ((!zrows.contains(pc)&&interior(zrows))||(!crows.contains(pc)&&interior(crows))) {
            comparison["fields"]["boundary"]="contradiction";comparison["classification"]="contradiction";
            classification="contradiction";
        }
        counts[classification]=counts[classification].u64()+1;
        auto instruction=m.entity("instruction","image",O({{"space","image-va"},{"address",pc}}));
        std::vector<std::string> proof={"decoder-agreement-is-not-ground-truth"};
        if (zfacts.contains(pc)) proof.push_back(zfacts.at(pc));if (cfacts.contains(pc)) proof.push_back(cfacts.at(pc));
        auto f=emit(instruction,"decoder.comparison",comparison,ds,"/comparison/"+std::to_string(pc),proof);
        if (classification=="contradiction") m.issue("independent-decoders-disagree",{instruction},revision,
            "Comparable native decoder fields disagree; no engine selected",{f},"contradiction","warning");
        if (instruction_ids.contains(pc)) {
            J rizin=rzdecode(m,instruction,revision,bits);
            emit(instruction,"decoder.aoj-comparison",O({{"zydis",compare(rizin,z)},{"capstone",compare(rizin,c)}}),
                ds,"/aoj-comparison/"+std::to_string(pc),proof);
            for (auto& [fid,size]:m.claims(instruction,"size",revision,"aoj"))
                if (z.get("state")==J("decoded")&&c.get("state")==J("decoded")&&z.get("length")==c.get("length")&&size!=z.get("length"))
                    m.issue("aoj-independent-length-disagreement",{instruction},revision,
                        "aoj size differs from both independent decoders; no rewrite",{fid,f},"contradiction","warning");
            if (z.get("mnemonic")==J("movdqu")&&c.get("mnemonic")==J("movdqu")&&
                z.get("repeat")==J(false)&&c.get("repeat")==J(false)) {
                for (auto& [irfact,irid]:m.claims(instruction,"esil",revision,"aoj")) if (irid.string())
                    for (auto& [rep,ast]:m.claims(irid.str(),"representation",revision,"aoj")) {
                        auto esil=ast.get("ast");
                        if (esil.string()&&esil.str().find("GOTO")!=std::string::npos&&
                            (esil.str().find("rcx,--=")!=std::string::npos||esil.str().find("ecx,--=")!=std::string::npos))
                            m.issue("mandatory-f3-repetition-claim",{instruction},revision,
                                "MOVDQU is non-repeating but ESIL text claims a counter/GOTO loop; not evaluated or patched",
                                {f,irfact,rep},"contradiction","error");
                    }
            }
        }
    }
    emit(importer.function,"decoder.summary",counts,ds,"/summary",{"coverage-not-semantic-accuracy"});
    return O({{"supported",true},{"instructions",uint64_t(addresses.size())},{"regions",uint64_t(regions.arr().size())},
        {"classifications",counts}});
}
}
