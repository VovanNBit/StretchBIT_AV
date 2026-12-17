// SPDX-License-Identifier: MIT
// Только для изолированной сессии GUI. Не меняем модель и не генерируем C.
// Допустимо снять автопривязку неиспользуемого объявления в резервной
// области Win64, если сам движок потребовал отменить эту привязку.
static J gui_home_slots(const J& image,const J& request,bool check_args=false) {
    auto reject=[] { return O({{"names",A()},{"accepted",false}}); };
    auto& context=request.at("engine_context");
    const bool x86=check_args&&image.get("bits")==J(32);
    if (image.get("architecture")!=J("x86")||(!x86&&image.get("bits")!=J(64))||
        image.get("byte_order")!=J("little")||context.get("format")!=J("pe")||
        context.get("binary_sha256")!=image.get("binary_sha256")||
        context.get("language")!=J(x86?"x86:LE:32:default:windows":"x86:LE:64:default:windows")||
        context.get("calling_convention")!=J(x86?"cdecl":"ms")||context.get("pdb_loaded")!=J(false))
        return reject();
    const auto& variables=request.at("bindings");
    const auto& code=request.at("code").str();
    if (code.empty()||code.size()>512*1024||code.find('\0')!=std::string::npos||
        !variables.get("stack").array()||variables.obj().size()>8) return reject();
    std::set<std::string> seen;
    for (auto& [group,entries]:variables.obj()) {
        if (!entries.array()||entries.arr().size()>1024) return reject();
        for (auto& v:entries.arr()) {
            tick();
            if (!v.get("name").string()||!seen.insert(v.at("name").str()).second) return reject();
        }
    }
    auto body=code.find("\n{\n");
    if (body==std::string::npos||code.find("\n}\n",body)==std::string::npos) return reject();
    std::map<size_t,size_t> omitted;
    J names=A();
    for (auto& v:variables.at("stack").arr()) {
        auto& name=v.at("name").str();
        auto& storage=v.get("storage");
        // Только автопривязка, которую сам импортёр отверг до построения прототипа.
        // Имя должно однозначно кодировать положительное смещение на стеке.
        if (check_args&&v.get("arg")==J(true)&&storage.get("type")==J("stack")&&
            (v.get("type")==J(x86?"int32_t":"int64_t")||(x86&&v.get("type")==J("uint_least32_t")))&&
            name.size()>=6&&name.size()<=13&&name.starts_with("arg_")&&name.back()=='h'&&
            name[4]!='0'&&name.find_first_not_of("0123456789abcdef",4)==name.size()-1) {
            unsigned delta=0;
            auto end=name.data()+name.size()-1;
            auto parsed=std::from_chars(name.data()+4,end,delta,16);
            if (parsed.ec!=std::errc{}||parsed.ptr!=end||storage.get("stack")!=J(uint64_t(delta)))
                continue;
            const auto warning="// WARNING: [rz-ghidra] Removing arg "+name+
                               " because it doesn't fit into ProtoModel\n";
            auto w=code.find(warning);
            if (w>=body||(w&&code[w-1]!='\n')||code.find(name)!=w+warning.find(name)||
                code.find(name,w+warning.size())!=std::string::npos) continue;
            names.arr().push_back(name);
            omitted.emplace(w,warning.size());
            continue;
        }
        if (x86) continue;
        if (v.get("arg")!=J(false)||storage.get("type")!=J("stack")||
            v.get("type")!=J("int64_t")) continue;
        const auto& offset=storage.get("stack");
        if (!((offset==J(8)&&name=="var_8h")||(offset==J(16)&&name=="var_10h")||
              (offset==J(24)&&name=="var_18h")||(offset==J(32)&&name=="var_20h"))) continue;
        const auto warning="// WARNING: Variable defined which should be unmapped: "+name+"\n";
        const auto declaration="    int64_t "+name+";\n";
        auto w=code.find(warning),d=code.find(declaration);
        if (w>=body||(w&&code[w-1]!='\n')||d==std::string::npos||d<=body||code[d-1]!='\n')
            continue;
        auto first=code.find(name);
        auto second=code.find(name,first+name.size());
        if (first!=w+warning.size()-name.size()-1||second!=d+declaration.size()-name.size()-2||
            code.find(name,second+name.size())!=std::string::npos) continue;
        names.arr().push_back(name);
        omitted.emplace(w,warning.size());
        omitted.emplace(d,declaration.size());
    }
    if (omitted.empty()) return reject();
    if (!request.has("candidate")) return O({{"names",names},{"accepted",false}});
    // Проверяем исходный вывод второго запуска побайтно. Допускаются только
    // отклонённое объявление (если есть), его предупреждение и пустая строка перед блоком.
    const auto& after=request.at("candidate").str();
    if (after.empty()||after.size()>=code.size()) return reject();
    size_t i=0,j=0;
    if (omitted.begin()->first==1&&code.front()=='\n'&&!after.starts_with("\n\n")&&
        code.starts_with("\n// WARNING:")&&!after.starts_with("\n// WARNING:")) i=1;
    for (auto [pos,length]:omitted) {
        if (pos<i||after.compare(j,pos-i,code,i,pos-i)!=0) return reject();
        j+=pos-i;
        i=pos+length;
    }
    if (after.compare(j,std::string::npos,code,i,std::string::npos)!=0) return reject();
    return O({{"names",names},{"accepted",true}});
}
