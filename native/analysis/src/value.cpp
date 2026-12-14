// SPDX-License-Identifier: MIT
#include "value.hpp"
#include "allocation_profile.hpp"
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <cmath>

namespace sbit {
thread_local Budget* active_budget = nullptr;
void Budget::check() {
    if (cancelled && cancelled->load()) throw Error("Operation cancelled", "cancelled");
    if (!remaining) throw Error("Operation work budget exceeded", "resource-limit");
    --remaining;
    // QPC per JSON leaf dominated replay time. Cancellation/work accounting remains
    // per checkpoint; wall time is sampled every 256 bounded units plus supervisor.
    if ((remaining&255)==0 && std::chrono::steady_clock::now() >= deadline)
        throw Error("Operation deadline exceeded", "timeout");
}
void tick() { if (active_budget) active_budget->check(); }
const std::string& J::str() const {
    if (!string()) throw Error("Expected string", "TypeError");
    return std::get<std::string>(data);
}
const J::Array& J::arr() const {
    if (!array()) throw Error("Expected array", "TypeError");
    return std::get<Array>(data);
}
J::Array& J::arr() {
    if (!array()) throw Error("Expected array", "TypeError");
    return std::get<Array>(data);
}
const J::Object& J::obj() const {
    if (!object()) throw Error("Expected object", "TypeError");
    return *std::get<std::shared_ptr<Object>>(data);
}
J::Object& J::obj() {
    if (!object()) throw Error("Expected object", "TypeError");
    auto& pointer=std::get<std::shared_ptr<Object>>(data);
    if (pointer.use_count()!=1) pointer=std::make_shared<Object>(*pointer);
    return *pointer;
}
bool J::operator==(const J& other) const {
    if (data.index()!=other.data.index()) return false;
    if (object()) return obj()==other.obj();
    return data==other.data;
}
const J& J::get(std::string_view key) const {
    static const J empty;
    if (!object()) return empty;
    auto it = obj().find(key);
    return it == obj().end() ? empty : it->second;
}
const J& J::at(std::string_view key) const {
    if (!object()) throw Error("Expected object", "TypeError");
    auto it = obj().find(key);
    if (it == obj().end()) throw Error("'" + std::string(key) + "'", "KeyError");
    return it->second;
}
J& J::operator[](const std::string& key) { return obj()[key]; }
bool J::has(std::string_view key) const { return object() && obj().contains(key); }
bool J::truth() const {
    if (null()) return false;
    if (boolean()) return std::get<bool>(data);
    if (string()) return !str().empty();
    if (array()) return !arr().empty();
    if (object()) return !obj().empty();
    const auto& n = std::get<Number>(data);
    return n.real ? std::stod(n.text) != 0 : n.text != "0";
}
uint64_t J::u64() const {
    if (!integer()) throw Error("Expected unsigned integer", "TypeError");
    auto& t = std::get<Number>(data).text;
    uint64_t result = 0;
    auto r = std::from_chars(t.data(), t.data()+t.size(), result);
    if (r.ec != std::errc{} || r.ptr != t.data()+t.size()) throw Error("Integer outside uint64 domain");
    return result;
}
int64_t J::i64() const {
    if (!integer()) throw Error("Expected signed integer", "TypeError");
    auto& t = std::get<Number>(data).text;
    int64_t result = 0;
    auto r = std::from_chars(t.data(), t.data()+t.size(), result);
    if (r.ec != std::errc{} || r.ptr != t.data()+t.size()) throw Error("Integer outside int64 domain");
    return result;
}

static void utf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) out += char(cp);
    else if (cp < 0x800) { out += char(0xc0|(cp>>6)); out += char(0x80|(cp&63)); }
    else if (cp < 0x10000) {
        out += char(0xe0|(cp>>12)); out += char(0x80|((cp>>6)&63)); out += char(0x80|(cp&63));
    } else {
        out += char(0xf0|(cp>>18)); out += char(0x80|((cp>>12)&63));
        out += char(0x80|((cp>>6)&63)); out += char(0x80|(cp&63));
    }
}
static uint32_t decode(std::string_view s, size_t& pos, bool surrogate = true) {
    if (pos >= s.size()) throw Error("Invalid UTF-8");
    uint8_t c = uint8_t(s[pos++]);
    if (c < 128) return c;
    size_t n = c>=0xc2 && c<=0xdf ? 1 : c>=0xe0 && c<=0xef ? 2 : c>=0xf0 && c<=0xf4 ? 3 : 0;
    if (!n || pos+n>s.size()) throw Error("Invalid UTF-8");
    uint32_t cp = c & ((1u<<(6-n))-1);
    for (size_t i=0; i<n; ++i) {
        uint8_t x = uint8_t(s[pos++]);
        if ((x&0xc0)!=0x80) throw Error("Invalid UTF-8");
        cp = (cp<<6)|(x&63);
    }
    if (cp>0x10ffff || (n==1 && cp<128) || (n==2 && cp<0x800) ||
        (n==3 && cp<0x10000) || (!surrogate && cp>=0xd800 && cp<=0xdfff))
        throw Error("Invalid UTF-8");
    return cp;
}
void require_utf8_scalar(std::string_view text) {
    size_t index=0,position=0;
    while (index<text.size()) {
        uint32_t cp=decode(text,index);
        if (cp>=0xd800&&cp<=0xdfff) {
            size_t end=position;
            while (index<text.size()) {
                size_t next=index;auto following=decode(text,next);
                if (following<0xd800||following>0xdfff) break;
                ++end;index=next;
            }
            std::string message="'utf-8' codec can't encode ";
            if (end==position) {
                std::string escaped="\\u";
                for (int shift=12;shift>=0;shift-=4) escaped+="0123456789abcdef"[(cp>>shift)&15];
                message+="character '"+escaped+"' in position "+std::to_string(position);
            } else message+="characters in position "+std::to_string(position)+"-"+std::to_string(end);
            throw Error(message+": surrogates not allowed","UnicodeEncodeError");
        }
        ++position;
    }
}
static std::string float_text(std::string_view raw) {
    double value = 0;
    auto r = std::from_chars(raw.data(), raw.data()+raw.size(), value);
    if (r.ec != std::errc{} || !std::isfinite(value))
        throw Error("Non-finite JSON value: " + std::string(raw));
    char buffer[128];
    auto end = std::to_chars(buffer, buffer+sizeof(buffer), value, std::chars_format::scientific).ptr;
    std::string t(buffer, end);
    auto ep = t.find('e');
    int exponent = std::stoi(t.substr(ep+1));
    std::string digits = t.substr(0,ep);
    bool neg = digits.starts_with('-');
    if (neg) digits.erase(0,1);
    std::erase(digits,'.');
    if (exponent >= -4 && exponent < 16) {
        int point = 1+exponent;
        if (point <= 0) digits = "0."+std::string(size_t(-point),'0')+digits;
        else if (point >= int(digits.size())) digits += std::string(size_t(point)-digits.size(),'0')+".0";
        else digits.insert(size_t(point),".");
        return (neg ? "-" : "")+digits;
    }
    if (digits.size()>1) digits.insert(1,".");
    std::string exp = std::to_string(std::abs(exponent));
    if (exp.size()<2) exp = "0"+exp;
    return (neg?"-":"")+digits+"e"+(exponent<0?"-":"+")+exp;
}
struct Parser {
    std::string_view raw;
    size_t pos=0, nodes=0, max_nodes, max_depth;
    [[noreturn]] void error(std::string message, size_t at=SIZE_MAX) const {
        if (at==SIZE_MAX) at=pos;
        size_t chars=0,line=1,col=1;
        for (size_t i=0; i<at; ++i) {
            if ((uint8_t(raw[i])&0xc0)!=0x80) { ++chars; ++col; }
            if (raw[i]=='\n') { ++line; col=1; }
        }
        throw Error(message+": line "+std::to_string(line)+" column "+std::to_string(col)+
                    " (char "+std::to_string(chars)+")", "JSONDecodeError");
    }
    void ws() { while (pos<raw.size() && (raw[pos]==' '||raw[pos]=='\t'||raw[pos]=='\r'||raw[pos]=='\n')) ++pos; }
    uint32_t hex4() {
        uint32_t cp=0;
        for (int i=0; i<4; ++i) {
            if (pos==raw.size()) error("Invalid \\uXXXX escape",pos-1);
            char c=raw[pos++];
            int n=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:-1;
            if (n<0) error("Invalid \\uXXXX escape",pos-1);
            cp=(cp<<4)|uint32_t(n);
        }
        return cp;
    }
    std::string string() {
        size_t start=pos++;
        std::string out;
        while (pos<raw.size()) {
            if ((pos&1023)==0) tick();
            uint8_t c=uint8_t(raw[pos++]);
            if (c=='"') return out;
            if (c<32) error("Invalid control character at",pos-1);
            if (c=='\\') {
                if (pos==raw.size()) break;
                char e=raw[pos++];
                switch(e) {
                    case '"':case '\\':case '/': out+=e; break;
                    case 'b':out+='\b';break; case 'f':out+='\f';break;
                    case 'n':out+='\n';break;case 'r':out+='\r';break;case 't':out+='\t';break;
                    case 'u': {
                        uint32_t cp=hex4();
                        if (cp>=0xd800 && cp<=0xdbff && raw.substr(pos,2)=="\\u") {
                            size_t save=pos;
                            pos+=2; uint32_t low=hex4();
                            if (low>=0xdc00&&low<=0xdfff) cp=0x10000+((cp-0xd800)<<10)+(low-0xdc00);
                            else pos=save;
                        }
                        utf8(out,cp);break;
                    }
                    default:error("Invalid \\escape",pos-2);
                }
            } else if (c>=128) {
                --pos; size_t begin=pos; decode(raw,pos);
                out += raw.substr(begin,pos-begin);
            } else out+=char(c);
        }
        error("Unterminated string starting at",start);
    }
    J value(size_t depth) {
        tick(); ws();
        if (++nodes>max_nodes || depth>max_depth) throw Error("JSON structure budget exceeded");
        if (pos==raw.size()) error("Expecting value");
        char c=raw[pos];
        if (c=='"') return string();
        if (c=='{'||c=='[') {
            ++pos; ws();
            bool object=c=='{'; char close=object?'}':']';
            J result=object?O({}):A();
            if (pos<raw.size() && raw[pos]==close) {++pos;return result;}
            while (true) {
                std::string key;
                if (object) {
                    if (pos==raw.size()||raw[pos]!='"') error("Expecting property name enclosed in double quotes");
                    key=string();ws();
                    if (pos==raw.size()||raw[pos++]!=':') error("Expecting ':' delimiter",pos?pos-1:0);
                }
                J v=value(depth+1);
                if (object) result[key]=std::move(v); else result.arr().push_back(std::move(v));
                ws();
                if (pos<raw.size() && raw[pos]==close) {++pos;return result;}
                if (pos==raw.size() || raw[pos]!=',') error("Expecting ',' delimiter");
                ++pos; ws();
            }
        }
        for (auto [literal,v]:std::vector<std::pair<std::string_view,J>>{{"null",J()},{"true",true},{"false",false}}) {
            if (raw.substr(pos,literal.size())==literal) {pos+=literal.size();return v;}
        }
        for (auto literal:{"NaN","Infinity","-Infinity"})
            if (raw.substr(pos,std::char_traits<char>::length(literal))==literal)
                throw Error(std::string("Non-finite JSON value: ")+literal);
        size_t start=pos;
        if (c=='-') ++pos;
        if (pos==raw.size()||raw[pos]<'0'||raw[pos]>'9') {pos=start;error("Expecting value");}
        if (raw[pos]=='0') ++pos;
        else while (pos<raw.size() && raw[pos]>='0'&&raw[pos]<='9') ++pos;
        bool real=false;
        if (pos+1<raw.size()&&raw[pos]=='.'&&raw[pos+1]>='0'&&raw[pos+1]<='9') {
            real=true;++pos;
            while (pos<raw.size()&&raw[pos]>='0'&&raw[pos]<='9') ++pos;
        }
        if (pos<raw.size()&&(raw[pos]=='e'||raw[pos]=='E')) {
            size_t save=pos++;
            if (pos<raw.size()&&(raw[pos]=='+'||raw[pos]=='-')) ++pos;
            size_t first=pos;
            while (pos<raw.size()&&raw[pos]>='0'&&raw[pos]<='9') ++pos;
            if (pos==first) pos=save; else real=true;
        }
        auto t=raw.substr(start,pos-start);
        if (t.size()>4300) throw Error("Integer digit budget exceeded");
        return Number{real?float_text(t):t=="-0"?"0":std::string(t),real};
    }
};
J parse(std::string_view raw, size_t max_nodes, size_t max_depth) {
    AllocationScope scope(AllocationPhase::json);
    // json.loads(bytes) also accepts UTF-16/32. Decode before lexical parsing; never
    // inspect a filesystem/URI or delegate malformed data to the Python reference.
    std::string converted;
    int width=1;bool little=false;size_t bom=0;
    if (raw.starts_with(std::string_view("\xff\xfe\0\0",4))) {width=4;little=true;bom=4;}
    else if (raw.starts_with(std::string_view("\0\0\xfe\xff",4))) {width=4;bom=4;}
    else if (raw.starts_with("\xff\xfe")) {width=2;little=true;bom=2;}
    else if (raw.starts_with("\xfe\xff")) {width=2;bom=2;}
    else if (raw.size()>=4) {
        if (!raw[0]&&!raw[1]) width=4;
        else if (!raw[2]&&!raw[3]) {width=4;little=true;}
        else if (!raw[0]) width=2;
        else if (!raw[1]) {width=2;little=true;}
    } else if (raw.size()>=2) {
        if (!raw[0]) width=2;else if (!raw[1]) {width=2;little=true;}
    }
    if (width>1) {
        if ((raw.size()-bom)%size_t(width)) throw Error("Truncated Unicode JSON encoding");
        auto unit=[&](size_t offset) {
            uint32_t cp=0;
            for (int n=0;n<width;++n) {
                auto index=offset+size_t(little?width-n-1:n);
                cp=(cp<<8)|uint8_t(raw[index]);
            }return cp;
        };
        for (size_t n=bom;n<raw.size();n+=size_t(width)) {
            if ((n&4095)==0) tick();
            uint32_t cp=unit(n);
            if (width==2&&cp>=0xd800&&cp<=0xdbff&&n+2<raw.size()) {
                uint32_t low=unit(n+2);
                if (low>=0xdc00&&low<=0xdfff) {cp=0x10000+((cp-0xd800)<<10)+(low-0xdc00);n+=2;}
            }
            if (cp>0x10ffff) throw Error("Invalid Unicode JSON code point");
            utf8(converted,cp);
        }raw=converted;
    } else if (raw.starts_with("\xef\xbb\xbf")) raw.remove_prefix(3);
    Parser p{raw,0,0,max_nodes,max_depth};
    auto v=p.value(0);p.ws();
    if (p.pos!=raw.size()) p.error("Extra data");
    return v;
}
template<class Output> static void escape(Output& out, const std::string& text) {
    out+='"';
    const char* hex="0123456789abcdef";
    auto unit=[&](uint32_t c) {
        out+="\\u";for (int shift=12;shift>=0;shift-=4) out+=hex[(c>>shift)&15];
    };
    for (size_t i=0;i<text.size();) {
        uint32_t cp=decode(text,i);
        switch(cp) {
            case '"':out+="\\\"";break;case '\\':out+="\\\\";break;
            case '\b':out+="\\b";break;case '\f':out+="\\f";break;
            case '\n':out+="\\n";break;case '\r':out+="\\r";break;case '\t':out+="\\t";break;
            default:
                if (cp>=32 && cp<=126) out+=char(cp);
                else if (cp<=0xffff) unit(cp);
                else {cp-=0x10000;unit(0xd800+(cp>>10));unit(0xdc00+(cp&1023));}
        }
    }
    out+='"';
}
template<class Output> static void dump(Output& out, const J& v, size_t depth) {
    tick(); if (depth>256) throw Error("Output structure budget exceeded","resource-limit");
    if (v.null()) out+="null";
    else if (v.boolean()) out+=v.truth()?"true":"false";
    else if (v.number()) out+=std::get<Number>(v.data).text;
    else if (v.string()) escape(out,v.str());
    else if (v.array()) {
        out+='['; bool comma=false;
        for (auto& x:v.arr()) {if (comma) out+=',';comma=true;dump(out,x,depth+1);} out+=']';
    } else {
        out+='{';bool comma=false;
        for (auto& [k,x]:v.obj()) {if (comma) out+=',';comma=true;escape(out,k);out+=':';dump(out,x,depth+1);} out+='}';
    }
    if (out.size()>128*1024*1024) throw Error("Output byte budget exceeded","resource-limit");
}
std::string canonical(const J& value) {std::string out;dump(out,value,0);return out;}
CanonicalWriter::CanonicalWriter(std::function<void(std::string_view)> consumer):sink(std::move(consumer)) {
    buffer.reserve(32768);
}
CanonicalWriter& CanonicalWriter::operator+=(std::string_view text) {
    if (text.size()>128*1024*1024-total) throw Error("Output byte budget exceeded","resource-limit");
    total+=text.size();
    while (!text.empty()) {
        auto n=std::min(text.size(),size_t(32768)-buffer.size());
        buffer.append(text.substr(0,n));text.remove_prefix(n);
        if (buffer.size()==32768) {tick();sink(buffer);buffer.clear();}
    }return *this;
}
CanonicalWriter& CanonicalWriter::operator+=(char c) {
    return *this+=std::string_view(&c,1);
}
void CanonicalWriter::value(const J& value,size_t depth) {dump(*this,value,depth);}
void CanonicalWriter::finish() {if (!buffer.empty()) {tick();sink(buffer);buffer.clear();}}
Sha256Stream::Sha256Stream() {
    BCRYPT_HASH_HANDLE hash=nullptr;
    if (BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE,&hash,nullptr,0,nullptr,0,0)<0)
        throw Error("BCrypt SHA-256 initialization failed","internal-error");
    handle=hash;
}
Sha256Stream::~Sha256Stream() {if (handle) BCryptDestroyHash(handle);}
void Sha256Stream::update(std::string_view data) {
    tick();
    if (data.size()>ULONG_MAX||BCryptHashData(handle,
        reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())),ULONG(data.size()),0)<0)
        throw Error("BCrypt SHA-256 update failed","internal-error");
}
std::string Sha256Stream::finish() {
    unsigned char digest[32];
    if (BCryptFinishHash(handle,digest,32,0)<0) throw Error("BCrypt SHA-256 finish failed","internal-error");
    std::string out;out.reserve(64);
    for (auto c:digest) {out+="0123456789abcdef"[c>>4];out+="0123456789abcdef"[c&15];}
    return out;
}
std::string sha256(std::string_view value) {
    tick(); unsigned char digest[32];
    if (value.size()>ULONG_MAX) throw Error("Hash byte budget exceeded");
    auto status=BCryptHash(BCRYPT_SHA256_ALG_HANDLE,nullptr,0,
        reinterpret_cast<PUCHAR>(const_cast<char*>(value.data())),ULONG(value.size()),digest,32);
    if (status<0) throw Error("BCrypt SHA-256 failed","internal-error");
    std::string out;out.reserve(64);
    for (auto c:digest) {out+="0123456789abcdef"[c>>4];out+="0123456789abcdef"[c&15];}
    return out;
}
J integer(const J& value) {
    if (value.integer()) return value;
    if (!value.string()) return {};
    auto t=value.str();
    int base=t.starts_with("0x")||t.starts_with("0X")||t.starts_with("-0x")||t.starts_with("-0X")?16:10;
    auto first=t.find_first_not_of(" \t\r\n\v\f");
    if (first==std::string::npos) return {};
    t=t.substr(first,t.find_last_not_of(" \t\r\n\v\f")-first+1);
    bool neg=t.starts_with('-');
    size_t p=(neg||t.starts_with('+'))?1:0;
    if (base==16) p+=2;
    if (p==t.size()) return {};
    std::string digits;
    bool previous=false;
    for (size_t index=p;index<t.size();++index) {
        char c=t[index];
        if (c=='_') {
            // Python permits an underscore immediately after a hexadecimal prefix.
            if ((!previous&&!(base==16&&index==p))||index+1==t.size()||t[index+1]=='_') return {};
            previous=false;continue;
        }
        int digit=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:-1;
        if (digit<0||digit>=base) return {};
        previous=true;digits+=c;
    }
    if (digits.empty()) return {};
    if (digits.size()>4300) throw Error("Integer digit budget exceeded");
    std::string decimal;
    if (base==10) decimal=digits;
    else {
        decimal="0";
        for (char c:digits) {
            tick();int carry=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c-'A'+10;
            for (auto r=decimal.rbegin();r!=decimal.rend();++r) {
                carry+=(*r-'0')*16;*r=char('0'+carry%10);carry/=10;
            }
            while (carry) {decimal.insert(decimal.begin(),char('0'+carry%10));carry/=10;}
            if (decimal.size()>4300) throw Error("Integer digit budget exceeded");
        }
    }
    auto nonzero=decimal.find_first_not_of('0');
    decimal=nonzero==std::string::npos?"0":decimal.substr(nonzero);
    return Number{(neg&&decimal!="0"?"-":"")+decimal,false};
}
J add_integer(const J& value, uint64_t addend) {
    auto x=value.u64();
    if (x>UINT64_MAX-addend) throw Error("Address arithmetic overflow");
    return J(x+addend);
}
void sort_canonical(J::Array& v) {
    std::stable_sort(v.begin(),v.end(),[](auto& a,auto& b){return canonical(a)<canonical(b);});
}
J strings(const std::vector<std::string>& values) {
    J result=A();for (auto& x:values) result.arr().emplace_back(x);return result;
}
std::vector<std::string> string_list(const J& value) {
    std::vector<std::string> result;for (auto& x:value.arr()) result.push_back(x.str());return result;
}
std::string base64_decode(std::string_view value) {
    constexpr std::string_view chars="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (value.size()%4 || value.size()>24*1024*1024) throw Error("Invalid base64 length");
    std::string out;out.reserve(value.size()/4*3);
    for (size_t i=0;i<value.size();i+=4) {
        if ((i&4095)==0) tick();
        unsigned int n=0;int pad=0;
        for (int j=0;j<4;++j) {
            char c=value[i+size_t(j)];
            if (c=='=') {++pad;if (j<2||i+4!=value.size()) throw Error("Invalid base64 padding");n<<=6;}
            else {
                auto p=chars.find(c);
                if (p==std::string_view::npos||pad) throw Error("Invalid base64 character");
                n=(n<<6)|unsigned(p);
            }
        }
        if (pad>2 || (pad==1&&(n&0xff)) || (pad==2&&(n&0xffff))) throw Error("Noncanonical base64 padding");
        out+=char(n>>16);if (pad<2) out+=char(n>>8);if (!pad) out+=char(n);
    }
    return out;
}
std::string base64_encode(std::string_view v) {
    constexpr const char* chars="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;out.reserve((v.size()+2)/3*4);
    for (size_t i=0;i<v.size();i+=3) {
        unsigned n=unsigned(uint8_t(v[i]))<<16;
        if (i+1<v.size()) n|=unsigned(uint8_t(v[i+1]))<<8;
        if (i+2<v.size()) n|=uint8_t(v[i+2]);
        out+=chars[n>>18];out+=chars[(n>>12)&63];
        out+=i+1<v.size()?chars[(n>>6)&63]:'=';out+=i+2<v.size()?chars[n&63]:'=';
    }return out;
}
}
