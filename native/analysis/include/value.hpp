// SPDX-License-Identifier: MIT
#pragma once
#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cctype>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <variant>
#include <vector>

#if !defined(_MSVC_LANG) || _MSVC_LANG < 202302L
#error The analysis worker requires C++23 or later.
#endif

namespace sbit {
struct Error : std::runtime_error {
    std::string type;
    Error(std::string message, std::string category = "ValueError")
        : std::runtime_error(std::move(message)), type(std::move(category)) {}
};
struct Budget {
    std::atomic_bool* cancelled = nullptr;
    std::chrono::steady_clock::time_point deadline;
    uint64_t remaining = 20000000;
    void check();
};
extern thread_local Budget* active_budget;
void tick();

// Decimal integers are not coerced through double, including legacy JSON bigints.
struct Number { std::string text; bool real = false; bool operator==(const Number&) const = default; };
struct J {
    using Array = std::vector<J>;
    using Object = std::map<std::string, J, std::less<>>;
    // Owned, copy-on-write objects preserve value semantics while snapshots/revisions
    // share immutable trees. A mutable accessor detaches before every write.
    std::variant<std::nullptr_t, bool, Number, std::string, Array, std::shared_ptr<Object>> data = nullptr;
    J() = default;
    J(std::nullptr_t) {}
    J(bool x) : data(x) {}
    J(int x) : data(Number{std::to_string(x)}) {}
    J(int64_t x) : data(Number{std::to_string(x)}) {}
    J(uint64_t x) : data(Number{std::to_string(x)}) {}
    J(Number x) : data(std::move(x)) {}
    J(const char* x) : data(std::string(x)) {}
    J(std::string x) : data(std::move(x)) {}
    J(std::string_view x) : data(std::string(x)) {}
    J(Array x) : data(std::move(x)) {}
    J(Object x) : data(std::make_shared<Object>(std::move(x))) {}
    bool null() const { return std::holds_alternative<std::nullptr_t>(data); }
    bool boolean() const { return std::holds_alternative<bool>(data); }
    bool number() const { return std::holds_alternative<Number>(data); }
    bool integer() const { return number() && !std::get<Number>(data).real; }
    bool string() const { return std::holds_alternative<std::string>(data); }
    bool array() const { return std::holds_alternative<Array>(data); }
    bool object() const { return std::holds_alternative<std::shared_ptr<Object>>(data); }
    const std::string& str() const;
    const Array& arr() const;
    Array& arr();
    const Object& obj() const;
    Object& obj();
    const J& get(std::string_view key) const;
    const J& at(std::string_view key) const;
    J& operator[](const std::string& key);
    bool has(std::string_view key) const;
    bool truth() const;
    uint64_t u64() const;
    int64_t i64() const;
    bool operator==(const J&) const;
};
inline J O(std::initializer_list<std::pair<const std::string, J>> x) { return J::Object(x); }
inline J A(std::initializer_list<J> x = {}) { return J::Array(x); }
J parse(std::string_view raw, size_t max_nodes = 300000, size_t max_depth = 128);
std::string canonical(const J& value);
// Bounded canonical stream. The callback must consume the view before returning.
class CanonicalWriter {
    std::function<void(std::string_view)> sink;
    std::string buffer;
    size_t total=0;
public:
    explicit CanonicalWriter(std::function<void(std::string_view)> consumer);
    CanonicalWriter& operator+=(std::string_view text);
    CanonicalWriter& operator+=(char c);
    size_t size() const {return total;}
    void value(const J& value,size_t depth=0);
    void finish();
};
class Sha256Stream {
    void* handle=nullptr;
public:
    Sha256Stream();
    ~Sha256Stream();
    Sha256Stream(const Sha256Stream&)=delete;
    Sha256Stream& operator=(const Sha256Stream&)=delete;
    void update(std::string_view data);
    std::string finish();
};
std::string sha256(std::string_view value);
void require_utf8_scalar(std::string_view value);
inline std::string content_id(const J& value) { return sha256(canonical(value)); }
inline J unknown(std::string reason) { return O({{"state", "unknown"}, {"reason", std::move(reason)}}); }
J integer(const J& value);
J add_integer(const J& value, uint64_t addend);
void sort_canonical(J::Array& values);
J strings(const std::vector<std::string>& values);
std::vector<std::string> string_list(const J& value);
std::string base64_decode(std::string_view value);
std::string base64_encode(std::string_view value);
}
