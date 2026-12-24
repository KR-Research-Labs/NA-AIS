#include "atlas_observer.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cmath>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <map>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace atlas::telemetry {

namespace {

// Full RFC 8259 recursive-descent JSON AST & strict validator (no substring hacking)
struct JsonValue final {
    using Array = std::vector<JsonValue>;
    using Object = std::map<std::string, JsonValue>;
    std::variant<std::nullptr_t, bool, double, std::string, Array, Object> data{nullptr};
    std::uint64_t u64_exact = 0;
    bool has_u64_exact = false;

    [[nodiscard]] bool is_object() const noexcept { return std::holds_alternative<Object>(data); }
    [[nodiscard]] bool is_array() const noexcept { return std::holds_alternative<Array>(data); }
    [[nodiscard]] bool is_string() const noexcept { return std::holds_alternative<std::string>(data); }
    [[nodiscard]] bool is_number() const noexcept { return std::holds_alternative<double>(data); }
    [[nodiscard]] bool is_bool() const noexcept { return std::holds_alternative<bool>(data); }

    [[nodiscard]] const Object* as_object() const noexcept { return std::get_if<Object>(&data); }
    [[nodiscard]] const Array* as_array() const noexcept { return std::get_if<Array>(&data); }
    [[nodiscard]] const std::string* as_string() const noexcept { return std::get_if<std::string>(&data); }

    [[nodiscard]] const JsonValue* find(const std::string& key) const noexcept {
        const auto* obj = as_object();
        if (!obj) return nullptr;
        const auto it = obj->find(key);
        return (it == obj->end()) ? nullptr : &it->second;
    }

    [[nodiscard]] std::string get_string(const std::string& key, const std::string& def = {}) const {
        const auto* v = find(key);
        return (v && v->is_string()) ? *v->as_string() : def;
    }

    [[nodiscard]] double get_double(const std::string& key, double def = 0.0) const noexcept {
        const auto* v = find(key);
        return (v && v->is_number()) ? std::get<double>(v->data) : def;
    }

    [[nodiscard]] std::uint64_t get_u64(const std::string& key, std::uint64_t def = 0) const noexcept {
        const auto* v = find(key);
        if (!v || !v->is_number()) return def;
        if (v->has_u64_exact) return v->u64_exact;
        const double d = std::get<double>(v->data);
        if (!std::isfinite(d) || d < 0.0) return def;
        return static_cast<std::uint64_t>(d);
    }
};

class JsonParser final {
public:
    explicit JsonParser(const std::string& input) noexcept : s_(input) {}

    bool parse(JsonValue& out, std::string& err) {
        skip_ws();
        if (!parse_value(out, err, 0)) return false;
        skip_ws();
        if (pos_ != s_.size()) {
            err = "trailing bytes at offset " + std::to_string(pos_);
            return false;
        }
        return true;
    }

private:
    static constexpr int kMaxDepth = 64;
    const std::string& s_;
    std::size_t pos_ = 0;

    void skip_ws() noexcept {
        while (pos_ < s_.size()) {
            const char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') ++pos_;
            else break;
        }
    }

    static bool is_hex(char c) noexcept {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    static std::uint32_t hex_val(char c) noexcept {
        if (c >= '0' && c <= '9') return static_cast<std::uint32_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<std::uint32_t>(c - 'a' + 10);
        return static_cast<std::uint32_t>(c - 'A' + 10);
    }

    static void append_utf8(std::string& out, std::uint32_t cp) {
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0xFFFFu) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }

    bool parse_hex4(std::uint32_t& out, std::string& err) {
        if (pos_ + 4 > s_.size()) {
            err = "truncated \\u escape at offset " + std::to_string(pos_);
            return false;
        }
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = s_[pos_ + i];
            if (!is_hex(c)) {
                err = "invalid hex digit in \\u escape at offset " + std::to_string(pos_ + i);
                return false;
            }
            v = (v << 4) | hex_val(c);
        }
        pos_ += 4;
        out = v;
        return true;
    }

    bool parse_string(std::string& out, std::string& err) {
        if (pos_ >= s_.size() || s_[pos_] != '"') {
            err = "expected '\"' at offset " + std::to_string(pos_);
            return false;
        }
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            const unsigned char uc = static_cast<unsigned char>(s_[pos_]);
            if (uc < 0x20u) {
                err = "unescaped control character in string at offset " + std::to_string(pos_);
                return false;
            }
            const char c = static_cast<char>(uc);
            ++pos_;
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= s_.size()) {
                    err = "unterminated escape sequence";
                    return false;
                }
                const char e = s_[pos_++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        std::uint32_t cp = 0;
                        if (!parse_hex4(cp, err)) return false;
                        if (cp >= 0xD800u && cp <= 0xDBFFu) {
                            if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') {
                                err = "missing low surrogate at offset " + std::to_string(pos_);
                                return false;
                            }
                            pos_ += 2;
                            std::uint32_t low = 0;
                            if (!parse_hex4(low, err)) return false;
                            if (low < 0xDC00u || low > 0xDFFFu) {
                                err = "invalid low surrogate at offset " + std::to_string(pos_);
                                return false;
                            }
                            cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                            err = "unexpected low surrogate at offset " + std::to_string(pos_);
                            return false;
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default:
                        err = "invalid escape '\\" + std::string(1, e) + "' at offset " + std::to_string(pos_ - 1);
                        return false;
                }
            } else {
                out.push_back(c);
            }
        }
        err = "unterminated string";
        return false;
    }

    bool parse_number(JsonValue& out, std::string& err) {
        const std::size_t start = pos_;
        bool neg = false;
        if (pos_ < s_.size() && s_[pos_] == '-') { neg = true; ++pos_; }
        if (pos_ >= s_.size()) { err = "expected digit at offset " + std::to_string(pos_); return false; }
        bool is_int_only = true;
        if (s_[pos_] == '0') {
            ++pos_;
            if (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
                err = "leading zero in number at offset " + std::to_string(start);
                return false;
            }
        } else if (s_[pos_] >= '1' && s_[pos_] <= '9') {
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        } else {
            err = "invalid number at offset " + std::to_string(start);
            return false;
        }
        if (pos_ < s_.size() && s_[pos_] == '.') {
            is_int_only = false;
            ++pos_;
            if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
                err = "expected fractional digit at offset " + std::to_string(pos_);
                return false;
            }
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            is_int_only = false;
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
                err = "expected exponent digit at offset " + std::to_string(pos_);
                return false;
            }
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        const std::string tok = s_.substr(start, pos_ - start);
        char* endp = nullptr;
        const double d = std::strtod(tok.c_str(), &endp);
        if (!endp || static_cast<std::size_t>(endp - tok.c_str()) != tok.size() || !std::isfinite(d)) {
            err = "number out of range at offset " + std::to_string(start);
            return false;
        }
        out.data = d;
        out.has_u64_exact = false;
        if (!neg && is_int_only) {
            errno = 0;
            char* uend = nullptr;
            const unsigned long long uv = std::strtoull(tok.c_str(), &uend, 10);
            if (errno == 0 && uend && static_cast<std::size_t>(uend - tok.c_str()) == tok.size()) {
                out.u64_exact = static_cast<std::uint64_t>(uv);
                out.has_u64_exact = true;
            }
        }
        return true;
    }

    bool parse_value(JsonValue& out, std::string& err, int depth) {
        if (depth > kMaxDepth) {
            err = "nesting depth exceeded";
            return false;
        }
        skip_ws();
        if (pos_ >= s_.size()) {
            err = "unexpected end of JSON";
            return false;
        }
        const char c = s_[pos_];
        if (c == '"') {
            std::string str;
            if (!parse_string(str, err)) return false;
            out.data = std::move(str);
            return true;
        }
        if (c == '{') {
            ++pos_;
            JsonValue::Object obj;
            skip_ws();
            if (pos_ < s_.size() && s_[pos_] == '}') {
                ++pos_;
                out.data = std::move(obj);
                return true;
            }
            for (;;) {
                skip_ws();
                std::string key;
                if (!parse_string(key, err)) return false;
                skip_ws();
                if (pos_ >= s_.size() || s_[pos_] != ':') {
                    err = "expected ':' after key at offset " + std::to_string(pos_);
                    return false;
                }
                ++pos_;
                JsonValue val;
                if (!parse_value(val, err, depth + 1)) return false;
                obj[std::move(key)] = std::move(val);
                skip_ws();
                if (pos_ >= s_.size()) { err = "unterminated object"; return false; }
                if (s_[pos_] == '}') { ++pos_; out.data = std::move(obj); return true; }
                if (s_[pos_] != ',') {
                    err = "expected ',' or '}' in object at offset " + std::to_string(pos_);
                    return false;
                }
                ++pos_;
            }
        }
        if (c == '[') {
            ++pos_;
            JsonValue::Array arr;
            skip_ws();
            if (pos_ < s_.size() && s_[pos_] == ']') {
                ++pos_;
                out.data = std::move(arr);
                return true;
            }
            for (;;) {
                JsonValue val;
                if (!parse_value(val, err, depth + 1)) return false;
                arr.push_back(std::move(val));
                skip_ws();
                if (pos_ >= s_.size()) { err = "unterminated array"; return false; }
                if (s_[pos_] == ']') { ++pos_; out.data = std::move(arr); return true; }
                if (s_[pos_] != ',') {
                    err = "expected ',' or ']' in array at offset " + std::to_string(pos_);
                    return false;
                }
                ++pos_;
            }
        }
        if (c == 't' && s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4; out.data = true; return true;
        }
        if (c == 'f' && s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5; out.data = false; return true;
        }
        if (c == 'n' && s_.compare(pos_, 4, "null") == 0) {
            pos_ += 4; out.data = nullptr; return true;
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return parse_number(out, err);
        }
        err = "unexpected character '" + std::string(1, c) + "' at offset " + std::to_string(pos_);
        return false;
    }
};

} // namespace

SysmonStatus AtlasObserver::check_sysmon() noexcept {
    SysmonStatus st;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        const wchar_t* names[] = { L"Sysmon64", L"Sysmon" };
        for (const wchar_t* n : names) {
            SC_HANDLE svc = OpenServiceW(scm, n, SERVICE_QUERY_STATUS);
            if (svc) {
                st.installed = true;
                SERVICE_STATUS ss{};
                if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState == SERVICE_RUNNING) {
                    st.operational_log_enabled = true;
                }
                CloseServiceHandle(svc);
                break;
            }
        }
        CloseServiceHandle(scm);
    }
    st.note = st.installed
        ? (st.operational_log_enabled ? "Sysmon running" : "Sysmon installed (stopped)")
        : "Sysmon not installed on host";
    return st;
}

bool AtlasObserver::validate_json_strict(const std::string& json_text, std::string* error_out) noexcept {
    try {
        JsonValue root;
        std::string err;
        JsonParser parser(json_text);
        const bool ok = parser.parse(root, err);
        if (!ok && error_out) *error_out = err;
        return ok;
    } catch (...) {
        if (error_out) *error_out = "exception during JSON parse";
        return false;
    }
}

SentinelLiveObservation AtlasObserver::read_sentinel_live_state(
    const std::filesystem::path& live_json_path) noexcept {
    SentinelLiveObservation obs;
    try {
        std::ifstream in(live_json_path, std::ios::binary);
        if (!in.is_open()) {
            obs.parse_error = "cannot open file";
            return obs;
        }
        std::string j((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        if (j.empty()) {
            obs.parse_error = "empty file";
            return obs;
        }

        JsonValue root;
        std::string err;
        JsonParser parser(j);
        if (!parser.parse(root, err) || !root.is_object()) {
            obs.parse_error = err.empty() ? "root is not a JSON object" : err;
            return obs;
        }
        obs.json_strict_valid = true;
        obs.raw_json = j;

        // Validate required top-level schema fields
        const auto* v_ver = root.find("version");
        const auto* v_mode = root.find("mode");
        const auto* v_sensors = root.find("sensors");
        const auto* v_recent = root.find("recent_assessments");
        if (!v_ver || !v_ver->is_string() ||
            !v_mode || !v_mode->is_string() ||
            !v_sensors || !v_sensors->is_array() ||
            !v_recent || !v_recent->is_array()) {
            obs.parse_error = "missing required top-level schema fields";
            return obs;
        }
        obs.schema_valid = true;
        obs.live_state_readable = true;
        obs.version = *v_ver->as_string();
        obs.mode = *v_mode->as_string();
        obs.firewall_rules = root.get_u64("firewall_rules");

        if (const auto* ev = root.find("evidence_vault"); ev && ev->is_object()) {
            obs.vault_records = ev->get_u64("records");
        }
        if (const auto* etw = root.find("etw_sensor"); etw && etw->is_object()) {
            obs.etw_health = etw->get_string("health");
            obs.etw_note = etw->get_string("note");
        }
        for (const auto& s : *v_sensors->as_array()) {
            if (!s.is_object()) continue;
            obs.sensors.push_back({
                s.get_string("name"),
                s.get_string("health"),
                s.get_string("note")
            });
        }
        for (const auto& r : *v_recent->as_array()) {
            if (!r.is_object()) {
                obs.schema_valid = false;
                obs.parse_error = "assessment entry is not an object";
                return obs;
            }
            const auto* r_id = r.find("id");
            const auto* r_kind = r.find("kind");
            const auto* r_state = r.find("state");
            const auto* r_risk = r.find("risk");
            const auto* r_proc = r.find("process");
            const auto* r_sum = r.find("summary");
            if (!r_id || !r_id->is_number() ||
                !r_kind || !r_kind->is_string() ||
                !r_state || !r_state->is_string() ||
                !r_risk || !r_risk->is_number() ||
                !r_proc || !r_proc->is_string() ||
                !r_sum || !r_sum->is_string()) {
                obs.schema_valid = false;
                obs.parse_error = "assessment entry missing required fields";
                return obs;
            }
            AssessmentEntry ae;
            ae.id = r.get_u64("id");
            ae.pid = static_cast<std::uint32_t>(r.get_u64("pid"));
            ae.creation_time_ft = r.get_u64("creation_time_ft");
            ae.timestamp_ms = r.get_u64("timestamp_ms");
            ae.kind = r.get_string("kind");
            ae.state = r.get_string("state");
            ae.proc_state = r.get_string("proc_state");
            ae.risk = r.get_double("risk");
            ae.tatarus = r.get_double("tatarus");
            ae.proc_load = r.get_double("proc_load");
            ae.mycelia = r.get_double("mycelia");
            ae.recommended = r.get_string("recommended");
            ae.authorized = r.get_string("authorized");
            ae.executed = r.get_string("executed");
            ae.action_state = r.get_string("action_state");
            ae.outcome = r.get_string("outcome");
            ae.process = r.get_string("process");
            ae.summary = r.get_string("summary");
            if (const auto* sarr = r.find("sensors"); sarr && sarr->is_array()) {
                for (const auto& sn : *sarr->as_array()) {
                    if (sn.is_string()) ae.sensors.push_back(*sn.as_string());
                }
            }
            if (ae.id > obs.max_assessment_id) obs.max_assessment_id = ae.id;
            obs.assessments.push_back(std::move(ae));
        }
    } catch (...) {
        obs.parse_error = "unexpected exception reading live state";
        obs.live_state_readable = false;
        return obs;
    }
    return obs;
}

std::string AtlasObserver::sensor_health(const SentinelLiveObservation& obs, const std::string& name) {
    for (const auto& s : obs.sensors) {
        if (s.name == name) return s.health;
    }
    return "UNKNOWN";
}

} // namespace atlas::telemetry
