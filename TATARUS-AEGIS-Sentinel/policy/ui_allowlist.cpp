#include "ui_allowlist.hpp"

#include "../core/sentinel_crypto.hpp"
#include "../core/sentinel_types.hpp"

#include <windows.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

namespace sentinel::policy {

namespace {

std::string trim(const std::string& s) {
    std::size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    std::size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

std::string json_unescape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            const char n = s[++i];
            if (n == '\\' || n == '"' || n == '/') out.push_back(n);
            else if (n == 'n') out.push_back('\n');
            else if (n == 'r') out.push_back('\r');
            else if (n == 't') out.push_back('\t');
            else out.push_back(n);
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

std::string find_json_string(const std::string& obj, const std::string& key) {
    const std::string needle = "\"" + key + "\":\"";
    const auto p = obj.find(needle);
    if (p == std::string::npos) return {};
    std::size_t i = p + needle.size();
    std::string raw;
    while (i < obj.size()) {
        if (obj[i] == '\\' && i + 1 < obj.size()) {
            raw.push_back(obj[i]);
            raw.push_back(obj[i + 1]);
            i += 2;
            continue;
        }
        if (obj[i] == '"') break;
        raw.push_back(obj[i]);
        ++i;
    }
    return json_unescape(raw);
}

std::uint64_t find_json_u64(const std::string& obj, const std::string& key) {
    const std::string needle = "\"" + key + "\":";
    const auto p = obj.find(needle);
    if (p == std::string::npos) return 0;
    std::size_t i = p + needle.size();
    while (i < obj.size() && std::isspace(static_cast<unsigned char>(obj[i]))) ++i;
    std::size_t e = i;
    while (e < obj.size() && std::isdigit(static_cast<unsigned char>(obj[e]))) ++e;
    if (e == i) return 0;
    try {
        return std::stoull(obj.substr(i, e - i));
    } catch (...) {
        return 0;
    }
}

bool read_file_all(const std::filesystem::path& p, std::string& out) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return false;
    std::ostringstream oss;
    oss << in.rdbuf();
    out = oss.str();
    return true;
}

bool atomic_write_file(const std::filesystem::path& target, const std::string& data, std::string* err_out) {
    std::error_code ec;
    if (!target.parent_path().empty()) {
        std::filesystem::create_directories(target.parent_path(), ec);
    }
    auto tmp = target;
    tmp += ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            if (err_out) *err_out = "Failed to open temp file for write";
            return false;
        }
        out.write(data.data(), static_cast<std::streamsize>(data.size()));
        out.flush();
        if (!out.good()) {
            if (err_out) *err_out = "Failed writing temp file";
            return false;
        }
    }
    if (!MoveFileExW(tmp.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::filesystem::remove(tmp, ec);
        if (err_out) *err_out = "MoveFileExW failed: " + std::to_string(GetLastError());
        return false;
    }
    return true;
}

bool constant_time_equal(const std::string& a, const std::string& b) noexcept {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

std::string compute_hmac_hex(const std::vector<std::uint8_t>& key, const std::string& body) {
    Sha256Digest mac{};
    const auto span = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(body.data()), body.size());
    if (!crypto::hmac_sha256(key, span, mac)) return {};
    return crypto::to_hex(mac);
}

} // namespace

UiAllowlist::UiAllowlist(std::filesystem::path json_path, std::vector<std::uint8_t> hmac_key)
    : path_(std::move(json_path)), hmac_key_(std::move(hmac_key)) {}

void UiAllowlist::configure(std::filesystem::path json_path, std::vector<std::uint8_t> hmac_key) {
    std::lock_guard<std::mutex> lock(mutex_);
    path_ = std::move(json_path);
    hmac_key_ = std::move(hmac_key);
}

std::filesystem::path UiAllowlist::hmac_path() const {
    auto hp = path_;
    hp += ".hmac";
    return hp;
}

std::string UiAllowlist::normalize_path(const std::string& raw) {
    std::string out = trim(raw);
    for (char& ch : out) {
        if (ch == '/') ch = '\\';
        else ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    while (out.size() > 3 && out.back() == '\\') {
        out.pop_back();
    }
    return out;
}

std::string UiAllowlist::normalize_sha256(const std::string& raw) {
    std::string out = trim(raw);
    for (char& ch : out) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

bool UiAllowlist::is_valid_sha256_hex(const std::string& raw) noexcept {
    if (raw.size() != 64) return false;
    for (char ch : raw) {
        const bool is_hex = (ch >= '0' && ch <= '9') ||
                            (ch >= 'a' && ch <= 'f') ||
                            (ch >= 'A' && ch <= 'F');
        if (!is_hex) return false;
    }
    return true;
}

AllowlistLoadStatus UiAllowlist::load(std::string* err_out) {
    std::lock_guard<std::mutex> lock(mutex_);
    entries_.clear();
    if (path_.empty()) {
        if (err_out) *err_out = "Allowlist path empty";
        return AllowlistLoadStatus::MissingEmpty;
    }
    std::error_code ec;
    if (!std::filesystem::exists(path_, ec)) {
        return AllowlistLoadStatus::MissingEmpty;
    }
    std::string body;
    if (!read_file_all(path_, body)) {
        if (err_out) *err_out = "Failed to read allowlist file";
        return AllowlistLoadStatus::InvalidOrTampered;
    }

    bool authenticated = false;
    if (!hmac_key_.empty()) {
        std::string saved_hmac;
        if (!read_file_all(hmac_path(), saved_hmac)) {
            if (err_out) *err_out = "Missing allowlist .hmac sidecar";
            return AllowlistLoadStatus::InvalidOrTampered;
        }
        saved_hmac = normalize_sha256(saved_hmac);
        const std::string expected_hmac = normalize_sha256(compute_hmac_hex(hmac_key_, body));
        if (expected_hmac.empty() || !constant_time_equal(saved_hmac, expected_hmac)) {
            if (err_out) *err_out = "Allowlist HMAC mismatch (tampered)";
            return AllowlistLoadStatus::InvalidOrTampered;
        }
        authenticated = true;
    }

    const auto arr_pos = body.find("\"entries\"");
    if (arr_pos == std::string::npos) {
        if (err_out) *err_out = "Missing entries array";
        return AllowlistLoadStatus::InvalidOrTampered;
    }
    std::size_t cur = body.find('[', arr_pos);
    if (cur == std::string::npos) {
        if (err_out) *err_out = "Malformed entries array";
        return AllowlistLoadStatus::InvalidOrTampered;
    }
    const auto arr_end = body.find(']', cur);
    if (arr_end == std::string::npos) {
        if (err_out) *err_out = "Unterminated entries array";
        return AllowlistLoadStatus::InvalidOrTampered;
    }

    while ((cur = body.find('{', cur)) != std::string::npos && cur < arr_end) {
        const auto obj_end = body.find('}', cur);
        if (obj_end == std::string::npos || obj_end > arr_end) break;
        const std::string obj = body.substr(cur, obj_end - cur + 1);
        cur = obj_end + 1;

        AllowlistEntry e;
        e.sha256_hex = normalize_sha256(find_json_string(obj, "sha256"));
        e.normalized_path = normalize_path(find_json_string(obj, "path"));
        e.process_name = find_json_string(obj, "process");
        e.reason = find_json_string(obj, "reason");
        e.timestamp_unix_ms = find_json_u64(obj, "ts");
        if (is_valid_sha256_hex(e.sha256_hex) && !e.normalized_path.empty()) {
            entries_.push_back(std::move(e));
        }
    }

    return authenticated ? AllowlistLoadStatus::LoadedAuthenticated
                         : AllowlistLoadStatus::LoadedUnauthenticated;
}

std::string UiAllowlist::serialize_locked() const {
    std::ostringstream oss;
    oss << "{\n  \"schema_version\": \"1.0\",\n  \"entries\": [\n";
    for (std::size_t i = 0; i < entries_.size(); ++i) {
        const auto& e = entries_[i];
        if (i) oss << ",\n";
        oss << "    {\"sha256\":\"" << json_escape(e.sha256_hex)
            << "\",\"path\":\"" << json_escape(e.normalized_path)
            << "\",\"process\":\"" << json_escape(e.process_name)
            << "\",\"reason\":\"" << json_escape(e.reason)
            << "\",\"ts\":" << e.timestamp_unix_ms << "}";
    }
    oss << "\n  ]\n}\n";
    return oss.str();
}

bool UiAllowlist::save_locked(std::string* err_out) const {
    if (path_.empty()) {
        if (err_out) *err_out = "Allowlist path empty";
        return false;
    }
    const std::string body = serialize_locked();
    if (!atomic_write_file(path_, body, err_out)) {
        return false;
    }
    if (!hmac_key_.empty()) {
        const std::string mac_hex = compute_hmac_hex(hmac_key_, body);
        if (mac_hex.empty()) {
            if (err_out) *err_out = "HMAC computation failed";
            return false;
        }
        const std::string mac = normalize_sha256(mac_hex) + "\n";
        if (!atomic_write_file(hmac_path(), mac, err_out)) {
            return false;
        }
    }
    return true;
}

bool UiAllowlist::save(std::string* err_out) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return save_locked(err_out);
}

bool UiAllowlist::add_entry(const std::string& sha256_hex,
                            const std::string& path,
                            const std::string& process_name,
                            const std::string& reason,
                            std::uint64_t timestamp_unix_ms,
                            std::string* err_out) {
    const std::string norm_sha = normalize_sha256(sha256_hex);
    const std::string norm_path = normalize_path(path);
    if (!is_valid_sha256_hex(norm_sha)) {
        if (err_out) *err_out = "Invalid SHA-256 (must be 64 hex chars)";
        return false;
    }
    if (norm_path.empty()) {
        if (err_out) *err_out = "Path must not be empty";
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& e : entries_) {
        if (e.sha256_hex == norm_sha && e.normalized_path == norm_path) {
            e.process_name = process_name;
            e.reason = reason;
            e.timestamp_unix_ms = timestamp_unix_ms;
            return path_.empty() ? true : save_locked(err_out);
        }
    }
    entries_.push_back(AllowlistEntry{norm_sha, norm_path, process_name, reason, timestamp_unix_ms});
    return path_.empty() ? true : save_locked(err_out);
}

bool UiAllowlist::remove_entry(const std::string& sha256_hex,
                               const std::string& path,
                               std::string* err_out) {
    const std::string norm_sha = normalize_sha256(sha256_hex);
    const std::string norm_path = normalize_path(path);
    std::lock_guard<std::mutex> lock(mutex_);
    const auto old_sz = entries_.size();
    entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                  [&](const AllowlistEntry& e) {
                                      return e.sha256_hex == norm_sha && e.normalized_path == norm_path;
                                  }),
                   entries_.end());
    if (entries_.size() == old_sz) {
        if (err_out) *err_out = "Entry not found";
        return false;
    }
    return path_.empty() ? true : save_locked(err_out);
}

bool UiAllowlist::is_allowed(const std::string& sha256_hex,
                             const std::string& path) const noexcept {
    const std::string norm_sha = normalize_sha256(sha256_hex);
    if (!is_valid_sha256_hex(norm_sha)) return false;
    const std::string norm_path = normalize_path(path);
    if (norm_path.empty()) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& e : entries_) {
        if (e.sha256_hex == norm_sha && e.normalized_path == norm_path) {
            return true;
        }
    }
    return false;
}

std::vector<AllowlistEntry> UiAllowlist::entries() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return entries_;
}

std::size_t UiAllowlist::size() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return entries_.size();
}

} // namespace sentinel::policy
