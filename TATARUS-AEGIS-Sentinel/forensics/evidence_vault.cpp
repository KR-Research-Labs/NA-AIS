#include "evidence_vault.hpp"
#include "../core/sentinel_clock.hpp"
#include "../core/sentinel_crypto.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <fstream>
#include <sstream>
#include <unordered_set>

namespace sentinel::forensics {

namespace {

constexpr const char* kGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

std::string extract_json_string(const std::string& line, std::string_view key, bool& found) {
    found = false;
    const std::string pattern = "\"" + std::string(key) + "\"";
    auto pos = line.find(pattern);
    while (pos != std::string::npos) {
        std::size_t i = pos + pattern.size();
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
        if (i < line.size() && line[i] == ':') {
            ++i;
            while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
            if (i < line.size() && line[i] == '"') {
                ++i;
                std::string out;
                while (i < line.size()) {
                    if (line[i] == '\\' && i + 1 < line.size()) {
                        const char n = line[i + 1];
                        switch (n) {
                            case '"': out.push_back('"'); break;
                            case '\\': out.push_back('\\'); break;
                            case 'n': out.push_back('\n'); break;
                            case 'r': out.push_back('\r'); break;
                            case 't': out.push_back('\t'); break;
                            default: out.push_back(n); break;
                        }
                        i += 2;
                    } else if (line[i] == '"') {
                        found = true;
                        break;
                    } else {
                        out.push_back(line[i++]);
                    }
                }
                return out;
            }
        }
        pos = line.find(pattern, pos + pattern.size());
    }
    return {};
}

std::uint64_t extract_json_u64(const std::string& line, std::string_view key, bool& found) {
    found = false;
    const std::string pattern = "\"" + std::string(key) + "\"";
    auto pos = line.find(pattern);
    while (pos != std::string::npos) {
        std::size_t i = pos + pattern.size();
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
        if (i < line.size() && line[i] == ':') {
            ++i;
            while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
            std::uint64_t v = 0;
            bool any = false;
            while (i < line.size() && line[i] >= '0' && line[i] <= '9') {
                any = true;
                v = v * 10 + static_cast<std::uint64_t>(line[i] - '0');
                ++i;
            }
            if (any) {
                found = true;
                return v;
            }
        }
        pos = line.find(pattern, pos + pattern.size());
    }
    return 0;
}

} // namespace

EvidenceVault::EvidenceVault(std::vector<std::uint8_t> hmac_key, std::uint32_t key_generation)
    : key_(hmac_key.empty() ? generate_key() : std::move(hmac_key)),
      key_gen_(key_generation == 0 ? 1U : key_generation),
      head_hash_hex_(kGenesisHash) {}

std::vector<std::uint8_t> EvidenceVault::generate_key() {
    std::vector<std::uint8_t> k(32, 0);
    (void)crypto::random_bytes(k);
    return k;
}

std::string EvidenceVault::canonical_body(const VaultRecord& rec) {
    std::ostringstream oss;
    oss << "V2|" << rec.sequence << "|" << rec.key_generation << "|"
        << rec.timestamp_unix_ms << "|" << rec.received_unix_ms << "|"
        << rec.event_type << "|" << rec.payload_json << "|" << rec.prev_hash_hex;
    return oss.str();
}

std::string EvidenceVault::format_record_jsonl(const VaultRecord& rec) {
    std::ostringstream oss;
    oss << "{\"v\":2,\"seq\":" << rec.sequence
        << ",\"kgen\":" << rec.key_generation
        << ",\"ts\":" << rec.timestamp_unix_ms
        << ",\"rx\":" << rec.received_unix_ms
        << ",\"type\":\"" << json_escape(rec.event_type) << "\""
        << ",\"payload\":\"" << json_escape(rec.payload_json) << "\""
        << ",\"prev\":\"" << rec.prev_hash_hex << "\""
        << ",\"hash\":\"" << rec.record_hash_hex << "\""
        << ",\"hmac\":\"" << rec.hmac_hex << "\"}";
    return oss.str();
}

bool EvidenceVault::parse_record_jsonl(const std::string& line, VaultRecord& rec) {
    if (line.empty() || line.front() != '{' || line.back() != '}') {
        return false;
    }
    bool ok_seq = false, ok_ts = false, ok_type = false, ok_pay = false;
    bool ok_prev = false, ok_hash = false, ok_hmac = false;
    bool ok_kgen = false, ok_rx = false;

    rec.sequence = extract_json_u64(line, "seq", ok_seq);
    rec.key_generation = static_cast<std::uint32_t>(extract_json_u64(line, "kgen", ok_kgen));
    if (!ok_kgen) rec.key_generation = 1;
    rec.timestamp_unix_ms = extract_json_u64(line, "ts", ok_ts);
    rec.received_unix_ms = extract_json_u64(line, "rx", ok_rx);
    if (!ok_rx) rec.received_unix_ms = rec.timestamp_unix_ms;
    rec.event_type = extract_json_string(line, "type", ok_type);
    rec.payload_json = extract_json_string(line, "payload", ok_pay);
    rec.prev_hash_hex = extract_json_string(line, "prev", ok_prev);
    rec.record_hash_hex = extract_json_string(line, "hash", ok_hash);
    rec.hmac_hex = extract_json_string(line, "hmac", ok_hmac);

    return ok_seq && ok_ts && ok_type && ok_pay && ok_prev && ok_hash && ok_hmac;
}

bool EvidenceVault::write_line_durable(const std::filesystem::path& path, const std::string& line) {
    HANDLE h = CreateFileW(
        path.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    const std::string data = line + "\n";
    DWORD written = 0;
    const BOOL wok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr);
    const BOOL fok = wok ? FlushFileBuffers(h) : FALSE;
    CloseHandle(h);
    return wok != FALSE && fok != FALSE && written == data.size();
}

VaultOpenStatus EvidenceVault::open_persistent(const std::filesystem::path& vault_path,
                                               const crypto::KeyManager& keys,
                                               VaultVerifyResult& verify_out) {
    std::lock_guard<std::mutex> lock(mutex_);
    vault_path_ = vault_path;
    checkpoint_path_ = vault_path;
    checkpoint_path_ += ".checkpoint";
    persistent_ = true;
    key_ = keys.active_key();
    key_gen_ = keys.active_generation();
    records_.clear();
    record_count_ = 0;
    next_seq_ = 1;
    head_hash_hex_ = kGenesisHash;
    recovery_locked_ = false;
    verify_out = VaultVerifyResult{};

    if (vault_path.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(vault_path.parent_path(), ec);
    }

    std::error_code ec;
    const auto rot_intent_path = vault_path.parent_path() / (vault_path.stem().string() + ".rotation.intent");
    if (std::filesystem::exists(rot_intent_path, ec)) {
        // Crash occurred mid-rotation before VAULT_ROTATION_ANCHOR was flushed.
        if (!std::filesystem::exists(vault_path, ec) || std::filesystem::file_size(vault_path, ec) == 0) {
            verify_out.valid = false;
            verify_out.first_error = "INCOMPLETE_ROTATION: rotation.intent present with missing/empty active vault";
            recovery_locked_ = true;
            return VaultOpenStatus::CorruptedPreserved;
        }
        // Active vault already exists; remove stale intent only after verifying it below.
    }
    if (!std::filesystem::exists(vault_path, ec) || std::filesystem::file_size(vault_path, ec) == 0) {
        if (std::filesystem::exists(checkpoint_path_, ec)) {
            verify_out.valid = false;
            verify_out.first_error = "MISSING_OR_TRUNCATED_VAULT: checkpoint exists but active vault is missing/empty";
            recovery_locked_ = true;
            return VaultOpenStatus::CorruptedPreserved;
        }
        verify_out.valid = true;
        return VaultOpenStatus::OpenedNew;
    }

    verify_out = verify_segment_chain_with_keys(vault_path, keys);
    if (!verify_out.valid) {
        // CRITICAL: preserve existing evidence file untouched and lock vault against silent overwrite!
        recovery_locked_ = true;
        return VaultOpenStatus::CorruptedPreserved;
    }
    if (std::filesystem::exists(rot_intent_path, ec)) {
        std::filesystem::remove(rot_intent_path, ec);
    }

    // Verify checkpoint to detect silent truncation or rollback.
    // If ONLY the checkpoint file was zeroed/interrupted (e.g., hard Stop-Service -Force) while
    // the actual JSONL hash/HMAC chain above verified 100% intact, rebuild the checkpoint atomically
    // instead of locking out the service!
    if (std::filesystem::exists(checkpoint_path_, ec)) {
        VaultCheckpoint cp{};
        if (!verify_checkpoint_file(checkpoint_path_, keys, cp)) {
            bool all_zero = false;
            std::ifstream cin(checkpoint_path_, std::ios::binary);
            if (cin.is_open()) {
                std::string raw((std::istreambuf_iterator<char>(cin)), std::istreambuf_iterator<char>());
                all_zero = raw.empty();
                if (!raw.empty()) {
                    all_zero = true;
                    for (unsigned char ch : raw) {
                        if (ch != 0 && ch != ' ' && ch != '\r' && ch != '\n') {
                            all_zero = false;
                            break;
                        }
                    }
                }
            }
            if (all_zero && verify_out.valid) {
                record_count_ = verify_out.records_checked;
                next_seq_ = verify_out.last_sequence + 1;
                head_hash_hex_ = verify_out.last_hash_hex;
                (void)save_checkpoint_locked();
                return VaultOpenStatus::ResumedVerified;
            }
            verify_out.valid = false;
            verify_out.first_error = "Authenticated checkpoint file invalid or tampered";
            recovery_locked_ = true;
            return VaultOpenStatus::CorruptedPreserved;
        }
        if (verify_out.last_sequence < cp.sequence) {
            verify_out.valid = false;
            verify_out.first_error = "Rollback/truncation detected: vault seq " +
                                     std::to_string(verify_out.last_sequence) +
                                     " < checkpoint seq " + std::to_string(cp.sequence);
            recovery_locked_ = true;
            return VaultOpenStatus::CorruptedPreserved;
        }
        if (verify_out.last_sequence == cp.sequence && verify_out.last_hash_hex != cp.head_hash_hex) {
            verify_out.valid = false;
            verify_out.first_error = "Checkpoint head hash mismatch at seq " + std::to_string(cp.sequence);
            recovery_locked_ = true;
            return VaultOpenStatus::CorruptedPreserved;
        }
    }

    record_count_ = verify_out.records_checked;
    next_seq_ = verify_out.last_sequence + 1;
    head_hash_hex_ = verify_out.last_hash_hex;
    return VaultOpenStatus::ResumedVerified;
}

VaultRecord EvidenceVault::append(std::uint64_t timestamp_unix_ms,
                                  std::string_view event_type,
                                  std::string_view payload_json,
                                  std::uint64_t received_unix_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    VaultRecord rec;
    if (recovery_locked_) {
        return rec;
    }
    rec.sequence = next_seq_++;
    rec.key_generation = key_gen_;
    rec.timestamp_unix_ms = timestamp_unix_ms;
    rec.received_unix_ms = (received_unix_ms == 0) ? clock::now_unix_ms() : received_unix_ms;
    rec.event_type = std::string(event_type);
    rec.payload_json = std::string(payload_json);
    rec.prev_hash_hex = head_hash_hex_;

    const std::string body = canonical_body(rec);
    Sha256Digest h{};
    (void)crypto::sha256_string(body, h);
    rec.record_hash_hex = crypto::to_hex(h);

    Sha256Digest mac{};
    (void)crypto::hmac_sha256(
        key_,
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
        mac);
    rec.hmac_hex = crypto::to_hex(mac);

    if (persistent_) {
        if (max_segment_bytes_ > 0) {
            std::error_code sz_ec;
            const auto fsz = std::filesystem::exists(vault_path_, sz_ec)
                ? static_cast<std::uint64_t>(std::filesystem::file_size(vault_path_, sz_ec))
                : 0ULL;
            if (!sz_ec && fsz >= max_segment_bytes_ && record_count_ > 0) {
                // Capture the LAST COMMITTED sequence BEFORE any rotation record is numbered!
                const std::uint64_t prev_seq = (rec.sequence > 1) ? (rec.sequence - 1) : 0;
                const std::string prev_head = head_hash_hex_;
                const auto stem = vault_path_.stem().string();
                const auto seg_name = stem + "_seg_" + std::to_string(prev_seq) + "_" +
                                      std::to_string(timestamp_unix_ms) + vault_path_.extension().string();
                const auto seg_path = vault_path_.parent_path() / seg_name;
                const auto rot_intent_path = vault_path_.parent_path() / (stem + ".rotation.intent");
                // Write durable rotation intent BEFORE renaming active segment (crash-safe!)
                const std::string intent_line = "prev_segment=" + seg_name +
                                                ";prev_seq=" + std::to_string(prev_seq) +
                                                ";prev_head=" + prev_head +
                                                ";anchor_seq=" + std::to_string(rec.sequence);
                if (write_line_durable(rot_intent_path, intent_line)) {
                    std::error_code mv_ec;
                    std::filesystem::rename(vault_path_, seg_path, mv_ec);
                    if (!mv_ec) {
                        ++rotation_count_;
                        // Keep GLOBAL monotonic sequence & hash chain unbroken across segments!
                        // Zero regression for NaAisCollector anti-replay and zero checkpoint rollback.
                        VaultRecord anchor;
                        anchor.sequence = rec.sequence;
                        anchor.key_generation = key_gen_;
                        anchor.timestamp_unix_ms = timestamp_unix_ms;
                        anchor.received_unix_ms = (received_unix_ms > 0) ? received_unix_ms : timestamp_unix_ms;
                        anchor.event_type = "VAULT_ROTATION_ANCHOR";
                        anchor.payload_json = "prev_segment=" + seg_name +
                                              ";prev_seq=" + std::to_string(prev_seq) +
                                              ";prev_head=" + prev_head +
                                              ";rotation=" + std::to_string(rotation_count_);
                        anchor.prev_hash_hex = prev_head;
                        const std::string abody = canonical_body(anchor);
                        Sha256Digest ah{};
                        (void)crypto::sha256_string(abody, ah);
                        anchor.record_hash_hex = crypto::to_hex(ah);
                        Sha256Digest amac{};
                        (void)crypto::hmac_sha256(
                            key_,
                            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(abody.data()), abody.size()),
                            amac);
                        anchor.hmac_hex = crypto::to_hex(amac);
                        if (write_line_durable(vault_path_, format_record_jsonl(anchor))) {
                            std::error_code rm_ec;
                            std::filesystem::remove(rot_intent_path, rm_ec);
                            head_hash_hex_ = anchor.record_hash_hex;
                            ++record_count_;
                            // Advance actual event to next global monotonic sequence chained to anchor
                            rec.sequence = next_seq_++;
                            rec.prev_hash_hex = head_hash_hex_;
                            const std::string rbody = canonical_body(rec);
                            Sha256Digest rh{};
                            (void)crypto::sha256_string(rbody, rh);
                            rec.record_hash_hex = crypto::to_hex(rh);
                            Sha256Digest rmac{};
                            (void)crypto::hmac_sha256(
                                key_,
                                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(rbody.data()), rbody.size()),
                                rmac);
                            rec.hmac_hex = crypto::to_hex(rmac);
                        } else {
                            // Fail-closed: NEVER append regular record into an unbound segment after anchor write failure!
                            std::error_code rb_ec;
                            std::filesystem::rename(seg_path, vault_path_, rb_ec);
                            if (!rb_ec) {
                                std::error_code rm_ec;
                                std::filesystem::remove(rot_intent_path, rm_ec);
                            } else {
                                recovery_locked_ = true;
                            }
                            --rotation_count_;
                            --next_seq_;
                            return VaultRecord{};
                        }
                    } else {
                        std::error_code rm_ec;
                        std::filesystem::remove(rot_intent_path, rm_ec);
                    }
                }
            }
        }
        const std::string line = format_record_jsonl(rec);
        if (!write_line_durable(vault_path_, line)) {
            --next_seq_;
            return VaultRecord{};
        }
    }

    head_hash_hex_ = rec.record_hash_hex;
    ++record_count_;
    // Keep bounded in-memory tail to prevent unbounded RAM growth in long runs
    if (records_.size() < 4096) {
        records_.push_back(rec);
    }
    return rec;
}

bool EvidenceVault::rotate_key(crypto::KeyManager& keys, std::string& error_out) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (recovery_locked_) {
        error_out = "Vault is recovery-locked; cannot rotate key";
        return false;
    }
    std::uint32_t new_gen = 0;
    if (!keys.rotate_key(new_gen, error_out)) {
        return false;
    }
    const std::uint32_t old_gen = key_gen_;
    const auto old_key = key_;
    const auto new_key = keys.active_key();

    // Write signed KEY_ROTATION bridge record signed with the OLD generation key
    VaultRecord bridge;
    bridge.sequence = next_seq_++;
    bridge.key_generation = old_gen;
    bridge.timestamp_unix_ms = clock::now_unix_ms();
    bridge.received_unix_ms = bridge.timestamp_unix_ms;
    bridge.event_type = "KEY_ROTATION";
    bridge.payload_json = "old_gen=" + std::to_string(old_gen) + ";new_gen=" + std::to_string(new_gen);
    bridge.prev_hash_hex = head_hash_hex_;

    const std::string body = canonical_body(bridge);
    Sha256Digest h{};
    (void)crypto::sha256_string(body, h);
    bridge.record_hash_hex = crypto::to_hex(h);
    Sha256Digest mac{};
    (void)crypto::hmac_sha256(
        old_key,
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
        mac);
    bridge.hmac_hex = crypto::to_hex(mac);

    if (persistent_ && !write_line_durable(vault_path_, format_record_jsonl(bridge))) {
        --next_seq_;
        error_out = "Failed to persist KEY_ROTATION bridge record";
        return false;
    }

    head_hash_hex_ = bridge.record_hash_hex;
    ++record_count_;
    if (records_.size() < 4096) {
        records_.push_back(bridge);
    }
    key_ = new_key;
    key_gen_ = new_gen;
    if (persistent_) {
        (void)save_checkpoint_locked();
    }
    return true;
}

VaultVerifyResult EvidenceVault::verify_all() const {
    std::lock_guard<std::mutex> lock(mutex_);
    VaultVerifyResult res;
    std::string expected_prev = kGenesisHash;
    std::uint64_t expected_seq = 1;
    std::unordered_set<std::uint64_t> seen_seqs;

    for (const auto& rec : records_) {
        ++res.records_checked;
        // Allow a rotated segment to begin cleanly with a signed VAULT_ROTATION_ANCHOR
        // carrying the global monotonic sequence & prev_head from the preceding segment.
        if (res.records_checked == 1 && rec.event_type == "VAULT_ROTATION_ANCHOR" && rec.sequence >= 1) {
            expected_seq = rec.sequence;
            expected_prev = rec.prev_hash_hex;
        }
        if (!seen_seqs.insert(rec.sequence).second) {
            ++res.duplicate_sequences;
            if (res.first_error.empty()) {
                res.first_error = "Duplicate sequence " + std::to_string(rec.sequence);
            }
        }
        if (rec.sequence != expected_seq) {
            ++res.sequence_gaps;
            if (res.first_error.empty()) {
                res.first_error = "Sequence gap at expected " + std::to_string(expected_seq) +
                                  ", got " + std::to_string(rec.sequence);
            }
        }
        expected_seq = rec.sequence + 1;

        if (rec.prev_hash_hex != expected_prev) {
            ++res.hash_mismatches;
            if (res.first_error.empty()) {
                res.first_error = "Prev hash mismatch at seq " + std::to_string(rec.sequence);
            }
        }

        const std::string body = canonical_body(rec);
        Sha256Digest h{};
        (void)crypto::sha256_string(body, h);
        if (crypto::to_hex(h) != rec.record_hash_hex) {
            ++res.hash_mismatches;
            if (res.first_error.empty()) {
                res.first_error = "Record hash mismatch at seq " + std::to_string(rec.sequence);
            }
        }

        Sha256Digest expected_mac{};
        Sha256Digest actual_mac{};
        const bool ok_hex = crypto::from_hex(rec.hmac_hex, expected_mac);
        (void)crypto::hmac_sha256(
            key_,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
            actual_mac);
        if (!ok_hex || !crypto::constant_time_equal(expected_mac, actual_mac)) {
            ++res.hmac_mismatches;
            if (res.first_error.empty()) {
                res.first_error = "HMAC mismatch at seq " + std::to_string(rec.sequence);
            }
        }

        expected_prev = rec.record_hash_hex;
        res.last_sequence = rec.sequence;
        res.last_key_generation = rec.key_generation;
        res.last_hash_hex = rec.record_hash_hex;
    }

    res.valid = (res.sequence_gaps == 0 && res.duplicate_sequences == 0 &&
                 res.hash_mismatches == 0 && res.hmac_mismatches == 0);
    return res;
}

VaultCheckpoint EvidenceVault::create_checkpoint() const {
    std::lock_guard<std::mutex> lock(mutex_);
    VaultCheckpoint cp;
    cp.sequence = (next_seq_ > 1) ? (next_seq_ - 1) : 0;
    cp.key_generation = key_gen_;
    cp.timestamp_unix_ms = clock::now_unix_ms();
    cp.head_hash_hex = head_hash_hex_;
    const std::string body = "CP2|" + std::to_string(cp.sequence) + "|" +
                             std::to_string(cp.key_generation) + "|" +
                             std::to_string(cp.timestamp_unix_ms) + "|" + cp.head_hash_hex;
    Sha256Digest mac{};
    (void)crypto::hmac_sha256(
        key_,
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
        mac);
    cp.checkpoint_hmac_hex = crypto::to_hex(mac);
    return cp;
}

bool EvidenceVault::save_checkpoint_locked() const {
    if (!persistent_) return false;
    VaultCheckpoint cp;
    cp.sequence = (next_seq_ > 1) ? (next_seq_ - 1) : 0;
    cp.key_generation = key_gen_;
    cp.timestamp_unix_ms = clock::now_unix_ms();
    cp.head_hash_hex = head_hash_hex_;
    const std::string body = "CP2|" + std::to_string(cp.sequence) + "|" +
                             std::to_string(cp.key_generation) + "|" +
                             std::to_string(cp.timestamp_unix_ms) + "|" + cp.head_hash_hex;
    Sha256Digest mac{};
    (void)crypto::hmac_sha256(
        key_,
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
        mac);
    cp.checkpoint_hmac_hex = crypto::to_hex(mac);

    const std::string cp_json = "{\"seq\":" + std::to_string(cp.sequence) +
                                ",\"kgen\":" + std::to_string(cp.key_generation) +
                                ",\"ts\":" + std::to_string(cp.timestamp_unix_ms) +
                                ",\"head\":\"" + cp.head_hash_hex +
                                "\",\"hmac\":\"" + cp.checkpoint_hmac_hex + "\"}\n";
    const std::filesystem::path tmp_path(checkpoint_path_.wstring() + L".tmp");
    HANDLE h = CreateFileW(
        tmp_path.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL wok = WriteFile(h, cp_json.data(), static_cast<DWORD>(cp_json.size()), &written, nullptr);
    const BOOL fok = wok ? FlushFileBuffers(h) : FALSE;
    CloseHandle(h);
    if (!wok || !fok || written != cp_json.size()) {
        std::error_code ec;
        std::filesystem::remove(tmp_path, ec);
        return false;
    }
    return MoveFileExW(tmp_path.c_str(),
                       checkpoint_path_.c_str(),
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
}

VaultCheckpoint EvidenceVault::create_and_save_checkpoint(bool* saved_ok) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const bool ok = save_checkpoint_locked();
    if (saved_ok) *saved_ok = ok;
    VaultCheckpoint cp;
    cp.sequence = (next_seq_ > 1) ? (next_seq_ - 1) : 0;
    cp.key_generation = key_gen_;
    cp.timestamp_unix_ms = clock::now_unix_ms();
    cp.head_hash_hex = head_hash_hex_;
    return cp;
}

bool EvidenceVault::verify_checkpoint_file(const std::filesystem::path& cp_path,
                                           const crypto::KeyManager& keys,
                                           VaultCheckpoint& cp_out) {
    std::ifstream in(cp_path, std::ios::binary);
    if (!in.is_open()) return false;
    std::string line;
    std::getline(in, line);
    bool ok1 = false, ok2 = false, ok3 = false, ok4 = false, ok5 = false;
    cp_out.sequence = extract_json_u64(line, "seq", ok1);
    cp_out.key_generation = static_cast<std::uint32_t>(extract_json_u64(line, "kgen", ok2));
    cp_out.timestamp_unix_ms = extract_json_u64(line, "ts", ok3);
    cp_out.head_hash_hex = extract_json_string(line, "head", ok4);
    cp_out.checkpoint_hmac_hex = extract_json_string(line, "hmac", ok5);
    if (!(ok1 && ok2 && ok3 && ok4 && ok5)) return false;

    const auto* key_ptr = keys.key_for_generation(cp_out.key_generation);
    if (!key_ptr) return false;

    const std::string body = "CP2|" + std::to_string(cp_out.sequence) + "|" +
                             std::to_string(cp_out.key_generation) + "|" +
                             std::to_string(cp_out.timestamp_unix_ms) + "|" + cp_out.head_hash_hex;
    Sha256Digest expected{};
    Sha256Digest actual{};
    if (!crypto::from_hex(cp_out.checkpoint_hmac_hex, expected)) return false;
    if (!crypto::hmac_sha256(*key_ptr,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
            actual)) return false;
    return crypto::constant_time_equal(expected, actual);
}

bool EvidenceVault::save_jsonl(const std::filesystem::path& path) const {
    std::lock_guard<std::mutex> lock(mutex_);
    try {
        if (path.has_parent_path()) {
            std::filesystem::create_directories(path.parent_path());
        }
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) return false;
        for (const auto& rec : records_) {
            out << format_record_jsonl(rec) << "\n";
        }
        return out.good();
    } catch (...) {
        return false;
    }
}

bool EvidenceVault::append_jsonl_line(const std::filesystem::path& path, const VaultRecord& rec) {
    return write_line_durable(path, format_record_jsonl(rec));
}

VaultVerifyResult EvidenceVault::verify_jsonl_file(const std::filesystem::path& path,
                                                   std::span<const std::uint8_t> key) {
    VaultVerifyResult res;
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        res.first_error = "Unable to open evidence file";
        return res;
    }

    std::string expected_prev = kGenesisHash;
    std::uint64_t expected_seq = 1;
    std::unordered_set<std::uint64_t> seen_seqs;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;

        VaultRecord rec;
        if (!parse_record_jsonl(line, rec)) {
            ++res.truncated_lines;
            if (res.first_error.empty()) {
                res.first_error = "Truncated or malformed record at line " + std::to_string(res.records_checked + 1);
            }
            continue;
        }

        ++res.records_checked;
        // Allow a rotated segment to begin cleanly with a signed VAULT_ROTATION_ANCHOR
        // carrying the global monotonic sequence & prev_head from the preceding segment.
        if (res.records_checked == 1 && rec.event_type == "VAULT_ROTATION_ANCHOR" && rec.sequence >= 1) {
            expected_seq = rec.sequence;
            expected_prev = rec.prev_hash_hex;
        }
        if (!seen_seqs.insert(rec.sequence).second) {
            ++res.duplicate_sequences;
            if (res.first_error.empty()) {
                res.first_error = "Duplicate sequence " + std::to_string(rec.sequence);
            }
        }
        if (rec.sequence != expected_seq) {
            ++res.sequence_gaps;
            if (res.first_error.empty()) {
                res.first_error = "Sequence gap at expected " + std::to_string(expected_seq) +
                                  ", got " + std::to_string(rec.sequence);
            }
        }
        expected_seq = rec.sequence + 1;

        if (rec.prev_hash_hex != expected_prev) {
            ++res.hash_mismatches;
            if (res.first_error.empty()) {
                res.first_error = "Prev hash mismatch at seq " + std::to_string(rec.sequence);
            }
        }

        const std::string body = canonical_body(rec);
        Sha256Digest h{};
        (void)crypto::sha256_string(body, h);
        if (crypto::to_hex(h) != rec.record_hash_hex) {
            ++res.hash_mismatches;
            if (res.first_error.empty()) {
                res.first_error = "Record hash mismatch at seq " + std::to_string(rec.sequence);
            }
        }

        if (!key.empty()) {
            Sha256Digest expected_mac{};
            Sha256Digest actual_mac{};
            const bool ok_hex = crypto::from_hex(rec.hmac_hex, expected_mac);
            (void)crypto::hmac_sha256(
                key,
                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
                actual_mac);
            if (!ok_hex || !crypto::constant_time_equal(expected_mac, actual_mac)) {
                ++res.hmac_mismatches;
                if (res.first_error.empty()) {
                    res.first_error = "HMAC mismatch at seq " + std::to_string(rec.sequence);
                }
            }
        }

        expected_prev = rec.record_hash_hex;
        res.last_sequence = rec.sequence;
        res.last_key_generation = rec.key_generation;
        res.last_hash_hex = rec.record_hash_hex;
    }

    res.valid = (res.records_checked > 0 && res.truncated_lines == 0 &&
                 res.duplicate_sequences == 0 && res.sequence_gaps == 0 &&
                 res.hash_mismatches == 0 && res.hmac_mismatches == 0);
    return res;
}

VaultVerifyResult EvidenceVault::verify_jsonl_with_keys(const std::filesystem::path& path,
                                                        const crypto::KeyManager& keys) {
    VaultVerifyResult res;
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        res.first_error = "Unable to open evidence file";
        return res;
    }

    std::string expected_prev = kGenesisHash;
    std::uint64_t expected_seq = 1;
    std::unordered_set<std::uint64_t> seen_seqs;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;

        VaultRecord rec;
        if (!parse_record_jsonl(line, rec)) {
            ++res.truncated_lines;
            if (res.first_error.empty()) {
                res.first_error = "Truncated or malformed record at line " + std::to_string(res.records_checked + 1);
            }
            continue;
        }

        ++res.records_checked;
        // Allow a rotated segment to begin cleanly with a signed VAULT_ROTATION_ANCHOR
        // carrying the global monotonic sequence & prev_head from the preceding segment.
        if (res.records_checked == 1 && rec.event_type == "VAULT_ROTATION_ANCHOR" && rec.sequence >= 1) {
            expected_seq = rec.sequence;
            expected_prev = rec.prev_hash_hex;
        }
        if (!seen_seqs.insert(rec.sequence).second) {
            ++res.duplicate_sequences;
            if (res.first_error.empty()) {
                res.first_error = "Duplicate sequence " + std::to_string(rec.sequence);
            }
        }
        if (rec.sequence != expected_seq) {
            ++res.sequence_gaps;
            if (res.first_error.empty()) {
                res.first_error = "Sequence gap at expected " + std::to_string(expected_seq) +
                                  ", got " + std::to_string(rec.sequence);
            }
        }
        expected_seq = rec.sequence + 1;

        if (rec.prev_hash_hex != expected_prev) {
            ++res.hash_mismatches;
            if (res.first_error.empty()) {
                res.first_error = "Prev hash mismatch at seq " + std::to_string(rec.sequence);
            }
        }

        const std::string body = canonical_body(rec);
        Sha256Digest h{};
        (void)crypto::sha256_string(body, h);
        if (crypto::to_hex(h) != rec.record_hash_hex) {
            ++res.hash_mismatches;
            if (res.first_error.empty()) {
                res.first_error = "Record hash mismatch at seq " + std::to_string(rec.sequence);
            }
        }

        const auto* key_ptr = keys.key_for_generation(rec.key_generation);
        if (!key_ptr) {
            ++res.hmac_mismatches;
            if (res.first_error.empty()) {
                res.first_error = "Missing key generation " + std::to_string(rec.key_generation) +
                                  " at seq " + std::to_string(rec.sequence);
            }
        } else {
            Sha256Digest expected_mac{};
            Sha256Digest actual_mac{};
            const bool ok_hex = crypto::from_hex(rec.hmac_hex, expected_mac);
            (void)crypto::hmac_sha256(
                *key_ptr,
                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(body.data()), body.size()),
                actual_mac);
            if (!ok_hex || !crypto::constant_time_equal(expected_mac, actual_mac)) {
                ++res.hmac_mismatches;
                if (res.first_error.empty()) {
                    res.first_error = "HMAC mismatch at seq " + std::to_string(rec.sequence);
                }
            }
        }

        expected_prev = rec.record_hash_hex;
        res.last_sequence = rec.sequence;
        res.last_key_generation = rec.key_generation;
        res.last_hash_hex = rec.record_hash_hex;
    }

    res.valid = (res.records_checked > 0 && res.truncated_lines == 0 &&
                 res.duplicate_sequences == 0 && res.sequence_gaps == 0 &&
                 res.hash_mismatches == 0 && res.hmac_mismatches == 0);
    return res;
}

std::uint64_t EvidenceVault::count() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return record_count_;
}

std::uint64_t EvidenceVault::next_sequence() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return next_seq_;
}

std::uint32_t EvidenceVault::key_generation() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return key_gen_;
}

std::string EvidenceVault::head_hash() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return head_hash_hex_;
}

void EvidenceVault::set_max_segment_bytes(std::uint64_t bytes) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    max_segment_bytes_ = bytes;
}

std::uint64_t EvidenceVault::rotation_count() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return rotation_count_;
}

bool EvidenceVault::export_offhost_pin(const std::filesystem::path& pin_path) const {
    if (pin_path.empty()) return false;
    const auto cp = create_checkpoint();
    std::error_code ec;
    if (pin_path.has_parent_path()) {
        std::filesystem::create_directories(pin_path.parent_path(), ec);
    }
    auto tmp = pin_path;
    tmp += ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out << "{\n"
            << "  \"schema_version\": \"1.0\",\n"
            << "  \"seq\": " << cp.sequence << ",\n"
            << "  \"kgen\": " << cp.key_generation << ",\n"
            << "  \"ts\": " << cp.timestamp_unix_ms << ",\n"
            << "  \"head_hash\": \"" << cp.head_hash_hex << "\",\n"
            << "  \"hmac\": \"" << cp.checkpoint_hmac_hex << "\"\n"
            << "}\n";
        out.flush();
        if (!out.good()) return false;
    }
    if (!MoveFileExW(tmp.c_str(), pin_path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::filesystem::remove(tmp, ec);
        return false;
    }
    return true;
}

bool EvidenceVault::verify_offhost_pin(const std::filesystem::path& pin_path,
                                       std::span<const std::uint8_t> key,
                                       VaultCheckpoint* cp_out) {
    if (key.empty()) return false;
    std::ifstream in(pin_path, std::ios::binary);
    if (!in.is_open()) return false;
    std::ostringstream oss;
    oss << in.rdbuf();
    const std::string body = oss.str();

    bool ok_seq = false, ok_kgen = false, ok_ts = false, ok_head = false, ok_hmac = false;
    VaultCheckpoint cp;
    cp.sequence = extract_json_u64(body, "seq", ok_seq);
    cp.key_generation = static_cast<std::uint32_t>(extract_json_u64(body, "kgen", ok_kgen));
    cp.timestamp_unix_ms = extract_json_u64(body, "ts", ok_ts);
    cp.head_hash_hex = extract_json_string(body, "head_hash", ok_head);
    cp.checkpoint_hmac_hex = extract_json_string(body, "hmac", ok_hmac);
    if (!ok_seq || !ok_kgen || !ok_ts || !ok_head || !ok_hmac) return false;

    const std::string payload = "CP2|" + std::to_string(cp.sequence) + "|" +
                                std::to_string(cp.key_generation) + "|" +
                                std::to_string(cp.timestamp_unix_ms) + "|" +
                                cp.head_hash_hex;
    Sha256Digest expected{}, actual{};
    if (!crypto::from_hex(cp.checkpoint_hmac_hex, expected)) return false;
    if (!crypto::hmac_sha256(
            key,
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size()),
            actual)) return false;
    if (!crypto::constant_time_equal(expected, actual)) return false;
    if (cp_out) *cp_out = cp;
    return true;
}

namespace {
std::string parse_anchor_field(const std::string& payload, const std::string& key) {
    const std::string prefix = key + "=";
    const auto pos = payload.find(prefix);
    if (pos == std::string::npos) return {};
    const auto start = pos + prefix.size();
    const auto end = payload.find(';', start);
    return (end == std::string::npos) ? payload.substr(start) : payload.substr(start, end - start);
}

bool is_safe_segment_filename(const std::string& name) noexcept {
    if (name.empty() || name.size() > 240) return false;
    if (name.find("..") != std::string::npos) return false;
    for (unsigned char ch : name) {
        if (ch == '/' || ch == '\\' || ch == ':' || ch < 0x20 || ch == 0x7f) return false;
    }
    return true;
}

bool read_first_record(const std::filesystem::path& path,
                       std::string& event_type_out,
                       std::string& payload_out,
                       std::uint64_t& seq_out,
                       std::string& prev_hash_out) {
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) return false;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        bool ok_seq = false, ok_t = false, ok_p = false, ok_h = false;
        seq_out = extract_json_u64(line, "seq", ok_seq);
        event_type_out = extract_json_string(line, "type", ok_t);
        payload_out = extract_json_string(line, "payload", ok_p);
        prev_hash_out = extract_json_string(line, "prev", ok_h);
        return ok_seq && ok_t && ok_p && ok_h;
    }
    return false;
}
} // namespace

VaultVerifyResult EvidenceVault::verify_segment_chain(const std::filesystem::path& active_path,
                                                      std::span<const std::uint8_t> key,
                                                      std::size_t* segments_checked_out) {
    VaultVerifyResult total;
    std::filesystem::path current = active_path;
    std::unordered_set<std::string> visited;
    std::size_t seg_count = 0;
    bool has_expected_tail = false;
    std::uint64_t expected_last_seq = 0;
    std::string expected_last_hash;

    while (!current.empty()) {
        const std::string key_str = current.lexically_normal().string();
        if (!visited.insert(key_str).second) {
            total.valid = false;
            total.first_error = "CYCLE_DETECTED in vault rotation chain at " + current.filename().string();
            break;
        }
        std::error_code ec;
        if (!std::filesystem::exists(current, ec)) {
            total.valid = false;
            total.first_error = "MISSING_PREV_SEGMENT: " + current.filename().string();
            break;
        }
        const auto seg_res = verify_jsonl_file(current, key);
        ++seg_count;
        total.records_checked += seg_res.records_checked;
        total.sequence_gaps += seg_res.sequence_gaps;
        total.duplicate_sequences += seg_res.duplicate_sequences;
        total.hash_mismatches += seg_res.hash_mismatches;
        total.hmac_mismatches += seg_res.hmac_mismatches;
        total.truncated_lines += seg_res.truncated_lines;
        if (seg_count == 1) {
            total.last_sequence = seg_res.last_sequence;
            total.last_key_generation = seg_res.last_key_generation;
            total.last_hash_hex = seg_res.last_hash_hex;
        }
        if (!seg_res.valid) {
            total.valid = false;
            if (total.first_error.empty()) {
                total.first_error = current.filename().string() + ": " + seg_res.first_error;
            }
            break;
        }
        if (has_expected_tail &&
            (seg_res.last_sequence != expected_last_seq || seg_res.last_hash_hex != expected_last_hash)) {
            total.valid = false;
            ++total.hash_mismatches;
            total.first_error = "SEGMENT_LINK_MISMATCH at " + current.filename().string() +
                                " (expected seq=" + std::to_string(expected_last_seq) +
                                ", got " + std::to_string(seg_res.last_sequence) + ")";
            break;
        }
        std::string ftype, fpayload, fprev;
        std::uint64_t fseq = 0;
        if (read_first_record(current, ftype, fpayload, fseq, fprev) && ftype == "VAULT_ROTATION_ANCHOR") {
            const std::string prev_seg = parse_anchor_field(fpayload, "prev_segment");
            const std::string prev_seq_s = parse_anchor_field(fpayload, "prev_seq");
            const std::string prev_head_s = parse_anchor_field(fpayload, "prev_head");
            if (prev_seg.empty() || prev_seq_s.empty() || prev_head_s.empty()) {
                total.valid = false;
                total.first_error = "MALFORMED_ROTATION_ANCHOR in " + current.filename().string();
                break;
            }
            if (!is_safe_segment_filename(prev_seg)) {
                total.valid = false;
                total.first_error = "UNSAFE_ARCHIVE_NAME in " + current.filename().string();
                break;
            }
            try {
                expected_last_seq = std::stoull(prev_seq_s);
            } catch (...) {
                total.valid = false;
                total.first_error = "INVALID_PREV_SEQ in rotation anchor of " + current.filename().string();
                break;
            }
            if (fseq != expected_last_seq + 1 || fprev != prev_head_s) {
                total.valid = false;
                ++total.hash_mismatches;
                total.first_error = "ANCHOR_SELF_MISMATCH in " + current.filename().string();
                break;
            }
            expected_last_hash = prev_head_s;
            has_expected_tail = true;
            current = current.parent_path() / prev_seg;
            continue;
        }
        total.valid = true;
        break;
    }

    if (segments_checked_out) *segments_checked_out = seg_count;
    return total;
}

VaultVerifyResult EvidenceVault::verify_segment_chain_with_keys(const std::filesystem::path& active_path,
                                                                const crypto::KeyManager& keys,
                                                                std::size_t* segments_checked_out) {
    VaultVerifyResult total;
    std::filesystem::path current = active_path;
    std::unordered_set<std::string> visited;
    std::size_t seg_count = 0;
    bool has_expected_tail = false;
    std::uint64_t expected_last_seq = 0;
    std::string expected_last_hash;

    while (!current.empty()) {
        const std::string key_str = current.lexically_normal().string();
        if (!visited.insert(key_str).second) {
            total.valid = false;
            total.first_error = "CYCLE_DETECTED in vault rotation chain at " + current.filename().string();
            break;
        }
        std::error_code ec;
        if (!std::filesystem::exists(current, ec)) {
            total.valid = false;
            total.first_error = "MISSING_PREV_SEGMENT: " + current.filename().string();
            break;
        }
        const auto seg_res = verify_jsonl_with_keys(current, keys);
        ++seg_count;
        total.records_checked += seg_res.records_checked;
        total.sequence_gaps += seg_res.sequence_gaps;
        total.duplicate_sequences += seg_res.duplicate_sequences;
        total.hash_mismatches += seg_res.hash_mismatches;
        total.hmac_mismatches += seg_res.hmac_mismatches;
        total.truncated_lines += seg_res.truncated_lines;
        if (seg_count == 1) {
            total.last_sequence = seg_res.last_sequence;
            total.last_key_generation = seg_res.last_key_generation;
            total.last_hash_hex = seg_res.last_hash_hex;
        }
        if (!seg_res.valid) {
            total.valid = false;
            if (total.first_error.empty()) {
                total.first_error = current.filename().string() + ": " + seg_res.first_error;
            }
            break;
        }
        if (has_expected_tail &&
            (seg_res.last_sequence != expected_last_seq || seg_res.last_hash_hex != expected_last_hash)) {
            total.valid = false;
            ++total.hash_mismatches;
            total.first_error = "SEGMENT_LINK_MISMATCH at " + current.filename().string() +
                                " (expected seq=" + std::to_string(expected_last_seq) +
                                ", got " + std::to_string(seg_res.last_sequence) + ")";
            break;
        }
        std::string ftype, fpayload, fprev;
        std::uint64_t fseq = 0;
        if (read_first_record(current, ftype, fpayload, fseq, fprev) && ftype == "VAULT_ROTATION_ANCHOR") {
            const std::string prev_seg = parse_anchor_field(fpayload, "prev_segment");
            const std::string prev_seq_s = parse_anchor_field(fpayload, "prev_seq");
            const std::string prev_head_s = parse_anchor_field(fpayload, "prev_head");
            if (prev_seg.empty() || prev_seq_s.empty() || prev_head_s.empty()) {
                total.valid = false;
                total.first_error = "MALFORMED_ROTATION_ANCHOR in " + current.filename().string();
                break;
            }
            if (!is_safe_segment_filename(prev_seg)) {
                total.valid = false;
                total.first_error = "UNSAFE_ARCHIVE_NAME in " + current.filename().string();
                break;
            }
            try {
                expected_last_seq = std::stoull(prev_seq_s);
            } catch (...) {
                total.valid = false;
                total.first_error = "INVALID_PREV_SEQ in rotation anchor of " + current.filename().string();
                break;
            }
            if (fseq != expected_last_seq + 1 || fprev != prev_head_s) {
                total.valid = false;
                ++total.hash_mismatches;
                total.first_error = "ANCHOR_SELF_MISMATCH in " + current.filename().string();
                break;
            }
            expected_last_hash = prev_head_s;
            has_expected_tail = true;
            current = current.parent_path() / prev_seg;
            continue;
        }
        total.valid = true;
        break;
    }

    if (segments_checked_out) *segments_checked_out = seg_count;
    return total;
}

} // namespace sentinel::forensics
