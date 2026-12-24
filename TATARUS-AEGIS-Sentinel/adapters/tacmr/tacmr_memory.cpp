#include "tacmr_memory.hpp"
#include "../../core/sentinel_crypto.hpp"

#include "tatarus/contextual_memory.hpp"

#include <fstream>
#include <sstream>
#include <unordered_map>

namespace sentinel::tacmr {

namespace {

const char* map_state(tatarus::cortex::KnowledgeState s) noexcept {
    switch (s) {
        case tatarus::cortex::KnowledgeState::ValidApplicable: return "VALID_APPLICABLE";
        case tatarus::cortex::KnowledgeState::ValidSuspended: return "VALID_SUSPENDED";
        case tatarus::cortex::KnowledgeState::InsufficientlyVerified: return "INSUFFICIENTLY_VERIFIED";
        case tatarus::cortex::KnowledgeState::Disproven: return "DISPROVEN";
    }
    return "INSUFFICIENTLY_VERIFIED";
}

const char* map_event(tatarus::cortex::RevisionEvent e) noexcept {
    switch (e) {
        case tatarus::cortex::RevisionEvent::Updated: return "UPDATED";
        case tatarus::cortex::RevisionEvent::RegimeChanged: return "REGIME_CHANGED";
        case tatarus::cortex::RevisionEvent::ReactivationProposed: return "REACTIVATION_PROPOSED";
        case tatarus::cortex::RevisionEvent::Reactivated: return "REACTIVATED";
        case tatarus::cortex::RevisionEvent::ReactivationRejected: return "REACTIVATION_REJECTED";
    }
    return "UPDATED";
}

TacmrStatus convert_status(const std::string& comp,
                           const tatarus::cortex::ContextualMemoryStatus& st,
                           bool blocked) {
    TacmrStatus out;
    out.competence = comp;
    out.knowledge_state = map_state(st.state);
    out.last_event = map_event(st.event);
    out.forecast = st.forecast;
    out.recent_error = st.recentError;
    out.active_samples = st.activeSamples;
    out.archived_episodes = st.archivedEpisodes;
    out.validation_samples = st.validationSamples;
    out.anti_poison_blocked = blocked;
    return out;
}

} // namespace

class TacmrImmuneMemory::Impl final {
public:
    tatarus::cortex::AdaptiveContextualMemory memory;
    std::unordered_map<std::string, std::uint64_t> unverified_rejections;

    Impl() : memory(make_config()) {}

    static tatarus::cortex::ContextualMemoryConfig make_config() {
        tatarus::cortex::ContextualMemoryConfig cfg;
        cfg.enabled = true;
        cfg.reactivationEnabled = true;
        cfg.autonomyGateEnabled = false; // Host authority ALWAYS remains with Deterministic Policy Gate
        cfg.activeWindow = 32;
        cfg.recentWindow = 4;
        cfg.minimumRegimeSamples = 8;
        cfg.regimeChangeThreshold = 0.55;
        cfg.contextMatchThreshold = 0.85;
        cfg.reactivationValidationSamples = 4;
        cfg.validationSuccessThreshold = 0.80;
        cfg.maximumEpisodes = 128;
        return cfg;
    }
};

TacmrImmuneMemory::TacmrImmuneMemory() : impl_(std::make_unique<Impl>()) {}
TacmrImmuneMemory::~TacmrImmuneMemory() = default;

TacmrStatus TacmrImmuneMemory::query(const std::string& competence,
                                     const std::vector<double>& context) const {
    const auto st = impl_->memory.status(competence, context);
    return convert_status(competence, st, false);
}

TacmrStatus TacmrImmuneMemory::record_outcome(const std::string& competence,
                                              const std::vector<double>& context,
                                              double prediction,
                                              bool benign_outcome,
                                              bool validated_by_policy,
                                              std::uint64_t step) {
    // Anti-poisoning gate: repeated unvalidated or suspicious events MUST NOT
    // be learned as benign simply because they occur frequently.
    if (!validated_by_policy && !benign_outcome) {
        ++impl_->unverified_rejections[competence];
        const auto st = impl_->memory.status(competence, context);
        return convert_status(competence, st, true);
    }
    if (!validated_by_policy && benign_outcome) {
        // Still block automatic promotion to trusted memory without policy validation
        const auto st = impl_->memory.status(competence, context);
        return convert_status(competence, st, true);
    }

    tatarus::cortex::ContextualObservation obs;
    obs.competence = competence;
    obs.context = context;
    obs.prediction = prediction;
    obs.successful = benign_outcome;
    obs.step = step;

    const auto st = impl_->memory.observe(obs);
    return convert_status(competence, st, false);
}

void TacmrImmuneMemory::revoke(const std::string& competence) {
    impl_->memory.markDisproven(competence);
}

bool TacmrImmuneMemory::save_authenticated(const std::filesystem::path& path,
                                           std::span<const std::uint8_t> key) const {
    try {
        impl_->memory.saveState(path);
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) return false;
        std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        Sha256Digest mac{};
        if (!crypto::hmac_sha256(
                key,
                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(content.data()), content.size()),
                mac)) {
            return false;
        }
        std::filesystem::path mac_path = path;
        mac_path += ".hmac";
        std::ofstream out(mac_path, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) return false;
        out << crypto::to_hex(mac);
        return out.good();
    } catch (...) {
        return false;
    }
}

bool TacmrImmuneMemory::load_authenticated(const std::filesystem::path& path,
                                           std::span<const std::uint8_t> key) {
    try {
        std::filesystem::path mac_path = path;
        mac_path += ".hmac";
        std::ifstream mac_in(mac_path, std::ios::binary);
        if (!mac_in.is_open()) return false;
        std::string mac_hex;
        mac_in >> mac_hex;
        Sha256Digest expected{};
        if (!crypto::from_hex(mac_hex, expected)) return false;

        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) return false;
        std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

        Sha256Digest actual{};
        if (!crypto::hmac_sha256(
                key,
                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(content.data()), content.size()),
                actual)) {
            return false;
        }
        if (!crypto::constant_time_equal(expected, actual)) {
            return false; // Tampered or corrupted snapshot rejected!
        }

        impl_->memory.loadState(path);
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace sentinel::tacmr
