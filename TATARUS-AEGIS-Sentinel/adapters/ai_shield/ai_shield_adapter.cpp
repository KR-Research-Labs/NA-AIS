#include "ai_shield_adapter.hpp"

#include "ai_shield/audit.hpp"
#include "ai_shield/causal_graph.hpp"
#include "ai_shield/detection.hpp"
#include "ai_shield/policy.hpp"
#include "ai_shield/process_guard.hpp"
#include "ai_shield/ransomware.hpp"
#include "ai_shield/sha256.hpp"

#include <algorithm>
#include <unordered_map>

namespace sentinel::adapters {

namespace {

ai_shield::policy::ProtectionMode map_mode(OperatingMode mode) noexcept {
    switch (mode) {
        case OperatingMode::Observe: return ai_shield::policy::ProtectionMode::learning;
        case OperatingMode::Alert: return ai_shield::policy::ProtectionMode::balanced;
        case OperatingMode::Protect:
        case OperatingMode::Containment: return ai_shield::policy::ProtectionMode::strict;
    }
    return ai_shield::policy::ProtectionMode::learning;
}

const char* band_name(ai_shield::policy::DecisionBand band) noexcept {
    switch (band) {
        case ai_shield::policy::DecisionBand::allow: return "allow";
        case ai_shield::policy::DecisionBand::allow_monitored: return "allow_monitored";
        case ai_shield::policy::DecisionBand::deep_inspection: return "deep_inspection";
        case ai_shield::policy::DecisionBand::redirect_sandbox: return "redirect_sandbox";
        case ai_shield::policy::DecisionBand::quarantine_or_drop: return "quarantine_or_drop";
        case ai_shield::policy::DecisionBand::block_origin: return "block_origin";
    }
    return "allow";
}

ai_shield::crypto::Sha256Digest hash_text(std::string_view text) noexcept {
    return ai_shield::crypto::sha256(
        std::span<const std::byte>(reinterpret_cast<const std::byte*>(text.data()), text.size()));
}

} // namespace

class AiShieldAdapter::Impl final {
public:
    ai_shield::audit::AuditChain audit_chain;
    ai_shield::causal::Graph causal_graph;
    ai_shield::ransomware::Detector ransomware_detector;
    std::uint64_t next_audit_seq = 1;
    std::uint64_t next_decision_id = 1;
    std::unordered_map<std::uint32_t, std::uint64_t> pid_to_node_id;
    std::unordered_map<std::uint32_t, std::uint32_t> pid_ransomware_scores;
    std::uint64_t next_node_id = 1;
};

AiShieldAdapter::AiShieldAdapter() : impl_(std::make_unique<Impl>()) {}
AiShieldAdapter::~AiShieldAdapter() = default;

AiShieldEvalResult AiShieldAdapter::evaluate_event(const SensoryEvent& ev, OperatingMode mode) {
    AiShieldEvalResult out;

    const auto evidence_hash = hash_text(ev.process_name + "|" + ev.image_path + "|" + ev.detail);

    ai_shield::detection::Evidence evidence{};
    if (ev.sensor == SensorId::Process) {
        ai_shield::process_guard::ProcessEvent pe{};
        pe.child_process_id = ev.pid;
        pe.parent_process_id = ev.parent_pid;
        pe.image_path = ev.image_path;
        pe.command_line = ev.detail;
        pe.child_signature = ev.signed_trusted
            ? ai_shield::process_guard::SignatureState::trusted_signed
            : ai_shield::process_guard::SignatureState::unsigned_image;
        pe.parent_external_influenced = (ev.detail.find("quarantine") != std::string::npos);
        evidence = ai_shield::process_guard::evaluate_create_process(pe);
    } else if ((ev.sensor == SensorId::Persistence || ev.sensor == SensorId::Tamper) &&
               ev.is_impact_evidence &&
               ev.detail.find("FileDelete") == std::string::npos &&
               ev.detail.find("Registry") == std::string::npos) {
        // CRITICAL SAFETY: Only genuine high-impact file/recovery tampering enters the ransomware detector.
        // Ordinary Sysmon EID 26 FileDelete (.tmp, .db-shm, caches) and EID 12/13/14 registry events
        // MUST NEVER be mapped to MutationKind::recovery_tamper (which triggers hard-rule CONTAIN_PROCESS!).
        ai_shield::ransomware::Observation obs{};
        obs.process_id = ev.pid;
        obs.parent_process_id = ev.parent_pid;
        obs.object_id = ev.sequence;
        obs.monotonic_ns = ev.monotonic_ns;
        obs.kind = (ev.sensor == SensorId::Tamper)
            ? ai_shield::ransomware::MutationKind::recovery_tamper
            : ai_shield::ransomware::MutationKind::write;
        obs.entropy_before_milli = 4500;
        obs.entropy_after_milli = ev.severity_hint > 0.6 ? 7200 : 4800;
        obs.trusted_process = ev.signed_trusted && ev.authorized_context;
        const auto verdict = impl_->ransomware_detector.observe(obs);
        impl_->pid_ransomware_scores[ev.pid] = verdict.score;
        out.ransomware_suspicious = (verdict.severity == ai_shield::ransomware::Severity::suspicious);
        out.ransomware_confirmed = (verdict.severity == ai_shield::ransomware::Severity::confirmed);
        evidence.consequence = static_cast<std::uint16_t>(
            std::min<std::uint32_t>(1000U, verdict.score * 10U));
        evidence.hard_rule = out.ransomware_confirmed ? 1000U : 0U;
        evidence.reason_mask = verdict.reason_mask;
    } else {
        const auto s = static_cast<std::uint16_t>(
            std::clamp(ev.severity_hint, 0.0, 1.0) * 1000.0);
        evidence.novelty = s;
        evidence.hard_rule = ev.hard_rule_match ? 1000U : 0U;
        evidence.reason_mask = ev.hard_rule_match ? 1U : 0U;
    }

    ai_shield::policy::PolicyContext pctx{};
    pctx.decision_id = impl_->next_decision_id++;
    pctx.flow_id = ev.sequence;
    pctx.now_monotonic_ns = ev.monotonic_ns;
    pctx.critical_service = ev.authorized_context;
    pctx.runtime_gate_active = (mode == OperatingMode::Protect || mode == OperatingMode::Containment);
    pctx.mode = map_mode(mode);

    const auto decision = ai_shield::policy::decide(pctx, evidence, evidence_hash);
    const auto band = ai_shield::policy::band_for_score(decision.risk_score);

    out.risk_score = decision.risk_score;
    out.reason_mask = evidence.reason_mask;
    out.decision_band = band_name(band);

    // Track in AI-Shield causal graph (bounded to avoid unbounded memory growth)
    if (impl_->causal_graph.node_count() < 4096) {
        std::uint64_t my_id = 0;
        const auto it = impl_->pid_to_node_id.find(ev.pid);
        if (it == impl_->pid_to_node_id.end()) {
            my_id = impl_->next_node_id++;
            ai_shield::causal::Node node{};
            node.id = my_id;
            node.kind = (ev.sensor == SensorId::Network)
                ? ai_shield::causal::NodeKind::flow
                : ai_shield::causal::NodeKind::process;
            node.identity_hash = evidence_hash;
            if (impl_->causal_graph.add_node(node).ok()) {
                impl_->pid_to_node_id[ev.pid] = my_id;
                out.causal_node_added = true;
            }
        } else {
            my_id = it->second;
        }
        const auto pit = impl_->pid_to_node_id.find(ev.parent_pid);
        if (pit != impl_->pid_to_node_id.end() && pit->second != my_id &&
            impl_->causal_graph.edge_count() < 8192) {
            (void)impl_->causal_graph.add_edge(pit->second, my_id);
        }
    }

    // Append to AI-Shield audit chain (bounded ring-like cap for long-running service)
    if (impl_->audit_chain.segments().size() < 2048) {
        ai_shield::audit::AuditRecord rec{};
        rec.sequence = impl_->next_audit_seq++;
        rec.monotonic_ns = ev.monotonic_ns;
        rec.reason_mask = evidence.reason_mask;
        rec.evidence_hash = evidence_hash;
        if (impl_->audit_chain.append(rec).ok()) {
            out.audit_appended = true;
        }
    }

    return out;
}

bool AiShieldAdapter::verify_audit_chain() const noexcept {
    return impl_->audit_chain.verify().ok();
}

std::size_t AiShieldAdapter::causal_node_count() const noexcept {
    return impl_->causal_graph.node_count();
}

std::size_t AiShieldAdapter::causal_edge_count() const noexcept {
    return impl_->causal_graph.edge_count();
}

std::size_t AiShieldAdapter::audit_segment_count() const noexcept {
    return impl_->audit_chain.segments().size();
}

std::uint32_t AiShieldAdapter::ransomware_score_for_pid(std::uint32_t pid) const noexcept {
    const auto it = impl_->pid_ransomware_scores.find(pid);
    return it == impl_->pid_ransomware_scores.end() ? 0U : it->second;
}

std::string AiShieldAdapter::mode_description() const {
    return "User-Mode AI-Shield Core (Apache 2.0): AuditChain, CausalGraph, Policy, ProcessGuard, RansomwareDetector active. Kernel WFP/Minifilter drivers NOT installed (unsigned pilot).";
}

} // namespace sentinel::adapters
