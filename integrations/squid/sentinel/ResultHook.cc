#include "ResultHook.h"
#include <algorithm>
#include <limits>
#include <stdexcept>

namespace Sentinel {
namespace {
const char *stateName(ForwardState s) {
    switch (s) {
    case ForwardState::NotAttempted: return "NOT_ATTEMPTED";
    case ForwardState::Started: return "STARTED";
    case ForwardState::ResponseReceived: return "RESPONSE_RECEIVED";
    case ForwardState::Failed: return "FAILED";
    case ForwardState::Unknown: return "UNKNOWN";
    }
    throw std::runtime_error("WEB_FORWARD_FACTS");
}
const char *failureName(ForwardFailure f) {
    switch (f) {
    case ForwardFailure::None: return "NONE";
    case ForwardFailure::ClientAbort: return "CLIENT_ABORT";
    case ForwardFailure::UpstreamConnect: return "UPSTREAM_CONNECT";
    case ForwardFailure::UpstreamTLS: return "UPSTREAM_TLS";
    case ForwardFailure::UpstreamWrite: return "UPSTREAM_WRITE";
    case ForwardFailure::UpstreamRead: return "UPSTREAM_READ";
    case ForwardFailure::ResponseTruncated: return "RESPONSE_TRUNCATED";
    case ForwardFailure::Cancelled: return "CANCELLED";
    }
    throw std::runtime_error("WEB_FORWARD_FACTS");
}
}
PendingReport ResultHook::finish(RequestHandle &r, const ForwardFacts &facts, Clock::time_point now, Clock::time_point deadline) {
    if (r.terminalReported || r.state == RequestHandle::State::Closed || r.reportSequence == std::numeric_limits<std::uint64_t>::max())
        throw std::runtime_error("WEB_FORWARD_STATE");
    const bool attempted = facts.state != ForwardState::NotAttempted;
    if (attempted != r.writeStarted || (attempted && r.permitId.empty()) ||
        facts.requestBytesAttempted < r.attemptedBytes || (!attempted && facts.requestBytesAttempted) ||
        (facts.responseStatus && (*facts.responseStatus < 100 || *facts.responseStatus > 599)) ||
        (facts.responseComplete && !facts.responseStatus)) throw std::runtime_error("WEB_FORWARD_FACTS");
    switch (facts.state) {
    case ForwardState::NotAttempted:
        if (!facts.terminal || facts.responseStatus || facts.responseComplete) throw std::runtime_error("WEB_FORWARD_FACTS");
        break;
    case ForwardState::Started:
        if (facts.terminal || r.reportSequence || facts.failure != ForwardFailure::None || facts.responseStatus || facts.responseComplete)
            throw std::runtime_error("WEB_FORWARD_FACTS");
        break;
    case ForwardState::ResponseReceived:
        if (!facts.terminal || !facts.responseStatus || !facts.responseComplete || !*facts.responseComplete || facts.failure != ForwardFailure::None)
            throw std::runtime_error("WEB_FORWARD_FACTS");
        break;
    case ForwardState::Failed:
        if (!facts.terminal || facts.failure == ForwardFailure::None || (facts.responseComplete && *facts.responseComplete))
            throw std::runtime_error("WEB_FORWARD_FACTS");
        break;
    case ForwardState::Unknown:
        if (!facts.terminal || facts.responseComplete) throw std::runtime_error("WEB_FORWARD_FACTS");
        break;
    }
    PendingReport report;
    report.requestId = r.requestId; report.decisionId = r.decisionId; report.reportId = Wire::NewId();
    report.sequence = r.reportSequence + 1; report.terminal = facts.terminal;
    Json p = {{"request_id", report.requestId}, {"connection_id", r.connection.connectionId}, {"decision_id", report.decisionId},
        {"report_id", report.reportId}, {"sequence", std::to_string(report.sequence)}, {"state", stateName(facts.state)},
        {"failure", failureName(facts.failure)}, {"terminal", facts.terminal}, {"permit_id", r.permitId},
        {"request_bytes_attempted", std::to_string(facts.requestBytesAttempted)}, {"response_status", nullptr},
        {"response_complete", nullptr}, {"source", "SQUID_CONNECTOR"}};
    Wire::Id(p, "request_id"); Wire::Id(p, "decision_id"); Wire::Id(p, "connection_id");
    if (facts.responseStatus) p["response_status"] = *facts.responseStatus;
    if (facts.responseComplete) p["response_complete"] = *facts.responseComplete;
    report.call = Wire::Request("forward_result", r.connection.runtime, p, now, std::min(deadline, now + std::chrono::seconds(1)));
    // Only publish local facts after successful serialization. Body release is
    // caller-owned: an upstream writer may still hold it while reporting abort.
    r.reportSequence = report.sequence; r.attemptedBytes = facts.requestBytesAttempted;
    r.terminalReported = facts.terminal;
    if (facts.terminal) r.state = RequestHandle::State::Terminal;
    return report;
}
void ResultHook::accept(const PendingReport &report, const RuntimeBinding &runtime, const std::string &reply, Clock::time_point now) {
    auto envelope = Wire::Response(report.call, runtime, reply, now);
    auto &p = envelope.at("payload");
    Wire::Fields(p, {"runtime", "request_id", "report_id", "sequence", "accepted", "duplicate", "terminal"});
    if (Wire::Id(envelope, "decision_id") != report.decisionId || Wire::Id(p, "request_id") != report.requestId ||
        Wire::Id(p, "report_id") != report.reportId || Wire::Decimal(p, "sequence", true) != report.sequence ||
        !Wire::Boolean(p, "accepted") || Wire::Boolean(p, "terminal") != report.terminal) throw std::runtime_error("WEB_REPORT_REJECTED");
    Wire::Boolean(p, "duplicate");
}
}
