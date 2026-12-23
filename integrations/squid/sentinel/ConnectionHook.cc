#include "ConnectionHook.h"
#include <arpa/inet.h>
#include <stdexcept>

namespace Sentinel {
namespace {
void ip4(const std::string &s) {
    in_addr address{};
    if (s.empty() || s.find('\0') != std::string::npos || ::inet_pton(AF_INET, s.c_str(), &address) != 1)
        throw std::runtime_error("WEB_UNSUPPORTED_ADDRESS");
}
}
ConnectionHook::ConnectionHook(RuntimeBinding runtime) {
    Wire::Validate(runtime);
    context_.runtime = std::move(runtime);
    context_.connectionId = Wire::NewId();
}
const PendingCall &ConnectionHook::authorize(const ConnectionFacts &facts, Clock::time_point now, Clock::time_point deadline) {
    if (state_ != State::New) throw std::runtime_error("WEB_CONNECTION_STATE");
    state_ = State::Rejected;
    ip4(facts.sourceIP); ip4(facts.originalIP); ip4(facts.localIP);
    if (!facts.sourcePort || !facts.originalPort || !facts.localPort || !facts.namespaceInode ||
        facts.sni.size() > 253 || (!facts.isTLS && !facts.sni.empty())) throw std::runtime_error("WEB_CONNECTION_FACTS");
    for (auto c : facts.sni) if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-'))
        throw std::runtime_error("WEB_CONNECTION_FACTS");
    isTLS_ = facts.isTLS;
    context_.serverName = facts.sni;
    call_ = Wire::Request("open_connection", context_.runtime, {
        {"connection_id", context_.connectionId}, {"source_ip", facts.sourceIP}, {"source_port", facts.sourcePort},
        {"original_ip", facts.originalIP}, {"original_port", facts.originalPort}, {"local_ip", facts.localIP},
        {"local_port", facts.localPort}, {"namespace_inode", std::to_string(facts.namespaceInode)},
        {"conntrack_zone", facts.conntrackZone}, {"protocol", "TCP"}, {"is_tls", facts.isTLS}, {"sni", facts.sni}
    }, now, deadline);
    state_ = State::Pending;
    return *call_;
}
const ConnectionContext &ConnectionHook::accept(const std::string &reply, Clock::time_point now) {
    if (state_ != State::Pending || !call_) throw std::runtime_error("WEB_CONNECTION_STATE");
    state_ = State::Rejected;
    try {
        auto envelope = Wire::Response(*call_, context_.runtime, reply, now);
        auto &p = envelope.at("payload");
        Wire::Fields(p, {"runtime", "connection_id", "connection_ticket", "action", "upstream_ip", "upstream_port", "expires_in_ms"});
        if (Wire::Id(p, "connection_id") != context_.connectionId) throw std::runtime_error("WEB_IDENTITY_MISMATCH");
        auto action = Wire::Text(p, "action", 16);
        if (action == "BLOCK") throw std::runtime_error("WEB_CONNECTION_BLOCKED");
        if ((isTLS_ && action != "DECRYPT" && action != "BYPASS" && action != "METADATA_ONLY") || (!isTLS_ && action != "PLAIN_HTTP"))
            throw std::runtime_error("WEB_CONNECTION_ACTION");
        auto upstream = Wire::Text(p, "upstream_ip", 15); ip4(upstream);
        auto ticket = Wire::Id(p, "connection_ticket");
        auto decision = Wire::Id(envelope, "decision_id");
        auto port = Wire::Bounded(p, "upstream_port", 65535, true);
        auto deadline = Wire::Expiry(*call_, p, now);
        context_.ticket = std::move(ticket); context_.decisionId = std::move(decision);
        context_.action = std::move(action); context_.upstreamIP = std::move(upstream);
        context_.upstreamPort = port; context_.deadline = deadline;
        call_.reset(); state_ = State::Ready;
        return context_;
    } catch (...) { call_.reset(); throw std::runtime_error("WEB_CONNECTION_REJECTED"); }
}
bool ConnectionHook::usable() const noexcept { return state_ == State::Ready; }
void ConnectionHook::cancel() noexcept { call_.reset(); context_.ticket.clear(); state_ = State::Closed; }
CloseNotice ConnectionCloseHook::closed(const RuntimeBinding &runtime, const std::string &id, Clock::time_point now) {
    Json p = {{"connection_id", id}}; Wire::Id(p, "connection_id");
    return {Wire::Request("close_connection", runtime, p, now, now + std::chrono::seconds(1)), id};
}
void ConnectionCloseHook::accept(const CloseNotice &notice, const RuntimeBinding &runtime, const std::string &reply, Clock::time_point now) {
    auto envelope = Wire::Response(notice.call, runtime, reply, now);
    auto &p = envelope.at("payload");
    Wire::Fields(p, {"runtime", "connection_id", "accepted", "duplicate"});
    if (envelope.at("decision_id") != "" || Wire::Id(p, "connection_id") != notice.connectionId || !Wire::Boolean(p, "accepted"))
        throw std::runtime_error("WEB_CLOSE_REJECTED");
    Wire::Boolean(p, "duplicate");
}
}
