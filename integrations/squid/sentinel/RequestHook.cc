#include "RequestHook.h"
#include <algorithm>
#include <stdexcept>

namespace Sentinel {
RequestHandle::RequestHandle(const ConnectionContext &c): connection(c), buffers(std::make_shared<BufferOwner>()) {
    Wire::Validate(c.runtime); buffers->runtime = c.runtime; buffers->connectionId = c.connectionId;
}
RequestHandle::~RequestHandle() { close(); }
void RequestHandle::close() noexcept {
    held.reset(); pending.reset(); permit.reset(); icapTicket.clear(); pendingTicket.clear(); state = State::Closed;
    buffers.reset();
}
CleanupNotice CleanupHook::released(const BufferOwner &r, Clock::time_point now) {
    Json p = {{"connection_id", r.connectionId}, {"request_id", r.requestId}, {"lease_id", r.leaseId}};
    Wire::Id(p, "connection_id"); Wire::Id(p, "request_id"); Wire::Id(p, "lease_id");
    return {Wire::Request("release_lease", r.runtime, p, now, now + std::chrono::seconds(1)),
        r.requestId, r.connectionId, r.leaseId};
}
void CleanupHook::accept(const CleanupNotice &notice, const RuntimeBinding &runtime, const std::string &reply, Clock::time_point now) {
    auto envelope = Wire::Response(notice.call, runtime, reply, now);
    auto &p = envelope.at("payload");
    Wire::Fields(p, {"runtime", "connection_id", "request_id", "lease_id", "accepted", "duplicate"});
    if (envelope.at("decision_id") != "" || Wire::Id(p, "connection_id") != notice.connectionId ||
        Wire::Id(p, "request_id") != notice.requestId || Wire::Id(p, "lease_id") != notice.leaseId || !Wire::Boolean(p, "accepted"))
        throw std::runtime_error("WEB_CLEANUP_REJECTED");
    Wire::Boolean(p, "duplicate");
}
const PendingCall &RequestHook::begin(RequestHandle &r, const RequestFacts &facts, Clock::time_point now, Clock::time_point deadline) {
    if (r.state != RequestHandle::State::New) throw std::runtime_error("WEB_REQUEST_STATE");
    r.state = RequestHandle::State::Failed;
    if (!facts.masterTransactionId || facts.headerBytes > 65536 || !facts.headerBytes ||
        (facts.declaredBodyBytes && *facts.declaredBodyBytes > 1048576) ||
        (r.connection.action != "DECRYPT" && r.connection.action != "PLAIN_HTTP")) throw std::runtime_error("WEB_REQUEST_FACTS");
    Json p = {{"connection_id", r.connection.connectionId}, {"connection_ticket", r.connection.ticket},
              {"master_transaction_id", std::to_string(facts.masterTransactionId)}, {"attempt", 1},
              {"header_digest", facts.headerDigest}, {"header_bytes", std::to_string(facts.headerBytes)}, {"declared_body_bytes", nullptr}};
    Wire::Id(p, "connection_id"); Wire::Id(p, "connection_ticket"); Wire::Digest(p, "header_digest");
    if (facts.declaredBodyBytes) p["declared_body_bytes"] = std::to_string(*facts.declaredBodyBytes);
    r.pending = Wire::Request("begin_request", r.connection.runtime, p, now, deadline);
    r.state = RequestHandle::State::Pending;
    return *r.pending;
}
void RequestHook::accept(RequestHandle &r, const std::string &reply, Clock::time_point now) {
    if (r.state != RequestHandle::State::Pending || !r.pending) throw std::runtime_error("WEB_REQUEST_STATE");
    r.state = RequestHandle::State::Failed;
    try {
        auto envelope = Wire::Response(*r.pending, r.connection.runtime, reply, now);
        auto &p = envelope.at("payload");
        Wire::Fields(p, {"runtime", "connection_id", "request_id", "request_ordinal", "lease_id", "icap_ticket", "held_capacity_bytes", "request_timeout_ms"});
        if (Wire::Id(p, "connection_id") != r.connection.connectionId || envelope.at("decision_id") != "") throw std::runtime_error("WEB_IDENTITY_MISMATCH");
        r.requestId = Wire::Id(p, "request_id"); r.ordinal = Wire::Decimal(p, "request_ordinal", true);
        r.leaseId = Wire::Id(p, "lease_id"); r.icapTicket = Wire::Id(p, "icap_ticket");
        r.buffers->requestId = r.requestId; r.buffers->leaseId = r.leaseId;
        auto capacity = Wire::Decimal(p, "held_capacity_bytes");
        if (capacity > 1048576) throw std::runtime_error("WEB_BODY_LIMIT");
        r.capacity = capacity;
        auto timeout = Wire::Bounded(p, "request_timeout_ms", 60000, true);
        r.deadline = r.pending->started + std::chrono::milliseconds(timeout);
        if (now >= r.deadline) throw std::runtime_error("WEB_REQUEST_TIMEOUT");
        r.pending.reset(); r.state = RequestHandle::State::Receiving;
    } catch (...) { r.pending.reset(); throw std::runtime_error("WEB_REQUEST_REJECTED"); }
}
void RequestHook::adapted(RequestHandle &r, const ApprovedRequestBinding &binding, const std::string &decisionId, const std::string &pendingTicket) {
    if (r.state != RequestHandle::State::Receiving || r.held) throw std::runtime_error("WEB_REQUEST_STATE");
    r.state = RequestHandle::State::Failed;
    if (binding.requestId != r.requestId || binding.connectionId != r.connection.connectionId || binding.generation != r.connection.runtime.generation ||
        binding.runtimeEpoch != r.connection.runtime.runtimeEpoch || binding.entityBytes > r.capacity) throw std::runtime_error("WEB_IDENTITY_MISMATCH");
    Json ids = {{"decision_id", decisionId}, {"pending_ticket", pendingTicket}};
    Wire::Id(ids, "decision_id"); Wire::Id(ids, "pending_ticket");
    auto held = std::make_unique<HeldAdaptation>(binding, r.capacity);
    r.binding = binding; r.decisionId = decisionId; r.pendingTicket = pendingTicket; r.held = std::move(held);
    r.state = RequestHandle::State::Receiving;
}
void RequestHook::receive(RequestHandle &r, const unsigned char *data, std::size_t size, Clock::time_point now) {
    if (r.state != RequestHandle::State::Receiving || !r.held || now >= r.deadline) {
        r.state = RequestHandle::State::Failed; throw std::runtime_error("WEB_REQUEST_STATE");
    }
    try { r.held->receive(data, size); }
    catch (...) { r.state = RequestHandle::State::Failed; throw; }
}
void RequestHook::seal(RequestHandle &r, const RequestHead &head, Clock::time_point now) {
    if (r.state != RequestHandle::State::Receiving || !r.held || !r.adaptationComplete || now >= r.deadline) {
        r.state = RequestHandle::State::Failed; throw std::runtime_error("WEB_REQUEST_STATE");
    }
    r.state = RequestHandle::State::Failed;
    r.held->seal(head);
    r.state = RequestHandle::State::Sealed;
}
void RequestHook::completeAdaptation(RequestHandle &r, Clock::time_point now) {
    if (r.state != RequestHandle::State::Receiving || !r.held || r.adaptationComplete || now >= r.deadline) {
        r.state = RequestHandle::State::Failed; throw std::runtime_error("WEB_ADAPTATION_STATE");
    }
    r.adaptationComplete = true;
}
}
