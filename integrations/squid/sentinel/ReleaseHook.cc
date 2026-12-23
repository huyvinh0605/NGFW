#include "ReleaseHook.h"
#include <algorithm>
#include <stdexcept>

namespace Sentinel {
const PendingCall &ReleaseHook::authorizeWrite(RequestHandle &r, Clock::time_point now, Clock::time_point deadline) {
    if (r.state != RequestHandle::State::Sealed || !r.held || r.held->state() != HeldAdaptation::State::Sealed || now >= r.deadline)
        throw std::runtime_error("WEB_RELEASE_REQUIRED");
    r.state = RequestHandle::State::Failed;
    r.pending = Wire::Request("authorize_write", r.connection.runtime,
        {{"binding", Wire::Binding(r.binding)}, {"decision_id", r.decisionId}, {"pending_ticket", r.pendingTicket}, {"lease_id", r.leaseId}},
        now, std::min(deadline, r.deadline));
    r.state = RequestHandle::State::ReleasePending;
    return *r.pending;
}
void ReleaseHook::accept(RequestHandle &r, const std::string &reply, Clock::time_point now) {
    if (r.state != RequestHandle::State::ReleasePending || !r.pending) throw std::runtime_error("WEB_RELEASE_STATE");
    r.state = RequestHandle::State::Failed;
    try {
        auto envelope = Wire::Response(*r.pending, r.connection.runtime, reply, now);
        auto &p = envelope.at("payload");
        Wire::Fields(p, {"runtime", "binding", "permit_id", "expires_in_ms"});
        auto binding = Wire::ReadBinding(p.at("binding"));
        if (Wire::Id(envelope, "decision_id") != r.decisionId || !Wire::SameBinding(binding, r.binding))
            throw std::runtime_error("WEB_IDENTITY_MISMATCH");
        ReleasePermit permit{binding, Wire::Id(p, "permit_id"), Wire::Expiry(*r.pending, p, now)};
        r.permit = std::move(permit); r.pending.reset(); r.state = RequestHandle::State::PermitReady;
    } catch (...) { r.pending.reset(); throw std::runtime_error("WEB_RELEASE_REJECTED"); }
}
HeldAdaptation &ReleaseHook::consumeForWrite(RequestHandle &r, Clock::time_point now) {
    if (r.state != RequestHandle::State::PermitReady || !r.permit || !r.held || r.writeStarted || now >= r.deadline)
        throw std::runtime_error("WEB_RELEASE_REQUIRED");
    r.state = RequestHandle::State::Failed;
    r.held->openReader(*r.permit, now);
    r.permitId = r.permit->permitId;
    r.permit.reset(); r.pendingTicket.clear(); r.writeStarted = true;
    r.state = RequestHandle::State::Writing;
    return *r.held;
}
}
