#pragma once

#include "HeldAdaptation.h"
#include <chrono>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <nlohmann/json.hpp>

namespace Sentinel {
using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;

// Wire-only metadata. These objects are not a policy/session cache. A runtime
// descriptor is installed by the supervisor, never by an HTTP header.
struct RuntimeBinding {
    std::string engineInstanceId, runtimeEpoch, workerEpoch;
    std::uint64_t generation = 0;
};
struct PendingCall {
    std::string correlationId, operation, wire;
    Clock::time_point started, deadline;
};

namespace Wire {
constexpr std::size_t FrameLimit = 256 * 1024;
Json Parse(const std::string &);
void Fields(const Json &, std::initializer_list<const char *>);
std::string Text(const Json &, const char *, std::size_t max);
std::string Id(const Json &, const char *);
std::string Digest(const Json &, const char *);
std::uint64_t Decimal(const Json &, const char *, bool nonzero = false);
bool Boolean(const Json &, const char *);
std::uint32_t Bounded(const Json &, const char *, std::uint32_t max, bool nonzero = false);
std::string NewId();
void Validate(const RuntimeBinding &);
Json Runtime(const RuntimeBinding &);
void MatchRuntime(const Json &, const RuntimeBinding &);
PendingCall Request(const char *, const RuntimeBinding &, Json, Clock::time_point, Clock::time_point);
// Reject transport/schema/stale replies before a hook can interpret an action.
Json Response(const PendingCall &, const RuntimeBinding &, const std::string &, Clock::time_point);
Clock::time_point Expiry(const PendingCall &, const Json &, Clock::time_point);
Json Binding(const ApprovedRequestBinding &);
ApprovedRequestBinding ReadBinding(const Json &);
bool SameBinding(const ApprovedRequestBinding &, const ApprovedRequestBinding &);
}
}
