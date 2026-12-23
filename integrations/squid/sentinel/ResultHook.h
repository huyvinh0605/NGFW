#pragma once
#include "RequestHook.h"

namespace Sentinel {
enum class ForwardState { NotAttempted, Started, ResponseReceived, Failed, Unknown };
enum class ForwardFailure { None, ClientAbort, UpstreamConnect, UpstreamTLS, UpstreamWrite, UpstreamRead, ResponseTruncated, Cancelled };
struct ForwardFacts {
    ForwardState state = ForwardState::NotAttempted;
    ForwardFailure failure = ForwardFailure::None;
    bool terminal = false;
    std::uint64_t requestBytesAttempted = 0;
    std::optional<unsigned> responseStatus;
    std::optional<bool> responseComplete;
};
struct PendingReport {
    PendingCall call;
    std::string requestId, decisionId, reportId;
    std::uint64_t sequence = 0;
    bool terminal = false;
};
class ResultHook {
public:
    // Reporting is independent of release/control pending state. On loss, the
    // caller retains this immutable report for bounded metadata retry, never
    // retries the origin request. No arbitrary error strings enter evidence.
    static PendingReport finish(RequestHandle &, const ForwardFacts &, Clock::time_point, Clock::time_point);
    static void accept(const PendingReport &, const RuntimeBinding &, const std::string &, Clock::time_point);
};
}
