#pragma once
#include "BridgeProtocol.h"
#include <optional>

namespace Sentinel {
struct ConnectionFacts {
    std::string sourceIP, originalIP, localIP;
    std::uint16_t sourcePort = 0, originalPort = 0, localPort = 0;
    std::uint64_t namespaceInode = 0;
    std::uint16_t conntrackZone = 0;
    bool isTLS = false;
    std::string sni;
};
struct ConnectionContext {
    RuntimeBinding runtime;
    std::string connectionId, ticket, decisionId, action, upstreamIP;
    std::uint16_t upstreamPort = 0;
    Clock::time_point deadline;
    std::string serverName;
};

// Split-phase hook: authorize constructs a bounded RPC; SquidBridgeJob drives
// it on Comm; the cbdata-bound receiver calls accept. Neither method blocks.
class ConnectionHook {
public:
    explicit ConnectionHook(RuntimeBinding);
    const PendingCall &authorize(const ConnectionFacts &, Clock::time_point, Clock::time_point);
    const ConnectionContext &accept(const std::string &, Clock::time_point);
    void cancel() noexcept;
    bool usable() const noexcept;
    const std::string &connectionId() const noexcept { return context_.connectionId; }
private:
    enum class State { New, Pending, Ready, Rejected, Closed };
    State state_ = State::New;
    ConnectionContext context_;
    bool isTLS_ = false;
    std::optional<PendingCall> call_;
};
struct CloseNotice { PendingCall call; std::string connectionId; };
class ConnectionCloseHook {
public:
    static CloseNotice closed(const RuntimeBinding &, const std::string &, Clock::time_point);
    static void accept(const CloseNotice &, const RuntimeBinding &, const std::string &, Clock::time_point);
};
}
