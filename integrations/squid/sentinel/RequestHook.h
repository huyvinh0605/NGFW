#pragma once
#include "ConnectionHook.h"
#include <memory>

namespace Sentinel {
struct ReportChannel;
struct BufferOwner {
    RuntimeBinding runtime;
    std::string connectionId, requestId, leaseId;
    void (*onDestroyed)(const BufferOwner &) noexcept = nullptr;
    ~BufferOwner() { if (onDestroyed) onDestroyed(*this); }
};
struct RequestFacts {
    std::uint64_t masterTransactionId = 0;
    std::string headerDigest;
    std::size_t headerBytes = 0;
    // nullopt means a framing-valid but initially unknown (chunked) body size.
    std::optional<std::size_t> declaredBodyBytes;
};
struct RequestHandle {
    enum class State { New, Pending, Receiving, Sealed, ReleasePending, PermitReady, Writing, Terminal, Failed, Closed };
    ConnectionContext connection;
    State state = State::New;
    std::string requestId, leaseId, icapTicket, decisionId, pendingTicket, permitId;
    std::uint64_t ordinal = 0;
    std::size_t capacity = 0;
    Clock::time_point deadline;
    std::optional<PendingCall> pending;
    std::unique_ptr<HeldAdaptation> held;
    ApprovedRequestBinding binding;
    std::optional<ReleasePermit> permit;
    // Result facts outlive body memory, never a pointer into a BodyPipe.
    std::uint64_t reportSequence = 0, attemptedBytes = 0;
    bool writeStarted = false, terminalReported = false;
    bool adaptationComplete = false;
    std::optional<unsigned> upstreamStatus;
    bool upstreamResponseComplete = false;
    std::shared_ptr<ReportChannel> reports;
    // Metadata may outlive a response on keep-alive. Account buffer lifetime
    // separately: close resets this ref only after held storage is destroyed.
    std::shared_ptr<BufferOwner> buffers;
    RequestHandle(const ConnectionContext &);
    RequestHandle(const RequestHandle &) = delete;
    RequestHandle &operator=(const RequestHandle &) = delete;
    ~RequestHandle();
    void close() noexcept;
};
struct CleanupNotice {
    PendingCall call;
    std::string requestId, connectionId, leaseId;
};
class CleanupHook {
public:
    static CleanupNotice released(const BufferOwner &, Clock::time_point);
    static void accept(const CleanupNotice &, const RuntimeBinding &, const std::string &, Clock::time_point);
};
class RequestHook {
public:
    static const PendingCall &begin(RequestHandle &, const RequestFacts &, Clock::time_point, Clock::time_point);
    static void accept(RequestHandle &, const std::string &, Clock::time_point);
    // Called using trusted ICAP response metadata, never encapsulated HTTP
    // X-Sentinel-* headers. Engine release must independently match this binding.
    static void adapted(RequestHandle &, const ApprovedRequestBinding &, const std::string &decisionId, const std::string &pendingTicket);
    static void receive(RequestHandle &, const unsigned char *, std::size_t, Clock::time_point);
    // Only the ICAP transaction parser may attest final encapsulation EOF.
    // A BodyPipe EOF (which can follow Content-Length) is not sufficient.
    static void completeAdaptation(RequestHandle &, Clock::time_point);
    static void seal(RequestHandle &, const RequestHead &, Clock::time_point);
};
}
