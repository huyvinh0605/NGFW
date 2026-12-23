#pragma once
#include "SquidBridgeJob.h"
#include "RequestHook.h"
#include "BodyPipe.h"
#include <optional>

namespace Sentinel {
struct ConnectorSettings {
    RuntimeBinding runtime;
    std::string socketPath;
    uid_t brokerUID = 0;
    std::uint16_t conntrackZone = 0;
};
// Dedicated Squid process receives a supervisor-owned, immutable descriptor.
// Absence means stock behavior; an invalid configured descriptor throws, never
// silently disables protection. Activation must attest its presence and hash.
const ConnectorSettings *Settings();
void Launch(const PendingCall &, std::shared_ptr<BridgeResult>, AsyncCall::Pointer);

struct ConnectionSlot {
    std::optional<ConnectionContext> context;
    std::unique_ptr<ConnectionHook> tlsHook;
    std::shared_ptr<BridgeResult> tlsReply;
    std::string openingId;
    bool pending = false, closed = false, closeReported = false;
};
void CloseSlot(ConnectionSlot &) noexcept;
struct BeginResult {
    std::shared_ptr<RequestHandle> request;
    std::string error = "WEB_REQUEST_INCOMPLETE";
};

class SquidBeginJob final : public AsyncJob {
    CBDATA_CHILD(SquidBeginJob);
public:
    SquidBeginJob(std::shared_ptr<ConnectionSlot>, ConnectionFacts, RequestFacts, BodyPipe::Pointer,
                  std::shared_ptr<BeginResult>, AsyncCall::Pointer);
    void bridgeDone();
protected:
    void start() override;
    bool doneAll() const override;
    void swanSong() override;
private:
    void beginRequest();
    void send(const PendingCall &);
    void complete(const char *);
    std::shared_ptr<ConnectionSlot> connection_;
    ConnectionFacts facts_;
    RequestFacts requestFacts_;
    BodyPipe::Pointer source_;
    std::shared_ptr<BeginResult> result_;
    AsyncCall::Pointer completion_;
    std::unique_ptr<ConnectionHook> hook_;
    std::shared_ptr<BridgeResult> reply_;
    Clock::time_point deadline_;
    bool opening_ = false, done_ = false, ownsPending_ = false;
};
}
