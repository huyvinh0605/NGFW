#pragma once
#include "base/AsyncJob.h"
#include "BridgeCall.h"
#include <memory>

namespace Sentinel {
struct BridgeResult {
    std::string response;
    std::string error = "WEB_BRIDGE_INCOMPLETE";
};

// Build inside pinned Squid. The receiver supplies a cbdata-aware AsyncCall
// bound to its own lifetime and reads the shared result in that callback.
class SquidBridgeJob final : public AsyncJob {
    CBDATA_CHILD(SquidBridgeJob);
public:
    SquidBridgeJob(std::unique_ptr<BridgeCall>, std::shared_ptr<BridgeResult>, AsyncCall::Pointer);
    void ioReady(short);
    void checkDeadline();
protected:
    void start() override;
    bool doneAll() const override;
    void swanSong() override;
private:
    static void ReadReady(int,void *);
    static void WriteReady(int,void *);
    static void Deadline(void *);
    static void Unregister(int);
    void arm();
    void complete(const char *);
    std::unique_ptr<BridgeCall> call_;
    std::shared_ptr<BridgeResult> result_;
    AsyncCall::Pointer completion_;
    bool done_=false;
    bool timer_=false;
};
}
