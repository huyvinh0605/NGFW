#pragma once
#include "BodyPipe.h"
#include "RequestHook.h"
#include <memory>

namespace Sentinel {
struct HeldResult { std::string error = "WEB_ADAPTATION_INCOMPLETE"; };

// Drains a real Squid BodyPipe into the lease-backed held copy. There is no
// output pipe here: the first upstream reader is created only by ReleaseHook.
class SquidHeldJob final : public BodyConsumer {
    CBDATA_CHILD(SquidHeldJob);
public:
    SquidHeldJob(std::shared_ptr<RequestHandle>, RequestHead, BodyPipe::Pointer,
                 std::shared_ptr<HeldResult>, AsyncCall::Pointer);
    void noteMoreBodyDataAvailable(BodyPipe::Pointer) override;
    void noteBodyProductionEnded(BodyPipe::Pointer) override;
    void noteBodyProducerAborted(BodyPipe::Pointer) override;
    void checkProgress();
protected:
    void start() override;
    bool doneAll() const override;
    void swanSong() override;
private:
    static void Tick(void *);
    void drain();
    void arm();
    void complete(const char *);
    std::shared_ptr<RequestHandle> request_;
    RequestHead head_;
    BodyPipe::Pointer source_;
    std::shared_ptr<HeldResult> result_;
    AsyncCall::Pointer completion_;
    bool attached_ = false, eof_ = false, done_ = false, timer_ = false;
};
}
