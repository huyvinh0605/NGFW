#pragma once
#include "BodyPipe.h"
#include "RequestHook.h"
#include <memory>

namespace Sentinel {
class SquidReplayJob final : public BodyProducer {
    CBDATA_CHILD(SquidReplayJob);
public:
    static BodyPipe::Pointer Start(std::shared_ptr<RequestHandle>);
    void noteMoreBodySpaceAvailable(BodyPipe::Pointer) override;
    void noteBodyConsumerAborted(BodyPipe::Pointer) override;
    void checkDeadline();
protected:
    void start() override;
    bool doneAll() const override;
    void swanSong() override;
private:
    explicit SquidReplayJob(std::shared_ptr<RequestHandle>);
    static void Tick(void *);
    void pump();
    void finish(bool);
    std::shared_ptr<RequestHandle> request_;
    BodyPipe::Pointer output_;
    bool done_ = false, timer_ = false;
};
}
