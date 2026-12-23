#include "squid.h"
#include "SquidReplayJob.h"
#include "base/AsyncJobCalls.h"
#include "event.h"
#include <algorithm>
#include <array>
#include <stdexcept>

CBDATA_NAMESPACED_CLASS_INIT(Sentinel, SquidReplayJob);
namespace Sentinel {
SquidReplayJob::SquidReplayJob(std::shared_ptr<RequestHandle> request):
    AsyncJob("Sentinel::SquidReplayJob"), request_(std::move(request)) {
    if (!request_ || request_->state != RequestHandle::State::Writing || !request_->writeStarted || !request_->held ||
        request_->held->state() != HeldAdaptation::State::Reading) throw std::invalid_argument("WEB_RELEASE_REQUIRED");
    output_ = new BodyPipe(this);
    output_->sentinel = request_->buffers;
    output_->setBodySize(request_->binding.entityBytes);
}
BodyPipe::Pointer SquidReplayJob::Start(std::shared_ptr<RequestHandle> request) {
    auto *job = new SquidReplayJob(std::move(request));
    auto pipe = job->output_;
    AsyncJob::Start(job);
    return pipe;
}
void SquidReplayJob::start() { pump(); }
void SquidReplayJob::pump() {
    if (done_) return;
    try {
        if (request_->state != RequestHandle::State::Writing || !request_->held || Clock::now() >= request_->deadline) { finish(false); return; }
        std::array<unsigned char, 8192> chunk{};
        // A callback fills at most one bounded BodyPipe, never the whole entity
        // into another unaccounted allocation. Yield when the consumer stalls.
        std::size_t budget = BodyPipe::MaxCapacity;
        while (budget && request_->held->state() != HeldAdaptation::State::Finished) {
            const auto room = std::size_t(output_->buf().potentialSpaceSize());
            if (!room) break;
            const auto n = request_->held->read(chunk.data(), std::min({chunk.size(), room, budget}));
            if (output_->putMoreData(reinterpret_cast<const char *>(chunk.data()), n) != n) { finish(false); return; }
            budget -= n;
        }
        if (request_->held->state() == HeldAdaptation::State::Finished) { finish(true); return; }
        if (!timer_) { timer_ = true; eventAdd("Sentinel::replayDeadline", Tick, this, 0.025, 0); }
    } catch (...) { finish(false); }
}
void SquidReplayJob::noteMoreBodySpaceAvailable(BodyPipe::Pointer pipe) { if (!done_ && pipe == output_) pump(); }
void SquidReplayJob::noteBodyConsumerAborted(BodyPipe::Pointer pipe) { if (!done_ && pipe == output_) finish(false); }
void SquidReplayJob::Tick(void *data) {
    auto *self = static_cast<SquidReplayJob *>(data); self->timer_ = false;
    CallJobHere(54, 5, self, SquidReplayJob, checkDeadline);
}
void SquidReplayJob::checkDeadline() { pump(); }
bool SquidReplayJob::doneAll() const { return done_; }
void SquidReplayJob::finish(bool complete) {
    if (done_) return;
    done_ = true;
    if (timer_) { eventDelete(Tick, this); timer_ = false; }
    if (output_) stopProducingFor(output_, complete);
    if (!complete && request_->state != RequestHandle::State::Closed && request_->state != RequestHandle::State::Terminal)
        request_->state = RequestHandle::State::Failed;
}
void SquidReplayJob::swanSong() { finish(false); AsyncJob::swanSong(); }
}
