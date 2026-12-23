#include "squid.h"
#include "SquidHeldJob.h"
#include "base/AsyncJobCalls.h"
#include "event.h"
#include <stdexcept>

CBDATA_NAMESPACED_CLASS_INIT(Sentinel, SquidHeldJob);
namespace Sentinel {
SquidHeldJob::SquidHeldJob(std::shared_ptr<RequestHandle> request, RequestHead head, BodyPipe::Pointer source,
                         std::shared_ptr<HeldResult> result, AsyncCall::Pointer completion):
    AsyncJob("Sentinel::SquidHeldJob"), request_(std::move(request)), head_(std::move(head)),
    source_(source), result_(std::move(result)), completion_(completion) {
    if (!request_ || !result_ || !completion_) throw std::invalid_argument("WEB_ADAPTATION_CALLBACK_REQUIRED");
}
void SquidHeldJob::start() {
    if (request_->state != RequestHandle::State::Receiving || !request_->held) { complete("WEB_ADAPTATION_STATE"); return; }
    if (source_) {
        source_->sentinel = request_->buffers;
        if (source_->consumedSize() || (source_->bodySizeKnown() && source_->bodySize() != request_->binding.entityBytes) ||
            !source_->setConsumerIfNotLate(this)) { complete("WEB_ADAPTATION_PIPE_REJECTED"); return; }
        attached_ = true;
    } else {
        if (request_->binding.entityBytes) { complete("WEB_BODY_INCOMPLETE"); return; }
        eof_ = true;
    }
    checkProgress();
}
void SquidHeldJob::drain() {
    if (!source_ || !source_->buf().hasContent()) return;
    // BodyPipe is bounded to 64 KiB. Copy first, acknowledge consumption only
    // after receive succeeds; exceptions never silently discard approved bytes.
    const auto size = source_->buf().contentSize();
    RequestHook::receive(*request_, reinterpret_cast<const unsigned char *>(source_->buf().content()), size, Clock::now());
    source_->consume(size);
}
void SquidHeldJob::noteMoreBodyDataAvailable(BodyPipe::Pointer pipe) {
    if (done_ || pipe != source_) return;
    checkProgress();
}
void SquidHeldJob::noteBodyProductionEnded(BodyPipe::Pointer pipe) {
    if (done_ || pipe != source_) return;
    eof_ = true;
    checkProgress();
}
void SquidHeldJob::noteBodyProducerAborted(BodyPipe::Pointer pipe) {
    if (!done_ && pipe == source_) complete("WEB_BODY_INCOMPLETE");
}
void SquidHeldJob::Tick(void *data) {
    auto *self = static_cast<SquidHeldJob *>(data); self->timer_ = false;
    CallJobHere(54, 5, self, SquidHeldJob, checkProgress);
}
void SquidHeldJob::arm() {
    if (!timer_ && !done_) { timer_ = true; eventAdd("Sentinel::heldDeadline", Tick, this, 0.025, 0); }
}
void SquidHeldJob::checkProgress() {
    if (done_) return;
    try {
        if (request_->state != RequestHandle::State::Receiving || Clock::now() >= request_->deadline) {
            complete("WEB_ADAPTATION_CANCELLED"); return;
        }
        drain();
        if (eof_ && request_->adaptationComplete) {
            if (source_ && (!source_->bodySizeKnown() || source_->bodySize() != source_->producedSize() || source_->buf().hasContent())) {
                complete("WEB_BODY_INCOMPLETE"); return;
            }
            RequestHook::seal(*request_, head_, Clock::now());
            complete(nullptr); return;
        }
        arm();
    } catch (...) { complete("WEB_ADAPTATION_REJECTED"); }
}
bool SquidHeldJob::doneAll() const { return done_; }
void SquidHeldJob::complete(const char *error) {
    if (done_) return;
    done_ = true;
    if (timer_) { eventDelete(Tick, this); timer_ = false; }
    if (attached_ && source_) { stopConsumingFrom(source_); attached_ = false; }
    source_ = nullptr;
    if (error && request_->state != RequestHandle::State::Closed) {
        request_->state = RequestHandle::State::Failed;
        request_->held.reset();
    }
    result_->error = error ? error : "";
    if (completion_) { ScheduleCallHere(completion_); completion_ = nullptr; }
}
void SquidHeldJob::swanSong() { complete("WEB_ADAPTATION_CANCELLED"); AsyncJob::swanSong(); }
}
