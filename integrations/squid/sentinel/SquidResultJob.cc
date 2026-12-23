#include "squid.h"
#include "SquidResultJob.h"
#include "base/AsyncJobCalls.h"
#include <limits>

CBDATA_NAMESPACED_CLASS_INIT(Sentinel, SquidResultJob);
CBDATA_NAMESPACED_CLASS_INIT(Sentinel, SquidCleanupJob);
namespace Sentinel {
namespace {
std::uint64_t losses = 0;
void lost() { if (losses != std::numeric_limits<std::uint64_t>::max()) ++losses; }
}
std::uint64_t ReportLossCount() noexcept { return losses; }
void ReportCleanup(const BufferOwner &r) noexcept {
    // No accepted lease means there is nothing to acknowledge. A lost begin
    // response remains charged at the broker until worker reaping, never TTL.
    if (r.leaseId.empty()) return;
    try { AsyncJob::Start(new SquidCleanupJob(CleanupHook::released(r, Clock::now()), r.runtime)); }
    catch (...) { lost(); }
}
SquidCleanupJob::SquidCleanupJob(CleanupNotice notice, RuntimeBinding runtime):
    AsyncJob("Sentinel::SquidCleanupJob"), notice_(std::move(notice)), runtime_(std::move(runtime)) {}
void ReportConnectionClose(const std::string &id) noexcept {
    try {
        const auto *settings = Settings();
        if (!settings) throw std::runtime_error("WEB_DESCRIPTOR_REQUIRED");
        AsyncJob::Start(new SquidCleanupJob(ConnectionCloseHook::closed(settings->runtime, id, Clock::now()), settings->runtime));
    } catch (...) { lost(); }
}
SquidCleanupJob::SquidCleanupJob(CloseNotice notice, RuntimeBinding runtime):
    AsyncJob("Sentinel::SquidCleanupJob"), close_(std::move(notice)), runtime_(std::move(runtime)) {}
void SquidCleanupJob::start() {
    try {
        result_ = std::make_shared<BridgeResult>();
        typedef NullaryMemFunT<SquidCleanupJob> Dialer;
        auto callback = asyncCall(54, 5, "Sentinel::SquidCleanupJob::bridgeDone", Dialer(this, &SquidCleanupJob::bridgeDone));
        Launch(notice_ ? notice_->call : close_->call, result_, callback);
    } catch (...) { lost(); done_ = true; }
}
void SquidCleanupJob::bridgeDone() {
    if (done_) return;
    try {
        if (!result_ || !result_->error.empty()) throw std::runtime_error("WEB_CLEANUP_UNAVAILABLE");
        if (notice_) CleanupHook::accept(*notice_, runtime_, result_->response, Clock::now());
        else ConnectionCloseHook::accept(*close_, runtime_, result_->response, Clock::now());
    } catch (...) { lost(); }
    done_ = true;
}
bool SquidCleanupJob::doneAll() const { return done_; }
void SquidCleanupJob::swanSong() { if (!done_) lost(); done_ = true; AsyncJob::swanSong(); }
void Report(RequestHandle &request, const ForwardFacts &facts) noexcept {
    try {
        if (!request.reports) {
            request.reports = std::make_shared<ReportChannel>();
            request.reports->runtime = request.connection.runtime;
        }
        auto &channel = *request.reports;
        if (channel.queue.size() >= 2) { lost(); return; }
        const auto now = Clock::now();
        channel.queue.push_back(ResultHook::finish(request, facts, now, now + std::chrono::seconds(1)));
        if (!channel.running) {
            auto *job = new SquidResultJob(request.reports);
            channel.running = true;
            AsyncJob::Start(job);
        }
    } catch (...) { lost(); }
}
void ReportTerminal(RequestHandle &r, bool complete, ForwardFailure beforeWrite) noexcept {
    if (r.terminalReported || r.decisionId.empty() || r.state == RequestHandle::State::Closed) return;
    ForwardFacts f;
    f.terminal = true; f.requestBytesAttempted = r.attemptedBytes;
    if (!r.writeStarted) {
        f.state = ForwardState::NotAttempted; f.failure = beforeWrite;
    } else {
        f.responseStatus = r.upstreamStatus;
        if (complete && r.upstreamStatus) {
            f.state = ForwardState::ResponseReceived; f.responseComplete = true;
        } else if (r.upstreamStatus) {
            f.state = ForwardState::Failed; f.failure = ForwardFailure::ResponseTruncated; f.responseComplete = false;
        } else {
            f.state = ForwardState::Unknown; f.failure = ForwardFailure::UpstreamRead;
        }
    }
    Report(r, f);
}
SquidResultJob::SquidResultJob(std::shared_ptr<ReportChannel> channel): AsyncJob("Sentinel::SquidResultJob"), channel_(std::move(channel)) {}
void SquidResultJob::start() { sendNext(); }
void SquidResultJob::sendNext() {
    while (!channel_->queue.empty()) {
        try {
            result_ = std::make_shared<BridgeResult>();
            typedef NullaryMemFunT<SquidResultJob> Dialer;
            auto callback = asyncCall(54, 5, "Sentinel::SquidResultJob::bridgeDone", Dialer(this, &SquidResultJob::bridgeDone));
            Launch(channel_->queue.front().call, result_, callback);
            return;
        } catch (...) { lost(); channel_->queue.pop_front(); }
    }
    channel_->running = false; done_ = true;
}
void SquidResultJob::bridgeDone() {
    if (done_) return;
    try {
        if (!result_ || !result_->error.empty()) throw std::runtime_error("WEB_REPORT_UNAVAILABLE");
        ResultHook::accept(channel_->queue.front(), channel_->runtime, result_->response, Clock::now());
    } catch (...) { lost(); }
    channel_->queue.pop_front(); sendNext();
}
bool SquidResultJob::doneAll() const { return done_; }
void SquidResultJob::swanSong() {
    for (std::size_t i = 0; i < channel_->queue.size(); ++i) lost();
    channel_->queue.clear(); channel_->running = false;
    AsyncJob::swanSong();
}
}
