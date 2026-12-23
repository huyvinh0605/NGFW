#pragma once
#include "SquidConnector.h"
#include "ResultHook.h"
#include "comm/forward.h"
#include <deque>

namespace Sentinel {
struct ReportChannel {
    RuntimeBinding runtime;
    std::deque<PendingReport> queue;
    bool running = false;
};
void Report(RequestHandle &, const ForwardFacts &) noexcept;
void ReportTerminal(RequestHandle &, bool responseComplete, ForwardFailure beforeWrite = ForwardFailure::Cancelled) noexcept;
void ReportCleanup(const BufferOwner &) noexcept;
void ReportConnectionClose(const std::string &) noexcept;
void WriteProtected(const Comm::ConnectionPointer &, MemBuf *, AsyncCall::Pointer &, const std::shared_ptr<RequestHandle> &);
std::uint64_t ReportLossCount() noexcept;

class SquidResultJob final : public AsyncJob {
    CBDATA_CHILD(SquidResultJob);
public:
    explicit SquidResultJob(std::shared_ptr<ReportChannel>);
    void bridgeDone();
protected:
    void start() override;
    bool doneAll() const override;
    void swanSong() override;
private:
    void sendNext();
    std::shared_ptr<ReportChannel> channel_;
    std::shared_ptr<BridgeResult> result_;
    bool done_ = false;
};
class SquidCleanupJob final : public AsyncJob {
    CBDATA_CHILD(SquidCleanupJob);
public:
    SquidCleanupJob(CleanupNotice, RuntimeBinding);
    SquidCleanupJob(CloseNotice, RuntimeBinding);
    void bridgeDone();
protected:
    void start() override;
    bool doneAll() const override;
    void swanSong() override;
private:
    std::optional<CleanupNotice> notice_;
    std::optional<CloseNotice> close_;
    RuntimeBinding runtime_;
    std::shared_ptr<BridgeResult> result_;
    bool done_ = false;
};
}
