#include "squid.h"
#include "SquidBridgeJob.h"
#include "base/AsyncJobCalls.h"
#include "comm/Loops.h"
#include "event.h"
#include "fd.h"
#include "fde.h"
#include "globals.h"
#include <poll.h>
#include <stdexcept>

CBDATA_NAMESPACED_CLASS_INIT(Sentinel, SquidBridgeJob);

namespace Sentinel {
SquidBridgeJob::SquidBridgeJob(std::unique_ptr<BridgeCall> call,std::shared_ptr<BridgeResult> result,AsyncCall::Pointer completion):
    AsyncJob("Sentinel::SquidBridgeJob"),call_(std::move(call)),result_(std::move(result)),completion_(completion) {
    if (!call_ || !result_ || !completion_) throw std::invalid_argument("WEB_BRIDGE_CALLBACK_REQUIRED");
}
void SquidBridgeJob::start() {
    const auto fd=call_->fd();
    if (fd<0 || fd>=Squid_MaxFD || fd_table[fd].flags.open) {
        complete("WEB_BRIDGE_FD_UNAVAILABLE");return;
    }
    fd_open(fd,FD_SOCKET,"SENTINEL web broker");
    // This is an owned IPC descriptor, not an origin/client connection. Global
    // client socket shutdown must not race transport-owned close/reuse.
    fd_table[fd].flags.ipc=true;
    call_->setCloseObserver(&SquidBridgeJob::Unregister);
    arm();
}
void SquidBridgeJob::Unregister(int fd) { fd_close(fd); }
void SquidBridgeJob::arm() {
    if (done_) return;
    const auto fd=call_->fd();
    const auto interest=call_->interest();
    if (fd<0 || !interest) { complete("WEB_BRIDGE_INCOMPLETE");return; }
    Comm::ResetSelect(fd);
    if (interest&POLLIN) Comm::SetSelect(fd,COMM_SELECT_READ,ReadReady,this,0);
    if (interest&POLLOUT) Comm::SetSelect(fd,COMM_SELECT_WRITE,WriteReady,this,0);
    if (!timer_) {
        timer_=true;
        eventAdd("Sentinel::bridgeDeadline",Deadline,this,0.025,0);
    }
}
void SquidBridgeJob::ReadReady(int fd,void *data) {
    auto *self=static_cast<SquidBridgeJob *>(data);
    Comm::ResetSelect(fd);
    CallJobHere1(54,5,CbcPointer<SquidBridgeJob>(self),SquidBridgeJob,ioReady,short(POLLIN));
}
void SquidBridgeJob::WriteReady(int fd,void *data) {
    auto *self=static_cast<SquidBridgeJob *>(data);
    Comm::ResetSelect(fd);
    CallJobHere1(54,5,CbcPointer<SquidBridgeJob>(self),SquidBridgeJob,ioReady,short(POLLOUT));
}
void SquidBridgeJob::Deadline(void *data) {
    auto *self=static_cast<SquidBridgeJob *>(data);
    self->timer_=false;
    CallJobHere(54,5,self,SquidBridgeJob,checkDeadline);
}
void SquidBridgeJob::checkDeadline() { ioReady(0); }
void SquidBridgeJob::ioReady(short ready) {
    if (done_) return;
    try {
        call_->progress(ready,std::chrono::steady_clock::now());
        if (call_->state()==BridgeCall::State::Complete) {
            result_->response=call_->takeResponse();complete(nullptr);return;
        }
        arm();
    } catch (...) {
        // Do not log native exception text, paths, tokens or payloads.
        complete("WEB_BRIDGE_UNAVAILABLE");
    }
}
bool SquidBridgeJob::doneAll() const { return done_; }
void SquidBridgeJob::complete(const char *error) {
    if (done_) return;
    done_=true;
    result_->error=error?error:"";
    call_->cancel();
    if (timer_) { eventDelete(Deadline,this);timer_=false; }
    if (completion_) { ScheduleCallHere(completion_);completion_=nullptr; }
}
void SquidBridgeJob::swanSong() {
    complete("WEB_BRIDGE_CANCELLED");
    AsyncJob::swanSong();
}
}
