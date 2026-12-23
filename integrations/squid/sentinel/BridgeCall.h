#pragma once
#include <chrono>
#include <cstdint>
#include <string>
#include <array>
#include <sys/types.h>

namespace Sentinel {
// Transport only: four hook adapters must validate their typed JSON replies.
// No blocking connect/read, retry, thread, or nested event loop. Squid owns
// reactor registration and cancellation; fd()/interest() integrate with Comm.
class BridgeCall {
public:
    enum class State { Connecting, Writing, Header, Payload, Complete, Consumed, Failed, Cancelled };
    BridgeCall(const std::string &path, uid_t expectedServerUID, std::string request,
               std::chrono::steady_clock::time_point deadline, std::size_t frameLimit=256*1024);
    ~BridgeCall();
    BridgeCall(const BridgeCall &) = delete;
    BridgeCall &operator=(const BridgeCall &) = delete;
    int fd() const noexcept { return fd_; }
    short interest() const noexcept;
    State state() const noexcept { return state_; }
    void progress(short ready,std::chrono::steady_clock::time_point now);
    std::string takeResponse();
    void cancel() noexcept;
    // Attach only after the caller registers fd() in its reactor. Runs exactly
    // once, before the OS close; must unregister without closing the OS FD.
    void setCloseObserver(void (*observer)(int)) noexcept { closeObserver_=observer; }
private:
    void verifyPeer();
    [[noreturn]] void fail(const char *);
    void closeFD() noexcept;
    int fd_=-1;
    void (*closeObserver_)(int)=nullptr;
    uid_t uid_;
    std::size_t limit_,sent_=0,received_=0;
    std::chrono::steady_clock::time_point deadline_;
    State state_=State::Connecting;
    std::string outgoing_,incoming_;
    std::array<unsigned char,4> header_{};
};
}
