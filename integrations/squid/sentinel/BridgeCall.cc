#include "BridgeCall.h"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <openssl/crypto.h>

namespace Sentinel {
namespace {
void erase(std::string &s) noexcept { if (!s.empty()) OPENSSL_cleanse(s.data(),s.size()); s.clear(); }
bool again() { return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR; }
}
BridgeCall::BridgeCall(const std::string &path,uid_t uid,std::string request,std::chrono::steady_clock::time_point deadline,std::size_t limit):uid_(uid),limit_(limit),deadline_(deadline) {
    sockaddr_un address{};
    if (limit==0 || limit>1024*1024 || request.empty() || request.size()>limit || path.empty() || path.front()!='/' || path.size()>=sizeof(address.sun_path) || path.find('\0')!=std::string::npos || deadline<=std::chrono::steady_clock::now())
        throw std::runtime_error("WEB_FRAME_MALFORMED");
    address.sun_family=AF_UNIX; std::memcpy(address.sun_path,path.c_str(),path.size()+1);
    outgoing_.resize(4); const auto n=request.size();
    for (int i=0;i<4;++i) outgoing_[i]=static_cast<char>((n>>(8*(3-i)))&255);
    outgoing_+=request;erase(request);
    fd_=::socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (fd_<0) fail("WEB_BRIDGE_UNAVAILABLE");
    if (::connect(fd_,reinterpret_cast<sockaddr*>(&address),sizeof(address))==0) { verifyPeer();state_=State::Writing; }
    else if (errno!=EINPROGRESS) fail("WEB_BRIDGE_UNAVAILABLE");
}
BridgeCall::~BridgeCall() { cancel(); }
void BridgeCall::closeFD() noexcept {
    if (fd_>=0) {
        if (closeObserver_) closeObserver_(fd_);
        ::close(fd_);
        fd_=-1;
    }
}
[[noreturn]] void BridgeCall::fail(const char *code) { closeFD();erase(outgoing_);erase(incoming_);state_=State::Failed;throw std::runtime_error(code); }
void BridgeCall::verifyPeer() {
    ucred peer{};socklen_t size=sizeof(peer);
    if (::getsockopt(fd_,SOL_SOCKET,SO_PEERCRED,&peer,&size)!=0 || size!=sizeof(peer) || peer.uid!=uid_ || peer.pid<=0) fail("WEB_PEER_UNAUTHORIZED");
}
short BridgeCall::interest() const noexcept {
    switch(state_) {
    case State::Connecting: case State::Writing:return POLLOUT;
    case State::Header: case State::Payload:return POLLIN;
    default:return 0;
    }
}
void BridgeCall::progress(short ready,std::chrono::steady_clock::time_point now) {
    if (!interest()) return;
    if (now>=deadline_) fail("WEB_BRIDGE_TIMEOUT");
    if (ready&POLLNVAL) fail("WEB_BRIDGE_UNAVAILABLE");
    if (state_==State::Connecting && (ready&(POLLOUT|POLLERR|POLLHUP))) {
        int error=0;socklen_t size=sizeof(error);
        if (::getsockopt(fd_,SOL_SOCKET,SO_ERROR,&error,&size)!=0 || error) fail("WEB_BRIDGE_UNAVAILABLE");
        verifyPeer();state_=State::Writing;
    }
    // Bounded work per callback prevents one large metadata frame starving
    // Squid's other sockets. Readiness is rearmed by the owning reactor.
    if (state_==State::Writing && (ready&(POLLOUT|POLLERR|POLLHUP))) {
        const auto n=::send(fd_,outgoing_.data()+sent_,std::min<std::size_t>(65536,outgoing_.size()-sent_),MSG_NOSIGNAL);
        if (n<0) { if (again()) return;fail("WEB_BRIDGE_UNAVAILABLE"); }
        if (n==0) fail("WEB_BRIDGE_UNAVAILABLE");
        sent_+=static_cast<std::size_t>(n);
        if (sent_==outgoing_.size()) { erase(outgoing_);state_=State::Header;received_=0; }
        return;
    }
    if ((state_==State::Header || state_==State::Payload) && (ready&(POLLIN|POLLHUP|POLLERR))) {
        const bool header=state_==State::Header;
        void *p=header?static_cast<void*>(header_.data()+received_):static_cast<void*>(incoming_.data()+received_);
        const auto need=(header?header_.size():incoming_.size())-received_;
        const auto n=::recv(fd_,p,std::min<std::size_t>(65536,need),0);
        if (n<0) { if (again()) return;fail("WEB_BRIDGE_UNAVAILABLE"); }
        if (n==0) fail("WEB_FRAME_TRUNCATED");
        received_+=static_cast<std::size_t>(n);
        if (received_!=(header?header_.size():incoming_.size())) return;
        if (header) {
            std::uint32_t size=0;for (const auto b:header_) size=(size<<8)|b;
            if (!size || size>limit_) fail("WEB_FRAME_MALFORMED");
            try { incoming_.resize(size); } catch (...) { fail("WEB_QUEUE_FULL"); }
            received_=0;state_=State::Payload;
        } else { closeFD();state_=State::Complete; }
    }
}
std::string BridgeCall::takeResponse() {
    if (state_!=State::Complete || incoming_.empty()) throw std::runtime_error("WEB_BRIDGE_INCOMPLETE");
    state_=State::Consumed;
    return std::move(incoming_);
}
void BridgeCall::cancel() noexcept { closeFD();erase(outgoing_);erase(incoming_);state_=State::Cancelled; }
}
