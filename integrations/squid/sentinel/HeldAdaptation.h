#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace Sentinel {
struct Header { std::string name, value; };
struct RequestHead {
    std::string method, scheme, authority, target, version;
    std::vector<Header> headers;
};
struct ApprovedRequestBinding {
    std::string requestId, connectionId, runtimeEpoch, rawDigest;
    std::uint64_t generation = 0;
    std::size_t entityBytes = 0;
};
struct ReleasePermit {
    ApprovedRequestBinding binding;
    std::string permitId;
    // Connector derives this from a bounded engine duration and local monotonic
    // time; it never accepts an absolute wall-clock expiry supplied by HTTP.
    std::chrono::steady_clock::time_point deadline;
};

std::string RawDigest(const RequestHead &, const std::vector<unsigned char> &);

// One event-loop owner; no thread may touch this object concurrently. The broker
// must have reserved capacity including this entire copy before construction.
// This object owns a *child* buffer reference, not the whole request quota.
class HeldAdaptation {
public:
    enum class State { Receiving, Sealed, Reading, Finished, Failed, Closed };
    HeldAdaptation(ApprovedRequestBinding, std::size_t grantedCapacity);
    HeldAdaptation(const HeldAdaptation &) = delete;
    HeldAdaptation &operator=(const HeldAdaptation &) = delete;
    ~HeldAdaptation();
    void receive(const unsigned char *, std::size_t);
    void seal(const RequestHead &);
    void openReader(const ReleasePermit &, std::chrono::steady_clock::time_point);
    const RequestHead &replayHead() const;
    std::string replayPrefix() const;
    std::size_t read(unsigned char *, std::size_t);
    void close() noexcept;
    State state() const noexcept { return state_; }
    std::size_t received() const noexcept { return body_.size(); }
    std::size_t consumed() const noexcept { return cursor_; }
private:
    [[noreturn]] void fail(const char *);
    ApprovedRequestBinding binding_;
    std::size_t capacity_, cursor_ = 0;
    State state_ = State::Receiving;
    std::vector<unsigned char> body_;
    RequestHead head_;
};
}
