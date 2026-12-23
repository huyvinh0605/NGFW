#include "BridgeProtocol.h"
#include <algorithm>
#include <charconv>
#include <openssl/rand.h>
#include <set>
#include <stdexcept>
#include <vector>

namespace Sentinel::Wire {
namespace {
[[noreturn]] void invalid() { throw std::runtime_error("WEB_BRIDGE_INVALID"); }
bool hex(const std::string &s, std::size_t size) {
    return s.size() == size && std::all_of(s.begin(), s.end(), [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
std::string lower(std::string s) {
    for (auto &c : s) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return s;
}
}
Json Parse(const std::string &wire) {
    if (wire.empty() || wire.size() > FrameLimit || wire.compare(0, 3, "\xef\xbb\xbf") == 0) invalid();
    // Reject duplicate (including case-folded) keys before DOM overwrite. Bound
    // depth during parse, not after a hostile document has exhausted the stack.
    std::vector<std::set<std::string>> keys;
    auto callback = [&](int depth, Json::parse_event_t event, Json &value) {
        if (depth > 32) invalid();
        if (event == Json::parse_event_t::object_start) keys.emplace_back();
        if (event == Json::parse_event_t::key) {
            if (keys.empty() || !keys.back().insert(lower(value.get<std::string>())).second) invalid();
        }
        if (event == Json::parse_event_t::object_end) keys.pop_back();
        return true;
    };
    try { return Json::parse(wire, callback); }
    catch (...) { invalid(); }
}
void Fields(const Json &j, std::initializer_list<const char *> names) {
    if (!j.is_object() || j.size() != names.size()) invalid();
    for (auto name : names) if (!j.contains(name)) invalid();
}
std::string Text(const Json &j, const char *key, std::size_t max) {
    const auto &v = j.at(key);
    if (!v.is_string()) invalid();
    auto s = v.get<std::string>();
    if (s.empty() || s.size() > max || std::any_of(s.begin(), s.end(), [](unsigned char c) { return c < 32 || c > 126; })) invalid();
    return s;
}
std::string Id(const Json &j, const char *key) {
    auto s = Text(j, key, 32); if (!hex(s, 32)) invalid(); return s;
}
std::string Digest(const Json &j, const char *key) {
    auto s = Text(j, key, 64); if (!hex(s, 64)) invalid(); return s;
}
std::uint64_t Decimal(const Json &j, const char *key, bool nonzero) {
    const auto s = Text(j, key, 20);
    if ((s.size() > 1 && s[0] == '0') || !std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; })) invalid();
    std::uint64_t n = 0;
    const auto r = std::from_chars(s.data(), s.data() + s.size(), n);
    if (r.ec != std::errc() || r.ptr != s.data() + s.size() || (nonzero && !n)) invalid();
    return n;
}
bool Boolean(const Json &j, const char *key) {
    if (!j.at(key).is_boolean()) invalid();
    return j.at(key).get<bool>();
}
std::uint32_t Bounded(const Json &j, const char *key, std::uint32_t max, bool nonzero) {
    const auto &v = j.at(key);
    if (!v.is_number_unsigned() || v.get<std::uint64_t>() > max || (nonzero && v == 0)) invalid();
    return v.get<std::uint32_t>();
}
std::string NewId() {
    unsigned char bytes[16];
    if (RAND_bytes(bytes, sizeof(bytes)) != 1) throw std::runtime_error("WEB_RANDOM_UNAVAILABLE");
    static const char digits[] = "0123456789abcdef";
    std::string id; id.reserve(32);
    for (auto b : bytes) { id += digits[b >> 4]; id += digits[b & 15]; }
    return id;
}
void Validate(const RuntimeBinding &r) {
    if (!hex(r.engineInstanceId, 32) || !hex(r.runtimeEpoch, 32) || !hex(r.workerEpoch, 32) || !r.generation) invalid();
}
Json Runtime(const RuntimeBinding &r) {
    Validate(r);
    return {{"engine_instance_id", r.engineInstanceId}, {"runtime_epoch", r.runtimeEpoch},
            {"worker_epoch", r.workerEpoch}, {"generation", std::to_string(r.generation)}};
}
void MatchRuntime(const Json &j, const RuntimeBinding &r) {
    Fields(j, {"engine_instance_id", "runtime_epoch", "worker_epoch", "generation"});
    if (Id(j, "engine_instance_id") != r.engineInstanceId || Id(j, "runtime_epoch") != r.runtimeEpoch ||
        Id(j, "worker_epoch") != r.workerEpoch || Decimal(j, "generation", true) != r.generation) invalid();
}
PendingCall Request(const char *op, const RuntimeBinding &r, Json payload, Clock::time_point now, Clock::time_point deadline) {
    if (deadline <= now || deadline - now > std::chrono::seconds(2) || !payload.is_object()) invalid();
    static const std::set<std::string> operations = {"open_connection", "begin_request", "claim_icap", "authorize_write", "forward_result", "release_lease", "close_connection", "quiesce"};
    if (!op || !operations.count(op)) invalid();
    payload["runtime"] = Runtime(r);
    PendingCall call{NewId(), op, {}, now, deadline};
    call.wire = Json{{"version", 2}, {"correlation_id", call.correlationId}, {"operation", op}, {"payload", payload}}.dump();
    if (call.wire.size() > FrameLimit) invalid();
    return call;
}
Json Response(const PendingCall &call, const RuntimeBinding &r, const std::string &wire, Clock::time_point now) {
    if (now < call.started || now >= call.deadline) throw std::runtime_error("WEB_BRIDGE_TIMEOUT");
    auto j = Parse(wire);
    Fields(j, {"version", "correlation_id", "operation", "ok", "code", "generation", "decision_id", "payload"});
    if (Bounded(j, "version", 2, true) != 2 || Id(j, "correlation_id") != call.correlationId ||
        Text(j, "operation", 32) != call.operation || Decimal(j, "generation", true) != r.generation) invalid();
    if (!j.at("decision_id").is_string() || (!j.at("decision_id").get<std::string>().empty() && !hex(j.at("decision_id").get<std::string>(), 32))) invalid();
    if (!Boolean(j, "ok")) {
        Text(j, "code", 64); // Do not echo an untrusted broker message to the client/log.
        throw std::runtime_error("WEB_BRIDGE_REJECTED");
    }
    if (j.at("code") != "OK" || !j.at("payload").is_object()) invalid();
    MatchRuntime(j.at("payload").at("runtime"), r);
    return j;
}
Clock::time_point Expiry(const PendingCall &call, const Json &payload, Clock::time_point now) {
    // Anchor duration to send time (conservative), never restart TTL on receive.
    const auto ttl = Bounded(payload, "expires_in_ms", 2000, true);
    const auto expiry = std::min(call.deadline, call.started + std::chrono::milliseconds(ttl));
    if (now >= expiry) throw std::runtime_error("WEB_RELEASE_EXPIRED");
    return expiry;
}
Json Binding(const ApprovedRequestBinding &b) {
    return {{"request_id", b.requestId}, {"connection_id", b.connectionId}, {"runtime_epoch", b.runtimeEpoch},
            {"generation", std::to_string(b.generation)}, {"raw_digest", b.rawDigest}, {"entity_bytes", std::to_string(b.entityBytes)}};
}
ApprovedRequestBinding ReadBinding(const Json &j) {
    Fields(j, {"request_id", "connection_id", "runtime_epoch", "generation", "raw_digest", "entity_bytes"});
    auto bytes = Decimal(j, "entity_bytes");
    if (bytes > 1048576) invalid();
    return {Id(j, "request_id"), Id(j, "connection_id"), Id(j, "runtime_epoch"), Digest(j, "raw_digest"), Decimal(j, "generation", true), std::size_t(bytes)};
}
bool SameBinding(const ApprovedRequestBinding &a, const ApprovedRequestBinding &b) {
    return a.requestId == b.requestId && a.connectionId == b.connectionId && a.runtimeEpoch == b.runtimeEpoch &&
           a.generation == b.generation && a.rawDigest == b.rawDigest && a.entityBytes == b.entityBytes;
}
}
