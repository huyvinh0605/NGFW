#include "squid.h"
#include "SquidConnector.h"
#include "SquidResultJob.h"
#include "base/AsyncJobCalls.h"
#include <cstdlib>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdexcept>

CBDATA_NAMESPACED_CLASS_INIT(Sentinel, SquidBeginJob);
namespace Sentinel {
namespace {
// Part of the pinned executable. Installation verifies the connector ABI
// before opening the signing key for a protected HTTPS instance.
[[gnu::used, gnu::section(".sentinel.web")]] const char connectorABI[] = "sentinel-web-ssl-bump-v1";
std::optional<ConnectorSettings> load() {
    const auto path = std::getenv("SENTINEL_WEB_DESCRIPTOR");
    if (!path) return std::nullopt;
    if (path[0] != '/') throw std::runtime_error("WEB_DESCRIPTOR_INVALID");
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) throw std::runtime_error("WEB_DESCRIPTOR_UNAVAILABLE");
    std::string raw;
    try {
        struct stat st{};
        if (::fstat(fd, &st) || !S_ISREG(st.st_mode) || (st.st_uid != 0 && st.st_uid != ::geteuid()) ||
            (st.st_mode & 0022) || st.st_size <= 0 || st.st_size > 16384) throw std::runtime_error("WEB_DESCRIPTOR_INVALID");
        raw.resize(st.st_size);
        std::size_t used = 0;
        while (used < raw.size()) {
            const auto n = ::read(fd, raw.data() + used, raw.size() - used);
            if (n <= 0) throw std::runtime_error("WEB_DESCRIPTOR_INVALID");
            used += n;
        }
        char extra;
        if (::read(fd, &extra, 1) != 0) throw std::runtime_error("WEB_DESCRIPTOR_INVALID");
    } catch (...) { ::close(fd); throw; }
    ::close(fd);
    auto j = Wire::Parse(raw);
    Wire::Fields(j, {"schema_version", "runtime", "bridge_socket", "broker_uid", "conntrack_zone"});
    if (Wire::Bounded(j, "schema_version", 1, true) != 1) throw std::runtime_error("WEB_DESCRIPTOR_INVALID");
    auto &r = j.at("runtime");
    Wire::Fields(r, {"engine_instance_id", "runtime_epoch", "worker_epoch", "generation"});
    ConnectorSettings settings;
    settings.runtime = {Wire::Id(r, "engine_instance_id"), Wire::Id(r, "runtime_epoch"), Wire::Id(r, "worker_epoch"), Wire::Decimal(r, "generation", true)};
    settings.socketPath = Wire::Text(j, "bridge_socket", 107);
    if (settings.socketPath[0] != '/') throw std::runtime_error("WEB_DESCRIPTOR_INVALID");
    settings.brokerUID = Wire::Bounded(j, "broker_uid", UINT32_MAX);
    settings.conntrackZone = Wire::Bounded(j, "conntrack_zone", 65535);
    return settings;
}
}
const ConnectorSettings *Settings() {
    static const auto settings = load();
    return settings ? &*settings : nullptr;
}
void Launch(const PendingCall &pending, std::shared_ptr<BridgeResult> result, AsyncCall::Pointer completion) {
    const auto *settings = Settings();
    if (!settings) throw std::runtime_error("WEB_DESCRIPTOR_REQUIRED");
    auto call = std::make_unique<BridgeCall>(settings->socketPath, settings->brokerUID, pending.wire, pending.deadline);
    AsyncJob::Start(new SquidBridgeJob(std::move(call), std::move(result), completion));
}
void CloseSlot(ConnectionSlot &slot) noexcept {
    slot.closed = true;
    if (slot.closeReported || slot.openingId.empty()) return;
    slot.closeReported = true;
    ReportConnectionClose(slot.openingId);
}
SquidBeginJob::SquidBeginJob(std::shared_ptr<ConnectionSlot> connection, ConnectionFacts facts, RequestFacts requestFacts, BodyPipe::Pointer source,
                           std::shared_ptr<BeginResult> result, AsyncCall::Pointer completion):
    AsyncJob("Sentinel::SquidBeginJob"), connection_(std::move(connection)), facts_(std::move(facts)), requestFacts_(std::move(requestFacts)),
    source_(source), result_(std::move(result)), completion_(completion), deadline_(Clock::now() + std::chrono::seconds(2)) {
    if (!connection_ || !result_ || !completion_) throw std::invalid_argument("WEB_REQUEST_CALLBACK_REQUIRED");
}
void SquidBeginJob::start() {
    try {
        if (connection_->closed || connection_->pending || !Settings()) { complete("WEB_CONNECTION_UNAVAILABLE"); return; }
        connection_->pending = true; ownsPending_ = true;
        if (connection_->context) { beginRequest(); return; }
        hook_ = std::make_unique<ConnectionHook>(Settings()->runtime);
        connection_->openingId = hook_->connectionId();
        opening_ = true;
        send(hook_->authorize(facts_, Clock::now(), deadline_));
    } catch (...) { complete("WEB_REQUEST_REJECTED"); }
}
void SquidBeginJob::send(const PendingCall &call) {
    reply_ = std::make_shared<BridgeResult>();
    typedef NullaryMemFunT<SquidBeginJob> Dialer;
    auto callback = asyncCall(54, 5, "Sentinel::SquidBeginJob::bridgeDone", Dialer(this, &SquidBeginJob::bridgeDone));
    Launch(call, reply_, callback);
}
void SquidBeginJob::beginRequest() {
    opening_ = false;
    result_->request = std::make_shared<RequestHandle>(*connection_->context);
    result_->request->buffers->onDestroyed = ReportCleanup;
    if (source_) source_->sentinel = result_->request->buffers;
    send(RequestHook::begin(*result_->request, requestFacts_, Clock::now(), deadline_));
}
void SquidBeginJob::bridgeDone() {
    if (done_) return;
    try {
        if (connection_->closed || !reply_ || !reply_->error.empty()) { complete("WEB_BRIDGE_UNAVAILABLE"); return; }
        if (opening_) {
            connection_->context = hook_->accept(reply_->response, Clock::now());
            beginRequest();
        } else {
            RequestHook::accept(*result_->request, reply_->response, Clock::now());
            complete(nullptr);
        }
    } catch (...) { complete("WEB_REQUEST_REJECTED"); }
}
bool SquidBeginJob::doneAll() const { return done_; }
void SquidBeginJob::complete(const char *error) {
    if (done_) return;
    done_ = true;
    if (ownsPending_) { connection_->pending = false; ownsPending_ = false; }
    if (error && result_->request) result_->request->close();
    result_->error = error ? error : "";
    if (completion_) { ScheduleCallHere(completion_); completion_ = nullptr; }
}
void SquidBeginJob::swanSong() { complete("WEB_REQUEST_CANCELLED"); AsyncJob::swanSong(); }
}
