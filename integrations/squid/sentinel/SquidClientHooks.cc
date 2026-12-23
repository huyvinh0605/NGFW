// Compiled only with the checked, pinned upstream callsite patch.
#include "squid.h"
#include "SquidConnector.h"
#include "SquidHeldJob.h"
#include "SquidReplayJob.h"
#include "SquidRequestView.h"
#include "ReleaseHook.h"
#include "SquidResultJob.h"
#include "client_side_request.h"
#include "ClientRequestContext.h"
#include "http.h"
#include "HttpRequest.h"
#include "HttpReply.h"
#include "SquidConfig.h"
#include "anyp/PortCfg.h"
#include "base/AsyncJobCalls.h"
#include "comm/Write.h"
#include "comm/IoCallback.h"
#include "errorpage.h"
#include <sys/stat.h>
#include "fde.h"
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

void Sentinel::WriteProtected(const Comm::ConnectionPointer &conn, MemBuf *buffer, AsyncCall::Pointer &callback,
                             const std::shared_ptr<RequestHandle> &request) {
    auto *pending = COMMIO_FD_WRITECB(conn->fd);
    Must(!pending->active() && !pending->sentinelOwner);
    Must(request && request->buffers);
    auto pin = std::make_unique<std::shared_ptr<BufferOwner>>(request->buffers);
    Comm::Write(conn, buffer, callback);
    pending->sentinelOwner = pin.release();
}

bool ClientHttpRequest::sentinelGate() {
    try {
        const auto *settings = Sentinel::Settings();
        if (!settings || request->sentinel || sentinelHandshake) return false;
        if (sentinelBeginResult) return true;
        auto *conn = getConn();
        if (!conn || !Comm::IsConnOpen(conn->clientConnection) || request->method == Http::METHOD_CONNECT ||
            request->header.has(Http::HdrType::UPGRADE) || request->flags.internal ||
            !(conn->clientConnection->flags & (COMM_TRANSPARENT | COMM_INTERCEPTION)))
            throw std::runtime_error("WEB_PROTOCOL_UNSUPPORTED");
        // HTTPS interception is enabled only after the earlier ClientHello hook
        // has authorized this exact connection. Never infer DECRYPT from URI.
        if (request->flags.sslBumped && (!conn->sentinelConnection || !conn->sentinelConnection->context || conn->sentinelConnection->context->action != "DECRYPT"))
            throw std::runtime_error("WEB_TLS_HOOK_REQUIRED");
        if (!conn->sentinelConnection) conn->sentinelConnection = std::make_shared<Sentinel::ConnectionSlot>();
        Sentinel::StripInternalHeaders(*request);
        const auto scheme = request->flags.sslBumped ? "https" : "http";
        if (request->url.getScheme() != (request->flags.sslBumped ? AnyP::PROTO_HTTPS : AnyP::PROTO_HTTP))
            throw std::runtime_error("WEB_PROTOCOL_UNSUPPORTED");
        auto head = Sentinel::SnapshotRequest(*request, scheme);
        char source[MAX_IPSTRLEN], original[MAX_IPSTRLEN], listener[MAX_IPSTRLEN];
        conn->clientConnection->remote.toStr(source, sizeof(source));
        conn->clientConnection->local.toStr(original, sizeof(original));
        struct stat ns{};
        if (::stat("/proc/self/ns/net", &ns)) throw std::runtime_error("WEB_NAMESPACE_UNAVAILABLE");
        conn->port->s.toStr(listener, sizeof(listener));
        Sentinel::ConnectionFacts facts{source, original, listener,
            conn->clientConnection->remote.port(), conn->clientConnection->local.port(), conn->port->s.port(),
            std::uint64_t(ns.st_ino), settings->conntrackZone, bool(request->flags.sslBumped), {}};
        Sentinel::RequestFacts requestFacts{request->masterXaction->id.value, Sentinel::RawDigest(head, {}), std::size_t(request->hdr_sz), std::nullopt};
        if (!request->body_pipe) requestFacts.declaredBodyBytes = 0;
        else if (request->content_length >= 0) requestFacts.declaredBodyBytes = request->content_length;
        sentinelBeginResult = std::make_shared<Sentinel::BeginResult>();
        typedef NullaryMemFunT<ClientHttpRequest> Dialer;
        auto callback = asyncCall(54, 5, "ClientHttpRequest::sentinelBeginDone", Dialer(this, &ClientHttpRequest::sentinelBeginDone));
        AsyncJob::Start(new Sentinel::SquidBeginJob(conn->sentinelConnection, facts, requestFacts, request->body_pipe, sentinelBeginResult, callback));
        return true;
    } catch (...) {
        // A local failure may never take Squid's bypass/tunnel fallback.
        if (getConn() && Comm::IsConnOpen(getConn()->clientConnection)) getConn()->clientConnection->close();
        return true;
    }
}
void ClientHttpRequest::sentinelBeginDone() {
    if (!calloutContext || !sentinelBeginResult) return;
    if (!sentinelBeginResult->error.empty() || !sentinelBeginResult->request) {
        if (getConn() && Comm::IsConnOpen(getConn()->clientConnection)) getConn()->clientConnection->close();
        return;
    }
    request->sentinel = sentinelBeginResult->request;
    request->flags.cachable.veto(); request->flags.noCache = true;
    doCallouts();
}
void ClientHttpRequest::sentinelHold() {
    try {
        const auto &handle = request->sentinel;
        if (!handle || !handle->held || handle->state != Sentinel::RequestHandle::State::Receiving)
            throw std::runtime_error("WEB_ADAPTATION_REQUIRED");
        auto head = Sentinel::SnapshotRequest(*request, handle->connection.action == "DECRYPT" ? "https" : "http");
        sentinelHeldResult = std::make_shared<Sentinel::HeldResult>();
        typedef NullaryMemFunT<ClientHttpRequest> Dialer;
        auto callback = asyncCall(54, 5, "ClientHttpRequest::sentinelHeldDone", Dialer(this, &ClientHttpRequest::sentinelHeldDone));
        AsyncJob::Start(new Sentinel::SquidHeldJob(handle, std::move(head), request->body_pipe, sentinelHeldResult, callback));
    } catch (...) {
        if (getConn() && Comm::IsConnOpen(getConn()->clientConnection)) getConn()->clientConnection->close();
    }
}
void ClientHttpRequest::sentinelHeldDone() {
    if (!calloutContext || !sentinelHeldResult) return;
    if (!sentinelHeldResult->error.empty() || !request->sentinel || request->sentinel->state != Sentinel::RequestHandle::State::Sealed) {
        if (getConn() && Comm::IsConnOpen(getConn()->clientConnection)) getConn()->clientConnection->close();
        return;
    }
    request->body_pipe = nullptr;
    request->content_length = request->sentinel->binding.entityBytes;
    // Pin the approved destination for the initial HTTP/1 direct-origin subset.
    // Host/URI snapshot is retained separately for the protected serializer.
    request->url.host(request->sentinel->connection.upstreamIP.c_str());
    request->url.port(request->sentinel->connection.upstreamPort);
    request->flags.cachable.veto(); request->flags.noCache = true;
    doCallouts();
}

bool HttpStateData::sentinelStart() {
    if (!request->sentinel) return false;
    try {
        auto &r = *request->sentinel;
        if (!Comm::IsConnOpen(serverConnection) || _peer) throw std::runtime_error("WEB_UPSTREAM_UNAVAILABLE");
        char address[MAX_IPSTRLEN];
        serverConnection->remote.toStr(address,sizeof(address));
        if (r.connection.upstreamIP != address || r.connection.upstreamPort != serverConnection->remote.port())
            throw std::runtime_error("WEB_UPSTREAM_MISMATCH");
        if (r.connection.action == "DECRYPT") {
            auto session = fd_table[serverConnection->fd].ssl.get();
            std::unique_ptr<X509,decltype(&X509_free)> cert(
                session ? SSL_get_peer_certificate(session) : nullptr, X509_free);
            const auto &name = r.connection.serverName;
            if (!cert || SSL_get_verify_result(session) != X509_V_OK ||
                (name.empty() ? X509_check_ip_asc(cert.get(),address,0) :
                 X509_check_host(cert.get(),name.c_str(),name.size(),X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS,nullptr)) != 1) {
                Sentinel::ReportTerminal(r,false,Sentinel::ForwardFailure::UpstreamTLS);
                throw std::runtime_error("WEB_UPSTREAM_TLS_IDENTITY");
            }
        }
        if (r.state == Sentinel::RequestHandle::State::PermitReady) return false;
        if (r.state == Sentinel::RequestHandle::State::ReleasePending) return true;
        const auto now = Sentinel::Clock::now();
        const auto &pending = Sentinel::ReleaseHook::authorizeWrite(r, now, now + std::chrono::seconds(1));
        sentinelReleaseResult = std::make_shared<Sentinel::BridgeResult>();
        typedef NullaryMemFunT<HttpStateData> Dialer;
        auto callback = asyncCall(54, 5, "HttpStateData::sentinelReleaseDone", Dialer(this, &HttpStateData::sentinelReleaseDone));
        Sentinel::Launch(pending, sentinelReleaseResult, callback);
    } catch (...) { abortAll("WEB_RELEASE_REJECTED"); }
    return true;
}
void HttpStateData::sentinelReleaseDone() {
    try {
        if (!request->sentinel || !sentinelReleaseResult || !sentinelReleaseResult->error.empty()) throw std::runtime_error("WEB_RELEASE_REJECTED");
        Sentinel::ReleaseHook::accept(*request->sentinel, sentinelReleaseResult->response, Sentinel::Clock::now());
        start();
    } catch (...) { abortAll("WEB_RELEASE_REJECTED"); }
}
bool HttpStateData::sentinelSendRequest() {
    try {
        if (!Comm::IsConnOpen(serverConnection) || _peer) return false;
        auto &held = Sentinel::ReleaseHook::consumeForWrite(*request->sentinel, Sentinel::Clock::now());
        flags.keepalive = false; flags.chunked_request = false;
        request->content_length = request->sentinel->binding.entityBytes;
        if (request->content_length) {
            request->body_pipe = Sentinel::SquidReplayJob::Start(request->sentinel);
            if (!startRequestBodyFlow()) return false;
            typedef CommCbMemFunT<HttpStateData, CommIoCbParams> Dialer;
            requestSender = JobCallback(11, 5, Dialer, this, HttpStateData::sentRequestBody);
        } else {
            request->body_pipe = nullptr;
            typedef CommCbMemFunT<HttpStateData, CommIoCbParams> Dialer;
            requestSender = JobCallback(11, 5, Dialer, this, HttpStateData::wroteLast);
        }
        typedef CommCbMemFunT<HttpStateData, CommTimeoutCbParams> TimeoutDialer;
        AsyncCall::Pointer timeoutCall = JobCallback(11, 5, TimeoutDialer, this, HttpStateData::httpTimeout);
        commSetConnTimeout(serverConnection, Config.Timeout.lifetime, timeoutCall);
        maybeReadVirginBody();
        const auto prefix = held.replayPrefix();
        MemBuf buffer; buffer.init(); buffer.append(prefix.data(), prefix.size());
        request->sentinel->attemptedBytes = prefix.size();
        Sentinel::WriteProtected(serverConnection, &buffer, requestSender, request->sentinel);
        Sentinel::Report(*request->sentinel, {Sentinel::ForwardState::Started, Sentinel::ForwardFailure::None, false, request->sentinel->attemptedBytes, {}, {}});
        return true;
    } catch (...) { return false; }
}
