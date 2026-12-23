"""Exact-preimage patch builder for Squid 7.8. Never performs a fuzzy patch.

Writes only changed upstream files to a separate output tree and a review diff.
Connector sources/dependency headers are copied by the build packaging step.
"""
import argparse
import difflib
import hashlib
import json
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--source", type=Path, required=True)
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
base = Path(__file__).resolve().parent
preimages = json.loads((base / "preimages.json").read_text())
changed = {}

def edit(name, old, new):
    if name not in changed:
        raw = (args.source / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != preimages[name]:
            raise SystemExit("Squid preimage mismatch: " + name)
        changed[name] = raw.decode("utf8")
    content = changed[name]
    if content.count(old) != 1:
        raise SystemExit("Squid anchor is not unique: " + name + " / " + old[:80])
    changed[name] = content.replace(old, new, 1)

def include(name, header):
    edit(name, '#include "squid.h"', '#include "squid.h"\n#include "sentinel/' + header + '"')

edit("src/HttpRequest.h", "class Downloader;", "class Downloader;\nnamespace Sentinel { struct RequestHandle; }\n#include <memory>")
edit("src/HttpRequest.h", "    HttpRequestMethod method;", "    std::shared_ptr<Sentinel::RequestHandle> sentinel;\n    HttpRequestMethod method;")
include("src/HttpRequest.cc", "RequestHook.h")
edit("src/HttpRequest.cc", "    client_addr = aReq->client_addr;", "    sentinel = aReq->sentinel;\n    client_addr = aReq->client_addr;")

# A request lease covers all BodyPipe buffers, including those still referenced
# after a terminal response. BodyPipe::~BodyPipe cleans theBuf before members.
edit("src/BodyPipe.h", "\nclass BodyPipe;\n", "\nclass BodyPipe;\nnamespace Sentinel { struct BufferOwner; }\n#include <memory>\n")
edit("src/BodyPipe.h", "    BodyPipe(Producer *aProducer);", "    std::shared_ptr<Sentinel::BufferOwner> sentinel;\n    BodyPipe(Producer *aProducer);")
include("src/BodyPipe.cc", "RequestHook.h")
# Squid may retain an exhausted request BodyPipe in access-log metadata until
# the keep-alive connection ends. No future production is possible after exact
# EOF and consumption. Free its empty backing store and owner then, retaining
# counters/EOF state for late notifications. Never do this while checked out.
edit("src/BodyPipe.cc", "/* BodyPipe */", """/* BodyPipe */
namespace {
void releaseSentinelStorage(MemBuf &buffer, std::shared_ptr<Sentinel::BufferOwner> &owner, bool finished) {
    if (owner && finished && !buffer.hasContent()) {
        buffer.clean();
        owner.reset();
    }
}
}
""")
edit("src/BodyPipe.cc", "        scheduleBodyEndNotification();\n    }\n}", "        scheduleBodyEndNotification();\n    }\n    releaseSentinelStorage(theBuf, sentinel, !isCheckedOut && !theProducer && bodySizeKnown() && thePutSize == bodySize() && theGetSize == thePutSize);\n}")
edit("src/BodyPipe.cc", "    theGetSize += size;", "    theGetSize += size;\n    releaseSentinelStorage(theBuf, sentinel, !isCheckedOut && !theProducer && bodySizeKnown() && thePutSize == bodySize() && theGetSize == thePutSize);")
# IoCallback is calloc allocated: use a nullable owning pointer, not a C++
# shared_ptr member. reset frees the asynchronous write buffer before its pin.
edit("src/comm/IoCallback.h", '#include "sbuf/forward.h"', '#include "sbuf/forward.h"\nnamespace Sentinel { struct BufferOwner; }\n#include <memory>')
edit("src/comm/IoCallback.h", "    char *buf;", "    std::shared_ptr<Sentinel::BufferOwner> *sentinelOwner;\n    char *buf;")
include("src/comm/IoCallback.cc", "RequestHook.h")
edit("src/comm/IoCallback.cc", "    xerrno = 0;", "    delete sentinelOwner; sentinelOwner = nullptr;\n    xerrno = 0;")

edit("src/client_side.h", "class ClientHttpRequest;", "class ClientHttpRequest;\nnamespace Sentinel { struct ConnectionSlot; }\n#include <memory>")
edit("src/client_side.h", "    explicit ConnStateData(const MasterXactionPointer &xact);", "    std::shared_ptr<Sentinel::ConnectionSlot> sentinelConnection;\n    explicit ConnStateData(const MasterXactionPointer &xact);")
include("src/client_side.cc", "SquidConnector.h")
edit("src/client_side.cc", "ConnStateData::~ConnStateData()\n{", "ConnStateData::~ConnStateData()\n{\n    if (sentinelConnection) Sentinel::CloseSlot(*sentinelConnection);")
# The protected listener peeks once, then waits for Engine IPC before any
# certificate probe or splice. Protocol errors must not enter a tunnel.
include("src/client_side.cc", "SquidBridgeJob.h")
edit("src/client_side.cc", '#include "sentinel/SquidBridgeJob.h"', '#include "sentinel/SquidBridgeJob.h"\n#include <sys/stat.h>')
edit("src/client_side.cc", "ConnStateData::postHttpsAccept()\n{", """ConnStateData::postHttpsAccept()
{
    if (Sentinel::Settings() && (!port->flags.tunnelSslBumping || !transparent())) {
        clientConnection->close(); return;
    }""")
edit("src/client_side.cc", '    if (!connState->fakeAConnectRequest("ssl-bump", connState->inBuf))',
     '    if (Sentinel::Settings() && connState->sslBumpMode != Ssl::bumpPeek) { connState->clientConnection->close(); return; }\n    if (!connState->fakeAConnectRequest("ssl-bump", connState->inBuf))')
edit("src/client_side.cc", "ConnStateData::tunnelOnError(const err_type requestError)\n{",
     "ConnStateData::tunnelOnError(const err_type requestError)\n{\n    if (Sentinel::Settings()) return false;")
edit("src/client_side.cc", "ConnStateData::splice()\n{", """ConnStateData::splice()
{
    if (Sentinel::Settings() && (!sentinelConnection || !sentinelConnection->context ||
        (sentinelConnection->context->action != "BYPASS" && sentinelConnection->context->action != "METADATA_ONLY"))) {
        return false;
    }""")
edit("src/client_side.cc", "    ClientHttpRequest *http = buildFakeRequest(connectHost, connectPort, payload);",
     """    if (Sentinel::Settings() && sentinelConnection && sentinelConnection->context)
        connectHost = SBuf(sentinelConnection->context->upstreamIP.c_str());
    ClientHttpRequest *http = buildFakeRequest(connectHost, connectPort, payload);
    http->sentinelHandshake = Sentinel::Settings() != nullptr;""")
edit("src/client_side.h", "    void startPeekAndSplice();", """    void startPeekAndSplice();
    void sentinelTLSAuthorize();
    void sentinelTLSComplete();""")
edit("src/client_side.cc", "        auto acl_checklist = ACLFilledChecklist::Make(Config.accessList.ssl_bump, sslServerBump->request.getRaw());",
     """        if (Sentinel::Settings()) { sentinelTLSAuthorize(); return; }
        auto acl_checklist = ACLFilledChecklist::Make(Config.accessList.ssl_bump, sslServerBump->request.getRaw());""")
edit("src/client_side.cc", "bool\nConnStateData::splice()", """void
ConnStateData::sentinelTLSAuthorize()
{
    try {
        if (!isOpen() || !transparent() || sentinelConnection)
            throw std::runtime_error("WEB_TLS_STATE");
        const auto *settings = Sentinel::Settings();
        sentinelConnection = std::make_shared<Sentinel::ConnectionSlot>();
        auto &slot = *sentinelConnection;
        slot.tlsHook = std::make_unique<Sentinel::ConnectionHook>(settings->runtime);
        slot.openingId = slot.tlsHook->connectionId();
        struct stat ns{};
        if (::stat("/proc/self/ns/net", &ns)) throw std::runtime_error("WEB_NAMESPACE_UNAVAILABLE");
        char src[MAX_IPSTRLEN], dst[MAX_IPSTRLEN], listener[MAX_IPSTRLEN];
        clientConnection->remote.toStr(src,sizeof(src));
        clientConnection->local.toStr(dst,sizeof(dst));
        port->s.toStr(listener,sizeof(listener));
        Sentinel::ConnectionFacts facts{src,dst,listener,clientConnection->remote.port(),
            clientConnection->local.port(),port->s.port(),uint64_t(ns.st_ino),settings->conntrackZone,
            true,tlsClientSni().toStdString()};
        const auto now=Sentinel::Clock::now();
        const auto &pending=slot.tlsHook->authorize(facts,now,now+std::chrono::seconds(2));
        slot.tlsReply=std::make_shared<Sentinel::BridgeResult>();
        typedef NullaryMemFunT<ConnStateData> Dialer;
        auto callback=asyncCall(54,5,"ConnStateData::sentinelTLSComplete",Dialer(this,&ConnStateData::sentinelTLSComplete));
        Sentinel::Launch(pending,slot.tlsReply,callback);
    } catch (...) { if (isOpen()) clientConnection->close(); }
}

void
ConnStateData::sentinelTLSComplete()
{
    if (!isOpen()) return;
    try {
        auto &slot=*sentinelConnection;
        if (slot.closed || !slot.tlsHook || !slot.tlsReply || !slot.tlsReply->error.empty())
            throw std::runtime_error("WEB_TLS_AUTHORIZATION");
        slot.context=slot.tlsHook->accept(slot.tlsReply->response,Sentinel::Clock::now());
        slot.tlsHook.reset(); slot.tlsReply.reset();
        char dst[MAX_IPSTRLEN];
        clientConnection->local.toStr(dst,sizeof(dst));
        if (slot.context->upstreamIP != dst || slot.context->upstreamPort != clientConnection->local.port())
            throw std::runtime_error("WEB_TLS_DESTINATION");
        const auto action = slot.context->action == "DECRYPT" ? Ssl::bumpBump : Ssl::bumpSplice;
        httpsSslBumpStep2AccessCheckDone(Acl::Answer(ACCESS_ALLOWED,action),this);
    } catch (...) { if (isOpen()) clientConnection->close(); }
}

bool
ConnStateData::splice()""")
edit("src/client_side_request.h", "class MemObject;", "class MemObject;\nnamespace Sentinel { struct BeginResult; struct HeldResult; }\n#include <memory>")
edit("src/client_side_request.h", "    void doCallouts();", """    bool sentinelHandshake = false; // Squid-generated transparent CONNECT only
    bool sentinelGate();
    void sentinelBeginDone();
    void sentinelHold();
    void sentinelHeldDone();
    std::shared_ptr<Sentinel::BeginResult> sentinelBeginResult;
    std::shared_ptr<Sentinel::HeldResult> sentinelHeldResult;
    void doCallouts();""")
include("src/client_side_request.cc", "SquidHeldJob.h")
include("src/client_side_request.cc", "SquidResultJob.h")
edit("src/client_side_request.cc", "#if USE_ADAPTATION\n        if (!calloutContext->adaptation_acl_check_done)", "        if (sentinelGate()) return;\n\n#if USE_ADAPTATION\n        if (!calloutContext->adaptation_acl_check_done)")
edit("src/client_side_request.cc", "    if (!request_satisfaction_mode)\n        doCallouts();", """    if (!request_satisfaction_mode) {
        if (request->sentinel) sentinelHold();
        else doCallouts();
    }""")
edit("src/client_side_request.cc", "    cbdataReferenceDone(calloutContext->http);\n    delete calloutContext;", """    if (request->sentinel) {
        if (request->sentinel->state != Sentinel::RequestHandle::State::Sealed) {
            if (getConn() && Comm::IsConnOpen(getConn()->clientConnection)) getConn()->clientConnection->close();
            return;
        }
        request->flags.cachable.veto();
        request->flags.noCache = true;
    }
    cbdataReferenceDone(calloutContext->http);
    delete calloutContext;""")
edit("src/client_side_request.cc", "            if (Config.Program.redirect) {", "            if (!request->sentinel && Config.Program.redirect) {")
edit("src/client_side_request.cc", "            if (Config.Program.store_id) {", "            if (!request->sentinel && Config.Program.store_id) {")
edit("src/client_side_request.cc", "ClientHttpRequest::~ClientHttpRequest()\n{", """ClientHttpRequest::~ClientHttpRequest()
{
    if (request && request->sentinel) {
        Sentinel::ReportTerminal(*request->sentinel, request->sentinel->upstreamResponseComplete);
        request->sentinel->close();
    }""")

include("src/client_side_reply.cc", "RequestHook.h")
edit("src/client_side_reply.cc", "    if (!r->flags.noCache || r->flags.internal) {", "    if (!r->sentinel && (!r->flags.noCache || r->flags.internal)) {")

include("src/adaptation/icap/ModXact.cc", "RequestHook.h")
edit("src/adaptation/icap/ModXact.cc", "    const HttpRequest *request = &virginRequest();\n\n    // we must forward", """    const HttpRequest *request = &virginRequest();
    if (request->sentinel) {
        const auto &r = *request->sentinel;
        Must(r.state == Sentinel::RequestHandle::State::Receiving && !r.icapTicket.empty());
        buf.appendf("X-Sentinel-Ticket: %s\\r\\n", r.icapTicket.c_str());
        disableRepeats("SENTINEL single-use ticket");
        disableBypass("SENTINEL mandatory inspection", true);
    }

    // we must forward""")
# Bind only authenticated outer ICAP metadata, after inheriting the originating
# request handle. An encapsulated HTTP header with the same name has no authority.
edit("src/adaptation/icap/ModXact.cc", "    decideOnParsingBody();\n}", """    if (auto *protectedRequest = dynamic_cast<HttpRequest*>(adapted.header); protectedRequest && protectedRequest->sentinel) {
        auto &r = *protectedRequest->sentinel;
        const auto value = [&](const char *name) {
            const auto v = icapReply->header.getByName(name);
            return std::string(v.rawBuf(), v.size());
        };
        Sentinel::Json binding = {{"request_id", r.requestId}, {"connection_id", r.connection.connectionId},
            {"runtime_epoch", r.connection.runtime.runtimeEpoch}, {"generation", std::to_string(r.connection.runtime.generation)},
            {"raw_digest", value("X-Sentinel-Raw-Digest")}, {"entity_bytes", value("X-Sentinel-Entity-Bytes")}};
        Sentinel::RequestHook::adapted(r, Sentinel::Wire::ReadBinding(binding), value("X-Sentinel-Decision-Id"), value("X-Sentinel-Pending-Ticket"));
    }
    decideOnParsingBody();
}""")
edit("src/adaptation/icap/ModXact.cc", "    state.parsing = State::psDone;\n}", """    state.parsing = State::psDone;
    if (checkUnparsedData) {
        if (auto *protectedRequest = dynamic_cast<HttpRequest*>(adapted.header); protectedRequest && protectedRequest->sentinel && protectedRequest->sentinel->held)
            Sentinel::RequestHook::completeAdaptation(*protectedRequest->sentinel, Sentinel::Clock::now());
    }
}""")
edit("src/adaptation/icap/ModXact.cc", "    case Http::scNoContent:\n        handle204NoContent();", "    case Http::scNoContent:\n        Must(!virginRequest().sentinel);\n        handle204NoContent();")
edit("src/adaptation/icap/ModXact.cc", "    case Http::scPartialContent:\n        handle206PartialContent();", "    case Http::scPartialContent:\n        Must(!virginRequest().sentinel);\n        handle206PartialContent();")
edit("src/adaptation/icap/ModXact.cc", "    adapted.body_pipe = adapted.header->body_pipe;", "    adapted.body_pipe = adapted.header->body_pipe;\n    if (virginRequest().sentinel) adapted.body_pipe->sentinel = virginRequest().sentinel->buffers;")

edit("src/http.h", "class String;", "class String;\nnamespace Sentinel { struct BridgeResult; }\n#include <memory>")
edit("src/http.h", "    bool sendRequest();", """    bool sentinelStart();
    void sentinelReleaseDone();
    bool sentinelSendRequest();
    std::shared_ptr<Sentinel::BridgeResult> sentinelReleaseResult;
    bool sendRequest();""")
include("src/http.cc", "RequestHook.h")
include("src/http.cc", "SquidResultJob.h")
edit("src/http.cc", "HttpStateData::start()\n{", "HttpStateData::start()\n{\n    if (sentinelStart()) return;")
edit("src/http.cc", "HttpStateData::sendRequest()\n{", "HttpStateData::sendRequest()\n{\n    if (request->sentinel) return sentinelSendRequest();")
edit("src/http.cc", "HttpStateData::~HttpStateData()\n{", "HttpStateData::~HttpStateData()\n{\n    if (request->sentinel) Sentinel::ReportTerminal(*request->sentinel, request->sentinel->upstreamResponseComplete);")
edit("src/http.cc", "    Client::haveParsedReplyHeaders();", "    Client::haveParsedReplyHeaders();\n    if (request->sentinel && virginReply()) request->sentinel->upstreamStatus = unsigned(virginReply()->sline.status());")

include("src/clients/Client.cc", "SquidResultJob.h")
edit("src/clients/Client.cc", "Client::markParsedVirginReplyAsWhole(const char *reasonWeAreSure)\n{", "Client::markParsedVirginReplyAsWhole(const char *reasonWeAreSure)\n{\n    if (request->sentinel) request->sentinel->upstreamResponseComplete = true;")
edit("src/clients/Client.cc", "Client::serverComplete()\n{", "Client::serverComplete()\n{\n    if (request->sentinel) Sentinel::ReportTerminal(*request->sentinel, request->sentinel->upstreamResponseComplete);")
edit("src/clients/Client.cc", "        Comm::Write(conn, &buf, requestSender);", "        if (request->sentinel) {\n            request->sentinel->attemptedBytes += buf.contentSize();\n            Sentinel::WriteProtected(conn, &buf, requestSender, request->sentinel);\n        } else Comm::Write(conn, &buf, requestSender);")

include("src/FwdState.cc", "RequestHook.h")
edit("src/FwdState.cc", "FwdState::checkRetriable()\n{", "FwdState::checkRetriable()\n{\n    if (request->sentinel) return false;")
edit("src/FwdState.cc", "FwdState::reforward()\n{", "FwdState::reforward()\n{\n    if (request->sentinel) return 0;")

# A protected DECRYPT is terminal on upstream TLS failure, including stock
# peek-mode recovery for encrypted certificates and resumed handshakes.
include("src/ssl/PeekingPeerConnector.cc", "SquidConnector.h")
edit("src/ssl/PeekingPeerConnector.cc", "    Ssl::BumpMode finalAction = action;", """    Ssl::BumpMode finalAction = action;
    if (Sentinel::Settings()) {
        const auto csd = request->clientConnectionManager.valid();
        if (!csd || !csd->sentinelConnection || !csd->sentinelConnection->context ||
            csd->sentinelConnection->context->action != "DECRYPT" || action != Ssl::bumpBump)
            finalAction = Ssl::bumpTerminate;
    }""")
edit("src/ssl/PeekingPeerConnector.cc", "Ssl::PeekingPeerConnector::noteNegotiationError(const Security::ErrorDetailPointer &errorDetail)\n{",
    """Ssl::PeekingPeerConnector::noteNegotiationError(const Security::ErrorDetailPointer &errorDetail)
{
    if (Sentinel::Settings()) {
        Security::PeerConnector::noteNegotiationError(errorDetail);
        return;
    }""")
# The two sealed CA files are readable by Squid through /proc/self/fd.
# Mark them close-on-exec before Squid starts helpers.
edit("src/main.cc", '#include "squid.h"', '#include "squid.h"\n#include <cstdlib>\n#include <fcntl.h>')
edit("src/main.cc", "main(int argc, char **argv)\n{", """main(int argc, char **argv)
{
    if (std::getenv("SENTINEL_WEB_TLS_FDS")) {
        for (const int fd : {3, 4}) {
            const int flags = fcntl(fd, F_GETFD);
            if (flags < 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0)
                return EXIT_FAILURE;
        }
    }""")
# The peer socket targets the approved IP. Validate the origin certificate
# and send SNI using the identity authorized at ClientHello.
include("src/security/BlindPeerConnector.cc", "SquidResultJob.h")
edit("src/security/BlindPeerConnector.cc", '        debugs(83, 5, "error=" << (void*)error);', """        if (request->sentinel && request->sentinel->connection.action == "DECRYPT")
            Sentinel::ReportTerminal(*request->sentinel, false, Sentinel::ForwardFailure::UpstreamTLS);
        debugs(83, 5, "error=" << (void*)error);""")
edit("src/security/BlindPeerConnector.cc", "        SBuf *hostName = new SBuf(request->url.host());", """        const auto &held = request->sentinel;
        const char *name = request->url.host();
        if (held && held->connection.action == "DECRYPT" && !held->connection.serverName.empty())
            name = held->connection.serverName.c_str();
        SBuf *hostName = new SBuf(name);""")
components = sorted(p.stem for p in (base.parent / "sentinel").glob("*.cc"))
edit("src/Makefile.am", "\nsquid_SOURCES = \\\n", "\nsquid_SOURCES = \\\n" + "".join("\tsentinel/" + name + ".cc \\\n" for name in components))
edit("src/Makefile.in", "squid_OBJECTS = $(am_squid_OBJECTS) $(nodist_squid_OBJECTS)",
     "squid_OBJECTS = $(am_squid_OBJECTS) $(nodist_squid_OBJECTS) " + " ".join("sentinel/" + name + ".$(OBJEXT)" for name in components))

# Custom object entries also need generated header dependencies on incremental builds.
for name in ["src/Makefile.am", "src/Makefile.in"]:
    changed[name] += "\n-include $(wildcard sentinel/$(DEPDIR)/*.Po)\n"

args.output.mkdir(parents=True, exist_ok=True)
diff = []
manifest = {"upstream":"SQUID_7_8", "stage":"HTTP_TLS_CLIENTHELLO_CALLSITES", "runtime_accepted":False, "files":{}}
for name, after in changed.items():
    before = (args.source / name).read_text(encoding="utf8")
    dest = args.output / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(after,encoding="utf8",newline="\n")
    diff.extend(difflib.unified_diff(before.splitlines(True),after.splitlines(True),fromfile="a/"+name,tofile="b/"+name))
    manifest["files"][name]={"before":preimages[name],"after":hashlib.sha256(dest.read_bytes()).hexdigest()}
(args.output / "sentinel.patch").write_text("".join(diff),encoding="utf8",newline="\n")
(args.output / "patch-manifest.json").write_text(json.dumps(manifest,indent=2)+"\n",encoding="utf8")
print(json.dumps({"files":len(changed),"diff_lines":len(diff),"output":str(args.output)}))
