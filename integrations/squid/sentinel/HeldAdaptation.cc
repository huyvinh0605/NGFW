#include "HeldAdaptation.h"

#include <algorithm>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <openssl/evp.h>
#include <openssl/crypto.h>

namespace Sentinel {
namespace {
bool hex(const std::string &s, std::size_t n) {
    return s.size() == n && std::all_of(s.begin(), s.end(), [](unsigned char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
bool token(const std::string &s) {
    return !s.empty() && std::all_of(s.begin(), s.end(), [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || (std::strchr("!#$%&'*+-.^_`|~", c) != nullptr && c != 0);
    });
}
bool ascii(const std::string &s, bool tab = false) {
    return std::all_of(s.begin(), s.end(), [tab](unsigned char c) { return (tab && c == '\t') || (c >= 32 && c < 127); });
}
std::string lower(std::string s) { for (auto &c:s) if (c >= 'A' && c <= 'Z') c += 'a'-'A'; return s; }
std::string trim(const std::string &s) {
    const auto b = s.find_first_not_of(" \t"); if (b == std::string::npos) return {};
    return s.substr(b, s.find_last_not_of(" \t") - b + 1);
}
bool hop(const std::string &s) {
    return s == "connection" || s == "proxy-connection" || s == "keep-alive" || s == "proxy-authenticate" || s == "proxy-authorization" || s == "te" || s == "trailer" || s == "transfer-encoding" || s == "upgrade" || s == "content-length" || s.rfind("x-sentinel-", 0) == 0;
}
std::vector<Header> canonical(const RequestHead &h) {
    if (!token(h.method) || h.method.size()>64 || (h.scheme!="http" && h.scheme!="https") || h.authority.empty() || h.authority.size()>1024 || !ascii(h.authority) || h.authority.find_first_of(" /?#@\\")!=std::string::npos || h.target.empty() || h.target.front()!='/' || h.target.size()>16384 || !ascii(h.target) || h.target.find_first_of(" #")!=std::string::npos || (h.version!="HTTP/1.1" && h.version!="HTTP/1.0") || h.headers.size()>256)
        throw std::runtime_error("WEB_REQUEST_MALFORMED");
    std::vector<Header> out; std::size_t total = 0, hosts = 0;
    for (const auto &v:h.headers) {
        // Subtract before adding so even hostile size_t values cannot wrap.
        if (v.name.size()>65536-total || v.value.size()>65536-total-v.name.size() || !token(v.name) || !ascii(v.value,true)) throw std::runtime_error("WEB_REQUEST_MALFORMED");
        total+=v.name.size()+v.value.size();
        const auto name=lower(v.name);
        if (name=="host") { ++hosts; if (trim(v.value)!=h.authority) throw std::runtime_error("WEB_REQUEST_MALFORMED"); }
        if (name=="connection" || name=="proxy-connection") {
            std::size_t start=0;
            do {
                const auto end=v.value.find(',',start);
                const auto option=lower(trim(v.value.substr(start,end==std::string::npos?end:end-start)));
                if (option!="close" && option!="keep-alive") throw std::runtime_error("WEB_REQUEST_MALFORMED");
                if (end==std::string::npos) break;
                start=end+1;
            } while (true);
        }
        if (!hop(name)) out.push_back({name,v.value});
    }
    if (hosts!=1) throw std::runtime_error("WEB_REQUEST_MALFORMED");
    return out;
}
bool same(const ApprovedRequestBinding &a,const ApprovedRequestBinding &b) {
    return a.requestId==b.requestId && a.connectionId==b.connectionId && a.runtimeEpoch==b.runtimeEpoch && a.generation==b.generation && a.entityBytes==b.entityBytes && a.rawDigest==b.rawDigest;
}
}

std::string RawDigest(const RequestHead &head,const std::vector<unsigned char> &body) {
    const auto headers=canonical(head);
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    if (!ctx || EVP_DigestInit_ex(ctx.get(),EVP_sha256(),nullptr)!=1) throw std::runtime_error("WEB_DIGEST_UNAVAILABLE");
    const auto update=[&](const void *p,std::size_t n) { if (n && EVP_DigestUpdate(ctx.get(),p,n)!=1) throw std::runtime_error("WEB_DIGEST_UNAVAILABLE"); };
    const auto length=[&](std::uint64_t n) { unsigned char b[8]; for (int i=7;i>=0;--i) { b[i]=n&255; n>>=8; } update(b,8); };
    const auto field=[&](const std::string &s) { length(s.size()); update(s.data(),s.size()); };
    field("SENTINEL-WEB-RAW-v1"); field(head.method); field(head.scheme); field(head.authority); field(head.target); field(head.version);
    length(headers.size()); for (const auto &h:headers) { field(h.name); field(h.value); }
    length(body.size()); update(body.data(),body.size());
    unsigned char sum[EVP_MAX_MD_SIZE]; unsigned int n=0;
    if (EVP_DigestFinal_ex(ctx.get(),sum,&n)!=1 || n!=32) throw std::runtime_error("WEB_DIGEST_UNAVAILABLE");
    const char *digits="0123456789abcdef"; std::string out; out.reserve(64);
    for (unsigned i=0;i<n;++i) { out+=digits[sum[i]>>4]; out+=digits[sum[i]&15]; }
    return out;
}

HeldAdaptation::HeldAdaptation(ApprovedRequestBinding b,std::size_t granted):binding_(std::move(b)),capacity_(granted) {
    if (!hex(binding_.requestId,32) || !hex(binding_.connectionId,32) || !hex(binding_.runtimeEpoch,32) || !hex(binding_.rawDigest,64) || !binding_.generation || granted>1048576 || binding_.entityBytes>granted)
        throw std::runtime_error("WEB_IDENTITY_MISMATCH");
    body_.reserve(binding_.entityBytes);
}
HeldAdaptation::~HeldAdaptation() { close(); }
[[noreturn]] void HeldAdaptation::fail(const char *reason) { state_=State::Failed; throw std::runtime_error(reason); }
void HeldAdaptation::receive(const unsigned char *p,std::size_t n) {
    if (state_!=State::Receiving || n>capacity_-body_.size() || n>binding_.entityBytes-body_.size() || (n && !p)) fail("WEB_BODY_LIMIT");
    if (n) body_.insert(body_.end(),p,p+n);
}
void HeldAdaptation::seal(const RequestHead &h) {
    if (state_!=State::Receiving || body_.size()!=binding_.entityBytes) fail("WEB_BODY_INCOMPLETE");
    try {
        if (RawDigest(h,body_)!=binding_.rawDigest) fail("WEB_IDENTITY_MISMATCH");
        // A later Squid rewrite must not mutate the approved representation.
        // The protected writer consumes this snapshot, never the input object.
        head_=h;
    }
    catch (...) { state_=State::Failed; throw; }
    state_=State::Sealed;
}
void HeldAdaptation::openReader(const ReleasePermit &permit,std::chrono::steady_clock::time_point now) {
    if (state_!=State::Sealed || !same(binding_,permit.binding) || !hex(permit.permitId,32) || now>=permit.deadline) fail("WEB_RELEASE_REJECTED");
    state_=State::Reading;
}
const RequestHead &HeldAdaptation::replayHead() const {
    if (state_!=State::Reading && state_!=State::Finished) throw std::runtime_error("WEB_RELEASE_REQUIRED");
    return head_;
}
std::string HeldAdaptation::replayPrefix() const {
    const auto &h = replayHead();
    const auto headers = canonical(h);
    std::string out = h.method + " " + h.target + " " + h.version + "\r\n";
    for (const auto &field : headers) out += field.name + ": " + field.value + "\r\n";
    // Framing is derived from the sealed entity. The dedicated upstream path
    // initially uses one request per connection; downstream keep-alive remains
    // independent. Never serialize internal tickets or proxy credentials.
    out += "Content-Length: " + std::to_string(binding_.entityBytes) + "\r\nConnection: close\r\n\r\n";
    return out;
}
std::size_t HeldAdaptation::read(unsigned char *dst,std::size_t capacity) {
    if (state_==State::Finished) return 0;
    if (state_!=State::Reading || (capacity && !dst)) fail("WEB_RELEASE_REQUIRED");
    const auto n=std::min(capacity,body_.size()-cursor_);
    if (n) std::memcpy(dst,body_.data()+cursor_,n);
    cursor_+=n; if (cursor_==body_.size()) state_=State::Finished;
    return n;
}
void HeldAdaptation::close() noexcept {
    if (!body_.empty()) OPENSSL_cleanse(body_.data(),body_.size());
    const auto wipe=[](std::string &s) { if (!s.empty()) OPENSSL_cleanse(s.data(),s.size()); s.clear(); };
    for (auto &h:head_.headers) { wipe(h.name);wipe(h.value); }
    wipe(head_.method);wipe(head_.scheme);wipe(head_.authority);wipe(head_.target);wipe(head_.version);
    std::vector<Header>().swap(head_.headers);
    std::vector<unsigned char>().swap(body_); state_=State::Closed;
}
}
