#include "squid.h"
#include "SquidRequestView.h"
#include "HttpRequest.h"
#include "HttpHeader.h"
#include <algorithm>
#include <stdexcept>

namespace Sentinel {
RequestHead SnapshotRequest(const HttpRequest &request, const std::string &scheme) {
    RequestHead head;
    head.method = request.method.image().toStdString(); head.scheme = scheme;
    head.target = request.url.path().toStdString();
    head.version = "HTTP/" + std::to_string(request.http_ver.major) + "." + std::to_string(request.http_ver.minor);
    HttpHeaderPos position = HttpHeaderInitPos;
    while (auto *field = request.header.getEntry(&position)) {
        Header h{field->name.toStdString(), std::string(field->value.rawBuf(), field->value.size())};
        std::string lower = h.name;
        for (auto &c : lower) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (lower == "host") {
            if (!head.authority.empty()) throw std::runtime_error("WEB_REQUEST_MALFORMED");
            const auto first = h.value.find_first_not_of(" \t");
            if (first == std::string::npos) throw std::runtime_error("WEB_REQUEST_MALFORMED");
            head.authority = h.value.substr(first, h.value.find_last_not_of(" \t") - first + 1);
        }
        head.headers.push_back(std::move(h));
        if (head.headers.size() > 256) throw std::runtime_error("WEB_HEADER_LIMIT");
    }
    // Same validator/canonicalizer on both parsed and adapted representations.
    // No URI percent decoding and no second HTTP parser.
    (void)RawDigest(head, {});
    return head;
}
void StripInternalHeaders(HttpRequest &request) {
    std::vector<std::string> remove;
    HttpHeaderPos position = HttpHeaderInitPos;
    while (auto *field = request.header.getEntry(&position)) {
        auto name = field->name.toStdString();
        std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c; });
        if (name.rfind("x-sentinel-", 0) == 0) remove.push_back(name);
    }
    for (const auto &name : remove) request.header.delByName(name.c_str());
}
}
