#pragma once
#include "HeldAdaptation.h"
class HttpRequest;

namespace Sentinel {
RequestHead SnapshotRequest(const HttpRequest &, const std::string &approvedScheme);
void StripInternalHeaders(HttpRequest &);
}
