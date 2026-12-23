#pragma once
#include "RequestHook.h"

namespace Sentinel {
class ReleaseHook {
public:
    static const PendingCall &authorizeWrite(RequestHandle &, Clock::time_point, Clock::time_point);
    static void accept(RequestHandle &, const std::string &, Clock::time_point);
    // Invoke immediately before the first upstream HTTP write. A successful
    // response received earlier is not permission to write after its deadline.
    static HeldAdaptation &consumeForWrite(RequestHandle &, Clock::time_point);
};
}
