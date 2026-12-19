#ifndef LSPRIVILEGE_ROUTE_API_HPP
#define LSPRIVILEGE_ROUTE_API_HPP

#include "memory/payload_builder.h"
#include "route/route_status.h"

namespace lsprivilege::route {
    RouteStatus do_kernel5_fake_lock_route(const lsprivilege::memory::WriteRequest *request);
}

#endif
