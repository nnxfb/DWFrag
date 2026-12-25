#ifndef LSPRIVILEGE_RUNTIME_CONFIG_H
#define LSPRIVILEGE_RUNTIME_CONFIG_H

#include "profile/model.h"

#include <cstdint>

namespace lsprivilege::config {
    struct WriteSpec final {
        bool enabled = false;
        /* Profile offset (from _text) of the write target symbol. */
        std::uint64_t target_offset = 0;
        std::uint64_t kernel_text_base = 0;
        bool leaf = true;
    };

    class RuntimeConfig final {
    public:
        int32_t main_cpu = 0;
        int32_t consumer_cpu = 1;
        WriteSpec write{};

        RuntimeConfig() noexcept = default;

        int32_t init();
        int32_t apply_profile(const lsprivilege::profile::TargetProfile *profile);
        void log() const;
    };

    RuntimeConfig &runtime_config_snapshot() noexcept;
}

#endif
