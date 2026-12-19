#ifndef LSPRIVILEGE_RUNTIME_CONFIG_H
#define LSPRIVILEGE_RUNTIME_CONFIG_H

#include "profile/model.h"

#include <cstdint>

namespace lsprivilege::config {
    enum class RunMode : int32_t {
        Full = 0,
        W1Only = 1,
        ZeroOnly = 2,
    };

    struct ZeroWriteSpec final {
        bool enabled = false;
        std::uint64_t image_addr = 0;
        bool leaf = true;
    };

    class RuntimeConfig final {
    public:
        int32_t main_cpu = 0;
        int32_t consumer_cpu = 1;
        RunMode run_mode = RunMode::Full;
        ZeroWriteSpec zero_write{};

        RuntimeConfig() noexcept = default;

        int32_t init();
        int32_t apply_profile(const lsprivilege::profile::TargetProfile *profile);
        void log() const;
    };

    RuntimeConfig &runtime_config_snapshot() noexcept;
}

#endif
