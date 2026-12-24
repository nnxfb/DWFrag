#include "common.h"
#include "session/runtime_config.h"

using namespace lsprivilege;

static void runtime_config_init_cpus(config::RuntimeConfig *config) {
    config->main_cpu = 0;
    config->consumer_cpu = 1;

    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof(allowed), &allowed) == 0 &&
        (!CPU_ISSET(config->main_cpu, &allowed) ||
         !CPU_ISSET(config->consumer_cpu, &allowed))) {
        pr_warning("cores %d/%d not in allowed cpuset; falling back to 0/1\n",
                   config->main_cpu, config->consumer_cpu);
        config->main_cpu = 0;
        config->consumer_cpu = 1;
    }
}

static int32_t runtime_config_validate_cpus(config::RuntimeConfig *config) {
    if (config->main_cpu == config->consumer_cpu) {
        pr_warning("main and consumer cores are the same (%d)\n", config->main_cpu);
        return -1;
    }
    if (config->main_cpu < 0 || config->main_cpu >= CPU_SETSIZE ||
        config->consumer_cpu < 0 || config->consumer_cpu >= CPU_SETSIZE) {
        pr_warning("profile cores %d/%d are outside the supported CPU range\n",
                   config->main_cpu, config->consumer_cpu);
        return -1;
    }
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof(allowed), &allowed) == 0 &&
        (!CPU_ISSET(config->main_cpu, &allowed) ||
         !CPU_ISSET(config->consumer_cpu, &allowed))) {
        pr_warning("profile cores %d/%d not in allowed cpuset\n",
                   config->main_cpu, config->consumer_cpu);
        return -1;
    }
    return 0;
}

int32_t lsprivilege::config::RuntimeConfig::apply_profile(
        const profile::TargetProfile *profile) {
    const profile::execution_settings *e = profile->execution();
    if (!e) return -1;
    int32_t old_main = main_cpu;
    int32_t old_consumer = consumer_cpu;
    main_cpu = static_cast<int32_t>(profile->recommended_main_cpu());
    consumer_cpu = static_cast<int32_t>(profile->recommended_consumer_cpu());
    if (runtime_config_validate_cpus(this) != 0) {
        main_cpu = old_main;
        consumer_cpu = old_consumer;
    }
    return 0;
}

int32_t lsprivilege::config::RuntimeConfig::init() {
    main_cpu = 0;
    consumer_cpu = 1;
    runtime_config_init_cpus(this);
    return 0;
}

void lsprivilege::config::RuntimeConfig::log() const {
    pr_info("cpu pair: main=%d consumer=%d\n", main_cpu, consumer_cpu);
}
