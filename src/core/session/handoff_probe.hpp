#ifndef GHOSTLOCK_HANDOFF_PROBE_HPP
#define GHOSTLOCK_HANDOFF_PROBE_HPP

#include <cstdint>
#include <string_view>

namespace ghostlock::session {
    /* Post-exploit handoff probe results. KernelSU uses the legacy module/log
 * booleans so its log lines and order stay unchanged; SPRoot has its own
 * marker pair because it loads no kernel module. */
    struct HandoffProbeResult {
        bool module_visible = false;
        bool ksu_log_loaded = false;
        bool ksu_log_failed = false;
        bool enforce_ok = false;
        bool sproot_log_ready = false;
        bool sproot_log_failed = false;

        [[nodiscard]] bool ready() const noexcept {
            return module_visible || ksu_log_loaded || sproot_log_ready;
        }

        [[nodiscard]] bool sproot_ready() const noexcept {
            return sproot_log_ready;
        }

        [[nodiscard]] bool failed() const noexcept {
            return ksu_log_failed || sproot_log_failed;
        }
    };

    /* Poll policy from TargetProfile.execution plus the legacy log cadence. */
    struct HandoffPollPolicy {
        uint32_t module_poll_attempts = 0;
        uint32_t module_poll_interval_ms = 0;
        uint32_t enforce_poll_attempts = 0;
        uint32_t enforce_poll_interval_ms = 0;
        uint32_t log_poll_attempts = 60;
        uint32_t log_poll_interval_ms = 500;
    };

    /* /proc/modules scan for the kernelsu entry. */
    bool kernelsu_module_visible() noexcept;

    /* True when KernelSU already grants root here (su -c 'id -u' == 0).
     * Reliable where /proc/modules is unreadable, e.g. from untrusted_app. */
    bool ksu_root_owned() noexcept;

    /* Re-scan the root-side log; KernelSU markers accumulate into loaded/failed. */
    bool scan_ksu_log(std::string_view path, bool &loaded, bool &failed) noexcept;

    /* Scan the root-side log for SPRoot's handoff markers. */
    bool scan_sproot_log(std::string_view path, bool &ready, bool &failed) noexcept;

    /* Run the module, log and enforce polls with the given policy. The log path
 * is the per-run file produced by the root script (U01-S14); the root script
 * and this probe must receive the same resolved path. */
    HandoffProbeResult handoff_probe_run(const HandoffPollPolicy &policy,
                                         std::string_view ksu_log_path) noexcept;
} // namespace ghostlock::session

#endif
