#include "host_attack_script.hpp"
#include "session/handoff_probe.hpp"

/* Host stubs for the handoff probe: no /proc scan, no su probe.
 * handoff_probe_run reports ready per the script so the data flow reaches
 * StageResult::Done. */
namespace ghostlock::session {
    bool kernelsu_module_visible() noexcept { return false; }

    bool ksu_root_owned() noexcept { return false; }

    bool scan_ksu_log(std::string_view path, bool &loaded, bool &failed) noexcept {
        (void) path;
        (void) loaded;
        (void) failed;
        return false;
    }

    bool scan_sproot_log(std::string_view path, bool &ready, bool &failed) noexcept {
        (void) path;
        (void) ready;
        (void) failed;
        return false;
    }

    HandoffProbeResult handoff_probe_run(const HandoffPollPolicy &policy,
                                         std::string_view ksu_log_path) noexcept {
        (void) policy;
        (void) ksu_log_path;
        host::script().record("handoff");
        HandoffProbeResult result{};
        if (host::script().handoff_sproot) {
            result.sproot_log_ready = host::script().handoff_ready;
        } else {
            result.module_visible = host::script().handoff_ready;
        }
        result.sproot_log_failed = host::script().handoff_failed &&
                                   host::script().handoff_sproot;
        result.ksu_log_failed = host::script().handoff_failed &&
                                !host::script().handoff_sproot;
        if (host::script().handoff_ready) result.enforce_ok = true;
        return result;
    }
} // namespace ghostlock::session
