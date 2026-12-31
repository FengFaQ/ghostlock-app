#ifndef GHOSTLOCK_RUNTIME_PATHS_H
#define GHOSTLOCK_RUNTIME_PATHS_H

/* Host-safe runtime path normalization shared by RuntimeConfig.
 *
 * Only <string>/<string_view> are used, so the exact legacy truncation and
 * trailing-slash rules can be locked by host fixed-vector tests
 * (tests/runtime_paths_test.cpp). */

#include <cstddef>

#include <string>
#include <string_view>

namespace ghostlock::config {
    /* Capacities match the historical fixed buffers (content bytes + NUL). */
    inline constexpr size_t kHomeDirCapacity = 256;
    inline constexpr size_t kRootScriptPathCapacity = 300;

    /* Copy at most capacity-1 bytes (the previous snprintf truncation), then drop
 * trailing slashes but never the root slash itself. */
    [[nodiscard]] inline std::string normalize_home_dir(std::string_view home) {
        const size_t limit = kHomeDirCapacity - 1;
        std::string result(
            home.substr(0, home.size() < limit ? home.size() : limit));
        size_t length = result.size();
        while (length > 1 && result[length - 1] == '/') {
            --length;
        }
        result.resize(length);
        return result;
    }

    /* home_dir + "/.ghostlock_root.sh", truncated to the root-script capacity. */
    [[nodiscard]] inline std::string root_script_file(std::string_view home_dir) {
        std::string result(home_dir);
        result += "/.ghostlock_root.sh";
        if (result.size() > kRootScriptPathCapacity - 1) {
            result.resize(kRootScriptPathCapacity - 1);
        }
        return result;
    }

    /* True when a manager daemon path names SPRoot (`libapd.so` packaged in
     * its APK nativeLibraryDir or deployed as `/data/adb/apd`), never a
     * KernelSU-family `ksud`. Mirrors the root script's case test. */
    [[nodiscard]] inline bool is_sproot_manager_path(std::string_view path) {
        const size_t slash = path.find_last_of('/');
        const std::string_view base = slash == std::string_view::npos
                                          ? path
                                          : path.substr(slash + 1);
        return base == "libapd.so" || base == "apd";
    }
} // namespace ghostlock::config

#endif
