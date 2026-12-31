package com.ghostlock.app.data

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import java.io.File

/** Finds root-manager candidates and orders them for daemon resolution. */
object ManagerScanner {
    const val PREF_KEY = "manager_package"
    const val SPROOT_PACKAGE = "com.sproot.manager"

    /** Built-in KernelSU-family and SPRoot managers, priority order. */
    val BUILTIN = listOf(
        "me.weishu.kernelsu.pr",
        "me.weishu.kernelsu",
        "com.sukisu.ultra.pr",
        "com.sukisu.ultra",
        "com.resukisu.resukisu",
        "org.bakasu.bakasu",
        "com.kowx712.supermanager",
        SPROOT_PACKAGE,
    )

    enum class Kind(val logName: String) {
        KSU("ksud"),
        SPROOT("sproot"),
    }

    data class Executable(
        val file: File,
        val kind: Kind,
    )

    data class Candidate(
        val packageName: String,
        val label: String,
        /** Legacy name: a compatible manager executable (ksud or SPRoot apd) exists. */
        val hasKsud: Boolean,
        val builtin: Boolean,
        val kind: Kind? = null,
    )

    /**
     * Resolves the executable to hand to the native root script for [packageName].
     * SPRoot's `libapd.so` is not ksud: it has its own temporary-root handoff
     * and must not be invoked with KernelSU's `late-load --kmi`.
     */
    fun findExecutable(packageName: String, nativeLibraryDir: String?): Executable? {
        val dir = nativeLibraryDir?.takeIf { it.isNotBlank() }?.let(::File) ?: return null
        if (packageName == SPROOT_PACKAGE) {
            return File(dir, KsudLibrary.SPROOT_APD_NAME)
                .takeIf { it.isFile }
                ?.let { Executable(it, Kind.SPROOT) }
        }
        val ksud = KsudLibrary.find(dir) ?: return null
        return Executable(ksud, Kind.KSU)
    }

    /** First compatible executable in [resolvePackages] order, or null. */
    fun resolveExecutable(pm: PackageManager, chosen: String?): Executable? =
        resolvePackages(chosen).firstNotNullOfOrNull { packageName ->
            val dir = runCatching {
                pm.getApplicationInfo(packageName, 0).nativeLibraryDir
            }.getOrNull()
            findExecutable(packageName, dir)
        }

    /**
     * All non-system apps, compatible first. Relies on QUERY_ALL_PACKAGES;
     * if that permission is ever dropped, filter to BUILTIN here.
     */
    @Suppress("DEPRECATION")
    fun scan(pm: PackageManager, selfPackage: String): List<Candidate> =
        pm.getInstalledPackages(0)
            .asSequence()
            .mapNotNull { pi -> pi.applicationInfo?.let { pi to it } }
            .filter { (pi, _) -> pi.packageName != selfPackage }
            .filter { (_, ai) -> (ai.flags and ApplicationInfo.FLAG_SYSTEM) == 0 }
            .map { (pi, ai) ->
                val executable = findExecutable(pi.packageName, ai.nativeLibraryDir)
                Candidate(
                    packageName = pi.packageName,
                    label = ai.loadLabel(pm).toString(),
                    hasKsud = executable != null,
                    builtin = pi.packageName in BUILTIN,
                    kind = executable?.kind,
                )
            }
            .sortedWith(sortComparator())
            .toList()

    /** Pure sort, extracted so it is testable without a PackageManager. */
    fun sortComparator() = compareByDescending<Candidate> { it.builtin && it.hasKsud }
        .thenByDescending { it.hasKsud }
        .thenBy { it.label.lowercase() }

    /** Chosen package first, then the rest of the built-ins in priority order. */
    fun resolvePackages(chosen: String?): List<String> =
        if (chosen.isNullOrBlank()) BUILTIN
        else listOf(chosen) + BUILTIN.filter { it != chosen }
}
