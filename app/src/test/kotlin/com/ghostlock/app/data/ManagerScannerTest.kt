package com.ghostlock.app.data

import com.ghostlock.app.data.ManagerScanner.Candidate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ManagerScannerTest {
    private fun candidate(
        pkg: String,
        hasKsud: Boolean = true,
        builtin: Boolean = pkg in ManagerScanner.BUILTIN,
        label: String = pkg,
    ) = Candidate(pkg, label, hasKsud, builtin)

    @Test
    fun `resolvePackages keeps builtin order when nothing chosen`() {
        assertEquals(ManagerScanner.BUILTIN, ManagerScanner.resolvePackages(null))
        assertEquals(ManagerScanner.BUILTIN, ManagerScanner.resolvePackages(""))
        assertEquals(ManagerScanner.BUILTIN, ManagerScanner.resolvePackages("  "))
    }

    @Test
    fun `resolvePackages puts chosen builtin first`() {
        assertEquals(
            listOf(
                "me.weishu.kernelsu",
                "me.weishu.kernelsu.pr",
                "com.sukisu.ultra.pr",
                "com.sukisu.ultra",
                "com.resukisu.resukisu",
                "org.bakasu.bakasu",
                "com.kowx712.supermanager",
                "com.sproot.manager",
            ),
            ManagerScanner.resolvePackages("me.weishu.kernelsu"),
        )
    }

    @Test
    fun `builtin list covers SukiSU Ultra and its PR build`() {
        assertTrue("com.sukisu.ultra" in ManagerScanner.BUILTIN)
        assertTrue("com.sukisu.ultra.pr" in ManagerScanner.BUILTIN)
    }

    @Test
    fun `builtin list includes SPRoot manager`() {
        assertTrue(ManagerScanner.SPROOT_PACKAGE in ManagerScanner.BUILTIN)
    }

    @Test
    fun `resolvePackages puts chosen custom package first`() {
        assertEquals(
            listOf("custom.pkg") + ManagerScanner.BUILTIN,
            ManagerScanner.resolvePackages("custom.pkg"),
        )
    }

    @Test
    fun `sort puts compatible builtins first then compatible then label order`() {
        val sorted = listOf(
            candidate("z.app", hasKsud = false, label = "Zeta"),
            candidate("me.weishu.kernelsu"),
            candidate("a.app", hasKsud = false, label = "Alpha"),
            candidate("m.app", hasKsud = true, label = "Mid"),
        ).sortedWith(ManagerScanner.sortComparator())
        assertEquals(
            listOf("me.weishu.kernelsu", "m.app", "a.app", "z.app"),
            sorted.map { it.packageName },
        )
    }

    @Test
    fun `SPRoot resolves libapd without treating it as ksud`() {
        val dir = java.nio.file.Files.createTempDirectory("ghostlock-sproot").toFile()
        try {
            val apd = java.io.File(dir, KsudLibrary.SPROOT_APD_NAME).apply { writeText("stub") }
            val resolved = ManagerScanner.findExecutable(ManagerScanner.SPROOT_PACKAGE, dir.absolutePath)
            assertEquals(apd, resolved?.file)
            assertEquals(ManagerScanner.Kind.SPROOT, resolved?.kind)
            assertEquals(null, ManagerScanner.findExecutable("custom.pkg", dir.absolutePath))
        } finally {
            dir.deleteRecursively()
        }
    }
}
