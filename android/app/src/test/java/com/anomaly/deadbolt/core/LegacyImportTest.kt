package com.anomaly.deadbolt.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * The old Rust app's store (fixture `alpha`, laid out as on Android: `filesDir/deadbolt`)
 * brought over through the app's vault layer on the real core: a wrong passphrase sets
 * nothing up, the right one sets the device up under it with both old vaults, and a second
 * import skips them. The old store is never changed.
 */
class LegacyImportTest {
    @get:Rule val tmp = TemporaryFolder()

    @Test
    fun bringsTheOldStoreOverOnce() {
        val files = tmp.newFolder("files")
        val legacy = File(files, "deadbolt")
        File("../../pkg/db_legacy/fixtures/alpha").copyRecursively(legacy)
        val before = legacy.walkTopDown().filter { it.isFile }.associate { it.path to it.readBytes().contentHashCode() }
        val dataDir = File(files, "deadbolt2").absolutePath

        assertTrue(MobileSession.legacyDetect(legacy.absolutePath))
        assertFalse(MobileSession.legacyDetect(dataDir))

        assertThrows(MobileException.WrongPassphrase::class.java) {
            MobileSession.legacySetup(dataDir, legacy.absolutePath, "not-the-pass", "JVM test", fastKdf = true)
        }
        assertFalse(MobileSession.isInitialized(dataDir))

        val (session, imported) = MobileSession.legacySetup(dataDir, legacy.absolutePath, "fixture-alpha-pass", "JVM test", fastKdf = true)
        assertTrue(MobileSession.isInitialized(dataDir))
        assertEquals(2, imported.vaults.size)
        val counts = session.listVaults().map { session.listItems(it.id).size }.sorted()
        assertEquals(listOf(2, 12), counts)

        val again = session.legacyImport(legacy.absolutePath, "fixture-alpha-pass")
        assertEquals(0, again.vaults.size)
        assertEquals(2, again.skipped.size)
        assertThrows(MobileException.WrongPassphrase::class.java) { session.legacyImport(legacy.absolutePath, "nope") }
        session.lock()

        // The device passphrase is the old one now.
        MobileSession.unlockPassphrase(dataDir, "fixture-alpha-pass").lock()
        val after = legacy.walkTopDown().filter { it.isFile }.associate { it.path to it.readBytes().contentHashCode() }
        assertEquals(before, after)
    }
}
