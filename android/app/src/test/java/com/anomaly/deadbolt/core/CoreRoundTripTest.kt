package com.anomaly.deadbolt.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Drives the real Blood core (the host build of pkg/db_ffi, loaded through JNA exactly
 * as on device) through the app's vault layer: set up the device, create a vault, add
 * an item, lock, unlock from disk, and read it back.
 */
class CoreRoundTripTest {
    @get:Rule val tmp = TemporaryFolder()

    private val passphrase = "correct horse battery staple"

    @Test
    fun createVaultAddItemReadBack() {
        val dir = tmp.newFolder("deadbolt").absolutePath
        assertFalse(MobileSession.isInitialized(dir))

        val session = MobileSession.setup(dir, passphrase, "JVM test", fastKdf = true)
        val created = session.createVault("personal")
        assertEquals(24, created.recoveryKit.trim().split(Regex("\\s+")).size)
        assertTrue(MobileSession.isInitialized(dir))
        assertEquals("JVM test", session.deviceName())

        val itemId = session.createItem(
            created.vault.id,
            "login",
            "GitHub",
            listOf(
                MobileFieldInput("username", "dax"),
                MobileFieldInput("password", "hunter2"),
                MobileFieldInput("url", "https://github.com"),
                MobileFieldInput("totp_seed", "JBSWY3DPEHPK3PXP"),
                MobileFieldInput("notes", "recovery codes in the safe"),
            ),
            favorite = true,
            tags = listOf("work"),
        )
        session.lock()

        // Everything below comes back from disk through Argon2id and the core.
        val reopened = MobileSession.unlockPassphrase(dir, passphrase)
        val vault = reopened.listVaults().single()
        assertEquals("personal", vault.name)
        assertTrue(vault.isDefault)
        assertEquals(1, vault.members)
        val summary = reopened.listItems(vault.id).single()
        assertEquals(itemId, summary.id)
        assertEquals("GitHub", summary.label)
        assertEquals("dax", summary.detail)
        assertEquals(listOf("https://github.com"), summary.urls)
        assertTrue(summary.favorite)
        assertTrue(summary.hasTotp)
        assertEquals(listOf("work"), summary.tags)
        assertEquals(listOf(summary), reopened.listItems(null, words = listOf("github.com")))

        val item = reopened.getItem(vault.id, itemId)
        fun field(name: String) = item.fields.firstOrNull { it.name == name }?.value
        assertEquals("login", item.kind)
        assertEquals("hunter2", field("password"))
        assertEquals("https://github.com", field("url"))
        assertEquals("JBSWY3DPEHPK3PXP", field("totp_seed"))
        assertEquals("recovery codes in the safe", field("notes"))
        assertEquals("otp", item.fields.first { it.name == "totp_seed" }.kind)
        assertEquals("secret", item.fields.first { it.name == "password" }.kind)
        assertEquals(6, reopened.itemTotp(vault.id, itemId)!!.code.length)

        // RFC 6238 SHA-1 vector secret at t=59 with a 6-digit code.
        val totp = MobileSession.totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59L)
        assertEquals("287082", totp.code)

        reopened.updateItem(vault.id, itemId, null, listOf(MobileFieldInput("password", "hunter3")), listOf("notes"), addTags = listOf("dev"))
        val edited = reopened.getItem(vault.id, itemId)
        assertEquals("hunter3", edited.fields.first { it.name == "password" }.value)
        assertTrue(edited.fields.none { it.name == "notes" })
        assertEquals(setOf("work", "dev"), edited.tags.toSet())

        val card = reopened.createItem(
            vault.id, "credit_card", null,
            listOf(MobileFieldInput("cardholder", "Dax"), MobileFieldInput("number", "4111111111111111")),
            favorite = false, tags = emptyList(),
        )
        assertEquals("credit_card", reopened.getItem(vault.id, card).kind)

        reopened.deleteItem(vault.id, itemId)
        assertEquals(listOf(card), reopened.listItems(vault.id).map { it.id })

        reopened.renameVault(vault.id, "home")
        assertEquals("home", reopened.listVaults().single().name)
        reopened.lock()
        assertThrows(MobileException.Locked::class.java) { reopened.listVaults() }
    }

    @Test
    fun wrongPassphraseIsRefused() {
        val dir = tmp.newFolder("deadbolt").absolutePath
        MobileSession.setup(dir, passphrase, "JVM test", fastKdf = true).apply {
            createVault("personal")
            lock()
        }
        assertThrows(MobileException.WrongPassphrase::class.java) {
            MobileSession.unlockPassphrase(dir, "not it at all")
        }
        assertThrows(MobileException.AlreadyInitialized::class.java) {
            MobileSession.setup(dir, passphrase, "again", fastKdf = true)
        }
    }

    @Test
    fun pairingHandlesWorkWithoutANetwork() {
        val dir = tmp.newFolder("deadbolt").absolutePath
        val session = MobileSession.setup(dir, passphrase, "JVM test", fastKdf = true)
        val p = session.beginPairing()
        assertEquals(null, session.pairingCode(p))
        session.cancelPairing(p)
        session.endPairing(p)
        assertThrows(MobileException.NotFound::class.java) { session.pairingCode(p) }
        // A one-device vault has nobody to sync with; the core says so without dialing.
        val vault = session.createVault("solo").vault
        assertEquals("No other devices in this vault", session.sync(vault.id))
        assertThrows(MobileException::class.java) { session.joinVault("not a code", "x") }
        session.lock()
    }

    @Test
    fun generatorsAndSchemasComeFromTheCore() {
        assertEquals(20, MobileSession.generatePassword(20, symbols = true).length)
        assertEquals(5, MobileSession.generatePassphrase(5).split("-").size)
        val login = MobileSession.itemSchemas().first { it.kind == "login" }
        assertTrue(login.fields.any { it.name == "totp_seed" && it.kind == "otp" })
    }
}
