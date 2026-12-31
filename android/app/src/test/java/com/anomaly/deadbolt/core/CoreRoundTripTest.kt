package com.anomaly.deadbolt.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.Base64

/**
 * Drives the real Blood core (the host build of pkg/db_ffi, loaded through
 * JNA exactly as on device) through the app's vault layer: create a vault,
 * add an item, lock, unlock from disk, and read it back.
 */
class CoreRoundTripTest {
    @get:Rule val tmp = TemporaryFolder()

    private object PlainBox : SecretBox {
        override fun seal(plain: ByteArray): String = Base64.getEncoder().encodeToString(plain)
        override fun open(sealed: String): ByteArray = Base64.getDecoder().decode(sealed)
    }

    private val passphrase = "correct horse battery staple"

    @Test
    fun createVaultAddItemReadBack() {
        val dir = tmp.newFolder("deadbolt").absolutePath
        assertFalse(MobileSession.isInitialized(dir))

        val session = MobileSession.setup(dir, passphrase, "JVM test", PlainBox, fastKdf = true)
        val created = session.createVault("personal")
        assertEquals(24, created.recoveryKit.trim().split(Regex("\\s+")).size)
        assertTrue(MobileSession.isInitialized(dir))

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
        val reopened = MobileSession.unlockPassphrase(dir, passphrase, PlainBox, fastKdf = true)
        val vault = reopened.listVaults().single()
        assertEquals("personal", vault.name)
        val summary = reopened.listItems(vault.id).single()
        assertEquals(itemId, summary.id)
        assertEquals("GitHub", summary.label)
        assertEquals("dax", summary.detail)
        assertTrue(summary.favorite)
        assertTrue(summary.hasTotp)
        assertEquals(listOf("work"), summary.tags)

        val item = reopened.getItem(vault.id, itemId)
        fun field(name: String) = item.fields.firstOrNull { it.name == name }?.value
        assertEquals("login", item.kind)
        assertEquals("hunter2", field("password"))
        assertEquals("https://github.com", field("url"))
        assertEquals("JBSWY3DPEHPK3PXP", field("totp_seed"))
        assertEquals("recovery codes in the safe", field("notes"))
        assertEquals("otp", item.fields.first { it.name == "totp_seed" }.kind)

        // RFC 6238 SHA-1 vector secret at t=59 with a 6-digit code.
        val totp = MobileSession.totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59L)
        assertEquals("287082", totp.code)

        reopened.updateItem(vault.id, itemId, null, listOf(MobileFieldInput("password", "hunter3")), listOf("notes"))
        val edited = reopened.getItem(vault.id, itemId)
        assertEquals("hunter3", edited.fields.first { it.name == "password" }.value)
        assertTrue(edited.fields.none { it.name == "notes" })

        reopened.deleteItem(vault.id, itemId)
        assertTrue(reopened.listItems(vault.id).isEmpty())
        reopened.lock()
    }

    @Test
    fun wrongPassphraseIsRefused() {
        val dir = tmp.newFolder("deadbolt").absolutePath
        MobileSession.setup(dir, passphrase, "JVM test", PlainBox, fastKdf = true).apply {
            createVault("personal")
            lock()
        }
        assertThrows(MobileException.WrongPassphrase::class.java) {
            MobileSession.unlockPassphrase(dir, "not it", PlainBox, fastKdf = true)
        }
        assertTrue(File(dir, "vaults").listFiles()!!.single().readText().contains("state_blob"))
    }

    @Test
    fun generatorsAndSchemasComeFromTheCore() {
        assertEquals(20, MobileSession.generatePassword(20, symbols = true).length)
        assertEquals(5, MobileSession.generatePassphrase(5).split("-").size)
        val login = MobileSession.itemSchemas().first { it.kind == "login" }
        assertTrue(login.fields.any { it.name == "totp_seed" && it.kind == "otp" })
    }
}
