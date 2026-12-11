package com.anomaly.deadbolt.state

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.deadbolt_mobile.MobileAutofillIdentity
import uniffi.deadbolt_mobile.MobileFieldInput
import uniffi.deadbolt_mobile.MobileImportItem
import uniffi.deadbolt_mobile.MobileImportPasskey
import uniffi.deadbolt_mobile.MobileItemSummary
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ImportModelsTest {
    // The .1pux unwrapping.

    @Test
    fun aPuxLendsItsExportData() {
        val data = "{\"items\":[]}".toByteArray()
        assertArrayEquals(data, ImportArchive.extractBytes(zip("export.data" to data)))
    }

    @Test
    fun exportDataIsFoundInsideAFolder() {
        val data = "[]".toByteArray()
        assertArrayEquals(data, ImportArchive.extractBytes(zip("1Password 8.10.1/export.data" to data)))
    }

    @Test
    fun aZipWithoutExportDataIsRefused() {
        val error = assertThrows(IllegalArgumentException::class.java) {
            ImportArchive.extractBytes(zip("other.json" to "{}".toByteArray()))
        }
        assertEquals(
            "That ZIP archive doesn't contain a 1Password export.data file.",
            error.message,
        )
    }

    @Test
    fun aZipWithTooManyEntriesIsRefusedBeforeExportDataIsReached() {
        // A bomb: hundreds of junk entries in front of the real export.data.
        val entries = (0 until ImportArchive.MAX_ZIP_ENTRIES + 20)
            .map { "junk/$it.txt" to "x".toByteArray() }
            .toMutableList()
        entries += "export.data" to "[]".toByteArray()
        val error = assertThrows(IllegalArgumentException::class.java) {
            ImportArchive.extractBytes(zip(*entries.toTypedArray()))
        }
        assertEquals("That ZIP archive has too many entries.", error.message)
    }

    @Test
    fun aZipAtTheEntryCapStillLendsItsExportData() {
        // MAX_ZIP_ENTRIES counts the export.data entry itself.
        val data = "[]".toByteArray()
        val entries = (0 until ImportArchive.MAX_ZIP_ENTRIES - 1)
            .map { "junk/$it.txt" to "x".toByteArray() }
            .toMutableList()
        entries += "export.data" to data
        assertArrayEquals(data, ImportArchive.extractBytes(zip(*entries.toTypedArray())))
    }

    @Test
    fun skippedEntriesCountTowardTheInflatedByteCap() {
        // 140 junk entries of 400 KB each inflate past 50 MB before export.data.
        val chunk = ByteArray(400 * 1024)
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            for (index in 0 until 140) {
                zip.putNextEntry(ZipEntry("junk/" + index + ".bin"))
                zip.write(chunk)
                zip.closeEntry()
            }
            zip.putNextEntry(ZipEntry("export.data"))
            zip.write("[]".toByteArray())
            zip.closeEntry()
        }
        val error = assertThrows(IllegalArgumentException::class.java) {
            ImportArchive.extractBytes(out.toByteArray())
        }
        assertEquals("Import file is larger than 50 MB.", error.message)
    }

    @Test
    fun anythingButAZipIsPassedThrough() {
        val json = "{\"items\":[]}".toByteArray()
        assertArrayEquals(json, ImportArchive.extractBytes(json))
    }

    @Test
    fun anEmptyFileIsRefused() {
        assertThrows(IllegalArgumentException::class.java) { ImportArchive.extractBytes(ByteArray(0)) }
    }

    @Test
    fun aFilePastTheCapIsRefusedBeforeItIsUnzipped() {
        val tooBig = ByteArray(ImportArchive.MAX_IMPORT_BYTES + 1)
        val error = assertThrows(IllegalArgumentException::class.java) {
            ImportArchive.extractBytes(tooBig)
        }
        assertEquals("Import file is larger than 50 MB.", error.message)
    }

    @Test
    fun anEntryPastTheCapIsNotReadWhole() {
        // 50 MB of zeros deflates to a few dozen kilobytes: a zip bomb.
        val bomb = zipBomb("export.data", ImportArchive.MAX_IMPORT_BYTES + 1)
        val error = assertThrows(IllegalArgumentException::class.java) {
            ImportArchive.extractBytes(bomb)
        }
        assertEquals("Import file is larger than 50 MB.", error.message)
    }

    // What the vault already holds.

    @Test
    fun aPasskeyWithTheSameCredentialIsADuplicate() {
        val index = ImportDuplicateIndex.fromVault(
            identities = listOf(identity(rpId = "github.com", credentialId = byteArrayOf(1, 2, 3))),
            items = emptyList(),
        )
        assertTrue(index.contains(passkeyItem("GitHub.com", byteArrayOf(1, 2, 3))))
        assertFalse(index.contains(passkeyItem("github.com", byteArrayOf(4, 5, 6))))
        assertFalse(index.contains(passkeyItem("gitlab.com", byteArrayOf(1, 2, 3))))
    }

    @Test
    fun aLoginOnTheSameSiteForTheSameUsernameIsADuplicate() {
        val index = indexOf(identity(username = "Alice", domains = listOf("github.com")))
        val item = item(
            "login",
            "GitHub",
            listOf(field("url", "https://github.com/login"), field("username", "alice")),
        )
        assertTrue(index.contains(item))
    }

    @Test
    fun aParentDomainCountsAsTheSameSite() {
        val index = indexOf(identity(username = "alice", domains = listOf("github.com")))
        val item = item(
            "login",
            "GitHub",
            listOf(field("url", "https://www.github.com"), field("username", "Alice")),
        )
        assertTrue(index.contains(item))
    }

    @Test
    fun aLoginWithAnotherUsernameIsNotADuplicate() {
        val index = indexOf(identity(username = "alice", domains = listOf("github.com")))
        val item = item(
            "login",
            "GitHub",
            listOf(field("url", "https://github.com"), field("username", "bob")),
        )
        assertFalse(index.contains(item))
    }

    @Test
    fun anItemOfAKindWithNoSiteMatchesByItsTitle() {
        val index = ImportDuplicateIndex.fromVault(
            identities = emptyList(),
            items = listOf(summary("note", "WiFi")),
        )
        assertTrue(index.contains(item("note", "wifi", emptyList())))
    }

    @Test
    fun somethingTheVaultDoesNotHoldIsNotADuplicate() {
        val index = ImportDuplicateIndex.fromVault(
            identities = listOf(identity(username = "alice", domains = listOf("github.com"))),
            items = listOf(summary("note", "WiFi")),
        )
        val item = item(
            "login",
            "Example",
            listOf(field("url", "https://example.com"), field("username", "alice")),
        )
        assertFalse(index.contains(item))
        assertFalse(index.contains(item("note", "Shopping", emptyList())))
    }

    // The retry after Rust refuses a value's format.

    @Test
    fun aOneTimePasswordBecomesASecret() {
        val relaxed = relaxImportFields(listOf(field("otp", "otpauth://totp/x", "otp")))
        assertEquals("secret", relaxed.single().kind)
        assertEquals("otpauth://totp/x", relaxed.single().value)
    }

    @Test
    fun formattedValuesBecomeText() {
        val relaxed = relaxImportFields(
            listOf(
                field("url", "https://example.com", "url"),
                field("email", "a@example.com", "email"),
                field("birthday", "2000-01-01", "date"),
                field("expiry", "2030-01", "month"),
                field("phone", "+1 555 0100", "phone"),
            ),
        )
        assertEquals(listOf("text", "text", "text", "text", "text"), relaxed.map { it.kind })
    }

    @Test
    fun aPasswordStaysASecretAndAnUnkindedFieldStaysUnkinded() {
        val relaxed = relaxImportFields(
            listOf(
                field("password", "hunter2", "secret"),
                field("username", "alice", null),
            ),
        )
        assertEquals("secret", relaxed[0].kind)
        assertEquals("hunter2", relaxed[0].value)
        assertNull(relaxed[1].kind)
    }

    // The counts the preview shows.

    @Test
    fun theSwitchDecidesTheImportableCount() {
        val preview = ImportPreviewUi(
            source = "vault.1pux",
            totalItems = 10,
            duplicateCount = 4,
            kindCounts = listOf(ImportCountRow("Logins", "login", 6)),
            skipped = listOf("archived items" to 2),
        )
        assertEquals(6, preview.importableCount)
        assertEquals(10, preview.copy(skipDuplicates = false).importableCount)
        assertEquals(0, preview.copy(totalItems = 2, duplicateCount = 9).importableCount)
    }

    private fun indexOf(vararg identities: MobileAutofillIdentity) =
        ImportDuplicateIndex.fromVault(identities.toList(), emptyList())

    private fun identity(
        username: String? = "alice",
        rpId: String? = null,
        credentialId: ByteArray? = null,
        domains: List<String> = emptyList(),
    ) = MobileAutofillIdentity(
        vaultId = "vault",
        itemId = "item",
        kind = "login",
        title = "GitHub",
        username = username,
        urls = emptyList(),
        hasTotp = false,
        rpId = rpId,
        credentialId = credentialId,
        userHandle = null,
        domains = domains,
    )

    private fun summary(kind: String, label: String, detail: String? = null) = MobileItemSummary(
        id = "id",
        shortId = "short",
        vaultId = "vault",
        kind = kind,
        label = label,
        detail = detail,
        favorite = false,
        tags = emptyList(),
        deletedAt = null,
        hasTotp = false,
        unconfirmed = false,
        rpUnknown = false,
    )

    private fun item(kind: String, name: String?, fields: List<MobileFieldInput>) = MobileImportItem(
        kind = kind,
        name = name,
        fields = fields,
        favorite = false,
        tags = emptyList(),
        passkey = null,
    )

    private fun passkeyItem(rpId: String, credentialId: ByteArray) = MobileImportItem(
        kind = "passkey",
        name = "GitHub",
        fields = emptyList(),
        favorite = false,
        tags = emptyList(),
        passkey = MobileImportPasskey(
            rpId = rpId,
            userName = "alice",
            userHandle = byteArrayOf(9),
            credentialId = credentialId,
            privateKeyPkcs8 = byteArrayOf(7),
            displayName = null,
            title = null,
        ),
    )

    private fun field(name: String, value: String, kind: String? = null) = MobileFieldInput(name, value, kind)

    private fun zip(vararg entries: Pair<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            for ((name, bytes) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return out.toByteArray()
    }

    private fun zipBomb(name: String, size: Int): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            zip.putNextEntry(ZipEntry(name))
            val chunk = ByteArray(64 * 1024)
            var written = 0
            while (written < size) {
                val take = minOf(chunk.size, size - written)
                zip.write(chunk, 0, take)
                written += take
            }
            zip.closeEntry()
        }
        return out.toByteArray()
    }
}
