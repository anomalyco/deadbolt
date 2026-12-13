package com.anomaly.deadbolt.state

import uniffi.deadbolt_mobile.MobileAutofillIdentity
import uniffi.deadbolt_mobile.MobileFieldInput
import uniffi.deadbolt_mobile.MobileImportItem
import uniffi.deadbolt_mobile.MobileItemSummary
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.Base64
import java.util.zip.ZipInputStream

/** Where an import is: nothing offered yet, a file's preview, its run, its end. */
enum class ImportPhase { Idle, Preview, Running, Done, Failed }

/** One row of the preview's table: the word readers see, the key that sorts it, its count. */
data class ImportCountRow(val label: String, val key: String, val count: Int)

/**
 * What a file offered, as the preview shows it: counts only. Never a
 * password, note, secret, TOTP or private key.
 */
data class ImportPreviewUi(
    val source: String,
    val totalItems: Int,
    val duplicateCount: Int,
    val kindCounts: List<ImportCountRow>,
    val skipped: List<Pair<String, Int>>,
    val skipDuplicates: Boolean = true,
    val targetVaultId: String = "",
) {
    /** How many the run would create as the switch stands. */
    val importableCount: Int
        get() = if (skipDuplicates) (totalItems - duplicateCount).coerceAtLeast(0) else totalItems
}

/** How far the run has got. */
data class ImportProgressUi(val done: Int, val total: Int)

/** What a finished run did: the source, the vault it landed in, and the tallies. */
data class ImportResultUi(
    val source: String,
    val vaultName: String,
    val imported: Int,
    val skippedDuplicates: Int,
    val failed: Int,
    val firstError: String?,
)

/** The import screen's whole state. */
data class ImportUiState(
    val phase: ImportPhase = ImportPhase.Idle,
    val preview: ImportPreviewUi? = null,
    val progress: ImportProgressUi? = null,
    val result: ImportResultUi? = null,
    val error: String? = null,
)

/**
 * A 1Password .1pux is a ZIP holding `export.data` somewhere inside. This
 * unwraps it without ever holding more than [MAX_IMPORT_BYTES] of entry.
 */
object ImportArchive {
    const val MAX_IMPORT_BYTES = 50 * 1024 * 1024

    /** How many ZIP entries are looked at before the archive is refused. */
    const val MAX_ZIP_ENTRIES = 256

    private const val EXPORT_DATA = "export.data"
    private const val TOO_BIG = "Import file is larger than 50 MB."
    private const val TOO_MANY = "That ZIP archive has too many entries."

    /**
     * The export.data inside a .1pux, or [raw] itself when it isn't a ZIP.
     *
     * A .1pux holds a handful of entries, so an archive with more than
     * [MAX_ZIP_ENTRIES] of them — or whose skipped entries inflate past
     * [MAX_IMPORT_BYTES] — is a bomb and is refused before it is walked.
     */
    fun extractBytes(raw: ByteArray): ByteArray {
        require(raw.isNotEmpty()) { "That file is empty." }
        require(raw.size <= MAX_IMPORT_BYTES) { TOO_BIG }
        if (!isZip(raw)) return raw
        ZipInputStream(ByteArrayInputStream(raw)).use { zip ->
            val chunk = ByteArray(64 * 1024)
            var entries = 0
            var inflated = 0L
            while (true) {
                val entry = zip.nextEntry ?: break
                entries += 1
                if (entries > MAX_ZIP_ENTRIES) throw IllegalArgumentException(TOO_MANY)
                val name = entry.name
                if (name == EXPORT_DATA || name.endsWith("/" + EXPORT_DATA)) return readBounded(zip)
                // Entries before export.data are read only to be skipped, but
                // they still cost memory once inflated: count them all.
                while (true) {
                    val read = zip.read(chunk, 0, chunk.size)
                    if (read < 0) break
                    inflated += read
                    if (inflated > MAX_IMPORT_BYTES) throw IllegalArgumentException(TOO_BIG)
                }
            }
        }
        throw IllegalArgumentException("That ZIP archive doesn't contain a 1Password export.data file.")
    }

    private fun isZip(raw: ByteArray): Boolean =
        raw.size >= 4 && raw[0] == 0x50.toByte() && raw[1] == 0x4B.toByte() &&
            raw[2] == 0x03.toByte() && raw[3] == 0x04.toByte()

    /** Reads [input] to the end, refusing a byte past the cap a zip bomb hides behind. */
    private fun readBounded(input: InputStream): ByteArray {
        val out = ExposeAndWipeBaos()
        val buffer = ByteArray(64 * 1024)
        var allowance = MAX_IMPORT_BYTES + 1
        try {
            while (allowance > 0) {
                val read = input.read(buffer, 0, minOf(allowance, buffer.size))
                if (read < 0) break
                if (read == 0) continue
                out.write(buffer, 0, read)
                allowance -= read
            }
            if (allowance == 0) throw IllegalArgumentException(TOO_BIG)
            require(out.size() > 0) { "That export.data file is empty." }
            return out.toByteArray()
        } finally {
            // An export holds passwords: leave no copy of it in the buffer.
            out.wipe()
            buffer.fill(0)
        }
    }

    /**
     * A [ByteArrayOutputStream] that can hand out its internal buffer so a
     * parse failure does not leave the file's plaintext behind in the heap.
     */
    private class ExposeAndWipeBaos : ByteArrayOutputStream() {
        fun wipe() {
            buf.fill(0)
            reset()
        }
    }
}

/**
 * What the vault already holds, keyed three ways, so a file's items can be
 * counted as duplicates before anything is written. Keys only, never values.
 */
class ImportDuplicateIndex(
    private val passkeyKeys: Set<String>,
    private val loginKeys: Set<String>,
    private val titleKeys: Set<String>,
) {
    companion object {
        fun fromVault(
            identities: List<MobileAutofillIdentity>,
            items: List<MobileItemSummary>,
        ): ImportDuplicateIndex {
            val passkeys = HashSet<String>()
            val logins = HashSet<String>()
            val titles = HashSet<String>()
            for (identity in identities) {
                val rpId = identity.rpId
                val credentialId = identity.credentialId
                if (rpId != null && credentialId != null && credentialId.isNotEmpty()) {
                    passkeys.add(passkeyKey(rpId, credentialId))
                }
                for (domain in identity.domains) {
                    val host = hostOf(domain) ?: continue
                    logins.add(loginKey(host, identity.username.orEmpty()))
                }
            }
            for (item in items) titles.add(titleKey(item.kind, item.label, item.detail))
            return ImportDuplicateIndex(passkeys, logins, titles)
        }
    }

    /** Whether [item] is already in the vault. */
    fun contains(item: MobileImportItem): Boolean {
        val passkey = item.passkey
        if (passkey != null) {
            return passkeyKeys.contains(passkeyKey(passkey.rpId, passkey.credentialId))
        }
        if (item.kind.equals("login", ignoreCase = true)) {
            val username = fieldValue(item, "username")
            for (field in item.fields) {
                if (!field.name.startsWith("url", ignoreCase = true)) continue
                val host = hostOf(field.value) ?: continue
                for (candidate in loginHosts(host)) {
                    if (loginKeys.contains(loginKey(candidate, username))) return true
                }
            }
        }
        return titleKeys.contains(titleKey(item.kind, item.name.orEmpty(), detailOf(item)))
    }
}

private val RELAXED_KINDS = setOf("email", "url", "date", "month", "phone")

/**
 * A second try for an item Rust refused: a field whose value has a format
 * is kept as plain text instead, and a one-time password as a secret, so the
 * item still comes in. Values are untouched.
 */
fun relaxImportFields(fields: List<MobileFieldInput>): List<MobileFieldInput> =
    fields.map { field ->
        val kind = field.kind?.lowercase()
        when {
            kind == "otp" -> field.copy(kind = "secret")
            kind != null && kind in RELAXED_KINDS -> field.copy(kind = "text")
            else -> field
        }
    }

private fun passkeyKey(rpId: String, credentialId: ByteArray): String {
    val encoder = Base64.getUrlEncoder().withoutPadding()
    return rpId.trim().lowercase() + "|" + encoder.encodeToString(credentialId)
}

private fun loginKey(host: String, username: String): String =
    host.trim().lowercase() + "|" + username.trim().lowercase()

private fun titleKey(kind: String, label: String, detail: String?): String =
    kind.lowercase() + "|" + label.lowercase() + "|" + detail.orEmpty().lowercase()

/** A host, then each parent domain: www.github.com, github.com. */
private fun loginHosts(host: String): List<String> {
    val hosts = ArrayList<String>(4)
    var value = host
    while (true) {
        hosts.add(value)
        val dot = value.indexOf('.')
        if (dot < 0) break
        val rest = value.substring(dot + 1)
        if (!rest.contains('.')) break
        value = rest
    }
    return hosts
}

/** The bare host of a URL, lowercased; nothing else. */
private fun hostOf(raw: String): String? {
    var value = raw.trim().lowercase()
    if (value.isEmpty()) return null
    val scheme = value.indexOf("://")
    if (scheme >= 0) value = value.substring(scheme + 3)
    val cut = value.indexOfAny(charArrayOf('/', '?', '#'))
    if (cut >= 0) value = value.substring(0, cut)
    val at = value.lastIndexOf('@')
    if (at >= 0) value = value.substring(at + 1)
    if (value.startsWith("[")) {
        val end = value.indexOf(']')
        if (end > 1) return value.substring(1, end)
    }
    val colon = value.indexOf(':')
    if (colon >= 0) value = value.substring(0, colon)
    return value.ifEmpty { null }
}

private fun fieldValue(item: MobileImportItem, name: String): String =
    item.fields.firstOrNull { it.name.equals(name, ignoreCase = true) }?.value?.trim().orEmpty()

/** A summary's `detail`, as the listing builds it, for the title fallback. */
private fun detailOf(item: MobileImportItem): String = when (item.kind.lowercase()) {
    "login", "passkey", "server" -> fieldValue(item, "username")
    "identity" -> fieldValue(item, "email").ifEmpty { fieldValue(item, "phone") }
    "api", "database" -> fieldValue(item, "username").ifEmpty { fieldValue(item, "type") }
    "ssh" -> fieldValue(item, "comment").ifEmpty { fieldValue(item, "fingerprint") }
    "membership" -> fieldValue(item, "member-name")
    else -> ""
}
