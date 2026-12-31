package com.anomaly.deadbolt.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom

/** Seals the per-vault secret key at rest (Android Keystore on device, plain in JVM tests). */
interface SecretBox {
    fun seal(plain: ByteArray): String
    fun open(sealed: String): ByteArray
}

/**
 * This device's vaults on top of the stateless Blood engine. Each vault is one
 * file, `<dataDir>/vaults/<id>.json`, holding its name, its sealed secret key
 * and the engine's encrypted state blob. Unlocking runs Argon2id once per vault
 * and keeps only the derived unlock keys; every write re-seals the blob under a
 * fresh nonce and replaces the file atomically.
 */
class MobileSession private constructor(
    private val dataDir: File,
    private val box: SecretBox,
    private var passphrase: String?,
    private val fastKdf: Boolean,
) {
    private class Open(
        val id: String,
        var name: String,
        var blob: String,
        var unlockKey: String,
        var items: List<MobileItemSummary>,
    )

    private val vaults = LinkedHashMap<String, Open>()
    private val random = SecureRandom()

    // ------------------------------------------------------------------ vaults

    @Synchronized
    fun createVault(name: String): MobileVaultCreated {
        val pw = passphrase ?: throw MobileException.Locked()
        val res = Core.call(
            "vault_init",
            mapOf("password" to pw, "rand_hex" to randomHex(INIT_RAND_LEN), "fast_kdf" to fastKdf),
        )
        val id = res.getString("vault_id")
        val secret = hexToBytes(res.getString("secret_key"))
        val sealed = try { box.seal(secret) } finally { secret.fill(0) }
        val open = Open(id, name.trim().ifBlank { "Personal" }, res.getString("state_blob"), res.getString("unlock_key_hex"), emptyList())
        writeVault(open, sealed)
        vaults[id] = open
        if (defaultVaultId() == null) setDefaultVault(id)
        return MobileVaultCreated(info(open), res.getString("recovery_words"))
    }

    @Synchronized
    fun listVaults(): List<MobileVaultInfo> = vaults.values.map(::info).sortedBy { it.name.lowercase() }

    @Synchronized
    fun renameVault(vaultId: String, name: String) {
        val v = open(vaultId)
        v.name = name.trim().ifBlank { return }
        persist(v)
    }

    @Synchronized
    fun setDefaultVault(vaultId: String) {
        val device = readDevice(dataDir)
        device.put("default_vault", vaultId)
        atomicWrite(File(dataDir, DEVICE_FILE), device.toString())
    }

    /** Removes the vault and its items from this device for good. */
    @Synchronized
    fun deleteVault(vaultId: String) {
        open(vaultId)
        vaults.remove(vaultId)
        vaultFile(dataDir, vaultId).delete()
        if (defaultVaultId() == vaultId) vaults.keys.firstOrNull()?.let(::setDefaultVault)
    }

    fun deviceName(): String = readDevice(dataDir).optString("name", "")

    private fun defaultVaultId(): String? = readDevice(dataDir).optString("default_vault", "").ifBlank { null }

    private fun info(v: Open) = MobileVaultInfo(v.id, v.name, v.id == defaultVaultId(), v.items.size)

    // ------------------------------------------------------------------- items

    @Synchronized
    fun listItems(
        vaultId: String?,
        words: List<String> = emptyList(),
        kind: String? = null,
        tags: List<String> = emptyList(),
        favoritesOnly: Boolean = false,
    ): List<MobileItemSummary> {
        val source = if (vaultId == null) vaults.values.flatMap { it.items } else open(vaultId).items
        val needles = words.map { it.lowercase() }.filter { it.isNotBlank() }
        return source.filter { item ->
            (kind == null || item.kind == kind) &&
                tags.all { it in item.tags } &&
                (!favoritesOnly || item.favorite) &&
                needles.all { needle ->
                    item.label.lowercase().contains(needle) ||
                        item.detail?.lowercase()?.contains(needle) == true ||
                        item.urls.any { it.lowercase().contains(needle) } ||
                        item.tags.any { it.lowercase().contains(needle) }
                }
        }.sortedWith(compareByDescending<MobileItemSummary> { it.favorite }.thenBy { it.label.lowercase() })
    }

    @Synchronized
    fun listTags(vaultId: String?): List<MobileTagCount> =
        listItems(vaultId).flatMap { it.tags }.groupingBy { it }.eachCount()
            .map { (tag, count) -> MobileTagCount(tag, count.toUInt()) }
            .sortedBy { it.tag.lowercase() }

    @Synchronized
    fun getItem(vaultId: String?, itemId: String): MobileItemDetail {
        val v = vaultFor(vaultId, itemId)
        val res = Core.call("vault_get", mapOf("state_blob" to v.blob, "unlock_key_hex" to v.unlockKey, "id" to itemId))
        return ItemMapping.detail(v.id, res)
    }

    @Synchronized
    fun createItem(
        vaultId: String?,
        kind: String,
        name: String?,
        fields: List<MobileFieldInput>,
        favorite: Boolean,
        tags: List<String>,
    ): String {
        val v = vaultFor(vaultId, null)
        val id = randomHex(16)
        val req = ItemMapping.engineFields(kind, name, fields.associate { it.name to it.value })
        req["item_id_hex"] = id
        req["favorite"] = favorite
        req["tags"] = JSONArray(tags.map { it.trim() }.filter { it.isNotEmpty() }.distinct())
        write(v, "vault_add", req)
        return id
    }

    @Synchronized
    fun updateItem(
        vaultId: String?,
        itemId: String,
        name: String?,
        setFields: List<MobileFieldInput>,
        unsetFields: List<String>,
        favorite: Boolean? = null,
        addTags: List<String> = emptyList(),
        removeTags: List<String> = emptyList(),
    ) {
        val current = getItem(vaultId, itemId)
        val values = LinkedHashMap<String, String>()
        current.fields.forEach { values[it.name] = it.value }
        unsetFields.forEach { values.remove(it) }
        setFields.forEach { values[it.name] = it.value }
        val req = ItemMapping.engineFields(current.kind, name ?: current.name, values)
        req.remove("template")
        req["id"] = itemId
        if (favorite != null) req["favorite"] = favorite
        if (addTags.isNotEmpty() || removeTags.isNotEmpty()) {
            val tags = (current.tags + addTags.map { it.trim() }.filter { it.isNotEmpty() }).distinct() - removeTags.toSet()
            req["tags"] = JSONArray(tags)
        }
        write(open(current.vaultId), "vault_edit", req)
    }

    @Synchronized
    fun deleteItem(vaultId: String?, itemId: String) {
        val v = vaultFor(vaultId, itemId)
        write(v, "vault_delete", mutableMapOf("id" to itemId))
    }

    /** The item's current one-time code, or null when it has none. */
    @Synchronized
    fun itemTotp(vaultId: String?, itemId: String, nowSecs: Long = System.currentTimeMillis() / 1000L): MobileTotp? {
        val seed = getItem(vaultId, itemId).fields.firstOrNull { it.kind == "otp" && it.value.isNotBlank() }?.value
            ?: return null
        return totp(seed, nowSecs)
    }

    // ------------------------------------------------------------------- state

    /** The passphrase this session was opened with, for sealing biometric unlock. Wipe after use. */
    @Synchronized
    fun passphraseBytes(): ByteArray = (passphrase ?: throw MobileException.Locked()).toByteArray(Charsets.UTF_8)

    @Synchronized
    fun lock() {
        passphrase = null
        vaults.clear()
    }

    private fun open(vaultId: String): Open = vaults[vaultId] ?: throw MobileException.NotFound("No such vault.")

    private fun vaultFor(vaultId: String?, itemId: String?): Open {
        if (passphrase == null) throw MobileException.Locked()
        if (vaultId != null) return open(vaultId)
        if (itemId != null) vaults.values.firstOrNull { v -> v.items.any { it.id == itemId } }?.let { return it }
        return defaultVaultId()?.let { vaults[it] } ?: vaults.values.firstOrNull()
            ?: throw MobileException.NotFound("Create a vault first.")
    }

    private fun write(v: Open, op: String, fields: MutableMap<String, Any?>) {
        fields["state_blob"] = v.blob
        fields["unlock_key_hex"] = v.unlockKey
        fields["nonce_hex"] = randomHex(24)
        fields["now_ms"] = System.currentTimeMillis()
        val res = Core.call(op, fields)
        v.blob = res.getString("state_blob")
        persist(v)
        refresh(v)
    }

    private fun refresh(v: Open) {
        val res = Core.call("vault_unlock_list", mapOf("state_blob" to v.blob, "unlock_key_hex" to v.unlockKey))
        v.items = ItemMapping.summaries(v.id, res.getJSONArray("items"))
    }

    private fun persist(v: Open) {
        val existing = JSONObject(vaultFile(dataDir, v.id).readText())
        writeVault(v, existing.getString("secret_key"))
    }

    private fun writeVault(v: Open, sealedSecret: String) {
        val json = JSONObject()
            .put("id", v.id)
            .put("name", v.name)
            .put("secret_key", sealedSecret)
            .put("state_blob", v.blob)
        atomicWrite(vaultFile(dataDir, v.id), json.toString())
    }

    private fun randomHex(n: Int): String {
        val bytes = ByteArray(n)
        random.nextBytes(bytes)
        return try { bytesToHex(bytes) } finally { bytes.fill(0) }
    }

    companion object {
        private const val INIT_RAND_LEN = 288
        private const val DEVICE_FILE = "device.json"
        private const val VAULTS_DIR = "vaults"

        /** True once this device holds at least one vault. */
        fun isInitialized(dataDir: String): Boolean = vaultFiles(File(dataDir)).isNotEmpty()

        /** First run: remembers the device name and holds [passphrase] for the first [createVault]. */
        fun setup(dataDir: String, passphrase: String, deviceName: String, box: SecretBox, fastKdf: Boolean = false): MobileSession {
            val dir = File(dataDir)
            if (isInitialized(dataDir)) throw MobileException.AlreadyInitialized()
            if (passphrase.isEmpty()) throw MobileException.InvalidInput("Choose a passphrase.")
            dir.mkdirs()
            val device = readDevice(dir).put("name", deviceName.trim().ifBlank { "Android device" })
            atomicWrite(File(dir, DEVICE_FILE), device.toString())
            return MobileSession(dir, box, passphrase, fastKdf)
        }

        /**
         * Opens every vault on this device with [passphrase]. The default vault
         * must open; a vault sealed under another passphrase stays closed.
         */
        fun unlockPassphrase(dataDir: String, passphrase: String, box: SecretBox, fastKdf: Boolean = false): MobileSession {
            val dir = File(dataDir)
            val files = vaultFiles(dir)
            if (files.isEmpty()) throw MobileException.NotInitialized()
            val session = MobileSession(dir, box, passphrase, fastKdf)
            var wrong = 0
            for (file in files) {
                val json = JSONObject(file.readText())
                val secret = box.open(json.getString("secret_key"))
                val res = try {
                    Core.call(
                        "vault_unlock_list",
                        mapOf(
                            "state_blob" to json.getString("state_blob"),
                            "password" to passphrase,
                            "secret_key" to bytesToHex(secret),
                        ),
                    )
                } catch (e: MobileException.WrongPassphrase) {
                    wrong += 1
                    continue
                } finally {
                    secret.fill(0)
                }
                val id = json.getString("id")
                session.vaults[id] = Open(
                    id, json.getString("name"), json.getString("state_blob"), res.getString("unlock_key_hex"),
                    ItemMapping.summaries(id, res.getJSONArray("items")),
                )
            }
            if (session.vaults.isEmpty() || (wrong > 0 && session.defaultVaultId()?.let { it !in session.vaults } != false)) {
                session.lock()
                throw MobileException.WrongPassphrase()
            }
            return session
        }

        /** A password from the core generator (`len` 4..128). */
        fun generatePassword(length: Int, symbols: Boolean): String =
            Core.call(
                "gen_password",
                mapOf("rand_hex" to freshHex(64), "len" to length.coerceIn(4, 128), "symbols" to symbols),
            ).getString("password")

        fun generatePassphrase(words: Int): String =
            Core.call("gen_passphrase", mapOf("rand_hex" to freshHex(64), "words" to words.coerceIn(2, 12)))
                .getString("passphrase")

        fun parseOtpUri(raw: String): MobileParsedOtp {
            val res = Core.call("totp_parse_uri", mapOf("uri" to raw))
            val label = res.optString("label", "")
            return MobileParsedOtp(
                uri = raw,
                issuer = res.optString("issuer", "").ifBlank { null },
                account = label.substringAfter(':', label).trim().ifBlank { null },
                digits = res.optInt("digits", 6).toUInt(),
                period = res.optLong("period", 30).toULong(),
            )
        }

        /** A code from an `otpauth://` URI or a bare base32 secret. */
        fun totp(seed: String, nowSecs: Long): MobileTotp {
            val trimmed = seed.trim()
            val res = if (trimmed.startsWith("otpauth://", ignoreCase = true)) {
                Core.call("totp_from_uri", mapOf("uri" to trimmed, "unix_secs" to nowSecs))
            } else {
                Core.call("totp_code", mapOf("secret_base32" to trimmed.replace(" ", "").uppercase(), "unix_secs" to nowSecs))
            }
            val period = res.optLong("period", 30)
            val remaining = res.getLong("remaining_secs")
            return MobileTotp(
                code = res.getString("code"),
                period = period.toUInt(),
                validUntil = (nowSecs + remaining).toULong(),
                remainingMs = (remaining * 1000L).toULong(),
            )
        }

        fun itemSchemas(): List<MobileItemSchema> = ItemMapping.schemas(Core.call("templates_list").getJSONArray("templates"))

        /** Parses an export (1Password CSV/1PUX, Chrome, Bitwarden, generic CSV) in memory. */
        fun parseImport(data: ByteArray): MobileImportPlan =
            ItemMapping.importPlan(Core.call("import_parse", mapOf("data_utf8" to String(data, Charsets.UTF_8))))

        fun checkPassphraseStrength(passphrase: String): MobilePassphraseCheck {
            val words = passphrase.trim().split(Regex("[\\s\\-_.]+")).count { it.isNotEmpty() }
            val classes = listOf(Regex("[a-z]"), Regex("[A-Z]"), Regex("[0-9]"), Regex("[^a-zA-Z0-9]"))
                .count { it.containsMatchIn(passphrase) }
            val score = when {
                passphrase.length >= 20 || (words >= 5 && passphrase.length >= 20) -> 4
                passphrase.length >= 14 && (words >= 4 || classes >= 3) -> 3
                passphrase.length >= 12 -> 2
                passphrase.length >= 8 -> 1
                else -> 0
            }
            val summary = when (score) {
                0 -> "Too short. Use at least 12 characters."
                1 -> "Weak. Longer is stronger: try four or more random words."
                2 -> "Fair. A few more words would make it strong."
                3 -> "Strong."
                else -> "Very strong."
            }
            return MobilePassphraseCheck(valid = score >= 2, score = score.toUByte(), summary = summary)
        }

        private fun freshHex(n: Int): String {
            val bytes = ByteArray(n)
            SecureRandom().nextBytes(bytes)
            return try { bytesToHex(bytes) } finally { bytes.fill(0) }
        }

        private fun vaultFile(dir: File, id: String) = File(File(dir, VAULTS_DIR), "$id.json")

        private fun vaultFiles(dir: File): List<File> =
            File(dir, VAULTS_DIR).listFiles { f -> f.isFile && f.name.endsWith(".json") }?.sortedBy { it.name } ?: emptyList()

        private fun readDevice(dir: File): JSONObject {
            val f = File(dir, DEVICE_FILE)
            return if (f.isFile) JSONObject(f.readText()) else JSONObject()
        }

        internal fun atomicWrite(target: File, text: String) {
            target.parentFile?.mkdirs()
            val tmp = File(target.parentFile, target.name + ".tmp")
            tmp.outputStream().use { out ->
                out.write(text.toByteArray(Charsets.UTF_8))
                out.fd.sync()
            }
            if (!tmp.renameTo(target)) {
                tmp.delete()
                throw MobileException.Internal("Couldn't save the vault.")
            }
        }

        internal fun bytesToHex(bytes: ByteArray): String {
            val sb = StringBuilder(bytes.size * 2)
            for (b in bytes) {
                val v = b.toInt() and 0xff
                sb.append(HEX[v ushr 4]).append(HEX[v and 0x0f])
            }
            return sb.toString()
        }

        internal fun hexToBytes(hex: String): ByteArray {
            require(hex.length % 2 == 0)
            return ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        }

        private val HEX = "0123456789abcdef".toCharArray()
    }
}
