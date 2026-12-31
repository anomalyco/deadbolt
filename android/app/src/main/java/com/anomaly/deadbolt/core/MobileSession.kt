package com.anomaly.deadbolt.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * This device's vaults in the Blood core (`pkg/db_mobile`). One passphrase opens the
 * device keyring (`<dataDir>/device`), which holds every vault's random password and
 * secret key; the core keeps the unlocked session behind an opaque handle. Item lists
 * are cached per vault here and refreshed after every write, sync and pairing.
 *
 * Sync and pairing run over blood-p2p (relay p2p.anoma.ly by default): [sync] dials every
 * other member for one round, [listen] answers their rounds while the app is open, and
 * [hostPairing] shows a four-word code another device joins with [joinVault].
 */
class MobileSession private constructor(
    private val handle: String,
    private var passphrase: String?,
) {
    private val items = HashMap<String, List<MobileItemSummary>>()

    // ------------------------------------------------------------------ vaults

    @Synchronized
    fun createVault(name: String): MobileVaultCreated {
        val res = call("vault_create", "name" to name.trim().ifBlank { "personal" }) as JSONObject
        val words = res.getJSONArray("recovery_words")
        val kit = (0 until words.length()).joinToString(" ") { words.getString(it) }
        val created = MobileVaultCreated(ItemMapping.vault(res.getJSONObject("vault"), 0), kit)
        items[created.vault.id] = emptyList()
        return created
    }

    @Synchronized
    fun listVaults(): List<MobileVaultInfo> {
        val arr = call("vaults") as JSONArray
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            ItemMapping.vault(o, cached(o.getString("id")).size)
        }.sortedBy { it.name.lowercase() }
    }

    @Synchronized
    fun renameVault(vaultId: String, name: String) {
        val n = name.trim().ifBlank { return }
        call("vault_rename", "vault" to vaultId, "name" to n)
    }

    @Synchronized
    fun setDefaultVault(vaultId: String) {
        call("vault_set_default", "vault" to vaultId)
    }

    /** Removes the vault and its items from this device; other devices keep their copies. */
    @Synchronized
    fun deleteVault(vaultId: String) {
        call("vault_forget", "vault" to vaultId)
        items.remove(vaultId)
    }

    fun deviceName(): String = call("device_name") as String

    // ------------------------------------------------------------------- items

    @Synchronized
    fun listItems(
        vaultId: String?,
        words: List<String> = emptyList(),
        kind: String? = null,
        tags: List<String> = emptyList(),
        favoritesOnly: Boolean = false,
    ): List<MobileItemSummary> {
        val source = if (vaultId == null) vaultIds().flatMap(::cached) else cached(vaultId)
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
        return ItemMapping.detail(call("item_get", "vault" to v, "id" to itemId) as JSONObject)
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
        val title = ItemMapping.title(kind, name, fields.associate { it.name to it.value })
        val res = call(
            "item_create",
            "vault" to v,
            "kind" to kind,
            "title" to title,
            "fields" to ItemMapping.fieldInputs(kind, fields.filter { it.value.isNotEmpty() }),
            "tags" to JSONArray(tags.map { it.trim() }.filter { it.isNotEmpty() }.distinct()),
            "favorite" to favorite,
        ) as JSONObject
        items.remove(v)
        return res.getString("id")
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
        val fields = mutableMapOf<String, Any?>(
            "vault" to current.vaultId,
            "id" to itemId,
            "set_fields" to ItemMapping.fieldInputs(current.kind, setFields),
            "unset_fields" to JSONArray(unsetFields),
        )
        name?.trim()?.ifBlank { null }?.let { fields["title"] = it }
        favorite?.let { fields["favorite"] = it }
        if (addTags.isNotEmpty() || removeTags.isNotEmpty()) {
            val next = (current.tags + addTags.map { it.trim() }.filter { it.isNotEmpty() }).distinct() - removeTags.toSet()
            fields["tags"] = JSONArray(next)
        }
        callMap("item_update", fields)
        items.remove(current.vaultId)
    }

    /** Moves the item to the vault's trash; the trash syncs like any other change. */
    @Synchronized
    fun deleteItem(vaultId: String?, itemId: String) {
        val v = vaultFor(vaultId, itemId)
        call("item_trash", "vault" to v, "id" to itemId)
        items.remove(v)
    }

    /** The item's current one-time code, or null when it has none. */
    @Synchronized
    fun itemTotp(vaultId: String?, itemId: String, nowSecs: Long = System.currentTimeMillis() / 1000L): MobileTotp? {
        val seed = getItem(vaultId, itemId).fields.firstOrNull { it.kind == "otp" && it.value.isNotBlank() }?.value
            ?: return null
        return totp(seed, nowSecs)
    }

    // ------------------------------------------------------------ sync / pairing

    /**
     * One blood-p2p sync round for [vaultId] with every other device in it. Returns the
     * core's one-line outcome ("Synced", "Your other devices are offline", ...). The core
     * holds the session for the round, so other calls wait on this session's lock.
     */
    @Synchronized
    fun sync(vaultId: String, relay: String = "", timeoutMs: Long = 15_000): String {
        val msg = call("sync", "vault" to vaultId, "relay" to relay, "timeout_ms" to timeoutMs) as String
        items.remove(vaultId)
        return msg
    }

    /** Starts a pairing; pass it to [hostPairing] or [joinVault], then [endPairing]. */
    fun beginPairing(): MobilePairing = MobilePairing((Core.mobile("pair_begin") as JSONObject).getString("pair"))

    /**
     * Hosts one pairing for [vaultId]: blocks until another device joins with the
     * four-word code ([pairingCode] has it within a second or two), the pairing is
     * cancelled ([cancelPairing] throws [MobileException.Cancelled] here), or it times out.
     */
    fun hostPairing(vaultId: String, pairing: MobilePairing, relay: String = "", timeoutMs: Long = 300_000): String {
        val msg = call("pair_host", "vault" to vaultId, "pair" to pairing.handle, "relay" to relay, "timeout_ms" to timeoutMs) as String
        synchronized(this) { items.remove(vaultId) }
        return msg
    }

    /**
     * Answers other devices' sync rounds for [vaultId] (they dial with [sync]) until
     * [timeoutMs] passes or [cancelPairing] on [pairing]. Blocks; run it off the main thread.
     */
    fun listen(vaultId: String, pairing: MobilePairing, relay: String = "", timeoutMs: Long = 60_000): String {
        val msg = call("pair_listen", "vault" to vaultId, "pair" to pairing.handle, "relay" to relay, "timeout_ms" to timeoutMs) as String
        synchronized(this) { items.remove(vaultId) }
        return msg
    }

    /** The host's four-word code, or null until the relay has it. Safe from any thread. */
    fun pairingCode(pairing: MobilePairing): String? =
        (Core.mobile("pair_poll", mapOf("pair" to pairing.handle)) as JSONObject).optString("code", "").ifBlank { null }

    fun cancelPairing(pairing: MobilePairing) {
        runCatching { Core.mobile("pair_cancel", mapOf("pair" to pairing.handle)) }
    }

    fun endPairing(pairing: MobilePairing) {
        runCatching { Core.mobile("pair_end", mapOf("pair" to pairing.handle)) }
    }

    /** Joins the vault another device is hosting with [code] and adds it to this device. */
    fun joinVault(code: String, name: String, relay: String = ""): MobileVaultInfo {
        val pairing = beginPairing()
        try {
            val res = call("pair_join", "pair" to pairing.handle, "code" to code.trim(), "name" to name.trim(), "relay" to relay) as JSONObject
            return ItemMapping.vault(res, 0)
        } finally {
            endPairing(pairing)
        }
    }

    // ------------------------------------------------------- the old Deadbolt app

    /** Brings the old app's vaults (its store in [legacyDir]) into this device, skipping ones brought over before. */
    @Synchronized
    fun legacyImport(legacyDir: String, passphrase: String): MobileLegacyImport =
        legacyResult(call("legacy_import", "legacy_dir" to legacyDir, "legacy_shared_dir" to "", "passphrase" to passphrase) as JSONObject)

    /**
     * Looks for other devices that brought over the same old vault as [vaultId] and merges
     * with them. Blocks up to [timeoutMs]; run it off the main thread. Returns the vault when
     * this device joined the other copy (its id is the other device's from then on), else null.
     */
    fun legacyListen(vaultId: String, relay: String = "", timeoutMs: Long = 60_000): MobileVaultInfo? {
        val res = call("legacy_listen", "vault" to vaultId, "relay" to relay, "timeout_ms" to timeoutMs) as JSONObject
        if (!res.optBoolean("joined", false)) return null
        synchronized(this) { items.remove(vaultId) }
        return ItemMapping.vault(res.getJSONObject("vault"), 0)
    }

    // ------------------------------------------------------------------- state

    /** The passphrase this session was opened with, for sealing biometric unlock. Wipe after use. */
    @Synchronized
    fun passphraseBytes(): ByteArray = (passphrase ?: throw MobileException.Locked()).toByteArray(Charsets.UTF_8)

    @Synchronized
    fun lock() {
        if (passphrase == null) return
        passphrase = null
        items.clear()
        runCatching { Core.mobile("lock", mapOf("session" to handle)) }
    }

    private fun call(op: String, vararg fields: Pair<String, Any?>): Any? = callMap(op, mapOf(*fields))

    private fun callMap(op: String, fields: Map<String, Any?>): Any? {
        if (passphrase == null) throw MobileException.Locked()
        return Core.mobile(op, fields + ("session" to handle))
    }

    private fun vaultIds(): List<String> {
        val arr = call("vaults") as JSONArray
        return (0 until arr.length()).map { arr.getJSONObject(it).getString("id") }
    }

    private fun cached(vaultId: String): List<MobileItemSummary> = items.getOrPut(vaultId) {
        val arr = call("items", "vault" to vaultId) as JSONArray
        (0 until arr.length()).map { ItemMapping.summary(arr.getJSONObject(it)) }
    }

    private fun vaultFor(vaultId: String?, itemId: String?): String {
        if (passphrase == null) throw MobileException.Locked()
        if (vaultId != null) return vaultId
        val arr = call("vaults") as JSONArray
        val all = (0 until arr.length()).map { arr.getJSONObject(it) }
        if (itemId != null) all.firstOrNull { v -> cached(v.getString("id")).any { it.id == itemId } }?.let { return it.getString("id") }
        return (all.firstOrNull { it.optBoolean("is_default") } ?: all.firstOrNull())?.getString("id")
            ?: throw MobileException.NotFound("Create a vault first.")
    }

    companion object {
        private fun privateDir(dataDir: String) = File(dataDir, "device").absolutePath
        private fun sharedDir(dataDir: String) = File(dataDir, "shared").absolutePath

        /** True once this device has a keyring. */
        fun isInitialized(dataDir: String): Boolean =
            Core.mobile("device_initialized", mapOf("private_dir" to privateDir(dataDir))) as Boolean

        /** First run: creates this device's keyring under [passphrase]. Add a vault next. */
        fun setup(dataDir: String, passphrase: String, deviceName: String, fastKdf: Boolean = false): MobileSession {
            val res = Core.mobile(
                "device_setup",
                mapOf(
                    "private_dir" to privateDir(dataDir),
                    "shared_dir" to sharedDir(dataDir),
                    "passphrase" to passphrase,
                    "device_name" to deviceName.trim().ifBlank { "Android device" },
                    "fast_kdf" to fastKdf,
                ),
            ) as JSONObject
            return MobileSession(res.getString("session"), passphrase)
        }

        /** True when the old (Rust) Deadbolt app's store is in [legacyDir]. */
        fun legacyDetect(legacyDir: String): Boolean =
            Core.mobile("legacy_detect", mapOf("legacy_dir" to legacyDir)) as Boolean

        /**
         * First run with the old app's store in [legacyDir]: checks its [passphrase]
         * ([MobileException.WrongPassphrase] leaves the device not set up), sets this device up
         * under it and brings every old vault over. The old store is only read.
         */
        fun legacySetup(
            dataDir: String,
            legacyDir: String,
            passphrase: String,
            deviceName: String,
            fastKdf: Boolean = false,
        ): Pair<MobileSession, MobileLegacyImport> {
            val res = Core.mobile(
                "legacy_setup",
                mapOf(
                    "private_dir" to privateDir(dataDir),
                    "shared_dir" to sharedDir(dataDir),
                    "legacy_dir" to legacyDir,
                    "legacy_shared_dir" to "",
                    "passphrase" to passphrase,
                    "device_name" to deviceName.trim().ifBlank { "Android device" },
                    "fast_kdf" to fastKdf,
                ),
            ) as JSONObject
            return MobileSession(res.getString("session"), passphrase) to legacyResult(res)
        }

        private fun legacyResult(res: JSONObject): MobileLegacyImport {
            fun list(key: String): List<Any> = res.optJSONArray(key)?.let { a -> (0 until a.length()).map { a.get(it) } }.orEmpty()
            return MobileLegacyImport(
                vaults = list("vaults").map { ItemMapping.vault(it as JSONObject, 0) },
                removed = list("removed").map { it.toString() },
                skipped = list("skipped").map { it.toString() },
            )
        }

        /** Opens this device's keyring, and with it every vault, with [passphrase]. */
        fun unlockPassphrase(dataDir: String, passphrase: String): MobileSession {
            val res = Core.mobile(
                "unlock",
                mapOf("private_dir" to privateDir(dataDir), "shared_dir" to sharedDir(dataDir), "passphrase" to passphrase),
            ) as JSONObject
            return MobileSession(res.getString("session"), passphrase)
        }

        /** A password from the core generator (`len` 4..128). */
        fun generatePassword(length: Int, symbols: Boolean): String =
            Core.mobile("gen_password", mapOf("length" to length.coerceIn(4, 128), "symbols" to symbols)) as String

        fun generatePassphrase(words: Int): String =
            Core.mobile("gen_password", mapOf("words" to words.coerceIn(2, 12), "separator" to "-")) as String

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
    }
}
