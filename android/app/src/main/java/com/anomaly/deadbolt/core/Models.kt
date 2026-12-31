package com.anomaly.deadbolt.core

/** What the vault layer can fail with. Messages are safe to show. */
sealed class MobileException(message: String) : Exception(message) {
    class Locked : MobileException("Vault is locked.")
    class NotInitialized : MobileException("Set up this device first.")
    class AlreadyInitialized : MobileException("This device already has a vault store.")
    class WrongPassphrase : MobileException("Wrong passphrase.")
    class NotFound(message: String) : MobileException(message)
    class InvalidInput(message: String) : MobileException(message)
    class Network(message: String) : MobileException(message)
    class Cancelled : MobileException("Cancelled.")
    class Internal(message: String) : MobileException(message)

    companion object {
        /** Maps a device-API `error.code` to a typed failure. */
        fun of(code: String, message: String): MobileException = when (code) {
            "locked" -> Locked()
            "not_initialized" -> NotInitialized()
            "already_initialized" -> AlreadyInitialized()
            "wrong_passphrase", "invalid_biometric" -> WrongPassphrase()
            "not_found" -> NotFound(message)
            "invalid_input", "conflict", "forbidden" -> InvalidInput(message)
            "network" -> Network(message)
            "expired" -> Cancelled()
            else -> Internal(message)
        }

        /** Maps a core `error` string to a typed failure. */
        fun from(error: String): MobileException = when (error) {
            "authentication failed" -> WrongPassphrase()
            "not found" -> NotFound("Not found.")
            "invalid input", "already exists", "input too large" -> InvalidInput(error.replaceFirstChar { it.uppercase() } + ".")
            else -> Internal(error)
        }
    }
}

data class MobileVaultInfo(
    val id: String,
    val name: String,
    val isDefault: Boolean,
    val itemCount: Int,
    /** Active devices in the vault, this one included. */
    val members: Int = 1,
)

/** What the old Deadbolt app's store brought over. */
data class MobileLegacyImport(
    val vaults: List<MobileVaultInfo>,
    /** Old vaults this device had been removed from, brought over from what it last had. */
    val removed: List<String>,
    /** Old vaults brought over before (skipped). */
    val skipped: List<String>,
)

data class MobileVaultCreated(val vault: MobileVaultInfo, val recoveryKit: String)

/** A running pairing: its code shows up in [MobileSession.pairingCode] once the relay has it. */
@JvmInline value class MobilePairing(val handle: String)

data class MobileField(val name: String, val kind: String, val value: String) {
    override fun toString(): String = "MobileField(name=$name, kind=$kind)"
}

data class MobileFieldInput(val name: String, val value: String, val kind: String? = null) {
    override fun toString(): String = "MobileFieldInput(name=$name)"
}

data class MobileItemSummary(
    val id: String,
    val vaultId: String,
    val kind: String,
    val label: String,
    val detail: String?,
    val urls: List<String>,
    val favorite: Boolean,
    val tags: List<String>,
    val hasTotp: Boolean,
    val hasPassword: Boolean,
    val updatedAt: Long,
)

data class MobileItemDetail(
    val id: String,
    val vaultId: String,
    val kind: String,
    val name: String?,
    val label: String,
    val detail: String?,
    val fields: List<MobileField>,
    val favorite: Boolean,
    val tags: List<String>,
    val hasTotp: Boolean,
    val updatedAt: Long,
)

data class MobileTagCount(val tag: String, val count: UInt)

data class MobileTotp(val code: String, val period: UInt, val validUntil: ULong, val remainingMs: ULong) {
    override fun toString(): String = "MobileTotp(period=$period)"
}

data class MobileFieldSchema(val name: String, val label: String, val kind: String, val required: Boolean, val multiline: Boolean)

data class MobileItemSchema(
    val kind: String,
    val singular: String,
    val plural: String,
    val primaryField: String?,
    val fields: List<MobileFieldSchema>,
)

data class MobilePassphraseCheck(val valid: Boolean, val score: UByte, val summary: String)

data class MobileParsedOtp(
    val uri: String,
    val issuer: String?,
    val account: String?,
    val digits: UInt,
    val period: ULong,
)

data class MobileImportItem(
    val kind: String,
    val name: String?,
    val fields: List<MobileFieldInput>,
    val favorite: Boolean,
    val tags: List<String>,
)

data class MobileImportKindCount(val kind: String, val count: UInt)

data class MobileImportSkip(val reason: String, val count: UInt)

data class MobileImportPlan(
    val source: String,
    val items: List<MobileImportItem>,
    val kindCounts: List<MobileImportKindCount>,
    val skipped: List<MobileImportSkip>,
)
