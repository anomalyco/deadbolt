package com.anomaly.deadbolt.state

import android.app.Application
import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.core.MobileException
import com.anomaly.deadbolt.core.MobileFieldInput
import com.anomaly.deadbolt.core.MobileItemDetail
import com.anomaly.deadbolt.core.MobileItemSchema
import com.anomaly.deadbolt.core.MobileItemSummary
import com.anomaly.deadbolt.core.MobilePassphraseCheck
import com.anomaly.deadbolt.core.MobileSession
import com.anomaly.deadbolt.core.MobileTotp
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import com.anomaly.deadbolt.util.SecureClipboard
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The app's single state holder: owns the unlocked [MobileSession] (the Blood
 * core), runs every core call on Dispatchers.IO, and exposes one StateFlow to
 * Compose. Item, import and biometric work is delegated to helpers that call
 * back through the internal hooks here, so the UI only ever talks to this class.
 */
class VaultController(internal val app: Application) {
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    internal val biometrics = BiometricKeyStore(app)
    val dataDir: String = java.io.File(app.filesDir, "deadbolt2").absolutePath
    /** The old (Rust) Deadbolt app's store: same app id, so the same files dir. Only ever read. */
    val legacyDir: String = java.io.File(app.filesDir, "deadbolt").absolutePath

    private val _state = MutableStateFlow(VaultUiState())
    val state: StateFlow<VaultUiState> = _state.asStateFlow()
    internal val current: VaultUiState get() = _state.value
    internal fun update(transform: (VaultUiState) -> VaultUiState) {
        _state.update(transform)
    }

    internal val detailFlow = MutableStateFlow<MobileItemDetail?>(null)
    val detail: StateFlow<MobileItemDetail?> = detailFlow.asStateFlow()
    internal val totpFlow = MutableStateFlow<MobileTotp?>(null)
    val totp: StateFlow<MobileTotp?> = totpFlow.asStateFlow()
    private val _recoveryKit = MutableStateFlow<String?>(null)
    val recoveryKit: StateFlow<String?> = _recoveryKit.asStateFlow()

    internal var session: MobileSession? = null
    private var searchJob: Job? = null
    private var pendingOtpRawUri: String? = null
    private var schemasCache: List<MobileItemSchema>? = null

    internal val itemsOps = VaultItemsOps(this)
    internal val importOps = VaultImportOps(this)
    internal val biometricOps = VaultBiometricOps(this)
    internal val syncOps = VaultSyncOps(this)

    init {
        scope.launch { bootstrap() }
    }

    private suspend fun bootstrap() {
        val initialized = withContext(Dispatchers.IO) { runCatching { MobileSession.isInitialized(dataDir) }.getOrDefault(false) }
        val enrolled = initialized && withContext(Dispatchers.IO) { biometrics.isEnrolled() }
        val availability = withContext(Dispatchers.IO) { biometrics.availability() }
        val legacy = withContext(Dispatchers.IO) { runCatching { MobileSession.legacyDetect(legacyDir) }.getOrDefault(false) }
        _state.update {
            it.copy(
                phase = if (initialized) Phase.Locked else Phase.Onboarding,
                initialized = initialized,
                legacyStore = legacy,
                biometricEnrolled = enrolled,
                biometricAvailability = availability,
            )
        }
    }

    // ---------------------------------------------------------------- setup
    fun createVault(vaultName: String, deviceName: String, passphrase: String) = launchAction {
        val s = withContext(Dispatchers.IO) {
            MobileSession.setup(dataDir, passphrase, deviceName.trim().ifBlank { "Android device" })
        }
        val created = withContext(Dispatchers.IO) { s.createVault(vaultName.trim().ifBlank { OnboardingSteps.FIRST_VAULT }) }
        session = s
        _recoveryKit.value = created.recoveryKit
        finishUnlock(s)
    }

    /**
     * First run on a second device: sets up this device's passphrase, then joins the vault
     * another device is hosting with its four-word [code].
     */
    fun joinFirstVault(code: String, deviceName: String, passphrase: String) = launchAction {
        val s = withContext(Dispatchers.IO) {
            MobileSession.setup(dataDir, passphrase, deviceName.trim().ifBlank { "Android device" })
        }
        session = s
        val joined = try {
            withContext(Dispatchers.IO) { s.joinVault(code, OnboardingSteps.FIRST_VAULT) }
        } finally {
            finishUnlock(s)
        }
        refreshVaultsNow(s, select = joined.id)
        itemsOps.refreshNow()
        _state.update { it.copy(message = "Joined " + joined.name) }
        syncOps.syncNow()
    }

    /**
     * First run with the old app's store here: its passphrase sets this device up and brings
     * every old vault over. Other devices that brought the same vault over merge later.
     */
    fun setupFromLegacy(deviceName: String, passphrase: String) = launchAction {
        val (s, imported) = try {
            withContext(Dispatchers.IO) { MobileSession.legacySetup(dataDir, legacyDir, passphrase, deviceName) }
        } catch (e: MobileException.WrongPassphrase) {
            _state.update { it.copy(error = OnboardingSteps.LEGACY_WRONG) }
            return@launchAction
        }
        syncOps.legacyPending = syncOps.legacyPending + imported.vaults.map { it.id }
        session = s
        finishUnlock(s)
        _state.update { it.copy(message = OnboardingSteps.legacySummary(imported.vaults.map { v -> v.name }, imported.skipped.size)) }
    }

    /** Settings: brings the old app's vaults into this device, skipping ones brought over before. */
    fun importLegacy(passphrase: String, onDone: () -> Unit) = launchAction {
        val s = session ?: return@launchAction
        val imported = try {
            withContext(Dispatchers.IO) { s.legacyImport(legacyDir, passphrase) }
        } catch (e: MobileException.WrongPassphrase) {
            _state.update { it.copy(error = OnboardingSteps.LEGACY_WRONG) }
            return@launchAction
        }
        syncOps.legacyPending = syncOps.legacyPending + imported.vaults.map { it.id }
        refreshVaultsNow(s, select = imported.vaults.firstOrNull()?.id)
        itemsOps.refreshNow()
        _state.update { it.copy(message = OnboardingSteps.legacySummary(imported.vaults.map { v -> v.name }, imported.skipped.size)) }
        syncOps.startLegacyMerge()
        onDone()
    }

    /** Creates another vault while unlocked. */
    fun createAdditionalVault(vaultName: String) = launchAction {
        val s = session ?: return@launchAction
        val created = withContext(Dispatchers.IO) { s.createVault(vaultName.trim().ifBlank { OnboardingSteps.FIRST_VAULT }) }
        _recoveryKit.value = created.recoveryKit
        refreshVaultsNow(s, select = created.vault.id)
        itemsOps.refreshNow()
    }

    fun acknowledgeRecoveryKit() {
        _recoveryKit.value = null
    }

    fun unlock(passphrase: String) = launchAction {
        val s = withContext(Dispatchers.IO) { MobileSession.unlockPassphrase(dataDir, passphrase) }
        session = s
        finishUnlock(s)
    }

    fun unlockBiometric(activity: FragmentActivity) = launchAction {
        val passphrase = biometricOps.unwrapPassphrase(activity, "Unlock Deadbolt", "Use biometrics to open your vaults")
        val s = withContext(Dispatchers.IO) { MobileSession.unlockPassphrase(dataDir, passphrase) }
        session = s
        finishUnlock(s)
    }

    // A lock, or a second unlock, during any of these steps must win.
    internal suspend fun finishUnlock(s: MobileSession) {
        val vaults = withContext(Dispatchers.IO) { s.listVaults() }
        if (session !== s) return
        val selected = vaults.firstOrNull { it.isDefault }?.id ?: vaults.firstOrNull()?.id
        val deviceName = withContext(Dispatchers.IO) { runCatching { s.deviceName() }.getOrDefault("") }
        _state.update {
            it.copy(
                phase = Phase.Unlocked,
                initialized = true,
                vaults = vaults,
                selectedVaultId = selected,
                deviceName = deviceName,
                busy = false,
                error = null,
            )
        }
        itemsOps.refreshNow()
        syncOps.syncInBackground()
        syncOps.startLegacyMerge()
        pendingOtpRawUri?.let { raw ->
            pendingOtpRawUri = null
            itemsOps.handleIncomingOtpUri(raw)
        }
    }

    fun lock() {
        lockInternal()
    }

    internal fun lockInternal() {
        syncOps.stop()
        searchJob?.cancel()
        searchJob = null
        itemsOps.closeDetail()
        importOps.wipePlan()
        SecureClipboard.clearNow(app)
        val s = session
        session = null
        if (s != null) scope.launch(Dispatchers.IO) { runCatching { s.lock() } }
        _state.update {
            it.copy(
                phase = Phase.Locked,
                items = emptyList(),
                allLogins = emptyList(),
                busy = false,
                pendingOtpLink = null,
                otpSuggestions = emptyList(),
                importState = ImportUiState(),
            )
        }
    }

    // --------------------------------------------------------------- vaults

    // The vault switcher's choice selects items and settings, and stays the
    // default for the next unlock.
    fun selectVault(id: String) {
        if (_state.value.selectedVaultId == id) return
        _state.update { it.copy(selectedVaultId = id, items = emptyList()) }
        scope.launch {
            itemsOps.refreshNow()
            session?.let { s -> withContext(Dispatchers.IO) { runCatching { s.setDefaultVault(id) } } }
            syncOps.stopListening()
            syncOps.restartListening()
        }
    }

    fun renameVault(name: String) = launchAction {
        val s = session ?: return@launchAction
        val id = _state.value.selectedVault?.id ?: return@launchAction
        val trimmed = name.trim()
        if (trimmed.isEmpty() || trimmed == _state.value.selectedVault?.name) return@launchAction
        withContext(Dispatchers.IO) { s.renameVault(id, trimmed) }
        refreshVaultsNow(s)
    }

    /** Deletes the selected vault and every item in it from this device. */
    fun deleteSelectedVault() = launchAction {
        val s = session ?: return@launchAction
        val id = _state.value.selectedVault?.id ?: return@launchAction
        withContext(Dispatchers.IO) { s.deleteVault(id) }
        refreshVaultsNow(s)
        itemsOps.refreshNow()
        _state.update { it.copy(message = "Vault deleted") }
    }

    internal suspend fun refreshVaultsNow(s: MobileSession, select: String? = null) {
        val vaults = withContext(Dispatchers.IO) { runCatching { s.listVaults() }.getOrDefault(emptyList()) }
        if (session !== s) return
        _state.update {
            val kept = it.selectedVaultId?.takeIf { id -> vaults.any { v -> v.id == id } }
            it.copy(
                vaults = vaults,
                selectedVaultId = select ?: kept ?: (vaults.firstOrNull { v -> v.isDefault } ?: vaults.firstOrNull())?.id,
                items = if (vaults.isEmpty()) emptyList() else it.items,
            )
        }
    }

    fun refreshItems() {
        itemsOps.refreshItems()
    }

    fun setQuery(query: String) {
        _state.update { it.copy(query = query) }
        searchJob?.cancel()
        searchJob = scope.launch {
            delay(220)
            itemsOps.refreshNow()
        }
    }

    // ---------------------------------------------------------------- items
    fun setKindFilter(kind: String?) = itemsOps.setKindFilter(kind)
    fun setTagFilter(tag: String?) = itemsOps.setTagFilter(tag)
    fun clearFilters() = itemsOps.clearFilters()
    fun toggleFavorite(item: MobileItemSummary) = itemsOps.toggleFavorite(item)
    fun toggleFavorite(item: MobileItemDetail) = itemsOps.updateItem(
        itemId = item.id,
        name = null,
        setFields = emptyList(),
        unsetFields = emptyList(),
        favorite = !item.favorite,
    )
    fun openItem(item: MobileItemSummary) = itemsOps.openItem(item.id)
    fun openItem(itemId: String) = itemsOps.openItem(itemId)
    fun closeItem() = itemsOps.closeDetail()

    fun createItem(
        kind: String,
        name: String?,
        fields: List<MobileFieldInput>,
        favorite: Boolean = false,
        tags: List<String> = emptyList(),
        onSaved: () -> Unit = {},
    ) = itemsOps.createItem(kind, name, fields, favorite, tags, onSaved)

    fun updateItem(
        itemId: String,
        name: String?,
        setFields: List<MobileFieldInput>,
        unsetFields: List<String>,
        favorite: Boolean? = null,
        addTags: List<String> = emptyList(),
        removeTags: List<String> = emptyList(),
        onSaved: () -> Unit = {},
    ) = itemsOps.updateItem(itemId, name, setFields, unsetFields, favorite, addTags, removeTags, onSaved)

    fun deleteItem(itemId: String) = itemsOps.deleteItem(itemId)
    fun deleteItem(item: MobileItemDetail) = itemsOps.deleteItem(item.id)
    fun saveItem(existing: MobileItemDetail?, kind: String, name: String, fields: Map<String, String>) =
        itemsOps.saveItem(existing, kind, name, fields)
    /** Every login, whatever the list's search and kind filters hide. */
    fun listAllLiveLogins(): List<MobileItemSummary> = current.allLogins
    fun copyPrimaryField(item: MobileItemSummary) = itemsOps.copyPrimaryField(item)
    fun copyField(item: MobileItemSummary, fieldName: String) = itemsOps.copyField(item, fieldName)
    fun copyTotpCode(item: MobileItemSummary) = itemsOps.copyTotpCode(item)
    suspend fun generatePassword(length: UInt): String? = itemsOps.generatePassword(length.toInt())
    suspend fun generatePassword(length: Int = 24, symbols: Boolean = true, url: String? = null): String? =
        itemsOps.generatePassword(length, symbols)
    suspend fun generatePassphrase(words: Int = 4): String? = itemsOps.generatePassphrase(words)
    fun parseOtpUri(raw: String): Result<ParsedOtpUi> = itemsOps.parseOtpUri(raw)
    fun handleIncomingOtpUri(raw: String) = itemsOps.handleIncomingOtpUri(raw)
    fun dismissPendingOtpLink() = itemsOps.dismissPendingOtpLink()
    fun saveOtpToExistingLogin(itemId: String, uri: String) = itemsOps.saveOtpToExistingLogin(itemId, uri)
    fun createLoginWithOtp(name: String, username: String, uri: String) =
        itemsOps.createLoginWithOtp(name, username, uri)

    // --------------------------------------------------------------- import
    fun loadImportBytes(bytes: ByteArray) = importOps.loadImportBytes(bytes)
    fun setImportSkipDuplicates(skip: Boolean) = importOps.setImportSkipDuplicates(skip)
    fun setImportTargetVault(vaultId: String) = importOps.setImportTargetVault(vaultId)
    fun runImport() = importOps.runImport()
    fun clearImport() = importOps.clearImport()

    fun itemSchemas(): List<MobileItemSchema> {
        schemasCache?.let { return it }
        val loaded = runCatching { MobileSession.itemSchemas() }.getOrDefault(emptyList())
        if (loaded.isNotEmpty()) schemasCache = loaded
        return loaded
    }

    fun checkPassphrase(passphrase: String): MobilePassphraseCheck = MobileSession.checkPassphraseStrength(passphrase)

    // ------------------------------------------------------------- deep links
    fun handleIncomingUri(uriString: String) {
        val raw = uriString.trim()
        if (raw.isEmpty() || !OtpLinkHelper.looksLikeOtpUri(raw)) return
        if (session != null && _state.value.phase == Phase.Unlocked) {
            itemsOps.handleIncomingOtpUri(raw)
        } else {
            pendingOtpRawUri = raw
        }
    }

    /** Back in the foreground: listen for the other devices again. */
    fun onAppForegrounded() = syncOps.onForeground(true)

    /** Revealed secrets auto-hide when the app leaves the foreground. */
    fun onAppBackgrounded() {
        syncOps.onForeground(false)
        _state.update { it.copy(secretsHideTick = it.secretsHideTick + 1L) }
    }

    // ---------------------------------------------------------- sync / pairing
    fun syncNow() = syncOps.syncNow()
    fun startPairing() = syncOps.startPairing()
    fun cancelPairing() = syncOps.cancelPairing()
    fun joinVault(code: String, name: String) = syncOps.joinVault(code, name)

    // -------------------------------------------------------------- biometric
    fun enrollBiometric(activity: FragmentActivity) = biometricOps.enroll(activity)
    fun disableBiometric() = biometricOps.disable()

    fun copySecret(value: String, label: String? = null) {
        SecureClipboard.copy(app, value, scope)
        val text = if (label.isNullOrBlank()) "Copied" else "$label copied"
        _state.update { it.copy(message = text) }
    }

    fun consumeMessage() {
        _state.update { it.copy(message = null) }
    }

    fun consumeError() {
        _state.update { it.copy(error = null) }
    }

    // ---------------------------------------------------------------- helpers
    internal fun launchAction(block: suspend () -> Unit) {
        scope.launch {
            val owner = session
            _state.update { it.copy(busy = true, error = null) }
            try {
                block()
            } catch (e: BiometricKeyStore.Cancelled) {
                // Prompt dismissed: not an error.
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Throwable) {
                reportError(e, owner)
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    // owner: the session the failed work used; once it's locked, its errors are moot.
    internal fun reportError(e: Throwable, owner: MobileSession? = null) {
        if (owner != null && session !== owner) return
        if (e is MobileException.Locked) {
            lockInternal()
            return
        }
        _state.update { it.copy(error = describeError(e)) }
    }

    internal fun describeError(e: Throwable): String =
        e.message?.ifBlank { null } ?: "Something went wrong"
}
