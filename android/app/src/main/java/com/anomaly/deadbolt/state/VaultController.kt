package com.anomaly.deadbolt.state

import android.app.Application
import android.content.Context
import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.autofill.AutofillKeyStore
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import com.anomaly.deadbolt.service.IrohReachabilityService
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
import uniffi.deadbolt_mobile.MobileApprovalChoice
import uniffi.deadbolt_mobile.MobileDeviceInfo
import uniffi.deadbolt_mobile.MobileException
import uniffi.deadbolt_mobile.MobileFieldInput
import uniffi.deadbolt_mobile.MobileItemDetail
import uniffi.deadbolt_mobile.MobileItemSchema
import uniffi.deadbolt_mobile.MobileItemSummary
import uniffi.deadbolt_mobile.MobilePassphraseCheck
import uniffi.deadbolt_mobile.MobilePendingApproval
import uniffi.deadbolt_mobile.MobileSession
import uniffi.deadbolt_mobile.MobileTotp
import uniffi.deadbolt_mobile.mobileBiometricToken
import uniffi.deadbolt_mobile.mobileCheckPassphraseStrength
import uniffi.deadbolt_mobile.mobileIsInitialized
import uniffi.deadbolt_mobile.mobileItemSchemas

/**
 * The app's single state holder: owns the unlocked MobileSession, runs every
 * blocking FFI call on Dispatchers.IO, and exposes one StateFlow to Compose.
 * Item, import, pairing, sync, biometric and approval work is delegated to
 * helpers that call back through the internal hooks here, so the UI only ever
 * talks to this class.
 */
class VaultController(internal val app: Application) {
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val prefs = app.getSharedPreferences("deadbolt.ui", Context.MODE_PRIVATE)
    internal val biometrics = BiometricKeyStore(app)
    internal val autofillKeyStore = AutofillKeyStore(app)
    val dataDir: String = java.io.File(app.filesDir, "deadbolt").absolutePath

    private val _state = MutableStateFlow(VaultUiState(stayReachable = prefs.getBoolean(KEY_STAY, false)))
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
    internal val pairingFlow = MutableStateFlow<PairingUi?>(null)
    val pairing: StateFlow<PairingUi?> = pairingFlow.asStateFlow()
    internal val leaveFlow = MutableStateFlow<LeaveUi?>(null)
    val leave: StateFlow<LeaveUi?> = leaveFlow.asStateFlow()

    internal var session: MobileSession? = null
    private var searchJob: Job? = null
    private var pendingOtpRawUri: String? = null
    private var schemasCache: List<MobileItemSchema>? = null

    internal val itemsOps = VaultItemsOps(this)
    internal val importOps = VaultImportOps(this)
    internal val pairingOps = VaultPairingOps(this)
    internal val syncOps = VaultSyncOps(this)
    internal val approvalOps = VaultApprovalOps(this)
    internal val biometricOps = VaultBiometricOps(this)

    init {
        scope.launch { bootstrap() }
    }

    private suspend fun bootstrap() {
        val initialized = withContext(Dispatchers.IO) { runCatching { mobileIsInitialized(dataDir) }.getOrDefault(false) }
        var enrolled = false
        if (initialized) {
            enrolled = withContext(Dispatchers.IO) {
                val token = runCatching { mobileBiometricToken(dataDir) }.getOrNull()
                if (token == null && biometrics.isEnrolled()) biometrics.clear()
                token != null && biometrics.isEnrolled()
            }
        }
        val availability = withContext(Dispatchers.IO) { biometrics.availability() }
        val now = nowUnix()
        val autofill = withContext(Dispatchers.IO) { autofillKeyStore.hasUsableVaults(now) }
        val autofillCount = withContext(Dispatchers.IO) { autofillKeyStore.listManifests().size }
        _state.update {
            it.copy(
                phase = if (initialized) Phase.Locked else Phase.Onboarding,
                initialized = initialized,
                biometricEnrolled = enrolled,
                biometricAvailability = availability,
                autofillAvailable = autofill,
                autofillVaultCount = autofillCount,
                stayReachable = it.stayReachable && initialized,
            )
        }
    }

    // ---------------------------------------------------------------- setup
    fun createVault(vaultName: String, deviceName: String, passphrase: String) = launchAction {
        if (session == null) {
            session = withContext(Dispatchers.IO) {
                MobileSession.setup(dataDir, passphrase, deviceName.trim().ifBlank { "Android device" })
            }
            _state.update { it.copy(deviceInitialized = true) }
        }
        val s = session ?: return@launchAction
        val created = withContext(Dispatchers.IO) { s.createVault(vaultName.trim().ifBlank { "personal" }) }
        _recoveryKit.value = created.recoveryKit
        finishUnlock(s)
    }

    /** Creates another vault while already unlocked (empty-state action). */
    fun createAdditionalVault(vaultName: String) = launchAction {
        val s = session ?: return@launchAction
        val created = withContext(Dispatchers.IO) { s.createVault(vaultName.trim().ifBlank { "personal" }) }
        _recoveryKit.value = created.recoveryKit
        refreshVaultsNow(s, select = created.vault.id)
        itemsOps.refreshNow()
        refreshDevicesInternal()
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
        val wrapped = withContext(Dispatchers.IO) { biometrics.readWrappedKey() }
            ?: throw BiometricKeyStore.Unavailable("Biometric unlock is not set up. Use your passphrase.")
        val cipher = withContext(Dispatchers.IO) { biometrics.newDecryptCipher(wrapped.iv) }
        val authed = withContext(Dispatchers.Main) {
            biometrics.authenticateCrypto(activity, cipher, "Unlock Deadbolt", "Use biometrics to open your vault")
        }
        val key = try {
            authed.doFinal(wrapped.ciphertext)
        } catch (e: Throwable) {
            withContext(Dispatchers.IO) { biometrics.clear() }
            _state.update { it.copy(biometricEnrolled = false) }
            throw BiometricKeyStore.Unavailable("Biometric unlock was reset. Unlock with your passphrase.")
        }
        val s = try {
            withContext(Dispatchers.IO) { MobileSession.unlockBiometric(dataDir, key) }
        } finally {
            key.fill(0)
        }
        session = s
        finishUnlock(s)
    }

    // A lock, or a second unlock, during any of these steps must win: the
    // vaults listed here belong to a session that may already be gone.
    internal suspend fun finishUnlock(s: MobileSession) {
        val vaults = withContext(Dispatchers.IO) { s.listVaults() }
        if (session !== s) return
        val selected = vaults.firstOrNull { it.isDefault }?.id ?: vaults.firstOrNull()?.id
        val deviceName = runCatching { withContext(Dispatchers.IO) { s.deviceName() } }.getOrDefault("")
        if (session !== s) return
        syncOps.reset()
        _state.update {
            it.copy(
                phase = Phase.Unlocked,
                initialized = true,
                vaults = vaults,
                selectedVaultId = selected,
                deviceName = deviceName,
                deviceInitialized = true,
                busy = false,
                syncing = false,
                error = null,
            )
        }
        itemsOps.refreshNow()
        refreshDevicesInternal()
        if (session !== s) return
        syncOps.repackAutofillVaults()
        if (session !== s) return
        syncOps.startPolling()
        pendingOtpRawUri?.let { raw ->
            pendingOtpRawUri = null
            itemsOps.handleIncomingOtpUri(raw)
        }
        if (_state.value.stayReachable) {
            syncOps.startReachability()
        } else {
            scope.launch { syncOps.ensureForegroundNetwork(s) }
        }
        scope.launch { syncOps.syncPeers(quiet = true) }
    }

    fun lock() {
        lockInternal()
    }

    internal fun lockInternal() {
        searchJob?.cancel()
        searchJob = null
        syncOps.reset()
        itemsOps.closeDetail()
        leaveFlow.value = null
        pairingOps.cancelPairing()
        importOps.wipePlan()
        approvalOps.reset()
        SecureClipboard.clearNow(app)
        val s = session
        session = null
        IrohReachabilityService.stop(app)
        if (s != null) {
            scope.launch(Dispatchers.IO) {
                runCatching { s.lock() }
                runCatching { s.close() }
            }
        }
        _state.update {
            it.copy(
                phase = Phase.Locked,
                items = emptyList(),
                devices = emptyList(),
                approvals = emptyList(),
                network = null,
                networkBusy = false,
                busy = false,
                syncing = false,
                deletedItems = emptyList(),
                deletedCount = 0,
                pendingOtpLink = null,
                otpSuggestions = emptyList(),
                approvalsError = null,
                importState = ImportUiState(),
            )
        }
    }

    // --------------------------------------------------------------- vaults

    // The vault switcher's choice selects items, devices and settings, and
    // stays the default for the next unlock.
    fun selectVault(id: String) {
        if (_state.value.selectedVaultId == id) return
        _state.update { it.copy(selectedVaultId = id, items = emptyList(), devices = emptyList()) }
        scope.launch {
            itemsOps.refreshNow()
            refreshDevicesInternal()
            session?.let { s -> withContext(Dispatchers.IO) { runCatching { s.setDefaultVault(id) } } }
        }
    }

    fun renameVault(name: String) = launchAction {
        val s = session ?: return@launchAction
        val id = _state.value.selectedVault?.id ?: return@launchAction
        val trimmed = name.trim()
        if (trimmed.isEmpty() || trimmed == _state.value.selectedVault?.name) return@launchAction
        withContext(Dispatchers.IO) { s.renameVault(id, trimmed) }
        refreshVaultsNow(s)
        syncOps.syncPeers(quiet = true)
    }

    fun refreshDevices() {
        scope.launch { refreshDevicesInternal() }
    }

    internal suspend fun refreshDevicesInternal() {
        val s = session ?: return
        val vault = _state.value.selectedVault?.id
        if (vault == null) {
            _state.update { it.copy(devices = emptyList()) }
            return
        }
        val devices = withContext(Dispatchers.IO) { runCatching { s.listDevices(vault) } }.getOrElse {
            if (it is MobileException.Locked && session === s) lockInternal()
            emptyList()
        }
        _state.update { if (it.selectedVault?.id == vault && session === s) it.copy(devices = devices) else it }
    }

    fun removeDevice(device: MobileDeviceInfo) = launchAction {
        val s = session ?: return@launchAction
        val vault = _state.value.selectedVault?.id ?: return@launchAction
        withContext(Dispatchers.IO) { s.removeDevice(vault, device.id, false, null) }
        refreshVaultsNow(s)
        refreshDevicesInternal()
        syncOps.syncPeers(quiet = true)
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
                devices = if (vaults.isEmpty()) emptyList() else it.devices,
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
    fun loadDeletedItems() = itemsOps.loadDeletedItems()
    fun openItem(item: MobileItemSummary) = itemsOps.openItem(item.id)
    fun openItem(itemId: String, deleted: Boolean = false) = itemsOps.openItem(itemId, deleted)
    fun openDeletedItem(itemId: String) = itemsOps.openDeletedItem(itemId)
    fun closeItem() = itemsOps.closeDetail()
    fun restoreItem(itemId: String) = itemsOps.restoreItem(itemId)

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
    /** Every live login, whatever the list's search and kind filters hide. */
    fun listAllLiveLogins(): List<MobileItemSummary> = current.allLogins
    fun copyPrimaryField(item: MobileItemSummary) = itemsOps.copyPrimaryField(item)
    fun copyField(item: MobileItemSummary, fieldName: String) = itemsOps.copyField(item, fieldName)
    fun copyTotpCode(item: MobileItemSummary) = itemsOps.copyTotpCode(item)
    suspend fun generatePassword(length: UInt): String? = itemsOps.generatePassword(length)
    suspend fun generatePassword(length: Int = 24, symbols: Boolean = true, url: String? = null): String? =
        itemsOps.generatePassword(length, symbols, url)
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
        val loaded = runCatching { mobileItemSchemas() }.getOrDefault(emptyList())
        schemasCache = loaded
        return loaded
    }

    fun checkPassphrase(passphrase: String): MobilePassphraseCheck = mobileCheckPassphraseStrength(passphrase)

    // --------------------------------------------------------------- network
    fun setStayReachable(enabled: Boolean) = syncOps.setStayReachable(enabled)
    fun onReachabilityTimeout() = syncOps.onReachabilityTimeout()
    fun syncPeers(quiet: Boolean = false) = syncOps.syncPeers(quiet)
    internal fun backgroundPush() = syncOps.backgroundPush()
    internal suspend fun repackAutofillVaults() = syncOps.repackAutofillVaults()

    // ------------------------------------------------------------- deep links
    fun handleIncomingUri(uriString: String) {
        val raw = uriString.trim()
        if (raw.isEmpty()) return
        if (OtpLinkHelper.looksLikeOtpUri(raw)) {
            if (session != null && _state.value.phase == Phase.Unlocked) {
                itemsOps.handleIncomingOtpUri(raw)
            } else {
                pendingOtpRawUri = raw
            }
        } else if (JoinCode.parse(raw) is JoinCode.Invite) {
            _state.update { it.copy(pendingJoinUri = raw) }
        }
    }

    fun consumePendingJoinUri() {
        _state.update { it.copy(pendingJoinUri = null) }
    }

    /** Revealed secrets auto-hide when the app leaves the foreground. */
    fun onAppBackgrounded() {
        _state.update { it.copy(secretsHideTick = it.secretsHideTick + 1L) }
    }

    // --------------------------------------------------------------- pairing
    fun startJoinOnboarding(deviceName: String, code: String) = pairingOps.startJoinOnboarding(deviceName, code)
    fun finishJoin(passphrase: String) = pairingOps.finishJoin(passphrase)
    fun cancelJoin() = pairingOps.cancelJoin()
    fun joinVault(code: String, onResult: (String?) -> Unit) = pairingOps.joinVault(code, onResult)
    fun startPairing() = pairingOps.startPairing()
    fun pairingExpired() = pairingOps.pairingExpired()
    fun removeJoined() = pairingOps.removeJoinedDevice()
    fun removeJoinedDevice() = pairingOps.removeJoinedDevice()
    fun cancelPairing() = pairingOps.cancelPairing()
    fun askLeave() = pairingOps.startLeave()
    fun closeLeave() = pairingOps.cancelLeave()
    fun confirmLeave() = pairingOps.confirmLeave()

    // -------------------------------------------------------------- biometric
    fun enrollBiometric(activity: FragmentActivity) = biometricOps.enroll(activity)
    fun disableBiometric() = biometricOps.disable()

    // ------------------------------------------------------------- approvals
    fun selectApprovalTarget(reqId: String, choice: MobileApprovalChoice) = approvalOps.select(reqId, choice)
    fun selectedApprovalTarget(reqId: String): MobileApprovalChoice? = approvalOps.selected(reqId)
    fun decideApproval(
        activity: FragmentActivity,
        approval: MobilePendingApproval,
        allow: Boolean,
        allowSession: Boolean,
    ) = approvalOps.decide(activity, approval, allow, allowSession)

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

    internal fun describeError(e: Throwable): String {
        if (e is MobileException) {
            val raw = e.message ?: ""
            return when (e) {
                is MobileException.WrongPassphrase -> "Wrong passphrase."
                is MobileException.InvalidBiometric -> "Biometrics changed on this device. Unlock with your passphrase."
                is MobileException.Locked -> "Vault is locked."
                is MobileException.VerificationRequired -> "Biometric verification is required."
                is MobileException.AlreadyInitialized -> "This device already has a vault store."
                is MobileException.NotInitialized -> "Set up this device first."
                else -> raw.removePrefix("message=").ifBlank { "Something went wrong" }
            }
        }
        return e.message?.ifBlank { "Something went wrong" } ?: "Something went wrong"
    }

    internal fun nowUnix(): Long = System.currentTimeMillis() / 1000L

    internal fun saveStayReachable(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_STAY, enabled).apply()
    }

    companion object {
        private const val KEY_STAY = "stay_reachable"
    }
}