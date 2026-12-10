package com.anomaly.deadbolt.state

import android.app.Application
import android.content.Context
import android.os.Build
import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import com.anomaly.deadbolt.service.IrohReachabilityService
import com.anomaly.deadbolt.util.SecureClipboard
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.deadbolt_mobile.MobileApprovalChoice
import uniffi.deadbolt_mobile.MobileDeviceInfo
import uniffi.deadbolt_mobile.MobileException
import uniffi.deadbolt_mobile.MobileFieldInput
import uniffi.deadbolt_mobile.MobileItemDetail
import uniffi.deadbolt_mobile.MobileItemSchema
import uniffi.deadbolt_mobile.MobileItemSummary
import uniffi.deadbolt_mobile.MobileNetworkStatus
import uniffi.deadbolt_mobile.MobilePairingHandle
import uniffi.deadbolt_mobile.MobilePassphraseCheck
import uniffi.deadbolt_mobile.MobilePendingApproval
import uniffi.deadbolt_mobile.MobilePendingJoin
import uniffi.deadbolt_mobile.MobilePendingJoinInfo
import uniffi.deadbolt_mobile.MobileSession
import uniffi.deadbolt_mobile.MobileTotp
import uniffi.deadbolt_mobile.MobileVaultInfo
import uniffi.deadbolt_mobile.mobileBiometricToken
import uniffi.deadbolt_mobile.mobileCheckPassphraseStrength
import uniffi.deadbolt_mobile.mobileClearBiometric
import uniffi.deadbolt_mobile.mobileGeneratePassword
import uniffi.deadbolt_mobile.mobileIsInitialized
import uniffi.deadbolt_mobile.mobileItemSchemas

enum class Phase { Starting, Onboarding, Locked, Unlocked }

/** Add device: the code to show until `expiresUnix`, then who joined, or why none did. */
data class PairingUi(
    val vaultId: String,
    val code: String? = null,
    val expiresUnix: ULong = 0uL,
    val joined: MobileDeviceInfo? = null,
    val problem: String? = null,
)

/** Leave vault… or Delete vault… for `vault`; `unreachable` once no member took the removal. */
data class LeaveUi(
    val vault: MobileVaultInfo,
    val busy: Boolean = false,
    val unreachable: Boolean = false,
    val problem: String? = null,
) {
    val deleting: Boolean get() = vault.isMember && vault.members <= 1u
}

data class VaultUiState(
    val phase: Phase = Phase.Starting,
    val busy: Boolean = false,
    val error: String? = null,
    val message: String? = null,
    val initialized: Boolean = false,
    val vaults: List<MobileVaultInfo> = emptyList(),
    val selectedVaultId: String? = null,
    val items: List<MobileItemSummary> = emptyList(),
    val devices: List<MobileDeviceInfo> = emptyList(),
    val query: String = "",
    val network: MobileNetworkStatus? = null,
    val networkBusy: Boolean = false,
    val stayReachable: Boolean = false,
    val approvals: List<MobilePendingApproval> = emptyList(),
    val biometricEnrolled: Boolean = false,
    val biometricAvailability: BiometricKeyStore.Availability = BiometricKeyStore.Availability.NoHardware,
    val deviceName: String = "",
    val syncing: Boolean = false,
    // This device's store and passphrase are set up (an earlier Join or Create got that far).
    val deviceInitialized: Boolean = false,
    // First run's join: the vault that arrived and waits for this device's passphrase.
    val pendingJoin: MobilePendingJoinInfo? = null,
) {
    val selectedVault: MobileVaultInfo?
        get() = vaults.firstOrNull { it.id == selectedVaultId }
            ?: vaults.firstOrNull { it.isDefault }
            ?: vaults.firstOrNull()

    val networkOnline: Boolean get() = network?.running == true
}

/**
 * The app's single state holder: owns the unlocked MobileSession, runs every
 * blocking FFI call on Dispatchers.IO, and exposes one StateFlow to Compose.
 * Its own fields are only touched on the main thread.
 */
class VaultController(private val app: Application) {

    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private val prefs = app.getSharedPreferences("deadbolt.ui", Context.MODE_PRIVATE)
    private val biometrics = BiometricKeyStore(app)

    val dataDir: String = java.io.File(app.filesDir, "deadbolt").absolutePath

    private val _state = MutableStateFlow(VaultUiState(stayReachable = prefs.getBoolean(KEY_STAY, false)))
    val state: StateFlow<VaultUiState> = _state.asStateFlow()

    private val _recoveryKit = MutableStateFlow<String?>(null)
    val recoveryKit: StateFlow<String?> = _recoveryKit.asStateFlow()

    private val _pairing = MutableStateFlow<PairingUi?>(null)
    val pairing: StateFlow<PairingUi?> = _pairing.asStateFlow()

    private val _leave = MutableStateFlow<LeaveUi?>(null)
    val leave: StateFlow<LeaveUi?> = _leave.asStateFlow()

    private val _detail = MutableStateFlow<MobileItemDetail?>(null)
    val detail: StateFlow<MobileItemDetail?> = _detail.asStateFlow()

    private val _totp = MutableStateFlow<MobileTotp?>(null)
    val totp: StateFlow<MobileTotp?> = _totp.asStateFlow()

    private var session: MobileSession? = null
    private var pollJob: Job? = null
    private var totpJob: Job? = null
    private var searchJob: Job? = null
    private var joinJob: Job? = null
    private var pairingHandle: MobilePairingHandle? = null
    private var pendingJoin: MobilePendingJoin? = null

    private var schemasCache: List<MobileItemSchema>? = null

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
        _state.update {
            it.copy(
                phase = if (initialized) Phase.Locked else Phase.Onboarding,
                initialized = initialized,
                biometricEnrolled = enrolled,
                biometricAvailability = availability,
                stayReachable = it.stayReachable && initialized,
            )
        }
    }

    // ---------------------------------------------------------------- setup

    fun createVault(vaultName: String, deviceName: String, passphrase: String) = launchAction {
        val existing = session
        if (existing == null) {
            val created = withContext(Dispatchers.IO) {
                MobileSession.setup(dataDir, passphrase, deviceName.trim().ifBlank { "Android device" })
            }
            session = created
            _state.update { it.copy(deviceInitialized = true) }
        }
        val s = session ?: return@launchAction
        val vaultNameTrimmed = vaultName.trim().ifBlank { "personal" }
        val created = withContext(Dispatchers.IO) { s.createVault(vaultNameTrimmed) }
        _recoveryKit.value = created.recoveryKit
        finishUnlock(s)
    }

    /** Creates another vault while already unlocked (empty-state action). */
    fun createAdditionalVault(vaultName: String) = launchAction {
        val s = session ?: return@launchAction
        val created = withContext(Dispatchers.IO) { s.createVault(vaultName.trim().ifBlank { "personal" }) }
        _recoveryKit.value = created.recoveryKit
        refreshVaults(s, select = created.vault.id)
        refreshItemsInternal()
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
            biometrics.authenticateCrypto(
                activity,
                cipher,
                "Unlock Deadbolt",
                "Use biometrics to open your vault",
            )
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

    private suspend fun finishUnlock(s: MobileSession) {
        val vaults = withContext(Dispatchers.IO) { s.listVaults() }
        val selected = vaults.firstOrNull { it.isDefault }?.id ?: vaults.firstOrNull()?.id
        val deviceName = runCatching { withContext(Dispatchers.IO) { s.deviceName() } }.getOrDefault("")
        _state.update {
            it.copy(
                phase = Phase.Unlocked,
                initialized = true,
                vaults = vaults,
                selectedVaultId = selected,
                deviceName = deviceName,
                deviceInitialized = true,
                busy = false,
                error = null,
            )
        }
        refreshItemsInternal()
        refreshDevicesInternal()
        startPolling()
        if (_state.value.stayReachable) {
            startReachability()
        } else {
            scope.launch { ensureForegroundNetwork(s) }
        }
        scope.launch { syncPeersQuiet(s) }
    }

    fun lock() {
        lockInternal()
    }

    private fun lockInternal() {
        pollJob?.cancel()
        pollJob = null
        totpJob?.cancel()
        totpJob = null
        searchJob?.cancel()
        _detail.value = null
        _totp.value = null
        _leave.value = null
        cancelPairing()
        _approvalsSeen = emptySet()
        approvalTargets = emptyMap()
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
            refreshItemsInternal()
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
        refreshVaults(s)
        scope.launch { syncPeersQuiet(s) }
    }

    fun refreshDevices() {
        scope.launch { refreshDevicesInternal() }
    }

    private suspend fun refreshDevicesInternal() {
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
        refreshVaults(s)
        refreshDevicesInternal()
        scope.launch { syncPeersQuiet(s) }
    }

    // ----------------------------------------------------------------- leave

    fun askLeave() {
        _leave.value = _state.value.selectedVault?.let { LeaveUi(it) }
    }

    fun closeLeave() {
        if (_leave.value?.busy == true) return
        _leave.value = null
    }

    // Signs this device's removal and hands it to another member, then
    // deletes the vault here; with none reachable, the next confirm deletes
    // here anyway. A vault only this device is in is deleted outright.
    fun confirmLeave() {
        val ask = _leave.value ?: return
        val s = session ?: return
        if (ask.busy) return
        _leave.value = ask.copy(busy = true, problem = null)
        scope.launch {
            try {
                withContext(Dispatchers.IO) { s.leaveVault(ask.vault.id, ask.unreachable, ask.deleting) }
                if (session !== s) return@launch
                _leave.value = null
                _state.update {
                    it.copy(
                        selectedVaultId = if (it.selectedVaultId == ask.vault.id) null else it.selectedVaultId,
                        message = (if (ask.deleting) "Deleted " else "Left ") + ask.vault.name,
                    )
                }
                refreshVaults(s)
                refreshItemsInternal()
                refreshDevicesInternal()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Throwable) {
                if (session !== s) return@launch
                when (e) {
                    // The removal is signed here even though no member took it.
                    is MobileException.Network, is MobileException.Io -> {
                        _leave.value = ask.copy(busy = false, unreachable = true)
                        refreshVaults(s)
                    }
                    is MobileException.Locked -> lockInternal()
                    else -> _leave.value = ask.copy(busy = false, problem = describeError(e))
                }
            }
        }
    }

    private suspend fun refreshVaults(s: MobileSession, select: String? = null) {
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
        scope.launch { refreshItemsInternal() }
    }

    private suspend fun refreshItemsInternal() {
        val s = session ?: return
        val snapshot = _state.value
        val vaultId = snapshot.selectedVaultId
        val words = snapshot.query.trim().split(Regex("\\s+")).filter { it.isNotBlank() }
        val items = withContext(Dispatchers.IO) {
            runCatching { s.listItems(vaultId, words, null, emptyList(), false, false) }
        }.getOrElse {
            if (it is MobileException.Locked && session === s) lockInternal()
            emptyList()
        }
        _state.update { if (it.selectedVaultId == vaultId && session === s) it.copy(items = items) else it }
    }

    fun setQuery(query: String) {
        _state.update { it.copy(query = query) }
        searchJob?.cancel()
        searchJob = scope.launch {
            delay(220)
            refreshItemsInternal()
        }
    }

    // ---------------------------------------------------------------- items

    fun openItem(item: MobileItemSummary) {
        scope.launch {
            val s = session ?: return@launch
            val vault = _state.value.selectedVaultId
            val detail = withContext(Dispatchers.IO) {
                runCatching { s.getItem(vault, item.id, false) }.getOrNull()
            }
            _detail.value = detail
            detail?.let { startTotpTicker(it) }
        }
    }

    fun closeItem() {
        totpJob?.cancel()
        totpJob = null
        _detail.value = null
        _totp.value = null
    }

    private fun startTotpTicker(detail: MobileItemDetail) {
        totpJob?.cancel()
        _totp.value = null
        if (!detail.hasTotp) return
        totpJob = scope.launch {
            while (isActive) {
                val s = session ?: break
                val vault = _state.value.selectedVaultId
                val code = runCatching {
                    withContext(Dispatchers.IO) { s.itemTotp(vault, detail.id, 0uL) }
                }.getOrNull()
                if (code == null) {
                    _totp.value = null
                    delay(2000)
                } else {
                    _totp.value = code
                    delay(1000)
                }
            }
        }
    }

    fun saveItem(
        existing: MobileItemDetail?,
        kind: String,
        name: String,
        fields: Map<String, String>,
    ) = launchAction {
        val s = session ?: return@launchAction
        val vault = _state.value.selectedVaultId
        val inputs = fields.entries
            .filter { it.value.isNotBlank() }
            .map { MobileFieldInput(it.key, it.value) }
        if (existing == null) {
            withContext(Dispatchers.IO) {
                s.createItem(vault, kind, name.trim().ifBlank { null }, inputs, false, emptyList())
            }
        } else {
            val kept = inputs.map { it.name }.toSet()
            val unset = existing.fields.map { it.name }.filterNot { it in kept }
            withContext(Dispatchers.IO) {
                s.updateItem(
                    vault,
                    existing.id,
                    name.trim().ifBlank { null },
                    inputs,
                    unset,
                    null,
                    emptyList(),
                    emptyList(),
                )
            }
        }
        _state.update { it.copy(message = "Saved") }
        refreshItemsInternal()
        val open = _detail.value
        if (open != null) {
            val refreshed = withContext(Dispatchers.IO) {
                runCatching { s.getItem(vault, open.id, false) }.getOrNull()
            }
            if (refreshed != null) {
                _detail.value = refreshed
                startTotpTicker(refreshed)
            }
        }
        scope.launch { syncPeersQuiet(s) }
    }

    fun deleteItem(item: MobileItemDetail) = launchAction {
        val s = session ?: return@launchAction
        val vault = _state.value.selectedVaultId
        withContext(Dispatchers.IO) { s.deleteItem(vault, item.id) }
        closeItem()
        _state.update { it.copy(message = "Moved to trash") }
        refreshItemsInternal()
        scope.launch { syncPeersQuiet(s) }
    }

    fun itemSchemas(): List<MobileItemSchema> {
        schemasCache?.let { return it }
        val loaded = runCatching { mobileItemSchemas() }.getOrDefault(emptyList())
        schemasCache = loaded
        return loaded
    }

    suspend fun generatePassword(length: UInt = 32u): String? = withContext(Dispatchers.IO) {
        runCatching { mobileGeneratePassword(length, true, null) }.getOrNull()
    }

    fun checkPassphrase(passphrase: String): MobilePassphraseCheck =
        mobileCheckPassphraseStrength(passphrase)

    // --------------------------------------------------------------- network

    fun setStayReachable(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_STAY, enabled).apply()
        _state.update { it.copy(stayReachable = enabled) }
        if (enabled) {
            if (session == null) return
            IrohReachabilityService.start(app, "Connecting to iroh…")
            scope.launch {
                val s = session ?: return@launch
                try {
                    val status = withContext(Dispatchers.IO) { s.startNetwork() }
                    _state.update { it.copy(network = status) }
                    updateServiceNotification()
                } catch (e: Throwable) {
                    if (session !== s) return@launch
                    prefs.edit().putBoolean(KEY_STAY, false).apply()
                    _state.update { it.copy(stayReachable = false, network = null) }
                    IrohReachabilityService.stop(app)
                    reportError(e, s)
                }
            }
        } else {
            IrohReachabilityService.stop(app)
        }
    }

    private suspend fun ensureForegroundNetwork(s: MobileSession) {
        val status = runCatching { withContext(Dispatchers.IO) { s.startNetwork() } }.getOrNull() ?: return
        if (session !== s) return
        _state.update { it.copy(network = status) }
    }

    private suspend fun syncPeersQuiet(s: MobileSession) {
        if (session !== s || _state.value.syncing) return
        if (_state.value.vaults.none { it.isMember && it.members > 1u }) return
        _state.update { it.copy(syncing = true) }
        try {
            val results = withContext(Dispatchers.IO) { s.syncPeers() }
            if (session !== s) return
            val received = results.sumOf { it.received.toLong() }
            if (received > 0L) {
                refreshVaults(s)
                refreshItemsInternal()
                refreshDevicesInternal()
            }
        } catch (e: MobileException.Locked) {
            if (session === s) lockInternal()
        } catch (_: Throwable) {
            // Best-effort peer sync; next poll or write retries.
        } finally {
            if (session === s) _state.update { it.copy(syncing = false) }
        }
    }

    // Android 15 ended the foreground service after its daily dataSync allowance.
    fun onReachabilityTimeout() {
        setStayReachable(false)
    }

    private suspend fun startReachability() {
        IrohReachabilityService.start(app, "Connecting to iroh…")
        val s = session ?: return
        runCatching {
            val status = withContext(Dispatchers.IO) { s.startNetwork() }
            _state.update { it.copy(network = status) }
            updateServiceNotification()
        }.onFailure {
            if (session !== s) return@onFailure
            prefs.edit().putBoolean(KEY_STAY, false).apply()
            _state.update { it.copy(stayReachable = false) }
            IrohReachabilityService.stop(app)
        }
    }

    fun syncPeers() {
        val s = session ?: return
        if (_state.value.syncing) return
        scope.launch {
            _state.update { it.copy(syncing = true) }
            try {
                val results = withContext(Dispatchers.IO) { s.syncPeers() }
                val ok = results.count { it.error == null }
                val received = results.sumOf { it.received.toLong() }
                val sent = results.sumOf { it.sent.toLong() }
                _state.update {
                    it.copy(
                        syncing = false,
                        message = if (results.isEmpty()) "No known peers yet"
                        else "Synced with " + ok + " of " + results.size + " peers · " +
                            received + " received · " + sent + " sent",
                    )
                }
                refreshItemsInternal()
            } catch (e: Throwable) {
                _state.update { it.copy(syncing = false) }
                reportError(e, s)
            }
        }
    }

    // --------------------------------------------------------------- pairing

    // First run's join, pairing first as the desktop's: the vault of the
    // device whose code (four words, or a desktop's QR invite) this is arrives
    // and waits in memory (`MobilePendingJoin`) until finishJoin. A device
    // set up already (an earlier attempt got that far) joins straight in.
    fun startJoinOnboarding(deviceName: String, code: String) {
        if (session != null) {
            launchAction { joinWithCode(code) }
            return
        }
        val parsed = JoinCode.parse(code) ?: return
        val existing = pendingJoin
        scope.launch {
            _state.update { it.copy(busy = true, error = null) }
            var pending = existing
            try {
                if (pending == null) {
                    pending = withContext(Dispatchers.IO) {
                        MobilePendingJoin(deviceName.trim().ifBlank { "Android device" })
                    }
                    pendingJoin = pending
                }
                val info = withContext(Dispatchers.IO) {
                    when (parsed) {
                        is JoinCode.Words -> pending.joinIroh(parsed.code)
                        is JoinCode.Invite -> {
                            val preview = pending.inspectQrInvite(parsed.payload, 0uL)
                            pending.acceptQrInvite(parsed.payload, preview.vaults.map { it.vaultId }, 0uL)
                        }
                    }
                }
                if (pendingJoin === pending) _state.update { it.copy(pendingJoin = info) }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Throwable) {
                // A cancelled join's own error is moot.
                if (pending != null && pendingJoin === pending) _state.update { it.copy(error = describeError(e)) }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    // The joined vault's passphrase step: sets this device up on the key that
    // joined, stores the vault, and opens it. A weak passphrase is refused and
    // the vault keeps waiting.
    fun finishJoin(passphrase: String) = launchAction {
        val pending = pendingJoin ?: return@launchAction
        val s = withContext(Dispatchers.IO) { pending.finish(dataDir, passphrase) }
        pendingJoin = null
        pending.close()
        session = s
        val joined = _state.value.pendingJoin
        _state.update { it.copy(deviceInitialized = true, pendingJoin = null) }
        finishUnlock(s)
        val vaults = joined?.vaults.orEmpty()
        if (vaults.isNotEmpty()) {
            _state.update {
                it.copy(message = if (vaults.size == 1) "Joined " + vaults[0] else "Joined " + vaults.size + " vaults")
            }
        }
    }

    // Back or Cancel during a first-run join: ends a running pairing and
    // discards a vault waiting for its passphrase. Nothing was saved.
    fun cancelJoin() {
        val pending = pendingJoin ?: return
        pendingJoin = null
        _state.update { it.copy(pendingJoin = null, busy = false) }
        scope.launch(Dispatchers.IO) {
            pending.cancel()
            pending.close()
        }
    }

    // Join a vault: another device's code, typed or scanned. Using it is
    // the whole approval. `onResult` gets null once joined, or why not.
    fun joinVault(code: String, onResult: (String?) -> Unit) {
        val s = session ?: return
        scope.launch {
            _state.update { it.copy(busy = true, error = null) }
            try {
                joinWithCode(code)
                onResult(null)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Throwable) {
                if (e is MobileException.Locked) reportError(e, s) else if (session === s) onResult(describeError(e))
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    private suspend fun joinWithCode(raw: String) {
        val s = session ?: return
        val code = JoinCode.parse(raw) ?: throw MobileException.InvalidInput("That isn't a Deadbolt code.")
        val joined = withContext(Dispatchers.IO) {
            when (code) {
                is JoinCode.Words -> listOf(s.joinIroh(code.code))
                is JoinCode.Invite -> {
                    val preview = s.inspectQrInvite(code.payload, 0uL)
                    val ids = preview.vaults.filterNot { it.alreadyJoined }.map { it.vaultId }
                    if (ids.isEmpty()) throw MobileException.Conflict("This device already has that vault.")
                    s.acceptQrInvite(code.payload, ids, 0uL)
                }
            }
        }
        if (session !== s) return
        val first = joined.firstOrNull() ?: return
        refreshVaults(s, select = first.id)
        if (_state.value.phase != Phase.Unlocked) {
            finishUnlock(s)
        } else {
            refreshItemsInternal()
            refreshDevicesInternal()
        }
        _state.update {
            it.copy(message = if (joined.size == 1) "Joined " + first.name else "Joined " + joined.size + " vaults")
        }
    }

    // Add device: shows a code for the selected vault and waits for a new
    // device to enter it; says who joined, then closes itself.
    fun startPairing() {
        val s = session ?: return
        val vault = _state.value.selectedVault?.id ?: return
        cancelPairingInternal()
        _pairing.value = PairingUi(vaultId = vault)
        joinJob = scope.launch {
            // Owned here: a cancel or lock while it starts still ends and closes it.
            var handle: MobilePairingHandle? = null
            var finished = false
            try {
                withContext(Dispatchers.IO + NonCancellable) { handle = s.startIrohAdd(vault) }
                val h = handle ?: return@launch
                if (!isActive || session !== s) return@launch
                pairingHandle = h
                val (code, expires) = withContext(Dispatchers.IO) { h.code() to h.expiresUnix() }
                _pairing.update { it?.copy(code = code, expiresUnix = expires) }
                val device = withContext(Dispatchers.IO) { h.waitForDevice() }
                finished = true
                pairingHandle = null
                _pairing.update { it?.copy(code = null, joined = device) }
                refreshVaults(s)
                refreshDevicesInternal()
                delay(JOINED_FOR_MS)
                if (_pairing.value?.joined?.id == device.id) _pairing.value = null
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Throwable) {
                finished = true
                if (session !== s) return@launch
                if (e is MobileException.Locked) {
                    lockInternal()
                } else {
                    _pairing.update { it?.copy(code = null, problem = describeError(e)) }
                }
            } finally {
                handle?.let { h ->
                    if (pairingHandle === h) pairingHandle = null
                    scope.launch(Dispatchers.IO + NonCancellable) {
                        if (!finished) runCatching { h.cancel() }
                        runCatching { h.close() }
                    }
                }
            }
        }
    }

    // The code ran out: end it.
    fun pairingExpired() {
        if (_pairing.value?.code == null) return
        cancelPairingInternal()
        _pairing.update { it?.copy(code = null, problem = "That code expired.") }
    }

    // The quiet Remove beside "<name> joined".
    fun removeJoined() {
        val joined = _pairing.value?.joined ?: return
        _pairing.value = null
        removeDevice(joined)
    }

    fun cancelPairing() {
        cancelPairingInternal()
        _pairing.value = null
    }

    private fun cancelPairingInternal() {
        joinJob?.cancel()
        joinJob = null
        val handle = pairingHandle ?: return
        pairingHandle = null
        scope.launch(Dispatchers.IO) { runCatching { handle.cancel() } }
    }

    // -------------------------------------------------------------- biometric

    fun enrollBiometric(activity: FragmentActivity) = launchAction {
        val s = session ?: return@launchAction
        if (withContext(Dispatchers.IO) { biometrics.availability() } != BiometricKeyStore.Availability.Ready) {
            throw BiometricKeyStore.Unavailable(
                "No enrolled fingerprint or face on this device. Add biometrics in Android settings, or keep using your passphrase."
            )
        }
        val enrollment = withContext(Dispatchers.IO) { s.enrollBiometric(BiometricKeyStore.TOKEN) }
        try {
            val cipher = withContext(Dispatchers.IO) { biometrics.newEncryptCipher() }
            val authed = withContext(Dispatchers.Main) {
                biometrics.authenticateCrypto(
                    activity,
                    cipher,
                    "Enable biometric unlock",
                    "Encrypt this device's vault key with Android Keystore",
                )
            }
            val ciphertext = authed.doFinal(enrollment.wrappingKey)
            val availability = withContext(Dispatchers.IO) {
                biometrics.saveWrappedKey(authed, ciphertext)
                s.commitBiometric(enrollment.slotId)
                biometrics.availability()
            }
            _state.update {
                it.copy(
                    biometricEnrolled = true,
                    biometricAvailability = availability,
                    message = "Biometric unlock enabled",
                )
            }
        } catch (e: Throwable) {
            runCatching { withContext(Dispatchers.IO) { s.rollbackBiometric(enrollment.slotId) } }
            throw e
        } finally {
            enrollment.wrappingKey.fill(0)
        }
    }

    fun disableBiometric() = launchAction {
        val s = session ?: return@launchAction
        withContext(Dispatchers.IO) {
            s.clearBiometric()
            biometrics.clear()
        }
        _state.update { it.copy(biometricEnrolled = false, message = "Biometric unlock disabled") }
    }

    // ------------------------------------------------------------- approvals

    private var _approvalsSeen: Set<String> = emptySet()
    private var approvalTargets: Map<String, MobileApprovalChoice> = emptyMap()

    fun selectApprovalTarget(reqId: String, choice: MobileApprovalChoice) {
        approvalTargets = approvalTargets + (reqId to choice)
    }

    fun selectedApprovalTarget(reqId: String): MobileApprovalChoice? = approvalTargets[reqId]

    fun decideApproval(
        activity: FragmentActivity,
        approval: MobilePendingApproval,
        allow: Boolean,
        allowSession: Boolean,
    ) {
        scope.launch {
            val s = session ?: return@launch
            try {
                if (allow) {
                    withContext(Dispatchers.Main) {
                        biometrics.authenticateForApproval(
                            activity,
                            if (allowSession) "Allow for 15 minutes" else "Allow once",
                            "Verify it is you to approve this cross-device request",
                        )
                    }
                }
                val chosen = if (approval.isFuzzy) {
                    listOfNotNull(selectedApprovalTarget(approval.reqId))
                } else {
                    emptyList()
                }
                withContext(Dispatchers.IO) {
                    s.decideApproval(
                        approval.reqId,
                        allow,
                        allowSession && allow,
                        chosen,
                        allow,
                        0uL,
                    )
                }
                approvalTargets = approvalTargets - approval.reqId
                _state.update {
                    it.copy(
                        approvals = it.approvals.filterNot { a -> a.reqId == approval.reqId },
                        message = if (allow) "Approved" else "Denied",
                    )
                }
                updateServiceNotification()
            } catch (e: BiometricKeyStore.Cancelled) {
                // User dismissed the biometric prompt: leave the request pending.
            } catch (e: Throwable) {
                reportError(e, s)
            }
        }
    }

    // ---------------------------------------------------------------- detail

    fun copySecret(value: String) {
        SecureClipboard.copy(app, value, scope)
    }

    fun consumeMessage() {
        _state.update { it.copy(message = null) }
    }

    fun consumeError() {
        _state.update { it.copy(error = null) }
    }

    // ---------------------------------------------------------------- polling

    private fun startPolling() {
        pollJob?.cancel()
        pollJob = scope.launch {
            var tick = 0
            while (isActive) {
                val s = session
                if (s != null) {
                    try {
                        val status = withContext(Dispatchers.IO) { s.networkStatus() }
                        val approvals = if (status.running) {
                            withContext(Dispatchers.IO) { s.pendingApprovals(0uL) }
                        } else {
                            emptyList()
                        }
                        val fresh = approvals.filter { it.reqId !in _approvalsSeen }
                        if (fresh.isNotEmpty()) {
                            _approvalsSeen = _approvalsSeen + fresh.map { it.reqId }
                        }
                        _state.update { it.copy(network = status, approvals = approvals) }
                        updateServiceNotification(status, approvals.size)
                        if (tick > 0 && tick % 8 == 0) {
                            syncPeersQuiet(s)
                        }
                    } catch (e: MobileException.Locked) {
                        lockInternal()
                        break
                    } catch (_: Throwable) {
                        // Transient network/mailbox error: retry next tick.
                    }
                }
                tick += 1
                delay(2000)
            }
        }
    }

    private fun updateServiceNotification(
        status: MobileNetworkStatus? = _state.value.network,
        pending: Int = _state.value.approvals.size,
    ) {
        if (!_state.value.stayReachable) return
        val peers = status?.connectedPeers ?: 0u
        val text = if (pending > 0) {
            pending.toString() + " approval" + (if (pending == 1) "" else "s") + " waiting · " + peers + " peers"
        } else {
            "Reachable · " + peers + " peer" + (if (peers == 1u) "" else "s") + " · waiting for approvals"
        }
        IrohReachabilityService.update(app, text)
    }

    // ---------------------------------------------------------------- helpers

    private fun launchAction(block: suspend () -> Unit) {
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

    // `owner`: the session the failed work used; once it's locked, its errors are moot.
    private fun reportError(e: Throwable, owner: MobileSession? = null) {
        if (owner != null && session !== owner) return
        if (e is MobileException.Locked) {
            lockInternal()
            return
        }
        _state.update { it.copy(error = describeError(e)) }
    }

    private fun describeError(e: Throwable): String {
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

    companion object {
        private const val KEY_STAY = "stay_reachable"
        private const val JOINED_FOR_MS = 3000L
    }
}
