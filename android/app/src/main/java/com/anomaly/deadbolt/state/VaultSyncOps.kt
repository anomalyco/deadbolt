package com.anomaly.deadbolt.state

import com.anomaly.deadbolt.autofill.VaultBundleInput
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import com.anomaly.deadbolt.service.IrohReachabilityService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.deadbolt_mobile.MobileException
import uniffi.deadbolt_mobile.MobileNetworkStatus
import uniffi.deadbolt_mobile.MobileSession

/**
 * Network reachability, live-push detection and peer sync for
 * [VaultController]: polls every two seconds, reloads as soon as the Rust
 * side reports a new inbound sequence number (no peer dial needed), and
 * repacks the AutoFill bundles after changes.
 */
internal class VaultSyncOps(private val c: VaultController) {
    private var pollJob: Job? = null
    internal var lastSeenReceivedSeq: ULong = 0uL
    internal var drainedOutbox: Int = 0
    internal var rejectedOutbox: Int = 0

    fun reset() {
        pollJob?.cancel()
        pollJob = null
        lastSeenReceivedSeq = 0uL
        drainedOutbox = 0
        rejectedOutbox = 0
    }

    fun startPolling() {
        pollJob?.cancel()
        pollJob = c.scope.launch {
            while (isActive) {
                val s = c.session
                if (s != null) {
                    try {
                        val status = withContext(Dispatchers.IO) { s.networkStatus() }
                        val approvals = if (status.running) {
                            withContext(Dispatchers.IO) { s.pendingApprovals(0uL) }
                        } else {
                            emptyList()
                        }
                        c.update { it.copy(network = status, approvals = approvals, approvalsError = null) }
                        updateServiceNotification(status, approvals.size)
                        if (status.receivedSeq != lastSeenReceivedSeq) {
                            lastSeenReceivedSeq = status.receivedSeq
                            c.refreshVaultsNow(s)
                            c.itemsOps.refreshNow()
                            // The open sheet shows what another device changed.
                            c.itemsOps.refreshOpenDetail()
                            c.refreshDevicesInternal()
                            repackAutofillVaults()
                        }
                    } catch (e: MobileException.Locked) {
                        c.lockInternal()
                        break
                    } catch (_: Throwable) {
                        // Transient network/mailbox error: retry next tick.
                    }
                }
                delay(2000)
            }
        }
    }

    fun setStayReachable(enabled: Boolean) {
        c.saveStayReachable(enabled)
        c.update { it.copy(stayReachable = enabled) }
        if (!enabled) {
            IrohReachabilityService.stop(c.app)
            return
        }
        if (c.session == null) return
        IrohReachabilityService.start(c.app, "Connecting to iroh…")
        c.scope.launch {
            val s = c.session ?: return@launch
            try {
                val status = withContext(Dispatchers.IO) { s.startNetwork() }
                c.update { it.copy(network = status) }
                updateServiceNotification()
            } catch (e: Throwable) {
                if (c.session !== s) return@launch
                c.saveStayReachable(false)
                c.update { it.copy(stayReachable = false, network = null) }
                IrohReachabilityService.stop(c.app)
                c.reportError(e, s)
            }
        }
    }

    // Android 15 ended the foreground service after its daily dataSync allowance.
    fun onReachabilityTimeout() {
        setStayReachable(false)
    }

    internal suspend fun startReachability() {
        IrohReachabilityService.start(c.app, "Connecting to iroh…")
        val s = c.session ?: return
        runCatching {
            val status = withContext(Dispatchers.IO) { s.startNetwork() }
            c.update { it.copy(network = status) }
            updateServiceNotification()
        }.onFailure {
            if (c.session !== s) return@onFailure
            c.saveStayReachable(false)
            c.update { it.copy(stayReachable = false) }
            IrohReachabilityService.stop(c.app)
        }
    }

    internal suspend fun ensureForegroundNetwork(s: MobileSession) {
        val status = runCatching { withContext(Dispatchers.IO) { s.startNetwork() } }.getOrNull() ?: return
        if (c.session !== s) return
        c.update { it.copy(network = status) }
    }

    fun syncPeers(quiet: Boolean = false) {
        val s = c.session ?: return
        if (c.current.syncing) return
        c.scope.launch {
            c.update { it.copy(syncing = true) }
            val knownPeers = c.current.network?.knownPeers?.toInt() ?: 0
            try {
                val results = withContextIO { s.syncPeers() }
                if (c.session !== s) return@launch
                val peers = results.map {
                    PeerSyncUi(it.deviceId, it.deviceName, it.sent.toInt(), it.received.toInt(), it.error)
                }
                val pulled = results.sumOf { it.received.toLong() }.toInt()
                val pushed = results.sumOf { it.sent.toLong() }.toInt()
                val next = SyncStatusUi(
                    lastSyncUnix = c.nowUnix(),
                    pulled = pulled,
                    pushed = pushed,
                    devicesTried = peers.size,
                    devicesReached = peers.count { it.error == null },
                    peerError = null,
                    peers = peers,
                    drainedOutbox = drainedOutbox,
                    rejectedOutbox = rejectedOutbox,
                )
                c.update {
                    it.copy(syncing = false, syncStatus = next, message = if (quiet) it.message else next.summary)
                }
                if (pulled > 0) {
                    c.refreshVaultsNow(s)
                    c.itemsOps.refreshNow()
                    c.itemsOps.refreshOpenDetail()
                    c.refreshDevicesInternal()
                    // AutoFill offers what this pull brought in.
                    repackAutofillVaults()
                }
            } catch (e: Throwable) {
                if (c.session !== s) return@launch
                if (e is MobileException.Locked) {
                    c.lockInternal()
                    return@launch
                }
                val peerError = if (knownPeers > 0 || !quiet) c.describeError(e) else null
                c.update {
                    val next = it.syncStatus.copy(
                        lastSyncUnix = c.nowUnix(),
                        peerError = peerError,
                        devicesTried = knownPeers,
                        devicesReached = 0,
                    )
                    it.copy(syncing = false, syncStatus = next, message = if (quiet) it.message else next.summary)
                }
            } finally {
                // A lock, a stale session or a cancellation must never leave the
                // pull-to-refresh spinner (and the sync row) stuck on.
                c.update { if (it.syncing) it.copy(syncing = false) else it }
            }
        }
    }

    fun backgroundPush() {
        c.scope.launch {
            syncPeers(quiet = true)
            repackAutofillVaults()
        }
    }

    /**
     * Repacks every member vault into the AutoFill keystore. Locking never
     * clears those bundles: AutoFill keeps working while the app is locked.
     *
     * All bundles go in under one master key, so the picker needs one prompt
     * however many vaults this device holds, and the store zeroes every
     * bundle it was given before returning.
     */
    suspend fun repackAutofillVaults() {
        val s = c.session ?: return
        val now = c.nowUnix()
        val availability = withContext(Dispatchers.IO) { c.biometrics.availability() }
        if (availability != BiometricKeyStore.Availability.Ready) {
            c.update { it.copy(autofillAvailable = false, autofillVaultCount = 0) }
            return
        }
        val members = c.current.vaults.filter { it.isMember }
        val allIds = withContext(Dispatchers.IO) {
            runCatching { s.listVaults() }.getOrDefault(emptyList()).mapTo(HashSet()) { it.id }
        }
        val bundles = withContext(Dispatchers.IO) {
            val inputs = ArrayList<VaultBundleInput>(members.size)
            var drained = 0
            var rejected = 0
            for (vault in members) {
                val res = runCatching { s.repackForAutofill(vault.id, now.toULong()) }.getOrNull() ?: continue
                inputs += VaultBundleInput(
                    vaultId = vault.id,
                    vaultName = vault.name,
                    vaultDir = res.vaultDir,
                    expiresUnix = res.expiresUnix.toLong(),
                    bundle = res.bundle,
                )
                drained += res.drainedOutbox.toInt()
                rejected += res.rejectedOutbox.toInt()
            }
            for (manifest in c.autofillKeyStore.listManifests()) {
                if (manifest.vaultId !in allIds) c.autofillKeyStore.removeVault(manifest.vaultId)
            }
            val saved = c.autofillKeyStore.saveAllBundles(inputs)
            if (saved && inputs.isNotEmpty()) {
                drainedOutbox += drained
                rejectedOutbox += rejected
                inputs.size
            } else {
                0
            }
        }
        if (c.session !== s) return
        val usable = withContext(Dispatchers.IO) { c.autofillKeyStore.hasUsableVaults(now) }
        c.update { it.copy(autofillAvailable = usable, autofillVaultCount = bundles) }
    }

    fun updateServiceNotification(
        status: MobileNetworkStatus? = c.current.network,
        pending: Int = c.current.approvals.size,
    ) {
        if (!c.current.stayReachable) return
        val peers = status?.connectedPeers ?: 0u
        val text = if (pending > 0) {
            pending.toString() + " approval" + (if (pending == 1) "" else "s") + " waiting · " + peers + " peers"
        } else {
            "Reachable · " + peers + " peer" + (if (peers == 1u) "" else "s") + " · waiting for approvals"
        }
        IrohReachabilityService.update(c.app, text)
    }

    private suspend fun <T> withContextIO(block: suspend () -> T): T = withContext(Dispatchers.IO) { block() }
}