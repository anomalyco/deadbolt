package com.anomaly.deadbolt.state

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.deadbolt_mobile.MobileException
import uniffi.deadbolt_mobile.MobilePairingHandle
import uniffi.deadbolt_mobile.MobilePendingJoin

/**
 * Joining (first run's pending join included), adding a device, and leaving
 * or deleting a vault. The code shown for an add and the leave sheet live on
 * [VaultController]'s flows so the UI reads them directly; this helper owns
 * the work behind them.
 */
internal class VaultPairingOps(private val c: VaultController) {
    private var joinJob: Job? = null
    private var pairingHandle: MobilePairingHandle? = null
    private var pendingJoin: MobilePendingJoin? = null

    // First run's join, pairing first as the desktop's: the vault of the
    // device whose code (four words, or a desktop's QR invite) this is arrives
    // and waits in memory (`MobilePendingJoin`) until finishJoin. A device
    // set up already (an earlier attempt got that far) joins straight in.
    fun startJoinOnboarding(deviceName: String, code: String) {
        if (c.session != null) {
            c.launchAction { joinWithCode(code) }
            return
        }
        val parsed = JoinCode.parse(code) ?: return
        val existing = pendingJoin
        c.scope.launch {
            c.update { it.copy(busy = true, error = null) }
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
                if (pendingJoin === pending) c.update { it.copy(pendingJoin = info) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                // A cancelled join's own error is moot.
                if (pending != null && pendingJoin === pending) c.update { it.copy(error = c.describeError(e)) }
            } finally {
                c.update { it.copy(busy = false) }
            }
        }
    }

    // The joined vault's passphrase step: sets this device up on the key that
    // joined, stores the vault, and opens it. A weak passphrase is refused and
    // the vault keeps waiting.
    fun finishJoin(passphrase: String) = c.launchAction {
        val pending = pendingJoin ?: return@launchAction
        val s = withContext(Dispatchers.IO) { pending.finish(c.dataDir, passphrase) }
        pendingJoin = null
        pending.close()
        c.session = s
        val joined = c.current.pendingJoin
        c.update { it.copy(deviceInitialized = true, pendingJoin = null) }
        c.finishUnlock(s)
        val vaults = joined?.vaults.orEmpty()
        if (vaults.isNotEmpty()) {
            c.update {
                it.copy(message = if (vaults.size == 1) "Joined " + vaults[0] else "Joined " + vaults.size + " vaults")
            }
        }
    }

    // Back or Cancel during a first-run join: ends a running pairing and
    // discards a vault waiting for its passphrase. Nothing was saved.
    fun cancelJoin() {
        val pending = pendingJoin ?: return
        pendingJoin = null
        c.update { it.copy(pendingJoin = null, busy = false) }
        c.scope.launch(Dispatchers.IO) {
            pending.cancel()
            pending.close()
        }
    }

    // Join a vault: another device's code, typed or scanned. Using it is the
    // whole approval. `onResult` gets null once joined, or why not.
    fun joinVault(code: String, onResult: (String?) -> Unit) {
        val s = c.session ?: return
        c.scope.launch {
            c.update { it.copy(busy = true, error = null) }
            try {
                joinWithCode(code)
                onResult(null)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                if (e is MobileException.Locked) c.reportError(e, s) else if (c.session === s) onResult(c.describeError(e))
            } finally {
                c.update { it.copy(busy = false) }
            }
        }
    }

    internal suspend fun joinWithCode(raw: String) {
        val s = c.session ?: return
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
        if (c.session !== s) return
        val first = joined.firstOrNull() ?: return
        c.refreshVaultsNow(s, select = first.id)
        if (c.current.phase != Phase.Unlocked) {
            c.finishUnlock(s)
        } else {
            c.itemsOps.refreshNow()
            c.refreshDevicesInternal()
        }
        c.update {
            it.copy(message = if (joined.size == 1) "Joined " + first.name else "Joined " + joined.size + " vaults")
        }
    }

    // Add device: shows a code for the selected vault and waits for a new
    // device to enter it; says who joined, then closes itself.
    fun startPairing() {
        val s = c.session ?: return
        val vault = c.current.selectedVault?.id ?: return
        cancelPairingInternal()
        c.pairingFlow.value = PairingUi(vaultId = vault)
        joinJob = c.scope.launch {
            // Owned here: a cancel or lock while it starts still ends and closes it.
            var handle: MobilePairingHandle? = null
            var finished = false
            try {
                withContext(Dispatchers.IO + NonCancellable) { handle = s.startIrohAdd(vault) }
                val h = handle ?: return@launch
                if (!isActive || c.session !== s) return@launch
                pairingHandle = h
                val (code, expires) = withContext(Dispatchers.IO) { h.code() to h.expiresUnix() }
                c.pairingFlow.update { it?.copy(code = code, expiresUnix = expires) }
                val device = withContext(Dispatchers.IO) { h.waitForDevice() }
                finished = true
                pairingHandle = null
                c.pairingFlow.update { it?.copy(code = null, joined = device) }
                c.refreshVaultsNow(s)
                c.refreshDevicesInternal()
                delay(JOINED_FOR_MS)
                if (c.pairingFlow.value?.joined?.id == device.id) c.pairingFlow.value = null
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                finished = true
                if (c.session !== s) return@launch
                if (e is MobileException.Locked) {
                    c.lockInternal()
                } else {
                    c.pairingFlow.update { it?.copy(code = null, problem = c.describeError(e)) }
                }
            } finally {
                handle?.let { h ->
                    if (pairingHandle === h) pairingHandle = null
                    c.scope.launch(Dispatchers.IO + NonCancellable) {
                        if (!finished) runCatching { h.cancel() }
                        runCatching { h.close() }
                    }
                }
            }
        }
    }

    fun pairingExpired() {
        if (c.pairingFlow.value?.code == null) return
        cancelPairingInternal()
        c.pairingFlow.update { it?.copy(code = null, problem = "That code expired.") }
    }

    fun removeJoinedDevice() {
        val joined = c.pairingFlow.value?.joined ?: return
        c.pairingFlow.value = null
        c.removeDevice(joined)
    }

    fun cancelPairing() {
        cancelPairingInternal()
        c.pairingFlow.value = null
    }

    private fun cancelPairingInternal() {
        joinJob?.cancel()
        joinJob = null
        val handle = pairingHandle ?: return
        pairingHandle = null
        c.scope.launch(Dispatchers.IO) { runCatching { handle.cancel() } }
    }

    fun startLeave() {
        c.leaveFlow.value = c.current.selectedVault?.let { LeaveUi(it) }
    }

    fun cancelLeave() {
        if (c.leaveFlow.value?.busy == true) return
        c.leaveFlow.value = null
    }

    // Signs this device's removal and hands it to another member, then deletes
    // the vault here; with none reachable, the next confirm deletes here
    // anyway. A vault only this device is in is deleted outright.
    fun confirmLeave() {
        val ask = c.leaveFlow.value ?: return
        val s = c.session ?: return
        if (ask.busy) return
        c.leaveFlow.value = ask.copy(busy = true, problem = null)
        c.scope.launch {
            try {
                withContext(Dispatchers.IO) { s.leaveVault(ask.vault.id, ask.unreachable, ask.deleting) }
                if (c.session !== s) return@launch
                c.leaveFlow.value = null
                c.update {
                    it.copy(
                        selectedVaultId = if (it.selectedVaultId == ask.vault.id) null else it.selectedVaultId,
                        message = (if (ask.deleting) "Deleted " else "Left ") + ask.vault.name,
                    )
                }
                withContext(Dispatchers.IO) { c.autofillKeyStore.removeVault(ask.vault.id) }
                c.refreshVaultsNow(s)
                c.itemsOps.refreshNow()
                c.refreshDevicesInternal()
                c.repackAutofillVaults()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                if (c.session !== s) return@launch
                when (e) {
                    // The removal is signed here even though no member took it.
                    is MobileException.Network, is MobileException.Io -> {
                        c.leaveFlow.value = ask.copy(busy = false, unreachable = true)
                        c.refreshVaultsNow(s)
                    }
                    is MobileException.Locked -> c.lockInternal()
                    else -> c.leaveFlow.value = ask.copy(busy = false, problem = c.describeError(e))
                }
            }
        }
    }

    private companion object {
        const val JOINED_FOR_MS = 3000L
    }
}
