package com.anomaly.deadbolt.state

import android.content.Context
import com.anomaly.deadbolt.core.MobileException
import com.anomaly.deadbolt.core.MobilePairing
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Sync and pairing through the Blood core over blood-p2p. A sync round dials the other
 * devices after every unlock and on demand; while the app is open and unlocked it also
 * listens, so they can sync with it. "Add a device" hosts one pairing for the selected
 * vault and shows its four-word code while it waits; "Join a vault" types another
 * device's code.
 */
internal class VaultSyncOps(private val c: VaultController) {
    private var syncJob: Job? = null
    private var pairJob: Job? = null
    private var pairing: MobilePairing? = null
    private var listenJob: Job? = null
    private var listening: MobilePairing? = null
    private var foreground = true
    private var legacyJob: Job? = null
    private val legacyPrefs by lazy { c.app.getSharedPreferences("legacy_merge", Context.MODE_PRIVATE) }

    /** Vaults brought over from the old app that haven't met another device's copy yet. */
    var legacyPending: Set<String>
        get() = legacyPrefs.getStringSet("pending", null)?.toSet().orEmpty()
        set(ids) {
            legacyPrefs.edit().putStringSet("pending", ids).apply()
        }

    /**
     * While unlocked and open, looks for other devices that brought over the same old vaults
     * ([legacyPending]) and merges with them. A merged vault takes the other device's id and
     * stops being looked for; so does one this device no longer holds.
     */
    fun startLegacyMerge() {
        val s = c.session ?: return
        if (!foreground || legacyJob?.isActive == true || legacyPending.isEmpty()) return
        legacyJob = c.scope.launch {
            while (c.session === s && foreground) {
                val held = c.current.vaults.map { it.id }.toSet()
                if (held.isEmpty()) break
                val ids = legacyPending.intersect(held)
                if (ids.size != legacyPending.size) legacyPending = ids
                if (ids.isEmpty()) break
                var failed = false
                for (id in ids) {
                    val result = withContext(Dispatchers.IO) { runCatching { s.legacyListen(id, timeoutMs = LEGACY_WINDOW_MS) } }
                    if (c.session !== s || !foreground) return@launch
                    val joined = result.getOrElse { failed = true; null } ?: continue
                    legacyPending = legacyPending - id
                    c.refreshVaultsNow(s, select = joined.id.takeIf { c.current.selectedVaultId == id })
                    c.itemsOps.refreshNow()
                    c.update { it.copy(message = "Merged ${joined.name} with your other device") }
                    restartListening()
                }
                if (failed) delay(LISTEN_BACKOFF_MS)
            }
        }
    }

    /** A quiet round after unlock: no error toast when other devices are offline. */
    fun syncInBackground() = sync(quiet = true)

    fun syncNow() = sync(quiet = false)

    private fun sync(quiet: Boolean) {
        val s = c.session ?: return
        val vault = c.current.selectedVault ?: return
        if (vault.members < 2 || syncJob?.isActive == true) {
            if (!quiet && vault.members < 2) c.update { it.copy(message = "Add a device to sync this vault") }
            return
        }
        syncJob = c.scope.launch {
            c.update { it.copy(syncing = true) }
            stopListening()
            val result = withContext(Dispatchers.IO) { runCatching { s.sync(vault.id) } }
            if (c.session !== s) return@launch
            restartListening()
            c.update { it.copy(syncing = false, syncStatus = result.getOrNull() ?: it.syncStatus) }
            result.onSuccess { msg ->
                if (!quiet) c.update { it.copy(message = msg) }
                c.refreshVaultsNow(s)
                c.itemsOps.refreshNow()
            }.onFailure { e ->
                if (!quiet || e is MobileException.Locked) c.reportError(e, s)
            }
        }
    }

    /** Hosts one pairing for the selected vault until a device joins or [cancelPairing]. */
    fun startPairing() {
        val s = c.session ?: return
        val vault = c.current.selectedVault ?: return
        if (pairJob?.isActive == true) return
        c.update { it.copy(pairing = PairingUi(vault.name)) }
        pairJob = c.scope.launch {
            stopListening()
            val p = withContext(Dispatchers.IO) { runCatching { s.beginPairing() } }.getOrElse { e ->
                c.update { it.copy(pairing = null) }
                return@launch c.reportError(e, s)
            }
            pairing = p
            val poll = launch {
                while (isActive) {
                    val code = withContext(Dispatchers.IO) { runCatching { s.pairingCode(p) }.getOrNull() }
                    if (code != null) {
                        c.update { st -> st.pairing?.let { st.copy(pairing = it.copy(code = code)) } ?: st }
                        break
                    }
                    delay(250)
                }
            }
            val result = try {
                withContext(Dispatchers.IO) { runCatching { s.hostPairing(vault.id, p) } }
            } finally {
                poll.cancel()
                pairing = null
                s.endPairing(p)
            }
            if (c.session !== s) return@launch
            c.update { it.copy(pairing = null) }
            restartListening()
            result.onSuccess {
                c.update { it.copy(message = "Device added to " + vault.name) }
                c.refreshVaultsNow(s)
                c.itemsOps.refreshNow()
                restartListening()
            }.onFailure { e ->
                if (e !is MobileException.Cancelled) c.reportError(e, s)
            }
        }
    }

    fun cancelPairing() {
        val s = c.session
        val p = pairing
        c.update { it.copy(pairing = null) }
        if (s != null && p != null) c.scope.launch(Dispatchers.IO) { s.cancelPairing(p) }
    }

    /** Joins the vault another device is hosting and switches to it. */
    fun joinVault(code: String, name: String) = c.launchAction {
        val s = c.session ?: return@launchAction
        val joined = withContext(Dispatchers.IO) { s.joinVault(code, name.ifBlank { "Shared" }) }
        if (c.session !== s) return@launchAction
        c.refreshVaultsNow(s, select = joined.id)
        c.itemsOps.refreshNow()
        c.update { it.copy(message = "Joined " + joined.name) }
        syncNow()
    }

    /**
     * Listens for the selected vault's other devices in one-minute windows while the app is
     * open. Single-device vaults have nobody to answer, so they don't listen.
     */
    fun restartListening() {
        val s = c.session ?: return
        val vault = c.current.selectedVault ?: return
        if (!foreground || vault.members < 2 || listenJob?.isActive == true) return
        listenJob = c.scope.launch {
            while (c.session === s && foreground && c.current.selectedVault?.id == vault.id) {
                val p = withContext(Dispatchers.IO) { runCatching { s.beginPairing() } }.getOrNull() ?: break
                listening = p
                val result = try {
                    withContext(Dispatchers.IO) { runCatching { s.listen(vault.id, p, timeoutMs = LISTEN_WINDOW_MS) } }
                } finally {
                    listening = null
                    s.endPairing(p)
                }
                if (c.session !== s) break
                c.itemsOps.refreshNow()
                if (result.isFailure) delay(LISTEN_BACKOFF_MS)
            }
        }
    }

    /** Stops the listener and waits for the core to let go of the relay connection. */
    suspend fun stopListening() {
        val job = listenJob ?: return
        listenJob = null
        val s = c.session
        listening?.let { p -> if (s != null) withContext(Dispatchers.IO) { s.cancelPairing(p) } }
        job.cancel()
        job.join()
    }

    fun onForeground(active: Boolean) {
        foreground = active
        if (active) {
            restartListening()
            startLegacyMerge()
        } else {
            legacyJob?.cancel()
            legacyJob = null
            c.scope.launch { stopListening() }
        }
    }

    fun stop() {
        val s0 = c.session
        listening?.let { p -> if (s0 != null) c.scope.launch(Dispatchers.IO) { s0.cancelPairing(p) } }
        listenJob?.cancel()
        listenJob = null
        legacyJob?.cancel()
        legacyJob = null
        syncJob?.cancel()
        syncJob = null
        val s = c.session
        val p = pairing
        if (s != null && p != null) c.scope.launch(Dispatchers.IO) { s.cancelPairing(p) }
        pairJob?.cancel()
        pairJob = null
        pairing = null
        c.update { it.copy(pairing = null, syncing = false) }
    }

    private companion object {
        const val LISTEN_WINDOW_MS = 60_000L
        const val LISTEN_BACKOFF_MS = 15_000L

        // Short: a window keeps running in the core after a lock, until it ends.
        const val LEGACY_WINDOW_MS = 20_000L
    }
}
