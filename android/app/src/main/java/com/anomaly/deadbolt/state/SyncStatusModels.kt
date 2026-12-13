package com.anomaly.deadbolt.state

/** One device a direct sync tried, as the settings screen reads it. */
data class PeerSyncUi(
    val deviceId: String,
    val deviceName: String?,
    val sent: Int,
    val received: Int,
    val error: String?,
)

/** A finished sync's outcome: what it moved and which devices answered. */
data class SyncStatusUi(
    val lastSyncUnix: Long? = null,
    val pulled: Int = 0,
    val pushed: Int = 0,
    val devicesTried: Int = 0,
    val devicesReached: Int = 0,
    val peerError: String? = null,
    val peers: List<PeerSyncUi> = emptyList(),
    val drainedOutbox: Int = 0,
    val rejectedOutbox: Int = 0,
) {
    /** Everything it tried worked. */
    val isClean: Boolean get() = peerError == null && devicesReached >= devicesTried

    val hasProblems: Boolean get() = !isClean

    /** The direct error and every device that failed, for a status page. */
    val problems: List<String>
        get() = buildList {
            peerError?.takeIf { it.isNotBlank() }?.let { add(it) }
            peers.forEach { peer ->
                val error = peer.error?.takeIf { it.isNotBlank() } ?: return@forEach
                add((peer.deviceName ?: peer.deviceId) + ": " + error)
            }
        }

    /** A manual sync's toast: plain "Synced" only when everything worked. */
    val summary: String
        get() = when {
            peerError != null -> "Synced with problems"
            devicesTried == 0 || devicesReached >= devicesTried -> "Synced"
            devicesReached == 0 -> "No devices reachable"
            else -> "Synced with $devicesReached of $devicesTried devices"
        }
}

/** The settings row's device count: "2 of 3 connected". */
@Suppress("UNUSED_PARAMETER")
fun peersSummary(running: Boolean, connectedPeers: Int, knownPeers: Int): String = when {
    knownPeers <= 0 -> "No other devices yet"
    else -> "$connectedPeers of $knownPeers connected"
}