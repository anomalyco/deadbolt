package com.anomaly.deadbolt.state

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SyncStatusModelsTest {
    private fun peer(name: String?, error: String? = null) =
        PeerSyncUi(deviceId = "id-" + (name ?: "x"), deviceName = name, sent = 1, received = 2, error = error)

    @Test
    fun defaultsAreCleanAndSynced() {
        val status = SyncStatusUi()
        assertTrue(status.isClean)
        assertFalse(status.hasProblems)
        assertEquals("Synced", status.summary)
        assertTrue(status.problems.isEmpty())
    }

    @Test
    fun aDirectErrorIsReportedFirst() {
        val status = SyncStatusUi(peerError = "timeout", devicesTried = 1, devicesReached = 1)
        assertFalse(status.isClean)
        assertTrue(status.hasProblems)
        assertEquals("Synced with problems", status.summary)
        assertEquals(listOf("timeout"), status.problems)
    }

    @Test
    fun summaryNamesTheDevicesThatAnswered() {
        assertEquals("No devices reachable", SyncStatusUi(devicesTried = 3, devicesReached = 0).summary)
        assertEquals("Synced with 2 of 3 devices", SyncStatusUi(devicesTried = 3, devicesReached = 2).summary)
        assertEquals("Synced", SyncStatusUi(devicesTried = 3, devicesReached = 3).summary)
        assertTrue(SyncStatusUi(devicesTried = 3, devicesReached = 3).isClean)
        assertFalse(SyncStatusUi(devicesTried = 3, devicesReached = 2).isClean)
    }

    @Test
    fun perPeerErrorsBecomeProblemLines() {
        val status = SyncStatusUi(
            devicesTried = 2,
            devicesReached = 1,
            peers = listOf(peer("Mac mini", "timed out"), peer("iPhone"), peer(null, "refused")),
        )
        assertEquals(
            listOf("Mac mini: timed out", "id-x: refused"),
            status.problems,
        )
        assertEquals("Synced with 1 of 2 devices", status.summary)
    }

    @Test
    fun peerErrorsAreNotProblemsWhenClean() {
        val status = SyncStatusUi(devicesTried = 1, devicesReached = 1, peers = listOf(peer("iPhone", " ")))
        assertTrue(status.isClean)
        assertTrue(status.problems.isEmpty())
    }

    @Test
    fun countersAreKept() {
        val status = SyncStatusUi(
            lastSyncUnix = 1_700_000_000L,
            pulled = 2,
            pushed = 3,
            drainedOutbox = 4,
            rejectedOutbox = 5,
        )
        assertEquals(1_700_000_000L, status.lastSyncUnix)
        assertEquals(2, status.pulled)
        assertEquals(3, status.pushed)
        assertEquals(4, status.drainedOutbox)
        assertEquals(5, status.rejectedOutbox)
    }

    @Test
    fun peersSummaryCounts() {
        assertEquals("No other devices yet", peersSummary(running = true, connectedPeers = 0, knownPeers = 0))
        assertEquals("No other devices yet", peersSummary(running = false, connectedPeers = 0, knownPeers = -1))
        assertEquals("2 of 3 connected", peersSummary(running = true, connectedPeers = 2, knownPeers = 3))
        assertEquals("0 of 1 connected", peersSummary(running = false, connectedPeers = 0, knownPeers = 1))
    }

}