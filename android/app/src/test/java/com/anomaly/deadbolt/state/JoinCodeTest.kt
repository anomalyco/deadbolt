package com.anomaly.deadbolt.state

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class JoinCodeTest {
    @Test
    fun fourWordsInAnySpacingOrCase() {
        assertEquals(JoinCode.Words("violin-garden-tiger-lamp"), JoinCode.parse("violin-garden-tiger-lamp"))
        assertEquals(JoinCode.Words("violin-garden-tiger-lamp"), JoinCode.parse("  Violin Garden\ntiger - LAMP "))
    }

    @Test
    fun aDesktopInviteJoinsToo() {
        assertEquals(JoinCode.Invite("dbjoin1:abc_-DEF"), JoinCode.parse("DBJOIN1:abc_-DEF\n"))
        assertNull(JoinCode.parse("dbjoin1:a.b"))
        assertNull(JoinCode.parse("dbjoin1:"))
    }

    @Test
    fun anythingElseIsRefused() {
        for (raw in listOf("", "violin garden tiger", "violin garden tiger lamp moon", "v1olin garden tiger lamp",
            "deadbolt join violin-garden-tiger-lamp")) {
            assertNull(raw, JoinCode.parse(raw))
        }
        assertNull(JoinCode.parse("word ".repeat(100)))
        assertEquals("violin garden tiger lamp", JoinCode.spaced("violin-garden-tiger-lamp"))
    }

    @Test
    fun devicesReadOnlineOrHowLongSinceSeen() {
        val now = 10_000_000uL
        assertTrue(DeviceSeen.online(true, null, now))
        assertNull(DeviceSeen.label(false, now - 30uL, now))
        assertEquals("10m", DeviceSeen.label(false, now - 600uL, now))
        assertEquals("3h", DeviceSeen.label(false, now - 3uL * 3600uL, now))
        assertEquals("37d", DeviceSeen.label(false, now - 37uL * 86400uL, now))
        assertEquals("never", DeviceSeen.label(false, null, now))
        assertFalse(DeviceSeen.online(false, null, now))
    }

    @Test
    fun aClockAheadOfOursReadsOnline() {
        val now = 10_000_000uL
        assertTrue(DeviceSeen.online(false, now + 5uL, now))
        assertNull(DeviceSeen.label(false, now + 5uL, now))
        assertNull(DeviceSeen.label(false, now + 3600uL, now))
    }
}
