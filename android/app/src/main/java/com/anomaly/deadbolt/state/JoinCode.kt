package com.anomaly.deadbolt.state

/**
 * A scanned or typed join code: another device's four words
 * (`deadbolt/pair/4`, joined over iroh) or a desktop's `dbjoin1:` QR invite.
 */
sealed interface JoinCode {
    data class Words(val code: String) : JoinCode
    data class Invite(val payload: String) : JoinCode

    companion object {
        const val WORDS = 4
        private const val MAX_INVITE = 8 * 1024
        private val base64Url = Regex("^[A-Za-z0-9_-]+$")

        /** Four words separated by spaces or hyphens, any case, or a `dbjoin1:` invite. */
        fun parse(raw: String): JoinCode? {
            if (raw.length > MAX_INVITE) return null
            val trimmed = raw.trim()
            val colon = trimmed.indexOf(':')
            if (colon > 0 && trimmed.substring(0, colon).lowercase() == "dbjoin1") {
                val body = trimmed.substring(colon + 1)
                return if (base64Url.matches(body)) Invite("dbjoin1:$body") else null
            }
            if (trimmed.length > 256) return null
            val words = trimmed.lowercase().split(Regex("[\\s-]+")).filter { it.isNotEmpty() }
            if (words.size != WORDS || !words.all { w -> w.all { it in 'a'..'z' } }) return null
            return Words(words.joinToString("-"))
        }

        /** `violin-garden-tiger-lamp` → `violin garden tiger lamp`. */
        fun spaced(code: String): String = code.split('-').joinToString(" ")
    }
}

/**
 * "3h", "37d", or null for a device that's online (this one, or seen in the
 * last two minutes; a clock running ahead of ours reads as just seen).
 */
object DeviceSeen {
    const val ONLINE_WITHIN = 120uL

    fun online(thisDevice: Boolean, lastSeen: ULong?, now: ULong): Boolean =
        thisDevice || (lastSeen != null && (lastSeen >= now || now - lastSeen < ONLINE_WITHIN))

    fun label(thisDevice: Boolean, lastSeen: ULong?, now: ULong): String? {
        if (online(thisDevice, lastSeen, now)) return null
        if (lastSeen == null) return "never"
        val age = now - lastSeen
        return when {
            age < 3600uL -> "${age / 60uL}m"
            age < 86400uL -> "${age / 3600uL}h"
            else -> "${age / 86400uL}d"
        }
    }
}
