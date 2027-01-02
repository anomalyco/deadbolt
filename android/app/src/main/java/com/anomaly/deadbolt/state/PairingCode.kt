package com.anomaly.deadbolt.state

/**
 * The 22-character pairing code another device shows (`opencode-pair-token/2`), pasted on its
 * own or at the end of a link (`#<code>` or `/<code>`). Case matters. The core parses it again.
 */
object PairingCode {
    private const val LENGTH = 22
    private val TOKEN = Regex("[A-Za-z0-9_-]{21}[AQgw]")

    fun normalize(raw: String): String {
        val trimmed = raw.trim()
        if (!trimmed.contains('/')) return trimmed
        val hash = trimmed.lastIndexOf('#')
        if (hash >= 0 && hash + 1 < trimmed.length) return trimmed.substring(hash + 1)
        return trimmed.substringBefore('?').substringBefore('#').trimEnd('/').substringAfterLast('/')
    }

    fun isValid(raw: String): Boolean = raw.length <= 512 && normalize(raw).let { it.length == LENGTH && TOKEN.matches(it) }
}
