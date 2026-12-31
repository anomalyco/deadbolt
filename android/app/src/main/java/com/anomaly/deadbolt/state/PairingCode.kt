package com.anomaly.deadbolt.state

/** Four-word pairing codes as people type and read them. The core takes `a-b-c-d`. */
object PairingCode {
    private val SPLIT = Regex("[\\s\\-_.,]+")

    fun words(raw: String): List<String> = raw.trim().lowercase().split(SPLIT).filter { it.isNotEmpty() }

    fun isValid(raw: String): Boolean = words(raw).let { w -> w.size == 4 && w.all { it.all(Char::isLetter) } }

    fun normalize(raw: String): String = words(raw).joinToString("-")

    /** Spaces read better than dashes on screen. */
    fun display(code: String): String = code.replace('-', ' ')
}
