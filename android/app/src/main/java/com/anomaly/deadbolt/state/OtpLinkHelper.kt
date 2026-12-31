package com.anomaly.deadbolt.state

import com.anomaly.deadbolt.core.MobileItemSummary

/** A verification-code setup link, as the add-code sheet holds it. */
data class ParsedOtpUi(
    val uri: String,
    val issuer: String?,
    val account: String?,
    val digits: Int,
    val period: Long,
) {
    /** A secret-bearing link must never reach a log or a crash report. */
    override fun toString(): String =
        "ParsedOtpUi(issuer=$issuer, account=$account, digits=$digits, period=$period, uri=<redacted>)"
}

/** Rules for a scanned `otpauth://` link, free of Android so they're tested. */
object OtpLinkHelper {
    /** Whether `raw` is meant as a setup link at all. */
    fun looksLikeOtpUri(raw: String): Boolean {
        val trimmed = raw.trim()
        return trimmed.startsWith("otpauth://", ignoreCase = true) ||
            trimmed.startsWith("apple-otpauth://", ignoreCase = true)
    }

    /** Who the code is for, for titles: the issuer, else the account. */
    fun defaultLoginName(otp: ParsedOtpUi): String =
        otp.issuer?.takeIf { it.isNotBlank() }
            ?: otp.account?.takeIf { it.isNotBlank() }
            ?: "Verification code"

    /** The logins a code likely belongs to, best match first. */
    fun suggestLogins(
        otp: ParsedOtpUi,
        items: List<MobileItemSummary>,
        limit: Int = 3,
    ): List<MobileItemSummary> {
        if (limit <= 0) return emptyList()
        val keys = issuerKeys(otp.issuer)
        val account = otp.account?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        return items.asSequence()
            .filter { it.kind == "login" }
            .map { item -> item to score(item, keys, account) }
            .filter { it.second > 0 }
            .sortedByDescending { it.second }
            .take(limit)
            .map { it.first }
            .toList()
    }

    private fun score(item: MobileItemSummary, keys: List<String>, account: String?): Int {
        val label = item.label.lowercase()
        val detail = item.detail?.trim()?.lowercase()
        val issuerMatch = keys.any { label.contains(it) }
        val accountMatch = account != null && detail == account
        var score = 0
        if (accountMatch) score += 100
        if (issuerMatch) score += 50
        if (accountMatch && issuerMatch) score += 1000
        return score
    }

    /** "GitHub" -> [github]; "https://www.github.com/login" -> [github.com, github]. */
    private fun issuerKeys(issuer: String?): List<String> {
        val cleaned = issuer?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: return emptyList()
        val withoutScheme = cleaned
            .removePrefix("https://")
            .removePrefix("http://")
            .removePrefix("www.")
        val host = withoutScheme.substringBefore('/').substringBefore(':')
        val keys = mutableListOf<String>()
        if (host.isNotEmpty()) keys.add(host)
        keys.add(host.substringBefore('.'))
        cleaned.split(Regex("[^a-z0-9]+"))
            .filter { it.length >= 3 }
            .forEach { keys.add(it) }
        return keys.filter { it.isNotEmpty() }.distinct()
    }
}