package com.anomaly.deadbolt.autofill

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.autofill.AutofillId
import java.net.URI

/** What a form field is for, as far as autofill is concerned. */
enum class AutofillFieldKind { Username, Password, Otp }

/**
 * Pure JVM heuristics: no Android types, so they run in plain JUnit tests.
 * Android's own constants are reproduced here as strings because the test JVM
 * cannot load android.view.View.
 */
object AutofillHeuristics {

    private val SCHEME = Regex("^([A-Za-z][A-Za-z0-9+.-]*):")

    private val OTP_HINTS = setOf("smsotpcode", "2faappotpcode")
    private val PASSWORD_HINTS = setOf("password", "newpassword")
    private val USERNAME_HINTS = setOf("username", "emailaddress")

    private val OTP_TOKENS = listOf("otp", "totp", "2fa")
    private val PASSWORD_TOKENS = listOf("pass", "pwd")
    private val USERNAME_TOKENS = listOf("user", "email", "login")

    /**
     * Packages whose [android.app.assist.AssistStructure.ViewNode.webDomain] is
     * believed. A native app can claim any webDomain it likes, so only a
     * browser's own WebView is allowed to name the site a form belongs to.
     */
    val TRUSTED_BROWSERS: Set<String> = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.chrome.canary",
        "org.chromium.chrome",
        "org.mozilla.firefox",
        "org.mozilla.firefox_beta",
        "org.mozilla.fenix",
        "org.mozilla.focus",
        "com.brave.browser",
        "com.microsoft.emmx",
        "com.opera.browser",
        "com.opera.mini.native",
        "com.vivaldi.browser",
        "com.duckduckgo.mobile.android",
        "com.sec.android.app.sbrowser",
        "app.vanadium.browser",
        "org.cromite.cromite",
        "com.kiwibrowser.browser",
        "io.github.forkmaintainers.iceraven",
        "org.torproject.torbrowser",
        "com.ecosia.android",
        "com.qwant.liberty",
    )

    /** Whether [packageName] is a browser whose web origin may be trusted. */
    fun isTrustedBrowser(packageName: String?): Boolean =
        packageName?.trim()?.lowercase() in TRUSTED_BROWSERS

    /**
     * The normalized web origin of a form, but only when the requesting
     * package is a trusted browser; null for any native app, so a malicious
     * app cannot claim to be a bank's site.
     */
    fun trustedWebDomain(webDomain: String?, packageName: String?): String? =
        if (isTrustedBrowser(packageName)) normalizeWebDomain(webDomain) else null

    /**
     * Lowercased host from a URL, host:port, or bare domain; null when there
     * is no usable host. Port, path, query, userinfo and scheme are dropped.
     */
    fun normalizeWebDomain(raw: String?): String? {
        val value = raw?.trim().orEmpty()
        if (value.isEmpty()) return null
        if (!value.contains("://") && !value.startsWith("//") && !value.startsWith("[")) {
            val match = SCHEME.find(value)
            val scheme = match?.groupValues?.get(1)?.lowercase()
            val rest = match?.let { value.substring(it.range.last + 1) }.orEmpty()
            val hostPort = rest.firstOrNull()?.isDigit() == true
            val hostName = scheme != null && (scheme.contains('.') || scheme == "localhost")
            if (scheme != null && scheme != "http" && scheme != "https" && !hostPort && !hostName) {
                return null
            }
        }
        val candidate = when {
            value.contains("://") -> value
            value.startsWith("//") -> "https:$value"
            else -> "https://$value"
        }
        val uri = runCatching { URI(candidate) }.getOrNull() ?: return null
        val scheme = uri.scheme?.lowercase() ?: return null
        if (scheme != "http" && scheme != "https") return null
        val host = uri.host?.lowercase()?.trimEnd('.') ?: return null
        if (host.isEmpty() || host.any { it.isWhitespace() }) return null
        return host
    }

    /**
     * Android autofill hints win, then the input type, then id/hint text.
     * The first matching category wins in that order.
     */
    fun classifyField(
        autofillHints: List<String>,
        hintText: String?,
        idEntry: String?,
        isPasswordInputType: Boolean,
        isEmailInputType: Boolean,
    ): AutofillFieldKind? {
        val hints = autofillHints.map { it.trim().lowercase() }
        when {
            hints.any { it in OTP_HINTS } -> return AutofillFieldKind.Otp
            hints.any { it in PASSWORD_HINTS } -> return AutofillFieldKind.Password
            hints.any { it in USERNAME_HINTS } -> return AutofillFieldKind.Username
        }
        if (isPasswordInputType) return AutofillFieldKind.Password

        val text = listOfNotNull(hintText, idEntry)
            .joinToString(" ")
            .lowercase()
        return when {
            OTP_TOKENS.any { text.contains(it) } -> AutofillFieldKind.Otp
            PASSWORD_TOKENS.any { text.contains(it) } -> AutofillFieldKind.Password
            isEmailInputType -> AutofillFieldKind.Username
            USERNAME_TOKENS.any { text.contains(it) } -> AutofillFieldKind.Username
            else -> null
        }
    }
}

/** The field ids a fill request can target, plus what the form claims to be. */
data class ParsedAutofillRequest(
    val webDomain: String?,
    val packageName: String?,
    val usernameId: AutofillId?,
    val passwordId: AutofillId?,
    val otpId: AutofillId?,
)

private const val MAX_NODES = 2000
private const val MAX_DEPTH = 48

/**
 * Walks an [AssistStructure] once, bounded in both node count and depth, and
 * keeps the first field of each kind. Never reads a field's value.
 */
fun parseAssistStructure(structure: AssistStructure): ParsedAutofillRequest {
    var webDomain: String? = null
    var usernameId: AutofillId? = null
    var passwordId: AutofillId? = null
    var otpId: AutofillId? = null
    var visited = 0

    fun visit(node: AssistStructure.ViewNode, depth: Int) {
        if (visited >= MAX_NODES || depth > MAX_DEPTH) return
        visited++
        if (webDomain == null) webDomain = node.webDomain

        val id = node.autofillId
        if (id != null) {
            val kind = AutofillHeuristics.classifyField(
                autofillHints = node.autofillHints?.toList().orEmpty(),
                hintText = node.hint?.toString(),
                idEntry = node.idEntry,
                isPasswordInputType = isPasswordInputType(node.inputType),
                isEmailInputType = isEmailInputType(node.inputType),
            )
            when (kind) {
                AutofillFieldKind.Username -> if (usernameId == null) usernameId = id
                AutofillFieldKind.Password -> if (passwordId == null) passwordId = id
                AutofillFieldKind.Otp -> if (otpId == null) otpId = id
                null -> Unit
            }
        }

        for (index in 0 until node.childCount) {
            if (visited >= MAX_NODES) return
            visit(node.getChildAt(index), depth + 1)
        }
    }

    for (index in 0 until structure.windowNodeCount) {
        if (visited >= MAX_NODES) break
        visit(structure.getWindowNodeAt(index).rootViewNode, 0)
    }

    val packageName = structure.activityComponent?.packageName
    return ParsedAutofillRequest(
        // A native app can claim any webDomain; only a browser's may be trusted.
        webDomain = AutofillHeuristics.trustedWebDomain(webDomain, packageName),
        packageName = packageName,
        usernameId = usernameId,
        passwordId = passwordId,
        otpId = otpId,
    )
}

/** True for the platform's password variations, visible passwords included. */
private fun isPasswordInputType(inputType: Int): Boolean =
    when (inputType and InputType.TYPE_MASK_CLASS) {
        InputType.TYPE_CLASS_TEXT -> {
            val variation = inputType and InputType.TYPE_MASK_VARIATION
            variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
        }
        InputType.TYPE_CLASS_NUMBER -> {
            inputType and InputType.TYPE_MASK_VARIATION == InputType.TYPE_NUMBER_VARIATION_PASSWORD
        }
        else -> false
    }

/** True for the platform's email-address text variations. */
private fun isEmailInputType(inputType: Int): Boolean =
    (inputType and InputType.TYPE_MASK_CLASS) == InputType.TYPE_CLASS_TEXT &&
        (inputType and InputType.TYPE_MASK_VARIATION).let {
            it == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                it == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS
        }
