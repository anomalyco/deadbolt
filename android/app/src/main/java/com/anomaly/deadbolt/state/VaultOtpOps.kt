package com.anomaly.deadbolt.state

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.deadbolt_mobile.MobileFieldInput
import uniffi.deadbolt_mobile.mobileParseOtpUri

/**
 * Scanned `otpauth://` links: parse them, remember the pending one, suggest
 * the logins it belongs to, and save the code to an existing or new login.
 */
internal class VaultOtpOps(private val c: VaultController) {

    fun parseOtpUri(raw: String): Result<ParsedOtpUi> = runCatching {
        val parsed = mobileParseOtpUri(raw.trim())
        ParsedOtpUi(
            uri = parsed.uri,
            issuer = parsed.issuer,
            account = parsed.account,
            digits = parsed.digits.toInt(),
            period = parsed.period.toLong(),
        )
    }

    fun handleIncomingOtpUri(raw: String) {
        c.scope.launch {
            val parsed = parseOtpUri(raw).getOrElse { error ->
                c.update { it.copy(error = c.describeError(error)) }
                return@launch
            }
            val s = c.session
            val suggestions = if (s == null) emptyList() else withContext(Dispatchers.IO) {
                runCatching {
                    val logins = s.listItems(c.current.selectedVaultId, emptyList(), "login", emptyList(), false, false)
                    OtpLinkHelper.suggestLogins(parsed, logins)
                }.getOrDefault(emptyList())
            }
            c.update { it.copy(pendingOtpLink = parsed, otpSuggestions = suggestions, error = null) }
        }
    }

    fun dismissPendingOtpLink() {
        c.update { it.copy(pendingOtpLink = null, otpSuggestions = emptyList()) }
    }

    fun saveOtpToExistingLogin(itemId: String, uri: String) = c.launchAction {
        val s = c.session ?: return@launchAction
        val vault = c.current.selectedVaultId
        withContext(Dispatchers.IO) {
            s.updateItem(
                vault, itemId, null, listOf(MobileFieldInput("otp", uri, "otp")),
                emptyList(), null, emptyList(), emptyList(),
            )
        }
        c.itemsOps.refreshNow()
        c.update { it.copy(pendingOtpLink = null, otpSuggestions = emptyList(), message = "Code added") }
        c.backgroundPush()
    }

    fun createLoginWithOtp(name: String, username: String, uri: String) = c.launchAction {
        val s = c.session ?: return@launchAction
        val vault = c.current.selectedVaultId
        val fields = buildList {
            if (username.isNotBlank()) add(MobileFieldInput("username", username.trim()))
            add(MobileFieldInput("otp", uri, "otp"))
        }
        withContext(Dispatchers.IO) {
            s.createItem(vault, "login", name.trim().ifBlank { null }, fields, false, emptyList())
        }
        c.itemsOps.refreshNow()
        c.update { it.copy(pendingOtpLink = null, otpSuggestions = emptyList(), message = "Code added") }
        c.backgroundPush()
    }
}
