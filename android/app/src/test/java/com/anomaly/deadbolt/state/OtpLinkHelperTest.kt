package com.anomaly.deadbolt.state

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.deadbolt_mobile.MobileItemSummary

class OtpLinkHelperTest {
    private fun otp(issuer: String? = null, account: String? = null) = ParsedOtpUi(
        uri = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
        issuer = issuer,
        account = account,
        digits = 6,
        period = 30L,
    )

    private fun login(id: String, label: String, detail: String? = null, kind: String = "login") = MobileItemSummary(
        id = id,
        shortId = id,
        vaultId = "v",
        kind = kind,
        label = label,
        detail = detail,
        favorite = false,
        tags = emptyList(),
        deletedAt = null,
        hasTotp = false,
        unconfirmed = false,
        rpUnknown = false,
    )

    @Test
    fun looksLikeSetupLinks() {
        assertTrue(OtpLinkHelper.looksLikeOtpUri("otpauth://totp/GitHub:ryan?secret=ABC"))
        assertTrue(OtpLinkHelper.looksLikeOtpUri("  APPLE-OTPAUTH://totp/GitHub:ryan?secret=ABC  "))
        assertFalse(OtpLinkHelper.looksLikeOtpUri("https://example.com"))
        assertFalse(OtpLinkHelper.looksLikeOtpUri(""))
        assertFalse(OtpLinkHelper.looksLikeOtpUri("otpauth:/totp/x"))
    }

    @Test
    fun defaultNamePrefersIssuerThenAccount() {
        assertEquals("GitHub", OtpLinkHelper.defaultLoginName(otp(issuer = "GitHub", account = "ryan")))
        assertEquals("ryan", OtpLinkHelper.defaultLoginName(otp(account = "ryan")))
        assertEquals("Verification code", OtpLinkHelper.defaultLoginName(otp()))
        assertEquals("ryan", OtpLinkHelper.defaultLoginName(otp(issuer = "  ", account = "ryan")))
    }

    @Test
    fun suggestionsRankExactAccountAndIssuerFirst() {
        val items = listOf(
            login("issuer", "GitHub"),
            login("exact", "GitHub", "ryan@example.com"),
            login("account", "Somewhere else", "RYAN@example.com"),
            login("unrelated", "Bank", "other@example.com"),
            login("note", "GitHub", "ryan@example.com", kind = "note"),
        )
        val suggested = OtpLinkHelper.suggestLogins(otpFixture(issuer = "GitHub", account = "ryan@example.com"), items)
        assertEquals(listOf("exact", "account", "issuer"), suggested.map { it.id })
    }

    @Test
    fun domainIssuersMatchTheLabel() {
        val items = listOf(login("gh", "GitHub"), login("bank", "Bank"))
        val suggested = OtpLinkHelper.suggestLogins(otp(issuer = "https://www.github.com/login"), items)
        assertEquals(listOf("gh"), suggested.map { it.id })
    }

    @Test
    fun limitAndEmptyInputs() {
        val items = listOf(login("a", "GitHub", "a@x"), login("b", "GitHub", "b@x"), login("c", "GitHub", "c@x"))
        assertEquals(3, OtpLinkHelper.suggestLogins(otp(issuer = "GitHub"), items).size)
        assertEquals(listOf("a", "b"), OtpLinkHelper.suggestLogins(otp(issuer = "GitHub"), items, limit = 2).map { it.id })
        assertTrue(OtpLinkHelper.suggestLogins(otp(issuer = "GitHub"), items, limit = 0).isEmpty())
        assertTrue(OtpLinkHelper.suggestLogins(otp(), items).isEmpty())
        assertTrue(OtpLinkHelper.suggestLogins(otp(issuer = "GitHub"), emptyList()).isEmpty())
    }

    private fun otpFixture(issuer: String, account: String) = otp(issuer = issuer, account = account)
}