package com.anomaly.deadbolt.autofill

import com.anomaly.deadbolt.autofill.AutofillFieldKind.Otp
import com.anomaly.deadbolt.autofill.AutofillFieldKind.Password
import com.anomaly.deadbolt.autofill.AutofillFieldKind.Username
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AutofillParserTest {

    @Test
    fun domainsLoseSchemePortPathAndCase() {
        assertEquals("github.com", domain("https://GitHub.com/login?next=1#top"))
        assertEquals("github.com", domain("HTTP://github.com:8080/path"))
        assertEquals("example.com", domain("example.com"))
        assertEquals("example.com", domain("  Example.COM.  "))
        assertEquals("sub.example.com", domain("https://user:pass@Sub.Example.com:443/a"))
        assertEquals("example.com", domain("//example.com/x"))
        assertEquals("localhost", domain("localhost:3000/login"))
        assertEquals("127.0.0.1", domain("127.0.0.1:8080"))
        assertEquals("example.com", domain("example.com:8080/path"))
    }

    @Test
    fun hostsThatCannotBeWebDomainsAreRefused() {
        assertNull(domain(null))
        assertNull(domain(""))
        assertNull(domain("   "))
        assertNull(domain("https://"))
        assertNull(domain("https:///path"))
        assertNull(domain("not a domain"))
        assertNull(domain("exa_mple.com"))
        assertNull(domain("javascript:alert(1)"))
        assertNull(domain("mailto:user@example.com"))
        assertNull(domain("ftp://example.com"))
    }

    @Test
    fun standardAutofillHintsDecide() {
        assertEquals(Username, kind(hints = listOf("username")))
        assertEquals(Username, kind(hints = listOf("emailAddress")))
        assertEquals(Username, kind(hints = listOf("UserName")))
        assertEquals(Password, kind(hints = listOf("password")))
        assertEquals(Password, kind(hints = listOf("newPassword")))
        assertEquals(Otp, kind(hints = listOf("smsOTPCode")))
        assertEquals(Otp, kind(hints = listOf("2faAppOTPCode")))
    }

    @Test
    fun hintsBeatInputTypeAndFieldNames() {
        assertEquals(Password, kind(hints = listOf("password"), id = "otp"))
        assertEquals(Username, kind(hints = listOf("emailAddress"), id = "pwd"))
        assertEquals(Otp, kind(hints = listOf("smsOTPCode"), passwordType = true))
    }

    @Test
    fun passwordInputTypeBeatsAUserNameId() {
        assertEquals(Password, kind(id = "user", passwordType = true))
        assertEquals(Password, kind(text = "Email", id = "email", passwordType = true))
    }

    @Test
    fun idsAndHintsNameTheFieldWhenAndroidHintsAreMissing() {
        assertEquals(Username, kind(id = "user_name"))
        assertEquals(Username, kind(id = "login"))
        assertEquals(Username, kind(text = "Email address"))
        assertEquals(Password, kind(id = "pass"))
        assertEquals(Password, kind(id = "pwd"))
        assertEquals(Password, kind(text = "Password"))
        assertEquals(Otp, kind(id = "otp"))
        assertEquals(Otp, kind(id = "totp_code"))
        assertEquals(Otp, kind(id = "2fa"))
        assertEquals(Otp, kind(text = "Enter the one-time OTP"))
    }

    @Test
    fun oneTimeCodesWinOverPasswordWordings() {
        assertEquals(Otp, kind(id = "totp_password"))
        assertEquals(Otp, kind(text = "2fa passcode"))
        assertEquals(Password, kind(id = "login_password"))
    }

    @Test
    fun emailInputTypeIsAUserName() {
        assertEquals(Username, kind(id = "identifier", emailType = true))
        assertEquals(Username, kind(emailType = true))
    }

    @Test
    fun onlyBrowsersMayNameTheirWebDomain() {
        assertEquals("bank.com", AutofillHeuristics.trustedWebDomain("https://bank.com/login", "com.android.chrome"))
        assertEquals("bank.com", AutofillHeuristics.trustedWebDomain("bank.com", "org.mozilla.firefox"))
        assertEquals("bank.com", AutofillHeuristics.trustedWebDomain("bank.com", "com.brave.browser"))
        assertNull(AutofillHeuristics.trustedWebDomain("https://bank.com", "com.example.fakebank"))
        assertNull(AutofillHeuristics.trustedWebDomain("https://bank.com", "com.anomaly.deadbolt"))
        assertNull(AutofillHeuristics.trustedWebDomain("https://bank.com", null))
        assertNull(AutofillHeuristics.trustedWebDomain(null, "com.android.chrome"))
        assertNull(AutofillHeuristics.trustedWebDomain("javascript:alert(1)", "com.android.chrome"))
    }

    @Test
    fun aBrowserPackageIsRecognisedWhateverItsCase() {
        assertTrue(AutofillHeuristics.isTrustedBrowser("com.android.chrome"))
        assertTrue(AutofillHeuristics.isTrustedBrowser("  COM.Android.Chrome  "))
        assertTrue(AutofillHeuristics.isTrustedBrowser("org.mozilla.fenix"))
        assertFalse(AutofillHeuristics.isTrustedBrowser("com.example.banking"))
        assertFalse(AutofillHeuristics.isTrustedBrowser(""))
        assertFalse(AutofillHeuristics.isTrustedBrowser(null))
    }

    @Test
    fun unrelatedFieldsStayUnclassified() {
        assertNull(kind())
        assertNull(kind(id = "search"))
        assertNull(kind(id = "quantity", text = "Amount"))
        assertNull(kind(id = "address_line_1"))
    }

    private fun domain(raw: String?): String? = AutofillHeuristics.normalizeWebDomain(raw)

    private fun kind(
        hints: List<String> = emptyList(),
        text: String? = null,
        id: String? = null,
        passwordType: Boolean = false,
        emailType: Boolean = false,
    ): AutofillFieldKind? = AutofillHeuristics.classifyField(
        autofillHints = hints,
        hintText = text,
        idEntry = id,
        isPasswordInputType = passwordType,
        isEmailInputType = emailType,
    )
}
