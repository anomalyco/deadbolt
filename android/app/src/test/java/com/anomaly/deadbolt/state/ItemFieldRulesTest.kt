package com.anomaly.deadbolt.state

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import com.anomaly.deadbolt.core.MobileField
import com.anomaly.deadbolt.core.MobileFieldSchema
import com.anomaly.deadbolt.core.MobileItemSchema
import com.anomaly.deadbolt.core.MobileTagCount

class ItemFieldRulesTest {
    private fun field(name: String, value: String, kind: String = "text") =
        MobileField(name = name, kind = kind, value = value)

    private fun schema(vararg names: String) = MobileItemSchema(
        kind = "login",
        singular = "login",
        plural = "logins",
        primaryField = names.firstOrNull(),
        fields = names.map { MobileFieldSchema(it, it, "text", false, false) },
    )

    private fun tags(vararg names: String) = names.mapIndexed { index, tag -> MobileTagCount(tag, (index + 1).toUInt()) }

    @Test
    fun maskedBulletsAlwaysTwelve() {
        assertEquals(12, ItemFieldRules.MASKED_BULLETS.length)
        assertEquals("••••••••••••", ItemFieldRules.MASKED_BULLETS)
    }

    @Test
    fun visibleFieldsDropHiddenEmptyOtpFilesAndPlainNotes() {
        val fields = listOf(
            field("username", "ryan"),
            field("password", "hunter2", "secret"),
            field("notes", "a note", "note"),
            field("sign-in-account", "link"),
            field("private-key", "key", "secret"),
            field("empty", ""),
            field("code", "123456", "otp"),
            field("attachment", "blob", "file"),
            field("zeta", "z"),
            field("alpha", "a"),
        )
        val names = ItemFieldRules.visibleDetailFields("login", fields, schema("username", "password"))
            .map { it.name }
        assertEquals(listOf("username", "password", "alpha", "zeta"), names)
    }

    @Test
    fun aNotesBodyStaysVisibleOnANote() {
        val fields = listOf(field("notes", "secret body", "note"), field("title", "T"))
        assertEquals(listOf("notes", "title"), ItemFieldRules.visibleDetailFields("secure_note", fields, null).map { it.name })
        assertNull(ItemFieldRules.plainNotes("secure_note", fields))
        assertEquals("secret body", ItemFieldRules.plainNotes("login", fields))
        val secretBody = listOf(field("notes", "secret body", "secret"))
        assertNull(ItemFieldRules.plainNotes("login", secretBody))
    }

    @Test
    fun otpAndFileFieldsStillHideAtTheFieldLevel() {
        val fields = listOf(field("code", "123456", "otp"), field("attachment", "blob", "file"), field("title", "T"))
        assertEquals(listOf("title"), ItemFieldRules.visibleDetailFields("login", fields, null).map { it.name })
    }

    @Test
    fun loginPutsUsernameFirstAndCardPutsCardholderFirst() {
        val login = listOf(field("password", "p"), field("username", "u"), field("url", "https://x.y"))
        assertEquals(
            listOf("username", "password", "url"),
            ItemFieldRules.visibleDetailFields("login", login, schema("username", "password", "url")).map { it.name },
        )
        val card = listOf(field("number", "4242"), field("expiry", "2029-08"), field("city", "Oslo"), field("cardholder", "R D"))
        assertEquals(
            listOf("cardholder", "number", "expiry", "city"),
            ItemFieldRules.visibleDetailFields("credit_card", card, schema("number", "expiry")).map { it.name },
        )
    }

    @Test
    fun extrasSortAlphabeticallyAfterSchema() {
        val fields = listOf(field("zeta", "z"), field("beta", "b"), field("alpha", "a"), field("username", "u"))
        assertEquals(
            listOf("username", "alpha", "beta", "zeta"),
            ItemFieldRules.visibleDetailFields("login", fields, schema("username")).map { it.name },
        )
    }

    @Test
    fun plainNotesIgnoresBlankAndOtherKinds() {
        assertNull(ItemFieldRules.plainNotes("login", listOf(field("notes", "  ", "note"))))
        assertNull(ItemFieldRules.plainNotes("login", listOf(field("notes", "body", "secret"))))
        assertNull(ItemFieldRules.plainNotes("login", listOf(field("other", "body", "note"))))
        assertEquals("body", ItemFieldRules.plainNotes("login", listOf(field("notes", "body", "note"))))
    }

    @Test
    fun fieldTitlesUseTheKnownLabels() {
        assertEquals("Relying party", ItemFieldRules.fieldTitle("rp-id"))
        assertEquals("Website", ItemFieldRules.fieldTitle("url"))
        assertEquals("One-time code", ItemFieldRules.fieldTitle("otp"))
        assertEquals("CVV", ItemFieldRules.fieldTitle("cvv"))
        assertEquals("PIN", ItemFieldRules.fieldTitle("pin"))
        assertEquals("SSH", ItemFieldRules.fieldTitle("ssh"))
        assertEquals("API", ItemFieldRules.fieldTitle("api"))
        assertEquals("ID", ItemFieldRules.fieldTitle("id"))
        assertEquals("Sign in with", ItemFieldRules.fieldTitle("sign-in-with"))
        assertEquals("Address line 1", ItemFieldRules.fieldTitle("address-line1"))
        assertEquals("SSID", ItemFieldRules.fieldTitle("ssid"))
        assertEquals("IBAN", ItemFieldRules.fieldTitle("iban"))
        assertEquals("SWIFT", ItemFieldRules.fieldTitle("swift"))
        assertEquals("Expiry", ItemFieldRules.fieldTitle("expiry"))
    }

    @Test
    fun displayValueFormatsMonthsAndCardNumbers() {
        assertEquals("08/2029", ItemFieldRules.formatDisplayValue(field("expiry", "2029-08", "month")))
        assertEquals("3782 822463 10005", ItemFieldRules.formatDisplayValue(field("number", "378282246310005")))
        assertEquals("4242 4242 4242 4242", ItemFieldRules.formatDisplayValue(field("number", "4242424242424242")))
        assertEquals("4242 42", ItemFieldRules.formatDisplayValue(field("number", "4242 42")))
        assertEquals("hello", ItemFieldRules.formatDisplayValue(field("name", "  hello  ")))
        assertEquals("8/2029", ItemFieldRules.formatDisplayValue(field("expiry", "2029-8", "month")))
    }

    @Test
    fun secretsAreSecretKindOrPrivateKey() {
        assertTrue(ItemFieldRules.isSecretField(field("password", "p", "secret")))
        assertTrue(ItemFieldRules.isSecretField(field("private-key", "k")))
        assertFalse(ItemFieldRules.isSecretField(field("password", "p")))
    }

    @Test
    fun linksAndLaunchUrls() {
        val site = field("url", "https://example.com/login")
        assertTrue(ItemFieldRules.isLinkField("login", site))
        assertTrue(ItemFieldRules.isLinkField("passkey", field("rp-id", "example.com")))
        assertFalse(ItemFieldRules.isLinkField("login", field("rp-id", "example.com")))
        assertEquals("https://example.com/login", ItemFieldRules.launchUrl("login", site))
        assertNull(ItemFieldRules.launchUrl("login", field("site", "example.com")))
        assertEquals("https://example.com", ItemFieldRules.launchUrl("passkey", field("rp-id", "example.com")))
        assertEquals("https://example.com/a", ItemFieldRules.launchUrl("passkey", field("rp-id", "https://example.com/a")))
        assertNull(ItemFieldRules.launchUrl("login", field("site", "   ")))
    }

    @Test
    fun monogramsStripSchemeAndWww() {
        assertEquals("G", ItemFieldRules.monogramInitial("https://www.github.com"))
        assertEquals("A", ItemFieldRules.monogramInitial("http://acme.io"))
        assertEquals("1", ItemFieldRules.monogramInitial("www.1password.com"))
        assertEquals("?", ItemFieldRules.monogramInitial("•••"))
        assertEquals("?", ItemFieldRules.monogramInitial(""))
    }

    @Test
    fun searchTermsKeepQuotedTagsTogether() {
        assertEquals(
            listOf("work", "#\"Tax 2026\"", "is:favorite"),
            ItemFieldRules.splitSearchTerms("  work   #\"Tax 2026\"  is:favorite "),
        )
        assertEquals(listOf("#\"a b\""), ItemFieldRules.splitSearchTerms("#\"a b\""))
        assertTrue(ItemFieldRules.splitSearchTerms("   ").isEmpty())
    }

    @Test
    fun tagCompletionsPrefixMatchLowercased() {
        val all = tags("work", "work/home", "Tax 2026", "personal")
        assertEquals(listOf("work", "work/home"), ItemFieldRules.tagCompletions("#wo", all).map { it.tag })
        assertEquals(all.map { it.tag }, ItemFieldRules.tagCompletions("#", all).map { it.tag })
        assertEquals(listOf("work/home"), ItemFieldRules.tagCompletions("#work", all).map { it.tag })
        assertEquals(listOf("Tax 2026"), ItemFieldRules.tagCompletions("#tax", all).map { it.tag })
        assertEquals(listOf("Tax 2026"), ItemFieldRules.tagCompletions("#\"ta", all).map { it.tag })
        assertTrue(ItemFieldRules.tagCompletions("foo ", all).isEmpty())
        assertTrue(ItemFieldRules.tagCompletions("foo", all).isEmpty())
    }

    @Test
    fun completionReplacesTheTokenBeingTyped() {
        assertEquals("#work ", ItemFieldRules.applyTagCompletion("#wo", "work"))
        assertEquals("foo #\"Tax 2026\" ", ItemFieldRules.applyTagCompletion("foo #ta", "Tax 2026"))
        assertEquals("#work ", ItemFieldRules.applyTagCompletion("#", "work"))
        assertEquals("work #home ", ItemFieldRules.applyTagCompletion("work #ho", "home"))
    }

    @Test
    fun tagTokensQuoteOnlyWhitespace() {
        assertEquals("#work", ItemFieldRules.formatTagToken("work"))
        assertEquals("#\"Tax 2026\"", ItemFieldRules.formatTagToken("Tax 2026"))
        assertEquals("#work", ItemFieldRules.formatTagToken(" work "))
    }

    @Test
    fun favoriteQueryTogglesCleanly() {
        assertEquals("is:favorite", ItemFieldRules.toggleFavoriteQuery(""))
        assertEquals("", ItemFieldRules.toggleFavoriteQuery("is:favorite"))
        assertEquals("work #x", ItemFieldRules.toggleFavoriteQuery(" work  is:favorite   #x "))
        assertEquals("work is:favorite", ItemFieldRules.toggleFavoriteQuery("work"))
        assertTrue(ItemFieldRules.hasFavoriteQuery("work IS:FAVORITE"))
        assertFalse(ItemFieldRules.hasFavoriteQuery("work"))
        assertFalse(ItemFieldRules.hasFavoriteQuery("#\"is:favorite\""))
    }
}