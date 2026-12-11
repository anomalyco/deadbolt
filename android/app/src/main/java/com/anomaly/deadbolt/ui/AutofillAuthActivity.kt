package com.anomaly.deadbolt.ui

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.FillResponse
import android.service.autofill.Presentations
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.compose.setContent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.anomaly.deadbolt.autofill.AutofillKeyStore
import com.anomaly.deadbolt.autofill.EXTRA_OTP_ID
import com.anomaly.deadbolt.autofill.EXTRA_PACKAGE_NAME
import com.anomaly.deadbolt.autofill.EXTRA_PASSWORD_ID
import com.anomaly.deadbolt.autofill.EXTRA_USERNAME_ID
import com.anomaly.deadbolt.autofill.EXTRA_WEB_DOMAIN
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import com.anomaly.deadbolt.ui.theme.DeadboltTheme
import com.anomaly.deadbolt.ui.theme.Hairline
import com.anomaly.deadbolt.ui.theme.Obsidian
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import javax.crypto.Cipher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.deadbolt_viewer.ViewerHandle
import uniffi.deadbolt_viewer.ViewerHit

/**
 * AutoFill's unlock and picker. One BiometricPrompt unwraps the pack-scoped
 * ViewerKeyBundles (no passphrase, no Argon2id), each opens a read-only
 * `ViewerHandle`, and the chosen login comes back as a one-dataset
 * FillResponse. Secrets are read only for that login, after the tap.
 */
class AutofillAuthActivity : FragmentActivity() {

    private class Login(val vaultName: String, val handle: ViewerHandle, val hit: ViewerHit)

    private var webDomain: String? = null
    private var usernameId: AutofillId? = null
    private var passwordId: AutofillId? = null
    private var otpId: AutofillId? = null
    private val handles = mutableListOf<ViewerHandle>()
    private val matches = mutableListOf<Login>()
    private val all = mutableListOf<Login>()

    /** Set by the first tap on a login; the handles close after it, so no second fill may start. */
    private var filling = false

    private var busy by mutableStateOf(true)
    private var problem by mutableStateOf<String?>(null)
    private var rows by mutableStateOf<List<Login>>(emptyList())
    private var allRows by mutableStateOf<List<Login>>(emptyList())
    private var showAll by mutableStateOf(false)
    private var query by mutableStateOf("")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setResult(RESULT_CANCELED)
        webDomain = intent.getStringExtra(EXTRA_WEB_DOMAIN)
        usernameId = intent.autofillId(EXTRA_USERNAME_ID)
        passwordId = intent.autofillId(EXTRA_PASSWORD_ID)
        otpId = intent.autofillId(EXTRA_OTP_ID)
        // A browser form names its site; a native app only its package.
        val target = webDomain ?: intent.getStringExtra(EXTRA_PACKAGE_NAME)?.trim()?.takeIf { it.isNotEmpty() }
        setContent { DeadboltTheme { Picker(target) } }
        unlock()
    }

    override fun onDestroy() = super.onDestroy().also { closeHandles() }

    /** One prompt unwraps the shared master key, which opens every vault at once. */
    private fun unlock() {
        lifecycleScope.launch {
            busy = true
            val store = AutofillKeyStore(this@AutofillAuthActivity)
            val cipher = withContext(Dispatchers.IO) { store.prepareDecryptCipher() }
            if (cipher == null) return@launch fail(NOT_SET_UP)
            val authed = try {
                BiometricKeyStore(this@AutofillAuthActivity)
                    .authenticateCrypto(this@AutofillAuthActivity, cipher, "Unlock Deadbolt", "AutoFill")
            } catch (cancelled: BiometricKeyStore.Cancelled) {
                finish()
                return@launch
            } catch (e: Exception) {
                return@launch fail(e.message ?: "Couldn't unlock AutoFill.")
            }
            withContext(Dispatchers.IO) { openVaults(store, authed) }
            if (handles.isEmpty()) return@launch fail(NOT_SET_UP)
            rows = matches.toList()
            allRows = all.toList()
            showAll = webDomain == null || matches.isEmpty()
            busy = false
        }
    }

    /**
     * Opens every unexpired vault from one authenticated cipher. A vault whose
     * bundle or pack won't open is skipped without blocking the rest, and every
     * plaintext bundle is zeroed, opened or not.
     */
    private fun openVaults(store: AutofillKeyStore, cipher: Cipher) {
        val now = System.currentTimeMillis() / 1000L
        val bundles = try {
            store.unwrapAllBundles(cipher)
        } finally {
            store.forgetMasterKey()
        }
        try {
            for (entry in store.listManifests()) {
                if (entry.expiresUnix <= now) continue
                val bundle = bundles[entry.vaultId] ?: continue
                try {
                    val handle = ViewerHandle.open(entry.vaultDir, bundle, now.toULong())
                    handles += handle
                    all += handle.list().filter(::fillable).map { Login(entry.vaultName, handle, it) }
                    webDomain?.let { domain ->
                        matches += handle.lookupSite(domain).filter(::fillable).map { Login(entry.vaultName, handle, it) }
                    }
                } catch (damaged: Exception) {
                    // A stale or damaged pack: the app repacks it on its next unlock.
                }
            }
        } finally {
            bundles.values.forEach { it.fill(0) }
        }
        all.sortBy { it.hit.title.lowercase() }
    }

    private fun fillable(hit: ViewerHit): Boolean = hit.hasPassword || hit.hasTotp || !hit.username.isNullOrEmpty()

    private fun fill(login: Login) {
        if (filling) return
        filling = true
        lifecycleScope.launch {
            busy = true
            val response = withContext(Dispatchers.IO) { runCatching { response(login) }.getOrNull() }
            if (response == null) return@launch fail("Couldn't fill this login.")
            setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response))
            closeHandles()
            finish()
        }
    }

    /** Reads the chosen login's secrets and hands them to Android, never to a log. */
    private fun response(login: Login): FillResponse {
        val hit = login.hit
        val nowMs = System.currentTimeMillis()
        val values = mutableListOf<Pair<AutofillId, AutofillValue>>()
        usernameId?.let { id -> hit.username?.takeIf { it.isNotEmpty() }?.let { values += id to AutofillValue.forText(it) } }
        login.handle.fillSecret(hit.itemId).use { secret ->
            passwordId?.let { id -> secret.password()?.let { values += id to AutofillValue.forText(it) } }
        }
        val otp = otpId
        if (otp != null && hit.hasTotp) {
            login.handle.totpCode(hit.itemId, (nowMs / 1000L).toULong())?.let { values += otp to AutofillValue.forText(it.code) }
        }
        check(values.isNotEmpty())
        runCatching { login.handle.touchUsed(hit.itemId, (nowMs / 1000L).toULong(), nowMs.toULong()) }
        val label = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, listOfNotNull(hit.title, hit.username).joinToString(" · "))
        }
        return FillResponse.Builder().addDataset(dataset(label, values)).build()
    }

    private fun dataset(label: RemoteViews, values: List<Pair<AutofillId, AutofillValue>>): Dataset =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val builder = Dataset.Builder(Presentations.Builder().setMenuPresentation(label).build())
            values.forEach { (id, value) -> builder.setField(id, Field.Builder().setValue(value).build()) }
            builder.build()
        } else {
            legacyDataset(label, values)
        }

    @Suppress("DEPRECATION")
    private fun legacyDataset(label: RemoteViews, values: List<Pair<AutofillId, AutofillValue>>): Dataset {
        val builder = Dataset.Builder(label)
        values.forEach { (id, value) -> builder.setValue(id, value) }
        return builder.build()
    }

    private fun fail(message: String) = run { problem = message; busy = false }

    private fun closeHandles() {
        handles.forEach { runCatching { it.close() } }
        listOf(handles, matches, all).forEach { it.clear() }
    }

    @Composable
    private fun Picker(target: String?) {
        Column(
            modifier = Modifier.fillMaxSize().background(Obsidian).safeDrawingPadding().padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                DeadboltMark(size = 36.dp)
                Column {
                    Text("Deadbolt", color = TextPrimary, fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
                    target?.let { Text(it, color = TextMuted, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                }
            }
            val error = problem
            when {
                error != null -> {
                    Text(error, color = TextMuted, fontSize = 14.sp)
                    SecondaryButton(text = "Close", modifier = Modifier.fillMaxWidth(), onClick = { finish() })
                }
                busy -> CircularProgressIndicator(Modifier.size(22.dp), color = TextMuted, strokeWidth = 2.dp)
                showAll -> {
                    DeadboltTextField(
                        value = query,
                        onValueChange = { query = it },
                        label = "Search logins",
                        modifier = Modifier.fillMaxWidth(),
                    )
                    LoginList(searched(allRows, query))
                }
                else -> LoginList(rows)
            }
        }
    }

    /** Logins whose title, username, vault or address contains every word of [query]. */
    private fun searched(logins: List<Login>, query: String): List<Login> {
        val words = query.lowercase().split(' ').filter { it.isNotBlank() }
        if (words.isEmpty()) return logins
        return logins.filter { login ->
            val hay = (listOfNotNull(login.hit.title, login.hit.username, login.vaultName) + login.hit.urls)
                .joinToString("\n").lowercase()
            words.all { it in hay }
        }
    }

    @Composable
    private fun LoginList(logins: List<Login>) {
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (webDomain != null && rows.isEmpty()) {
                item { Text("No logins for $webDomain.", color = TextMuted, fontSize = 13.sp) }
            }
            if (showAll && logins.isEmpty() && allRows.isNotEmpty()) {
                item { Text("No matching logins.", color = TextMuted, fontSize = 13.sp) }
            }
            items(logins) { login ->
                val shape = RoundedCornerShape(14.dp)
                Surface({ fill(login) }, Modifier.fillMaxWidth(), shape = shape, color = SurfaceDark, border = BorderStroke(1.dp, Hairline)) {
                    Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
                        val detail = listOfNotNull(login.hit.username, login.vaultName).joinToString(" · ")
                        Text(login.hit.title, color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Medium)
                        Text(detail, color = TextMuted, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
            if (webDomain != null && rows.isNotEmpty()) {
                item { LinkButton(if (showAll) "Show matches" else "Show all logins") { showAll = !showAll } }
            }
        }
    }

    private fun Intent.autofillId(name: String): AutofillId? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getParcelableExtra(name, AutofillId::class.java)
        } else {
            @Suppress("DEPRECATION")
            val id: AutofillId? = getParcelableExtra(name)
            id
        }

    private companion object {
        const val NOT_SET_UP = "AutoFill isn't set up. Open Deadbolt and unlock it once."
    }
}