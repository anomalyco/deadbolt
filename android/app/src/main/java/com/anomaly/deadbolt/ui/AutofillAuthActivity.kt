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
import com.anomaly.deadbolt.autofill.AutofillSites
import com.anomaly.deadbolt.autofill.EXTRA_OTP_ID
import com.anomaly.deadbolt.autofill.EXTRA_PACKAGE_NAME
import com.anomaly.deadbolt.autofill.EXTRA_PASSWORD_ID
import com.anomaly.deadbolt.autofill.EXTRA_USERNAME_ID
import com.anomaly.deadbolt.autofill.EXTRA_WEB_DOMAIN
import com.anomaly.deadbolt.core.MobileItemSummary
import com.anomaly.deadbolt.core.MobileSession
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import com.anomaly.deadbolt.crypto.DeviceSecretBox
import com.anomaly.deadbolt.ui.theme.DeadboltTheme
import com.anomaly.deadbolt.ui.theme.Hairline
import com.anomaly.deadbolt.ui.theme.Obsidian
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * AutoFill's unlock and picker. One BiometricPrompt unwraps the device
 * passphrase, the Blood core opens this device's vaults with it, and the
 * chosen login comes back as a one-dataset FillResponse. Secrets are read
 * only for that login, after the tap, and the session locks right after.
 */
class AutofillAuthActivity : FragmentActivity() {

    private class Login(val vaultName: String, val hit: MobileItemSummary)

    private var session: MobileSession? = null
    private var webDomain: String? = null
    private var packageTarget: String? = null
    private var usernameId: AutofillId? = null
    private var passwordId: AutofillId? = null
    private var otpId: AutofillId? = null
    private val matches = mutableListOf<Login>()
    private val all = mutableListOf<Login>()

    /** Set by the first tap on a login; the session locks after it, so no second fill may start. */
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
        packageTarget = intent.getStringExtra(EXTRA_PACKAGE_NAME)?.trim()?.takeIf { it.isNotEmpty() }
        val target = webDomain ?: packageTarget
        setContent { DeadboltTheme { Picker(target) } }
        unlock()
    }

    override fun onDestroy() = super.onDestroy().also { closeSession() }

    /** One prompt unwraps the passphrase, which opens every vault at once. */
    private fun unlock() {
        lifecycleScope.launch {
            busy = true
            val biometrics = BiometricKeyStore(this@AutofillAuthActivity)
            if (!withContext(Dispatchers.IO) { biometrics.isEnrolled() }) return@launch fail(NOT_SET_UP)
            val passphrase = try {
                biometrics.unwrapPassphrase(this@AutofillAuthActivity, "Unlock Deadbolt", "AutoFill")
            } catch (cancelled: BiometricKeyStore.Cancelled) {
                finish()
                return@launch
            } catch (e: Exception) {
                return@launch fail(e.message ?: "Couldn't unlock AutoFill.")
            }
            val opened = withContext(Dispatchers.IO) { runCatching { openVaults(passphrase) } }
            if (opened.isFailure) return@launch fail(opened.exceptionOrNull()?.message ?: NOT_SET_UP)
            rows = matches.toList()
            allRows = all.toList()
            showAll = webDomain == null || matches.isEmpty()
            busy = false
        }
    }

    private fun openVaults(passphrase: String) {
        val dataDir = java.io.File(filesDir, "deadbolt").absolutePath
        val s = MobileSession.unlockPassphrase(dataDir, passphrase, DeviceSecretBox())
        session = s
        val names = s.listVaults().associate { it.id to it.name }
        val logins = s.listItems(null).filter(::fillable).map { Login(names[it.vaultId].orEmpty(), it) }
        all += logins.sortedBy { it.hit.label.lowercase() }
        matches += logins.filter { AutofillSites.matches(it.hit.urls, webDomain, packageTarget) }
    }

    private fun fillable(hit: MobileItemSummary): Boolean = hit.hasPassword || hit.hasTotp || !hit.detail.isNullOrEmpty()

    private fun fill(login: Login) {
        if (filling) return
        filling = true
        lifecycleScope.launch {
            busy = true
            val response = withContext(Dispatchers.IO) { runCatching { response(login) }.getOrNull() }
            if (response == null) return@launch fail("Couldn't fill this login.")
            setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response))
            closeSession()
            finish()
        }
    }

    /** Reads the chosen login's secrets and hands them to Android, never to a log. */
    private fun response(login: Login): FillResponse {
        val s = checkNotNull(session)
        val hit = login.hit
        val item = s.getItem(hit.vaultId, hit.id)
        fun field(name: String) = item.fields.firstOrNull { it.name == name && it.value.isNotEmpty() }?.value
        val values = mutableListOf<Pair<AutofillId, AutofillValue>>()
        usernameId?.let { id -> field("username")?.let { values += id to AutofillValue.forText(it) } }
        passwordId?.let { id -> field("password")?.let { values += id to AutofillValue.forText(it) } }
        val otp = otpId
        if (otp != null && hit.hasTotp) {
            s.itemTotp(hit.vaultId, hit.id)?.let { values += otp to AutofillValue.forText(it.code) }
        }
        check(values.isNotEmpty())
        val label = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, listOfNotNull(hit.label, hit.detail).joinToString(" · "))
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

    private fun closeSession() {
        session?.lock()
        session = null
        listOf(matches, all).forEach { it.clear() }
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
            val hay = (listOfNotNull(login.hit.label, login.hit.detail, login.vaultName) + login.hit.urls)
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
                        val detail = listOfNotNull(login.hit.detail, login.vaultName).joinToString(" · ")
                        Text(login.hit.label, color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Medium)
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
        const val NOT_SET_UP = "AutoFill isn't set up. Open Deadbolt and turn on biometric unlock."
    }
}