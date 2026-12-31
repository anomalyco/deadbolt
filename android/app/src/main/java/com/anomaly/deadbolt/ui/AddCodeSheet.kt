package com.anomaly.deadbolt.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.anomaly.deadbolt.state.OtpLinkHelper
import com.anomaly.deadbolt.state.ParsedOtpUi
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.Hairline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import com.anomaly.deadbolt.core.MobileItemSummary

/**
 * An opened otpauth: link: save its code to a suggested login, another
 * login, or a new one. Only the issuer and account show, never the secret.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AddCodeSheet(
    otp: ParsedOtpUi,
    suggestions: List<MobileItemSummary>,
    items: List<MobileItemSummary>,
    controller: VaultController,
    onDismiss: () -> Unit,
) {
    var query by remember { mutableStateOf("") }
    var replacing by remember { mutableStateOf<MobileItemSummary?>(null) }
    val suggestedIds = remember(suggestions) { suggestions.map { it.id }.toSet() }
    val others = remember(items, suggestedIds, query) {
        val words = query.trim().lowercase()
        items.filter { item ->
            item.kind == "login" && item.id !in suggestedIds &&
                (words.isEmpty() || item.label.lowercase().contains(words) || item.detail.orEmpty().lowercase().contains(words))
        }.take(50)
    }
    val choose: (MobileItemSummary) -> Unit = { item ->
        if (item.hasTotp) replacing = item else controller.saveOtpToExistingLogin(item.id, otp.uri)
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = SurfaceDark,
        dragHandle = { BottomSheetDefaults.DragHandle(color = TextMuted) },
    ) {
        LazyColumn(
            contentPadding = PaddingValues(start = 20.dp, end = 20.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            item(key = "header") {
                Column(Modifier.padding(bottom = 6.dp)) {
                    Text("Add verification code", color = TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
                    otp.issuer?.takeIf { it.isNotBlank() }?.let {
                        Text(it, color = TextPrimary, fontSize = 15.sp, modifier = Modifier.padding(top = 6.dp))
                    }
                    otp.account?.takeIf { it.isNotBlank() }?.let { Text(it, color = TextMuted, fontSize = 13.sp) }
                }
            }
            if (suggestions.isNotEmpty()) {
                item(key = "suggested") { Label("Suggested") }
                items(suggestions, key = { "s:" + it.id }) { LoginChoice(it) { choose(it) } }
            }
            item(key = "new") {
                SecondaryButton(
                    text = "New login",
                    icon = Icons.Rounded.Add,
                    modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
                ) {
                    controller.createLoginWithOtp(OtpLinkHelper.defaultLoginName(otp), otp.account.orEmpty(), otp.uri)
                }
            }
            item(key = "other") {
                Column {
                    Label("Other login", modifier = Modifier.padding(top = 4.dp, bottom = 8.dp))
                    DeadboltTextField(
                        value = query,
                        onValueChange = { query = it },
                        label = "Search logins",
                        keyboardOptions = KeyboardOptions(
                            autoCorrectEnabled = false,
                            capitalization = KeyboardCapitalization.None,
                        ),
                    )
                }
            }
            items(others, key = { it.id }) { LoginChoice(it) { choose(it) } }
            if (others.isEmpty()) {
                item(key = "none") {
                    Text(
                        if (query.isBlank()) "No other logins" else "No matching logins",
                        color = TextMuted,
                        fontSize = 13.sp,
                        modifier = Modifier.padding(vertical = 8.dp),
                    )
                }
            }
        }
    }

    replacing?.let { item ->
        AlertDialog(
            onDismissRequest = { replacing = null },
            containerColor = SurfaceDark,
            title = { Text("Replace existing code?", color = TextPrimary) },
            text = {
                Text(
                    "“${item.label}” already has a verification code. The new one replaces it.",
                    color = TextMuted,
                    fontSize = 14.sp,
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    replacing = null
                    controller.saveOtpToExistingLogin(item.id, otp.uri)
                }) { Text("Replace", color = Danger, fontWeight = FontWeight.SemiBold) }
            },
            dismissButton = {
                TextButton(onClick = { replacing = null }) { Text("Cancel", color = TextMuted) }
            },
        )
    }
}

@Composable
private fun LoginChoice(item: MobileItemSummary, onClick: () -> Unit) {
    Surface(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = SurfaceRaised,
        border = BorderStroke(1.dp, Hairline),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            KindTile(item.kind, item.label)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    item.label,
                    color = TextPrimary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                item.detail?.takeIf { it.isNotBlank() }?.let {
                    Text(it, color = TextMuted, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
            if (item.hasTotp) {
                Spacer(Modifier.width(8.dp))
                Pill(text = "Has a code", color = TextMuted)
            }
        }
    }
}
