package com.anomaly.deadbolt.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Article
import androidx.compose.material.icons.automirrored.rounded.StickyNote2
import androidx.compose.material.icons.rounded.AccountBalance
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Api
import androidx.compose.material.icons.rounded.Badge
import androidx.compose.material.icons.rounded.CardMembership
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CreditCard
import androidx.compose.material.icons.rounded.CurrencyBitcoin
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.DirectionsCar
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.FilterList
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material.icons.rounded.WorkspacePremium
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.anomaly.deadbolt.state.ItemFieldRules
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.ui.theme.Accent
import com.anomaly.deadbolt.ui.theme.AccentDeep
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.Hairline
import com.anomaly.deadbolt.ui.theme.OnAccent
import com.anomaly.deadbolt.ui.theme.Outline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import uniffi.deadbolt_mobile.MobileItemDetail
import uniffi.deadbolt_mobile.MobileItemSchema
import uniffi.deadbolt_mobile.MobileItemSummary

fun kindIcon(kind: String): ImageVector = when (kind) {
    "login" -> Icons.Rounded.Key
    "passkey" -> Icons.Rounded.Fingerprint
    "api" -> Icons.Rounded.Api
    "note" -> Icons.AutoMirrored.Rounded.StickyNote2
    "card" -> Icons.Rounded.CreditCard
    "ssh" -> Icons.Rounded.Terminal
    "identity", "id-document" -> Icons.Rounded.Badge
    "database" -> Icons.Rounded.Storage
    "server" -> Icons.Rounded.Dns
    "wifi" -> Icons.Rounded.Wifi
    "license" -> Icons.Rounded.WorkspacePremium
    "bank" -> Icons.Rounded.AccountBalance
    "document" -> Icons.AutoMirrored.Rounded.Article
    "passport" -> Icons.Rounded.Public
    "driver-license" -> Icons.Rounded.DirectionsCar
    "membership" -> Icons.Rounded.CardMembership
    "crypto" -> Icons.Rounded.CurrencyBitcoin
    else -> Icons.Rounded.VpnKey
}

/** A kind's schema names, capitalized: "Secure note" for one item, "API credentials" for a list. */
internal fun kindSingular(schemas: List<MobileItemSchema>, kind: String): String =
    schemas.firstOrNull { it.kind == kind }?.singular?.replaceFirstChar { it.uppercaseChar() } ?: kind

internal fun kindPlural(schemas: List<MobileItemSchema>, kind: String): String =
    schemas.firstOrNull { it.kind == kind }?.plural?.replaceFirstChar { it.uppercaseChar() } ?: kind

/** A rounded-square avatar: a site's initial for logins and passkeys, else the kind's icon. */
@Composable
internal fun KindTile(kind: String, label: String, size: Dp = 36.dp) {
    val shape = RoundedCornerShape(size * 0.28f)
    Box(
        modifier = Modifier.size(size).background(Accent.copy(alpha = 0.07f), shape).border(1.dp, Hairline, shape),
        contentAlignment = Alignment.Center,
    ) {
        if (kind == "login" || kind == "passkey") {
            val initial = ItemFieldRules.monogramInitial(label)
            val tint = TextPrimary.copy(alpha = 0.86f)
            Text(initial, color = tint, fontSize = (size.value * 0.42f).sp, fontWeight = FontWeight.SemiBold)
        } else {
            Icon(kindIcon(kind), null, tint = TextPrimary.copy(alpha = 0.82f), modifier = Modifier.size(size * 0.48f))
        }
    }
}

/** Items: search, filters, favorites first, quick actions, and the way to Recently Deleted. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultScreen(
    state: VaultUiState,
    controller: VaultController,
    activity: FragmentActivity,
    modifier: Modifier = Modifier,
) {
    val detail by controller.detail.collectAsStateWithLifecycle()
    val totp by controller.totp.collectAsStateWithLifecycle()
    val schemas = remember(controller) { controller.itemSchemas() }
    var editorOpen by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<MobileItemDetail?>(null) }
    var showTrash by rememberSaveable { mutableStateOf(false) }
    val filtering = state.selectedKind != null || state.selectedTag != null
    val searching = filtering || state.query.isNotBlank()
    val openEditor: (MobileItemDetail?) -> Unit = {
        editing = it
        editorOpen = true
    }

    Box(modifier = modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize()) {
            SearchRow(state, controller, schemas, filtering)
            FilterStrip(state, controller, schemas, searching)
            PullToRefreshBox(isRefreshing = state.syncing, onRefresh = { controller.syncPeers(quiet = false) }) {
                val padding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 96.dp)
                LazyColumn(Modifier.fillMaxSize(), contentPadding = padding, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (state.items.isEmpty()) {
                        item(key = "empty") { EmptyItems(searching, controller) { openEditor(null) } }
                    } else {
                        val favorites = state.items.filter { it.favorite }
                            .takeUnless { ItemFieldRules.hasFavoriteQuery(state.query) }.orEmpty()
                        if (favorites.isNotEmpty()) {
                            item(key = "h:favorites") { SectionHeader("Favorites") }
                            items(favorites, key = { "f:" + it.id }) { ItemRow(it, schemas, controller, inFavorites = true) }
                            val title = state.selectedKind?.let { kindPlural(schemas, it) } ?: "Items"
                            item(key = "h:items") { SectionHeader(title) }
                        }
                        items(state.items, key = { it.id }) { ItemRow(it, schemas, controller, inFavorites = false) }
                    }
                    if (state.deletedCount > 0 && !searching) {
                        item(key = "trash") { RecentlyDeletedRow(state.deletedCount) { showTrash = true } }
                    }
                }
            }
        }
        ExtendedFloatingActionButton(
            text = { Text("New", fontWeight = FontWeight.SemiBold) },
            icon = { Icon(Icons.Rounded.Add, null, modifier = Modifier.size(18.dp)) },
            onClick = { openEditor(null) },
            modifier = Modifier.align(Alignment.BottomEnd).padding(18.dp),
            shape = RoundedCornerShape(16.dp),
            containerColor = AccentDeep,
            contentColor = OnAccent,
        )
    }

    LaunchedEffect(showTrash) { if (showTrash) controller.loadDeletedItems() }
    if (showTrash) RecentlyDeletedScreen(state = state, controller = controller, onDismiss = { showTrash = false })
    detail?.let { item ->
        ItemDetailSheet(item, totp, state, controller, onEdit = { openEditor(item) }, onDismiss = { controller.closeItem() })
    }
    if (editorOpen) {
        ItemEditorSheet(editing, state, controller, activity, onDismiss = { editorOpen = false }, onSaved = {
            editorOpen = false
            if (editing != null) controller.closeItem()
        })
    }
}

@Composable
private fun SearchRow(state: VaultUiState, controller: VaultController, schemas: List<MobileItemSchema>, filtering: Boolean) {
    var menuOpen by remember { mutableStateOf(false) }
    Row(
        modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 10.dp, top = 8.dp, bottom = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        OutlinedTextField(
            value = state.query,
            onValueChange = { controller.setQuery(it) },
            modifier = Modifier.weight(1f),
            placeholder = { Text("Search items, #tags", color = TextMuted, fontSize = 14.sp) },
            leadingIcon = { Icon(Icons.Rounded.Search, null, tint = TextMuted, modifier = Modifier.size(18.dp)) },
            trailingIcon = {
                if (state.query.isNotEmpty()) IconButton(onClick = { controller.setQuery("") }) {
                    Icon(Icons.Rounded.Close, "Clear search", tint = TextMuted, modifier = Modifier.size(16.dp))
                }
            },
            singleLine = true,
            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, imeAction = ImeAction.Search),
            shape = RoundedCornerShape(12.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = Outline, unfocusedBorderColor = Outline, cursorColor = Accent,
                focusedContainerColor = SurfaceDark, unfocusedContainerColor = SurfaceDark,
                focusedTextColor = TextPrimary, unfocusedTextColor = TextPrimary,
            ),
        )
        Box {
            IconButton(onClick = { menuOpen = true }, modifier = Modifier.padding(start = 4.dp)) {
                val tint = if (filtering) Accent else TextMuted
                val ring = Modifier.size(40.dp).background(tint.copy(alpha = if (filtering) 0.14f else 0f), CircleShape)
                Box(ring, Alignment.Center) {
                    Icon(Icons.Rounded.FilterList, "Filter", tint = tint, modifier = Modifier.size(20.dp))
                    if (filtering) Box(Modifier.align(Alignment.TopEnd).padding(7.dp).size(7.dp).background(Accent, CircleShape))
                }
            }
            DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }, containerColor = SurfaceRaised) {
                val pick: (() -> Unit) -> Unit = { action ->
                    action()
                    menuOpen = false
                }
                Label("Kind", modifier = Modifier.padding(start = 16.dp, top = 8.dp, bottom = 4.dp))
                MenuChoice("All items", state.selectedKind == null) { pick { controller.setKindFilter(null) } }
                state.availableKinds.forEach {
                    MenuChoice(kindPlural(schemas, it), state.selectedKind == it) { pick { controller.setKindFilter(it) } }
                }
                if (state.tags.isNotEmpty()) {
                    HorizontalDivider(color = Hairline)
                    Label("Tag", modifier = Modifier.padding(start = 16.dp, top = 8.dp, bottom = 4.dp))
                    MenuChoice("Any tag", state.selectedTag == null) { pick { controller.setTagFilter(null) } }
                    state.tags.forEach { tag ->
                        MenuChoice("#" + tag.tag, state.selectedTag == tag.tag) { pick { controller.setTagFilter(tag.tag) } }
                    }
                }
                if (filtering) {
                    HorizontalDivider(color = Hairline)
                    DropdownMenuItem(
                        text = { Text("Clear filters", color = TextPrimary) },
                        leadingIcon = { Icon(Icons.Rounded.Close, null, tint = TextMuted, modifier = Modifier.size(18.dp)) },
                        onClick = { pick { controller.clearFilters() } },
                    )
                }
            }
        }
    }
}

@Composable
private fun MenuChoice(text: String, selected: Boolean, onClick: () -> Unit) {
    DropdownMenuItem(
        text = {
            Text(text, color = if (selected) TextPrimary else TextMuted, fontWeight = if (selected) FontWeight.SemiBold else null)
        },
        trailingIcon = { if (selected) Box(Modifier.size(6.dp).background(Accent, CircleShape)) },
        onClick = onClick,
    )
}

/** Tag completions while a #tag is typed; otherwise the active filters, each one tap away. */
@Composable
private fun FilterStrip(state: VaultUiState, controller: VaultController, schemas: List<MobileItemSchema>, searching: Boolean) {
    val completions = ItemFieldRules.tagCompletions(state.query, state.tags)
    if (completions.isEmpty() && !searching) return
    LazyRow(
        modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp),
        contentPadding = PaddingValues(horizontal = 16.dp),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        if (completions.isNotEmpty()) {
            items(completions, key = { "c:" + it.tag }) { tag ->
                StripChip("#${tag.tag}  ${tag.count}", selected = false) {
                    controller.setQuery(ItemFieldRules.applyTagCompletion(state.query, tag.tag))
                }
            }
        } else {
            state.selectedKind?.let { kind ->
                item(key = "kind") { StripChip(kindPlural(schemas, kind), true, true) { controller.setKindFilter(null) } }
            }
            state.selectedTag?.let { item(key = "tag") { StripChip("#$it", true, true) { controller.setTagFilter(null) } } }
            item(key = "favorite") {
                StripChip("is:favorite", ItemFieldRules.hasFavoriteQuery(state.query)) {
                    controller.setQuery(ItemFieldRules.toggleFavoriteQuery(state.query))
                }
            }
        }
    }
}

private val ChipClose: @Composable () -> Unit = { Icon(Icons.Rounded.Close, "Remove", modifier = Modifier.size(14.dp)) }

@Composable
private fun StripChip(text: String, selected: Boolean, closable: Boolean = false, onClick: () -> Unit) {
    FilterChip(
        selected = selected,
        onClick = onClick,
        label = { Text(text, fontSize = 12.sp, maxLines = 1) },
        trailingIcon = ChipClose.takeIf { closable },
        colors = FilterChipDefaults.filterChipColors(
            containerColor = SurfaceDark, labelColor = TextMuted, selectedContainerColor = Accent.copy(alpha = 0.14f),
            selectedLabelColor = TextPrimary, selectedTrailingIconColor = TextPrimary,
        ),
        border = FilterChipDefaults.filterChipBorder(
            enabled = true, selected = selected, borderColor = Outline, selectedBorderColor = Accent.copy(alpha = 0.35f),
        ),
    )
}

@Composable
private fun SectionHeader(text: String) = Label(text, modifier = Modifier.padding(start = 4.dp, top = 8.dp, bottom = 2.dp))

@Composable
private fun EmptyItems(searching: Boolean, controller: VaultController, onNew: () -> Unit) {
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
        if (searching) {
            EmptyState(icon = Icons.Rounded.Search, title = "No matching items", body = "")
            SecondaryButton(text = "Clear filters") {
                controller.clearFilters()
                controller.setQuery("")
            }
        } else {
            EmptyState(Icons.Rounded.Key, "No items", "Items from your other devices appear here once they sync.")
            SecondaryButton(text = "New item", icon = Icons.Rounded.Add, onClick = onNew)
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun ItemRow(
    item: MobileItemSummary,
    schemas: List<MobileItemSchema>,
    controller: VaultController,
    inFavorites: Boolean,
) {
    var menuOpen by remember { mutableStateOf(false) }
    val shape = RoundedCornerShape(14.dp)
    Row(
        modifier = Modifier.fillMaxWidth().clip(shape).background(SurfaceDark).border(1.dp, Hairline, shape)
            .combinedClickable(onLongClickLabel = "Quick actions", onLongClick = { menuOpen = true }) {
                controller.openItem(item)
            }
            .padding(start = 12.dp, top = 10.dp, bottom = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        KindTile(item.kind, item.label)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(item.label, color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Medium, maxLines = 1,
                overflow = TextOverflow.Ellipsis)
            item.detail?.takeIf { it.isNotBlank() }?.let {
                Text(it, color = TextMuted, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            when {
                item.rpUnknown -> Text("Removed by site", color = Danger, fontSize = 11.sp)
                item.unconfirmed -> Text("Unconfirmed", color = TextMuted, fontSize = 11.sp)
            }
        }
        val badge = Modifier.padding(start = 6.dp).size(15.dp)
        if (item.hasTotp) Icon(Icons.Rounded.Schedule, "Has a code", tint = TextMuted, modifier = badge)
        if (item.favorite && !inFavorites) Icon(Icons.Rounded.Star, "Favorite", tint = Accent, modifier = badge)
        Box {
            IconButton(onClick = { menuOpen = true }) {
                Icon(Icons.Rounded.MoreVert, "Quick actions", tint = TextMuted, modifier = Modifier.size(18.dp))
            }
            DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }, containerColor = SurfaceRaised) {
                val primary = schemas.firstOrNull { it.kind == item.kind }?.primaryField?.takeIf { it != "file" }
                QuickActions(item, primary, controller) { menuOpen = false }
            }
        }
    }
}

/** "password" -> "password", "public-key" -> "public key", "cvv" -> "CVV". */
private fun lowerTitle(field: String): String {
    val title = ItemFieldRules.fieldTitle(field)
    return if (title.length > 1 && title[1].isLowerCase()) title.replaceFirstChar { it.lowercaseChar() } else title
}

@Composable
private fun QuickActions(item: MobileItemSummary, primary: String?, controller: VaultController, close: () -> Unit) {
    @Composable
    fun action(text: String, color: Color = TextPrimary, run: () -> Unit) = DropdownMenuItem(
        text = { Text(text, color = color) },
        onClick = {
            close()
            run()
        },
    )
    if (primary != null) action("Copy " + lowerTitle(primary)) { controller.copyPrimaryField(item) }
    if (item.kind == "login" && primary != "username") action("Copy username") { controller.copyField(item, "username") }
    if (item.hasTotp) action("Copy code") { controller.copyTotpCode(item) }
    action(if (item.favorite) "Remove favorite" else "Add favorite") { controller.toggleFavorite(item) }
    HorizontalDivider(color = Hairline)
    action("Delete", Danger) { controller.deleteItem(item.id) }
}

@Composable
private fun RecentlyDeletedRow(count: Int, onClick: () -> Unit) {
    val shape = RoundedCornerShape(14.dp)
    Surface(onClick, Modifier.fillMaxWidth().padding(top = 8.dp), shape = shape, color = SurfaceDark.copy(alpha = 0.6f)) {
        Row(Modifier.padding(horizontal = 14.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Rounded.DeleteOutline, null, tint = TextMuted, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(12.dp))
            Text("Recently Deleted", color = TextMuted, fontSize = 14.sp, modifier = Modifier.weight(1f))
            val pill = Modifier.background(SurfaceRaised, CircleShape).padding(horizontal = 9.dp, vertical = 2.dp)
            Text(count.toString(), color = TextMuted, fontSize = 12.sp, fontWeight = FontWeight.Medium, modifier = pill)
        }
    }
}
