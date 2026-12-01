# Favorites and tags

Design for starring items and organizing them with tags (including nested paths such as `work/aws`) across the core log, imports, CLI, desktop app, quick panel, and browser extension.

Favorites and tags live on `Item` inside the signed data log, epoch-encrypted in `deadbolt-pack` storage (`wal-<n>.log` / `gen-<n>.pack`) and in transit over iroh and blind remote storage like every other item datum. `favorite` resolves as a causal boolean register, and `tags` resolves as a per-tag add-wins Observed-Remove Set, so two devices adding different tags or one unstarring while another edits a password converge without losing work. Every importer (`.1pux`, 1Password CSV, Bitwarden `.json`) carries favorites and tags or folders over instead of dropping them. The daemon control protocol exposes both to the CLI, desktop app, quick panel, and browser extension, where favorites rank first and `#work` filters to `work` and every tag nested under `work/`.

## 1. Data model and convergence (`crates/core`)

### Synced item state, not per-device metadata

Both `favorite: bool` and `tags: BTreeSet<String>` belong on `deadbolt_core::Item` in the signed data log (`Log::Data`):

- Deadbolt vaults model one user's devices (`DeviceId`, no `UserId`). Pairing a laptop or phone (`deadbolt join`) brings stars and tags to every other device through normal sync.
- Keeping them in signed entries binds every star and tag write to an active member's Ed25519 signature, applies membership removal cutoffs (`Remove.last_seen_seq`) automatically during `Vault::rebuild_items`, and records changes in `Vault::history`.

### New `Change` variants and register-backed metadata, not item `fields`

`favorite` and `tags` must stay separate from `Item.fields` (`BTreeMap<String, Field>`), for the same reasons `name` and `source` do (`crates/core/src/ops.rs`):

1. **No field-name collisions.** An item can already hold an imported extra field named `favorite` or `tags`.
2. **No secret/field surface leaks.** Clients iterate `item.fields` to draw copyable field rows, resolve `deadbolt://vault/item/field` references, and build `deadbolt send --item` bundles. Stars and tags are item metadata, not copyable values.
3. **Granular convergence.** Storing tags as one comma-joined text field would turn the whole tag set into a single register where concurrent additions overwrite each other.

In `crates/core/src/ops.rs`, extend `DataOp::Create` and `Change`:

```rust
pub enum DataOp {
    Create {
        kind: String,
        name: Option<String>,
        fields: BTreeMap<String, Field>,
        source: Option<Source>,
        favorite: bool,
        tags: BTreeSet<String>,
    },
    Edit { item: ItemId, change: Change },
}

pub enum Change {
    Set { field: String, value: Field },
    Remove { field: String },
    Name(Option<String>),
    Delete { at: Option<u64> },
    Source(Option<Source>),
    /// Stars (`true`) or unstars (`false`) the item.
    Favorite(bool),
    /// Adds one normalized tag (`work`, `work/aws`).
    TagAdd(String),
    /// Removes one tag (matched case-insensitively).
    TagRemove(String),
}
```

`DataOp::Create` carries initial `favorite` and `tags` directly so an item created by `deadbolt new` or an import commits atomically in one op without needing a follow-up edit. There is no wire tag of its own: the v2 fold writes them as reserved item registers, `@favorite` (present means starred) and `@tag/<folded tag>`, through `v2::DataOp::SetField`/`ClearField` (`crates/core/src/vault/view.rs`). A create with neither writes no such register, so an item with no star or tag folds as before, and folding any arrival order yields the same `Item`.

### CRDT rules: causal register for `favorite`, add-wins OR-Set for `tags`

`crates/core/src/v2/state.rs` already tracks per-register causal frontiers: `Register<T>` holds the `Vec<Write<T>>` antichain of writes no other write followed, ordered by each write's dot in its frame's vector clock. Both new fields live in `ItemState.fields` under their reserved names:

- **`@favorite` (causal register; no standing write with a value means `false`).**
  - `Change::Favorite(true)` writes a `"flag"`/`"1"` field value there, superseding the writes it causally saw; `Change::Favorite(false)` clears it (`ClearField`).
  - Current value: the winning write's field value (`vault::view`'s `FAVORITE` arm), so a concurrent star and unstar resolve to the highest `(author, seq, frame_id, index)` in the frontier.
- **`@tag/<folded tag>` (per-tag add-wins Observed-Remove Set).**
  - The register name uses the case-folded tag path (`tag::fold_tag`); its field value's `kind` is `"tag"` and its `value` is the display spelling.
  - `Change::TagAdd(tag)` writes the spelling to that register, superseding prior writes on it in its causal past.
  - `Change::TagRemove(tag)` clears it, superseding only the adds and removes in its causal past.
  - Current presence: **add wins** (any standing write with a value), matching how `ItemState` resolves a concurrent edit against a delete. When present, the display spelling comes from the last write still standing in the frontier, so `Item.tags` (`BTreeSet<String>`) is deterministic in every arrival order.

```mermaid
sequenceDiagram
    participant A as Laptop
    participant B as Desktop
    Note over A,B: Item starts with favorite=true, tags={"work"}
    par Offline edits
        A->>A: Change::Favorite(false)<br/>Change::TagAdd("work/aws")
        B->>B: Change::Set("password", new)<br/>Change::TagAdd("prod")
    end
    A<<->>B: iroh sync (either order)
    Note over A,B: Converged: favorite=false, password=new,<br/>tags={"work", "work/aws", "prod"}
```

How concurrent cases resolve:

| Concurrent edits | Outcome | Why |
|---|---|---|
| Device A adds `work/aws`; Device B adds `prod` | Both tags kept (`work/aws`, `prod`) | Distinct keys in `ItemState.tags`; zero conflict |
| Device A adds `aws`; Device B removes `work` | `aws` added, `work` removed | Distinct keys in `ItemState.tags` |
| Device A adds `aws`; Device B concurrently removes `aws` | `aws` kept; B's remove is `Conflicted` in `history` | Add-wins OR-Set: B had not observed A's `TagAdd` |
| Device A removes `aws` after syncing A and B | `aws` removed; prior writes `Superseded` | Causal `superseded_by` clears the frontier |
| Device A unstars (`Favorite(false)`); Device B edits `password` or tags | Unstarred **and** new password/tags kept | `favorite`, `fields`, and `tags` are independent frontiers; edit forms emit only changed registers |
| Device A stars (`true`); Device B concurrently unstars (`false`) | Higher `(entry_hash, op_index)` wins; loser is `Conflicted` | Deterministic register tie-break |
| Device A deletes item; Device B stars or tags it | Item stays alive (`!deleted`) with B's change | Matches `crates/core/src/v2/state.rs`'s existing `deleted` rule for all non-`Delete` edits |

### Tag rules and nested hierarchy (`crates/core/src/tag.rs`)

- **Normalization (`normalize_tag`)**: strips an optional leading `#`, splits on `/`, collapses internal whitespace runs in each segment to single spaces, trims each segment, and rejoins with `/`. `" #work / aws "` becomes `"work/aws"`.
- **Validation (`valid_tag`)**, enforced at `Vault::write` and `Vault::apply`:
  - 1 to 128 Unicode characters (`MAX_TAG_LEN = 128`), no control characters, does not start with `#`.
  - Every `/`-separated segment is non-empty and trimmed (rejects `""`, `"/work"`, `"work/"`, `"work//aws"`, `"work / aws"`).
- **Per-item cap (`MAX_TAGS = 64`)**: enforced on `DataOp::Create` everywhere and on edits in `Vault::write` (`data::check_tags`, mirroring `data::check_files`), while `Vault::apply` skips the count cap so concurrent tag additions from offline devices stay order-independent.
- **Empty-item rule (`ItemError::Empty`)**: `Create` still requires `name.is_some() || !fields.is_empty()`. Starring or tagging alone cannot create a blank item with neither a name nor a field.
- **Prefix matching (`tag_matches(item_tag, filter)`)**: case-folded segment match. Filter `work` matches `work`, `work/aws`, and `work/aws/prod`, and never matches `network` or `coworker`.

### Property and simulation cases

1. **Core property tests (`crates/core/src/vault_tests.rs`, `PROPTEST_CASES`)**:
   - Multi-device random DAGs mixing `Create` (with and without `favorite`/`tags`), `Favorite`, `TagAdd`, `TagRemove`, `Set`, `Remove`, `Name`, `Delete`, and device `Remove` cutoffs, replayed across random topological sorts (`assert_order_independent`) to check that both `Vault::items` and `Vault::history` match in every order.
   - Register fold round-trips: `Create` with and without a star or tags yields the same `Item` in every arrival order, and unsorted or duplicate tags still fold to one set.
   - Hierarchy matching (`work` vs. `work/aws` vs. `network`) and case-folded deduplication (`Work/AWS` + `work/aws`).
2. **Four-device deterministic simulator (`crates/cli/src/daemon/sim.rs`)**:
   - Add `Action::Favorite(usize, bool)`, `Action::Tag(usize, u64)`, and `Action::Untag(usize, u64)` driving `daemon::items::set`.
   - `Action::Tag` formats nested tags containing `SECRET_MARKER` (`format!("work/{SECRET_MARKER}{value:016x}")`).
   - `World::check()` and `World::converge()` then verify across crashes, locks, partitions, half-open stream cuts, injected write failures, and mid-sync device removals:
     - **Encrypted disk:** no file in `d.dir` ever contains `SECRET_MARKER` in plaintext.
     - **Removal confidentiality:** outgoing wire bytes to a removed device never carry post-removal tag or favorite entries.
     - **Durability & watch coverage:** crash/reopen preserves heads and items; batches that only change tags or favorites still emit `Change::Items { vault }`.
     - **Convergence:** `Item`'s `PartialEq` includes `favorite` and `tags`, so `converged()` proves all active members reach identical stars and tag sets.

---

## 2. Encryption and metadata confidentiality

Tag names and favorite flags have the same confidentiality boundary as item names and secret values:

- **At rest (`deadbolt-pack`):** data frames are Padmé-padded and `XChaCha20-Poly1305`-sealed under the vault's epoch key in `wal-<n>.log` and `gen-<n>.pack`. No unencrypted table or metadata key indexes tags or favorites; filtering scans the unlocked `Vault`'s in-memory items. Nothing on disk reveals tag names, how many tags exist, or which items are starred.
- **In memory and on lock:** `Entry::encode()` returns `Zeroizing<Vec<u8>>`. Locking the daemon drops `Loaded` (and every `Vault` and `Item`); in the desktop app and quick panel, `App::forget_items` clears `items`, `detail`, `cache`, `edit`, and `search` on lock or close.
- **In transit (`crates/net`):** entries move only over iroh QUIC connections authenticated to current members' Ed25519 keys after the membership gate passes.
- **Browser autofill boundary (`SiteLogins`, `FormItems`, `PasskeyList`):** web-page autofill listings never receive `tags`. Ranking uses `item.favorite` inside the Rust daemon (`deadbolt-core`), returning candidates already ordered without exposing organizational tags to the browser host.
- **Activity log and errors:** `deadbolt activity` records command tiers (`item-list`, `item-set`) and item titles/fields as today (sealed in `device/activity-<k>.log`), never tag query strings in unencrypted logs; import and parse errors never quote raw export lines.

---

## 3. Imports

### What exports carry

| Source | Favorite field in source | Tags / folders in source | Mapping |
|---|---|---|---|
| 1Password `.1pux` (`import/onepassword.rs`) | `item.favIndex` (`> 0` is starred) | `item.overview.tags` (`["work", "dev"]`, `/` for nested) | Set `Imported.favorite` and `Imported.tags` |
| 1Password / generic CSV (`import/csv.rs`) | `Favorite` column (`true`, `yes`, `1`) | `Tags` column (`,` or `;` separated) | Set `Imported.favorite` and `Imported.tags` |
| Bitwarden `.json` (`import/bitwarden.rs`) | `item.favorite` (`bool`) | `folders[]` via `item.folderId`; org `collections[]` via `item.collectionIds` (`/` in names for nesting) | Set `Imported.favorite`; map resolved folder and collection names to `Imported.tags` |
| Apple Passwords CSV (`import/csv.rs`) | None in format | None in format | Unchanged |

Each raw tag or folder name passes through `deadbolt_core::tag::normalize_tag`. Blank strings are ignored; any value that still fails `valid_tag` (for example one exceeding 128 characters after trimming) is truncated at a character boundary or counted as a warning rather than failing the item.

### Deduplication on `deadbolt import`

`daemon/import.rs::key` deduplicates re-imports by item content (login host/username/password, card number, SSH private key, or whole fields). `favorite` and `tags` stay **out** of `Key` so re-importing an export after tagging or starring items in Deadbolt still skips existing items rather than creating duplicates. (The live `deadbolt sync 1password` mirror was retired; see `docs/design.md`.)

---

## 4. CLI and control protocol

### CLI commands (`crates/cli/src/items.rs`)

```sh
# Create with favorite and tags
deadbolt new login username=alex url=github.com --favorite --tag work/aws --tag prod

# Star or unstar, add or remove tags (combines with field=value and --name in one entry)
deadbolt set github --favorite
deadbolt set github --no-favorite
deadbolt set github --tag work/aws --untag legacy

# Filter items (`ls`, with `items` as a visible alias)
deadbolt ls --favorites
deadbolt ls --tag work              # matches `work` and `work/*`
deadbolt items --tag work --tag prod
deadbolt ls "#work/aws" deploy      # `#tag` and `is:favorite` also work in query words

# Inspect item metadata and vault tags
deadbolt show github                # includes `favorite  yes` and `tags  prod, work/aws` when set
deadbolt tags                       # prints `<tag>\t<count>` for every tag and parent prefix
```

- `deadbolt ls` keeps its existing `short\tlabel[\tdetail]` columns so shell pipelines that cut by tab do not break, and sorts **favorites first** (`(!favorite, label.to_lowercase(), id)`).
- Ambiguous item lookups (`Listing::find` in `get`, `show`, `set`, `code`, `rm`) accept `#tag` and `is:favorite` tokens in `QUERY`, so `deadbolt get "#work" github` disambiguates two GitHub logins without needing a hex id prefix.

### Control protocol

Added in daemon protocol 22. `status` and `stop` stay version-independent, so `ensure_running` stops an older daemon cleanly and starts the current one.

- **`ItemInfo`** (in `crates/proto/src/daemon/items.rs`):
  - `pub favorite: bool`
  - `pub tags: Vec<String>` (sorted; populated in both `ItemList` and `ItemGet` so clients filter and sort without extra round trips).
- **`Command::ItemNew`**: add `#[serde(default)] pub favorite: bool` and `#[serde(default)] pub tags: Vec<String>`.
- **`Command::ItemSet`**: add `#[serde(default)] pub favorite: Option<bool>`, `#[serde(default)] pub add_tags: Vec<String>`, and `#[serde(default)] pub remove_tags: Vec<String>`.
- **`Command::ItemList`**: add `#[serde(default)] pub tags: Vec<String>` and `#[serde(default)] pub favorites: bool`.
- **`Command::TagList { vault: Option<String> }`** (`Tier::Look`, `"tag-list"`) -> **`Reply::Tags { tags: Vec<TagCount> }`** where `TagCount { pub tag: String, pub count: usize }`.

---

## 5. Desktop app, quick panel, and browser extension

### Visual and interaction rules

Following Deadbolt's UI rules (`docs/app.md`):
- **Immediate state changes:** filtering by `#tag`, clicking a tag chip, and toggling favorite with `⌘D` update on the same frame (`Tx::instant`), with no hover fades, no focus rings, and arrow cursors throughout.
- **No row clutter:** sidebar and quick-panel rows stay two-line 46 pt rows (`kind` icon, `label`, `detail`). Tags never draw on list rows. Favorites show a quiet 12 pt star glyph right after the truncated label (in `k.c.icon_muted`), keeping `⌘1–9` in its trailing slot so nothing shifts on selection.

### Shortcut audit and favorite toggle (`crates/app/src/keys.rs`)

Checked against every shortcut in `keys::SHORTCUTS`, `edit.rs`, `import.rs`, `panel/window.rs`, and `rune_kit::shell`:
- Bound `⌘` chords today: `⌘F`, `⌘K`, `⌘N`, `⌘E`, `⌘S`, `⌘T` (in new-item form), `⌘O`, `⌘L`, `⌘,`, `⌘Q`, `⌘⌫`, `⌘1–9`, `⇧⌘B` / `⌃⌘S`, `⇧⌘I`, `⇧⌘Space`, plus `⌘A`/`⌘C`/`⌘V`/`⌘X`/`⌘Z` in text editors.
- **`⌘D` is free in every vault state**, including while the search input holds focus (`intercept_key` runs before `TextInput`'s editor).
- Pressing `⌘D` on any selected item (including `passkey` items, whose fields are not editable in `⌘E`) optimistically flips `item.favorite` in `self.items` and `self.cache`, re-sorts the list keeping `self.selected` on the same item (`tx.scroll_into_view`), and sends `Job::Favorite { id, favorite }` (`Command::ItemSet` with `favorite: Some(...)`).
- Add `(&["⌘", "D"], "Favorite")` to `keys::SHORTCUTS` (shown in `?` and Settings), `Action::Favorite` to `palette.rs` ("Favorite" / "Unfavorite"), and a ghost star `IconButton` (with `.help("Favorite")` / `.help("Unfavorite")` and `.shortcut("⌘D")`) in `vault/page.rs::toolbar` beside Delete and Edit.

### Item page tag chips (`crates/app/src/vault/page.rs`)

- When `!item.tags.is_empty()`, render a wrapping horizontal row of compact rectangular chips (`radius: 6.0`, `k.c.layer_02` fill, `k.c.hover` with `Anim::INSTANT`, `k.ty.small` `#work/aws` in `k.c.text_muted`) beneath the `"Login · From 1Password"` subtitle in `page()`. Untagged items render nothing extra, so vertical rhythm is unchanged.
- Clicking a chip `#work/aws` sets the search to `#work/aws ` (`⇧`-click appends `#work/aws` to the current search), opens the sidebar if hidden, focuses the search input at the end, and filters immediately (`tx.instant()`).

### Search syntax and `⌘K` tag filtering (`crates/app/src/model/selection.rs`, `palette/tags.rs`)

- `App::visible_at()` parses `self.search.text` with `deadbolt_core::tag::Query::parse`:
  - `#work` or `#work/aws` filters to items with a matching tag or child tag (`work/*`).
  - `#"Tax 2026"` (or `#tax-2026` when no literal `tax-2026` tag exists) matches tags with spaces.
  - `is:favorite` filters to starred items.
  - A trailing bare `#` (while the user is mid-typing `#work`) matches items that have **any** tag (or all items if none are tagged yet), avoiding a one-keystroke "No matches" flash.
  - Remaining plain words match `label`, `detail`, `kind`, `noun`, and `short` as today, **plus** tag names so typing `aws` without `#` also surfaces items tagged `work/aws`.
- Visible items keep their `(!item.favorite, label, id)` order, so favorites always rank first among search results.
- In `⌘K` (`palette.rs`), when at least one item in the vault has a tag, add `Action::FilterTag` ("Filter by tag…"). Selecting it switches the palette card to `palette/tags.rs`: a filter `TextInput` above the vault's tags and parent prefixes with item counts (`#work` `12`, `#work/aws` `4`). `↑↓` move, `↵` writes `#<tag> ` into the vault search and closes the palette, and `Esc` steps back one level to the action list.

### Editing tags and favorite in the form (`crates/app/src/edit/tags.rs`)

- **Favorite:** a star `IconButton` beside the `Name` input in `edit/view.rs::head` toggles `form.favorite` (`⌘D` inside the form toggles it too).
- **Tags:** a `Tags` field block at the bottom of the form (below `notes`, so `Name -> ⇥ -> Username` on a new login stays one Tab stop):
  - Displays current `form.tags` as removable rectangular chips (`×` button; `⌫` in an empty input removes the last chip).
  - Followed by a `TextInput` (`placeholder: "Add tag (work/aws)"`) with a quiet `Popover` (`Placement::BottomStart`, built like `edit/types.rs`) offering matching existing tags and `prefix/` completions from `s.items`.
  - Pressing `,`, `⇥`, or `⏎` while the tag input is non-empty normalizes and adds the tag into `form.tags` without submitting the form; when the tag input is empty, `⏎`, `⌘⏎`, and `⌘S` save the form as usual.
- **Diffing (`Form::changes`):** computes `favorite: (self.favorite != base.favorite).then_some(self.favorite)`, `add_tags`, and `remove_tags` against `Snapshot` (`Conflict::Deleted` sends `favorite` and all `form.tags` on `Job::Create`). Unchanged stars and tags emit no ops.

### Quick panel and browser extension ranking

- **Quick panel (`crates/app/src/panel/`):** reuses `App::items` and `App::visible_at()`. Summoning (`⇧⌘Space`) starts with the first favorite selected, so `⇧⌘Space` then `⏎` copies your top favorite immediately; typing `#work` or plain words ranks matching favorites above non-favorites.
- **Autofill ranking in `deadbolt-core` and `deadbolt-engine`:**
  - `crates/core/src/autofill.rs`: `Rank` is `(Closeness, Reverse<bool>, Reverse<u64>, String, Option<String>)` (`closeness`, then `favorite`, then `used`, then `title`, then `username`). Site closeness still comes first so `staging.example.com` never loses to a starred login on `app.example.com`; at equal closeness, a starred login beats unstarred ones, placing it first in the inline menu and giving it the primary `Fill` button in `extension/src/popup.ts`.
  - `crates/core/src/forms.rs`: `forms::list` sorts identities and cards by `(!item.favorite, title.to_lowercase(), item.id)`, putting starred cards and identities at the top of checkout and address menus.
  - `crates/engine/src/passkeys.rs`: sorts passkeys for an RP by `(!item.favorite, username, vault, id)`.

