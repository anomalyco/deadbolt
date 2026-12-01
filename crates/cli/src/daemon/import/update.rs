//! A 1Password item imported before, met again: its copy in the vault is
//! brought up to date in place when only 1Password changed it, and left as
//! it is when Deadbolt did.
//!
//! The copy's source version ([`MirrorVersion`]) records when 1Password last
//! changed the item and a digest of the copy as this import last wrote it.
//! The copy's own digest differing from that one means it was edited here.

use deadbolt_core::{DataOp, Field, FieldType, Item, ItemId, Source};

use crate::import::{Imported, MirrorVersion, Origin, digest};

/// The field linking a sign-in method to its account: the import's own
/// doing, not content, so an update never removes it.
pub(super) const SIGN_IN_ACCOUNT: &str = "sign-in-account";

/// A reason, singular and plural.
pub(super) type Reason = (&'static str, &'static str);

pub(super) const KIND_CHANGED: Reason = (
    "item changed type in 1Password (kept the one here)",
    "items changed type in 1Password (kept the ones here)",
);
pub(super) const EDITED_BOTH: Reason = (
    "item edited in both Deadbolt and 1Password (kept Deadbolt's copy)",
    "items edited in both Deadbolt and 1Password (kept Deadbolt's copies)",
);
pub(super) const UNREADABLE: Reason = (
    "item whose earlier import can't be read (kept the one here)",
    "items whose earlier import can't be read (kept the ones here)",
);

/// What to do with a copy here of an item in the export.
pub(super) enum Plan {
    /// Bring it up to date: counted as updated if anything changes.
    Update(Pending),
    /// Leave it as it is, counted as a duplicate.
    Keep,
    /// Leave it as it is, with a warning.
    Warn(Reason),
}

/// An update to an item here, written once the import's new items have ids
/// (its sign-in link may name one).
pub(super) struct Pending {
    pub id: ItemId,
    pub kind: String,
    /// The edits that bring it to the export's copy; empty when only its
    /// sign-in link may change.
    pub edits: Vec<DataOp>,
    /// Its source as the export has it; the digest is set once written.
    pub source: Source,
    /// The 1Password vault and item ids of the login it signs in with.
    pub link: Option<(String, String)>,
    /// Its `sign-in-account` now.
    pub linked: Option<String>,
}

/// What to do with `existing`, the copy here of `incoming` (the same
/// 1Password item, by its source id).
pub(super) fn plan(existing: &Item, incoming: Imported) -> Plan {
    if existing.kind != incoming.kind {
        return Plan::Warn(KIND_CHANGED);
    }
    let version = |source: Option<&Source>| MirrorVersion::parse(&source?.version);
    let (Some(prev), Some(next), Some(source)) = (
        version(existing.source.as_ref()),
        version(incoming.source.as_ref()),
        incoming.source.clone(),
    ) else {
        return Plan::Warn(UNREADABLE);
    };
    // A copy a sync took over or added is the sync's to keep up to date.
    if prev.origin != Origin::Import {
        return Plan::Keep;
    }
    let linked = existing
        .fields
        .get(SIGN_IN_ACCOUNT)
        .map(|f| f.value.to_string());
    let edits = edits(existing, &incoming);
    if !edits.is_empty() {
        if edited_here(existing, &prev) {
            // Both changed only if 1Password's copy is newer than the one
            // imported last, and differs from it.
            let theirs = next.updated > prev.updated
                && !matches_digest(&incoming, linked.as_deref(), &prev.digest);
            return if theirs {
                Plan::Warn(EDITED_BOTH)
            } else {
                Plan::Keep
            };
        }
        // An export older than the one imported last never rolls it back.
        if next.updated < prev.updated {
            return Plan::Keep;
        }
    }
    Plan::Update(Pending {
        id: existing.id,
        kind: existing.kind.clone(),
        edits,
        source,
        link: incoming.sign_in_link,
        linked,
    })
}

/// The edits that make `existing` hold what `incoming` does: its name,
/// fields (all but its sign-in link), favorite and tags, and then its
/// password date. None when it already does.
fn edits(existing: &Item, incoming: &Imported) -> Vec<DataOp> {
    let id = existing.id;
    let mut ops = Vec::new();
    if existing.name != incoming.name {
        ops.push(DataOp::name(id, incoming.name.clone()));
    }
    for (name, field) in &incoming.fields {
        if existing.fields.get(name) != Some(field) {
            ops.push(DataOp::set(id, name.clone(), field.clone()));
        }
    }
    for name in existing.fields.keys() {
        if name != SIGN_IN_ACCOUNT && !incoming.fields.contains_key(name) {
            ops.push(DataOp::remove(id, name.clone()));
        }
    }
    if existing.favorite != incoming.favorite {
        ops.push(DataOp::favorite(id, incoming.favorite));
    }
    for tag in existing.tags.difference(&incoming.tags) {
        ops.push(DataOp::tag_remove(id, tag.clone()));
    }
    for tag in incoming.tags.difference(&existing.tags) {
        ops.push(DataOp::tag_add(id, tag.clone()));
    }
    // 1Password moves the date whenever the item changes, so it is news
    // only with something else.
    if !ops.is_empty()
        && incoming.password_changed.is_some()
        && existing.password_changed != incoming.password_changed
    {
        ops.push(DataOp::password_changed(
            id,
            incoming.password_changed.clone(),
        ));
    }
    ops
}

/// Whether the copy changed here since this import last wrote it. Its
/// digest is of the copy with its sign-in link when the import linked it,
/// and without when it didn't, so either matching means unchanged.
fn edited_here(existing: &Item, prev: &MirrorVersion) -> bool {
    let of = |fields| {
        digest(
            &existing.kind,
            existing.name.as_deref(),
            fields,
            existing.favorite,
            &existing.tags,
        )
    };
    if of(&existing.fields) == prev.digest {
        return false;
    }
    let mut unlinked = existing.fields.clone();
    unlinked.remove(SIGN_IN_ACCOUNT).is_none() || of(&unlinked) != prev.digest
}

/// Whether the export's copy is the one imported last, linked to `linked`
/// or not.
fn matches_digest(incoming: &Imported, linked: Option<&str>, prev: &str) -> bool {
    if incoming.digest() == prev {
        return true;
    }
    let Some(linked) = linked else {
        return false;
    };
    let mut fields = incoming.fields.clone();
    fields.insert(SIGN_IN_ACCOUNT.into(), Field::new(FieldType::Text, linked));
    digest(
        incoming.kind,
        incoming.name.as_deref(),
        &fields,
        incoming.favorite,
        &incoming.tags,
    ) == prev
}

/// `source` recording `item` as now written: its digest.
pub(super) fn written(item: &Item, source: &Source) -> Option<DataOp> {
    let mut version = MirrorVersion::parse(&source.version)?;
    version.digest = digest(
        &item.kind,
        item.name.as_deref(),
        &item.fields,
        item.favorite,
        &item.tags,
    );
    let source = Source {
        id: source.id.clone(),
        version: version.to_string(),
    };
    Some(DataOp::source(item.id, Some(source)))
}
