//! Importing a mapped export (`crate::import`) into a vault, or with
//! `by_vault` into the vault named like each item's 1Password vault: items
//! already here are skipped as duplicates, 1Password items imported before
//! are brought up to date in place ([`update`]), and sign-in methods are
//! linked to their accounts.

mod key;
mod update;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use deadbolt_core::{Author, DataOp, Field, FieldType, Item, ItemId, Source, VaultId, VaultWrite};
use zeroize::Zeroizing;

use super::session::{Loaded, hex};
use crate::import::Imported;
use crate::import::onepassword::source_key;
use crate::protocol::{ImportReport, ImportSource, ImportVaultReport, Tally};
use key::{Key, key};
use update::{Pending, Plan, Reason, SIGN_IN_ACCOUNT};

/// Where an item of an export is, or will be, here.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Here(ItemId),
    /// The new item at index `at` of group `group`'s creates.
    New {
        group: usize,
        at: usize,
    },
}

/// A 1Password item by its vault and item ids.
type OpKey = (String, String);

/// A sign-in method that links to an account the import cannot find.
const UNLINKED: Reason = (
    "sign-in method links to an account not in this export (kept without the link)",
    "sign-in methods link to an account not in this export (kept without the link)",
);

/// Item ops written per entry.
const BATCH: usize = 256;

/// A vault the import created, and its recovery kit.
pub type Created = (VaultId, Zeroizing<String>);

/// Where a share of the export goes: a vault here, or one to create.
struct Dest {
    vault: Option<VaultId>,
    /// The vault's name here.
    name: String,
    items: Vec<Imported>,
}

/// What an import does to one vault.
struct Group {
    vault: Option<VaultId>,
    name: String,
    creates: Vec<DataOp>,
    /// New items' links to the logins they sign in with, as 1Password has
    /// them, then as resolved; and their password dates. By index in
    /// `creates`.
    links: Vec<(usize, OpKey)>,
    linked: Vec<(usize, Target)>,
    dates: Vec<(usize, String)>,
    /// Items here to update, and the login each now signs in with if that
    /// changes.
    updates: Vec<(Pending, Option<Target>)>,
    duplicates: usize,
}

/// Imports a mapped export. Items the vault already has, or the export
/// repeats, are left out, and a 1Password item imported before is updated
/// in place when only 1Password changed it ([`update::plan`]), so importing
/// the same export again changes nothing. With `apply`, a vault's new items
/// are created and its updates written all or none; `by_vault` creates the
/// vaults it needs first, returning each with its recovery kit.
///
/// A login that signs in with another ([`Imported::sign_in_link`]) is then
/// linked to it by `sign-in-account`: to the item created from that
/// 1Password item, or the one here it duplicates, or one here imported or
/// mirrored from it before, in any vault. Item ids come from the entries
/// that create them, so the links are a second write.
pub fn import(
    s: &mut Loaded,
    vault: Option<&str>,
    (items, mut report): (Vec<Imported>, ImportReport),
    apply: bool,
    by_vault: bool,
) -> Result<(ImportReport, Vec<Created>)> {
    let dests = if by_vault {
        if vault.is_some() {
            bail!("--by-vault picks each item's vault; leave out --vault");
        }
        destinations(s, items, report.source)?
    } else {
        let id = s.resolve(vault)?;
        let name = s.vault(&id).name().to_string();
        vec![Dest {
            vault: Some(id),
            name,
            items,
        }]
    };
    let first: Vec<VaultId> = dests.iter().filter_map(|d| d.vault).collect();
    let copies = copies(s, &first);
    // Every 1Password item here or in the export, for links: copies here first.
    let mut targets: BTreeMap<OpKey, Target> = copies
        .iter()
        .map(|(op, here)| (op.clone(), Target::Here(here[0].1)))
        .collect();
    let mut warnings: BTreeMap<Reason, usize> = BTreeMap::new();
    let mut planned = BTreeSet::new();
    let mut groups = Vec::new();
    for (g, dest) in dests.into_iter().enumerate() {
        let mut plan = Planner {
            group: g,
            copies: &copies,
            targets: &mut targets,
            planned: &mut planned,
            report: &mut report,
            warnings: &mut warnings,
        };
        groups.push(plan.group(s, dest));
    }
    resolve(&mut groups, &targets, &mut report, &mut warnings);
    report.duplicates = groups.iter().map(|g| g.duplicates).sum();
    if by_vault {
        report.vaults = groups
            .iter()
            .map(|g| ImportVaultReport {
                name: g.name.clone(),
                created: g.vault.is_none() && !g.creates.is_empty(),
                new: g.creates.len(),
                updated: g.updates.len(),
                duplicates: g.duplicates,
            })
            .collect();
    }
    report
        .warnings
        .extend(warnings.into_iter().map(|((one, many), count)| Tally {
            count,
            one: one.into(),
            many: many.into(),
        }));
    let created = if apply { write(s, groups)? } else { Vec::new() };
    Ok((report, created))
}

/// What --by-vault is for.
const BY_VAULT_ONLY: &str = "--by-vault needs a 1Password .1pux export, which names each item's vault; import this one into a single vault (--vault)";

/// Each 1Password vault's items, in export order, with the vault here they
/// go to (see [`find_vault`]), or the name of the one to create.
fn destinations(s: &Loaded, items: Vec<Imported>, source: ImportSource) -> Result<Vec<Dest>> {
    if source != ImportSource::OnePassword || items.iter().any(|i| i.source_vault.is_none()) {
        bail!(BY_VAULT_ONLY);
    }
    let mut dests: Vec<Dest> = Vec::new();
    for item in items {
        let theirs = item.source_vault.as_deref().unwrap_or_default();
        let (vault, name) = match find_vault(s, theirs) {
            Some(id) => (Some(id), s.vault(&id).name().to_string()),
            None => (None, vault_name(theirs)),
        };
        match dests.iter_mut().find(|d| d.name == name) {
            Some(dest) => dest.items.push(item),
            None => dests.push(Dest {
                vault,
                name,
                items: vec![item],
            }),
        }
    }
    Ok(dests)
}

/// The vault here for 1Password's vault `name`: the one named exactly so,
/// else so but for case, else as [`vault_name`] would name it.
fn find_vault(s: &Loaded, name: &str) -> Option<VaultId> {
    let ours = vault_name(name);
    let named = |matches: &dyn Fn(&str) -> bool| {
        s.vaults
            .iter()
            .find(|(_, v)| matches(v.name()))
            .map(|(id, _)| *id)
    };
    named(&|n| n == name)
        .or_else(|| named(&|n| n.eq_ignore_ascii_case(name)))
        .or_else(|| named(&|n| n == ours))
}

/// Another app's vault name as a valid one here: lowercase ASCII letters,
/// digits, `-` and `_`, starting with a letter, at most 64 (`Shared Family`
/// becomes `shared-family`).
fn vault_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' {
            out.push(c);
        } else if (c == '-' || c.is_whitespace() || c.is_ascii_punctuation()) && !out.ends_with('-')
        {
            out.push('-');
        }
    }
    let out = out.trim_matches('-');
    let out = match out.chars().next() {
        None => "vault".to_string(),
        Some(c) if c.is_ascii_lowercase() => out.to_string(),
        Some(_) => format!("vault-{out}"),
    };
    out[..out.len().min(64)].trim_end_matches('-').to_string()
}

/// The items here mirrored or imported from 1Password, by 1Password item,
/// in every vault: `first`'s copies first.
fn copies(s: &Loaded, first: &[VaultId]) -> BTreeMap<OpKey, Vec<(VaultId, ItemId)>> {
    let rest = s.vaults.keys().filter(|id| !first.contains(id));
    let mut copies: BTreeMap<OpKey, Vec<(VaultId, ItemId)>> = BTreeMap::new();
    for vault in first.iter().chain(rest) {
        for item in s.vault(vault).iter_items() {
            if let Some((_, op_vault, op_item)) =
                item.source.as_ref().and_then(|s| source_key(&s.id))
            {
                copies
                    .entry((op_vault.into(), op_item.into()))
                    .or_default()
                    .push((*vault, item.id));
            }
        }
    }
    copies
}

/// Sorts one vault's share of the export into new items, updates and
/// duplicates, noting where each 1Password item is or will be.
struct Planner<'a> {
    group: usize,
    copies: &'a BTreeMap<OpKey, Vec<(VaultId, ItemId)>>,
    targets: &'a mut BTreeMap<OpKey, Target>,
    /// The 1Password items met so far in the export.
    planned: &'a mut BTreeSet<OpKey>,
    report: &'a mut ImportReport,
    warnings: &'a mut BTreeMap<Reason, usize>,
}

impl Planner<'_> {
    fn group(&mut self, s: &Loaded, dest: Dest) -> Group {
        let existing: BTreeMap<ItemId, Item> = dest
            .vault
            .map(|v| s.vault(&v).iter_items().map(|i| (i.id, i)).collect())
            .unwrap_or_default();
        let mut seen: BTreeMap<Key, Target> = BTreeMap::new();
        for item in existing.values() {
            if let Some(key) = key(&item.kind, item.name.as_deref(), &item.fields) {
                seen.entry(key).or_insert(Target::Here(item.id));
            }
        }
        let mut group = Group {
            vault: dest.vault,
            name: dest.name,
            creates: Vec::new(),
            links: Vec::new(),
            linked: Vec::new(),
            dates: Vec::new(),
            updates: Vec::new(),
            duplicates: 0,
        };
        for item in dest.items {
            let op = item
                .source
                .as_ref()
                .and_then(|s| source_key(&s.id))
                .map(|(_, vault, id)| (vault.to_string(), id.to_string()));
            let kind = item.kind;
            // The export repeats a 1Password item: its first copy counts.
            if op
                .as_ref()
                .is_some_and(|op| !self.planned.insert(op.clone()))
            {
                self.not_new(kind);
                group.duplicates += 1;
                continue;
            }
            // The same 1Password item, by vault and id, is the same item here
            // whatever its fields now say: never added twice.
            if let Some(here) = op.as_ref().and_then(|op| self.copies.get(op)) {
                self.not_new(kind);
                let copy = here.iter().find(|(v, _)| Some(*v) == group.vault);
                // A copy in another vault stays where it is.
                let Some(existing) = copy.and_then(|(_, id)| existing.get(id)) else {
                    group.duplicates += 1;
                    continue;
                };
                match update::plan(existing, item) {
                    Plan::Update(pending) => group.updates.push((pending, None)),
                    Plan::Keep => group.duplicates += 1,
                    Plan::Warn(reason) => *self.warnings.entry(reason).or_default() += 1,
                }
                continue;
            }
            let at = Target::New {
                group: self.group,
                at: group.creates.len(),
            };
            let target = match key(item.kind, item.name.as_deref(), &item.fields) {
                Some(key) => *seen.entry(key).or_insert(at),
                None => at,
            };
            if let Some(op) = op {
                self.targets.entry(op).or_insert(target);
            }
            if target != at {
                self.not_new(kind);
                group.duplicates += 1;
                continue;
            }
            if let Some(provider) = item.fields.get("sign-in-with") {
                *self
                    .report
                    .sign_in
                    .providers
                    .entry(provider.value.to_string())
                    .or_default() += 1;
                let at = group.creates.len();
                group.links.extend(item.sign_in_link.map(|link| (at, link)));
            }
            if let Some(date) = item.password_changed {
                group.dates.push((group.creates.len(), date));
            }
            group.creates.push(DataOp::Create {
                kind: item.kind.to_string(),
                name: item.name,
                fields: item.fields,
                source: item.source,
                favorite: item.favorite,
                tags: item.tags,
            });
        }
        group
    }

    /// An item the summary counted as new, found to be here already.
    fn not_new(&mut self, kind: &str) {
        if let Some(n) = self.report.new.get_mut(kind) {
            *n -= 1;
        }
    }
}

/// Resolves the sign-in links once every 1Password item's place is known (a
/// link may name an item later in the export), and keeps the updates that
/// change something: the others are duplicates.
fn resolve(
    groups: &mut [Group],
    targets: &BTreeMap<OpKey, Target>,
    report: &mut ImportReport,
    warnings: &mut BTreeMap<Reason, usize>,
) {
    let mut unlinked = 0;
    for (g, group) in groups.iter_mut().enumerate() {
        for (at, link) in std::mem::take(&mut group.links) {
            let to = targets.get(&link).copied();
            match to.filter(|to| *to != Target::New { group: g, at }) {
                Some(to) => group.linked.push((at, to)),
                None => unlinked += 1,
            }
        }
        report.sign_in.linked += group.linked.len();
        let mut updates = Vec::new();
        for (pending, _) in std::mem::take(&mut group.updates) {
            // A link that resolves anew; an unresolved one keeps the old.
            let to = pending
                .link
                .as_ref()
                .and_then(|link| targets.get(link))
                .copied()
                .filter(|to| match to {
                    Target::Here(id) => {
                        *id != pending.id
                            && pending.linked.as_deref() != Some(hex(id.as_bytes()).as_str())
                    }
                    Target::New { .. } => true,
                });
            if pending.edits.is_empty() && to.is_none() {
                group.duplicates += 1;
                continue;
            }
            *report.updated.entry(pending.kind.clone()).or_default() += 1;
            updates.push((pending, to));
        }
        group.updates = updates;
    }
    if unlinked > 0 {
        *warnings.entry(UNLINKED).or_default() += unlinked;
    }
}

/// Writes the plan, a vault at a time: creates the vault if it's new, then
/// its new items; then their links and password dates and the updates;
/// then the sources of the items those changed, recording them as written.
/// A link to an item a later vault creates waits for it.
fn write(s: &mut Loaded, groups: Vec<Group>) -> Result<Vec<Created>> {
    let mut created = Vec::new();
    let mut ids: Vec<Vec<ItemId>> = Vec::new();
    let mut later: Vec<(VaultId, ItemId, Target)> = Vec::new();
    for group in groups {
        if group.creates.is_empty() && group.updates.is_empty() {
            ids.push(Vec::new());
            continue;
        }
        let vault = match group.vault {
            Some(vault) => vault,
            None => {
                let (id, kit) = s.create_vault_with_kit(&group.name)?;
                created.push((id, kit));
                id
            }
        };
        let g = ids.len();
        let new = s.update(vault, |v, secret| {
            let (new, _) = v.create_items(secret, group.creates)?;
            let id_of = |to: Target| match to {
                Target::Here(id) => Some(id),
                Target::New { group: h, at } if h == g => Some(new[at]),
                Target::New { group: h, at } => ids.get(h).map(|ids| ids[at]),
            };
            let mut ops = Vec::new();
            let mut touched: Vec<(ItemId, Option<Source>)> = Vec::new();
            for (at, date) in group.dates {
                ops.push(DataOp::password_changed(new[at], Some(date)));
            }
            let mut link = |ops: &mut Vec<DataOp>, id: ItemId, to: Target| match id_of(to) {
                Some(account) => ops.push(DataOp::set(id, SIGN_IN_ACCOUNT, account_field(account))),
                None => later.push((vault, id, to)),
            };
            for (at, to) in group.linked {
                link(&mut ops, new[at], to);
                touched.push((new[at], None));
            }
            for (pending, to) in group.updates {
                ops.extend(pending.edits);
                if let Some(to) = to {
                    link(&mut ops, pending.id, to);
                }
                touched.push((pending.id, Some(pending.source)));
            }
            write_ops(v, secret, ops)?;
            let sources = sources(v, touched);
            write_ops(v, secret, sources)?;
            Ok(new)
        })?;
        ids.push(new);
    }
    let mut waiting: BTreeMap<VaultId, Vec<(ItemId, Target)>> = BTreeMap::new();
    for (vault, id, to) in later {
        waiting.entry(vault).or_default().push((id, to));
    }
    for (vault, links) in waiting {
        s.update(vault, |v, secret| {
            let mut ops = Vec::new();
            for (id, to) in &links {
                let account = match *to {
                    Target::Here(account) => account,
                    Target::New { group, at } => ids[group][at],
                };
                ops.push(DataOp::set(*id, SIGN_IN_ACCOUNT, account_field(account)));
            }
            write_ops(v, secret, ops)?;
            let sources = sources(v, links.iter().map(|(id, _)| (*id, None)).collect());
            write_ops(v, secret, sources)
        })?;
    }
    Ok(created)
}

/// A sign-in method's link to the login it signs in with.
fn account_field(account: ItemId) -> Field {
    Field::new(FieldType::Text, hex(account.as_bytes()))
}

/// The 1Password sources of the items, as given or their own, recording
/// each item as it is now written.
fn sources(v: &VaultWrite<'_>, items: Vec<(ItemId, Option<Source>)>) -> Vec<DataOp> {
    items
        .into_iter()
        .filter_map(|(id, source)| {
            let item = v.item(&id)?;
            let source = source.or_else(|| item.source.clone())?;
            update::written(&item, &source)
        })
        .collect()
}

fn write_ops(v: &mut VaultWrite<'_>, author: &Author, ops: Vec<DataOp>) -> Result<()> {
    for batch in ops.chunks(BATCH) {
        v.write(author, batch.to_vec())?;
    }
    Ok(())
}
