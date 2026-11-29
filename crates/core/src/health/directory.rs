//! Offline directory tables for two-factor authentication, passkeys, site
//! breaches, change-password links, and shared backend credentials.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::bundled::load_table;
use crate::site::shared::{self, Group};
use crate::site::{registrable_domain, url_host, valid_domain};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TfaSite {
    pub doc: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeySite {
    pub passwordless: bool,
    pub mfa: bool,
    pub doc: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteBreach {
    pub domain: String,
    pub title: String,
    /// Approximate breach date (`YYYY-MM-DD`).
    pub date: String,
    /// When the breach was added to HIBP (`YYYY-MM-DD`).
    pub added: String,
}

#[derive(Deserialize)]
struct RawPasskey {
    #[serde(default)]
    p: bool,
    #[serde(default)]
    m: bool,
    #[serde(default)]
    d: Option<String>,
}

#[derive(Deserialize)]
struct RawBreach {
    t: String,
    d: String,
    a: String,
}

/// Inserts exact domain entries first, then rolls subdomain keys (such as
/// `mail.google.com` or `appleid.apple.com`) up to their registrable domain
/// when the registrable domain is a real site and has no entry of its own.
fn with_registrable_rollup<T: Clone>(exact: BTreeMap<String, T>) -> BTreeMap<String, T> {
    let mut map = exact;
    let mut rollups: Vec<(String, String, T)> = map
        .iter()
        .filter_map(|(host, value)| {
            let root = registrable_domain(host);
            (root != *host && valid_domain(&root)).then(|| (host.clone(), root, value.clone()))
        })
        .collect();
    // By host, so two subdomains of one root roll up to the same value however
    // the map iterated.
    rollups.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, root, value) in rollups {
        map.entry(root).or_insert(value);
    }
    map
}

static TFA: LazyLock<BTreeMap<String, TfaSite>> = LazyLock::new(|| {
    let raw: BTreeMap<String, String> = load_table(include_str!("../../data/health/2fa.json"));
    let exact = raw
        .into_iter()
        .map(|(k, doc)| {
            (
                k,
                TfaSite {
                    doc: (!doc.is_empty()).then_some(doc),
                },
            )
        })
        .collect();
    with_registrable_rollup(exact)
});

static PASSKEYS: LazyLock<BTreeMap<String, PasskeySite>> = LazyLock::new(|| {
    let raw: BTreeMap<String, RawPasskey> =
        load_table(include_str!("../../data/health/passkeys.json"));
    let exact = raw
        .into_iter()
        .map(|(k, v)| {
            (
                k,
                PasskeySite {
                    passwordless: v.p,
                    mfa: v.m,
                    doc: v.d.filter(|d| !d.is_empty()),
                },
            )
        })
        .collect();
    with_registrable_rollup(exact)
});

static BREACHES: LazyLock<BTreeMap<String, SiteBreach>> = LazyLock::new(|| {
    let raw: BTreeMap<String, RawBreach> =
        load_table(include_str!("../../data/health/breaches.json"));
    let exact = raw
        .into_iter()
        .map(|(domain, v)| {
            (
                domain.clone(),
                SiteBreach {
                    domain,
                    title: v.t,
                    date: v.d,
                    added: v.a,
                },
            )
        })
        .collect();
    with_registrable_rollup(exact)
});

static CHANGE_URLS: LazyLock<BTreeMap<String, String>> = LazyLock::new(|| {
    with_registrable_rollup(load_table(include_str!(
        "../../data/health/change-urls.json"
    )))
});

/// Maps every registrable site in a shared-credential group (or `from` -> `to`
/// migration, both directions) to one canonical site for reuse deduplication.
/// The canonical is the group's smallest registrable site, so every device
/// folds a group onto the same account, and never onto a raw subdomain.
static SHARED_GROUPS: LazyLock<BTreeMap<String, String>> = LazyLock::new(|| {
    let mut map = BTreeMap::new();
    for group in shared::groups() {
        let members: Vec<&String> = match group {
            Group::Shared(sites) => sites.iter().collect(),
            Group::Moved { from, to } => from.iter().chain(to).collect(),
        };
        let Some(canonical) = members
            .iter()
            .map(|member| registrable_domain(member))
            .filter(|site| valid_domain(site))
            .min()
        else {
            continue;
        };
        for member in members {
            map.insert(registrable_domain(member), canonical.clone());
        }
    }
    map
});

/// Walks from `url`'s host (without `www.` or a trailing dot) up to its registrable domain.
fn lookup_host<'a, T>(url: &str, table: &'a BTreeMap<String, T>) -> Option<&'a T> {
    let raw_host = url_host(url)?;
    let host = raw_host.strip_suffix('.').unwrap_or(&raw_host);
    let host = host.strip_prefix("www.").unwrap_or(host);
    let site = registrable_domain(host);
    if !valid_domain(&site) {
        return None;
    }
    let mut name = host;
    loop {
        if let Some(found) = table.get(name) {
            return Some(found);
        }
        if name == site {
            return None;
        }
        name = name.split_once('.')?.1;
    }
}

pub fn tfa_for_url(url: &str) -> Option<&'static TfaSite> {
    lookup_host(url, &TFA)
}

pub fn passkey_for_url(url: &str) -> Option<&'static PasskeySite> {
    lookup_host(url, &PASSKEYS)
}

/// Looks up a site breach for `url`, preferring a newer entry in `refreshed`
/// (from a live `/api/v3/breaches` refresh) over the bundled snapshot.
pub fn breach_for_url(
    url: &str,
    refreshed: Option<&BTreeMap<String, SiteBreach>>,
) -> Option<SiteBreach> {
    let raw_host = url_host(url)?;
    let host = raw_host.strip_suffix('.').unwrap_or(&raw_host);
    let host = host.strip_prefix("www.").unwrap_or(host);
    let site = registrable_domain(host);
    if !valid_domain(&site) {
        return None;
    }
    let bundled = lookup_host(url, &BREACHES).cloned();
    let live = refreshed.and_then(|extra| extra.get(host).or_else(|| extra.get(&site)).cloned());
    match (bundled, live) {
        (Some(a), Some(b)) => Some(if b.date >= a.date { b } else { a }),
        (a, b) => a.or(b),
    }
}

pub fn change_password_url(url: &str) -> Option<&'static str> {
    lookup_host(url, &CHANGE_URLS).map(String::as_str)
}

/// Canonical registrable domain for account-equivalence checks, folding Apple
/// `shared-credentials.json` groups onto one representative domain.
pub fn canonical_account_site(url: &str) -> Option<String> {
    let host = url_host(url)?;
    let site = registrable_domain(&host);
    if !valid_domain(&site) {
        return None;
    }
    if let Some(canonical) = SHARED_GROUPS.get(&site) {
        return Some(canonical.clone());
    }
    Some(site)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn trailing_dot_host_matches_tables() {
        assert_eq!(
            tfa_for_url("https://github.com./login").map(|t| t.doc.as_deref()),
            tfa_for_url("https://github.com/login").map(|t| t.doc.as_deref()),
        );
        assert_eq!(
            change_password_url("https://github.com./login"),
            change_password_url("https://github.com/login"),
        );
    }

    /// Every bundled table parses and holds entries: one that silently
    /// emptied would weaken each answer built on it, so a broken asset fails
    /// CI here instead of shipping.
    #[test]
    fn every_bundled_table_loads() {
        assert!(TFA.len() > 1000, "{}", TFA.len());
        assert!(PASSKEYS.len() > 300, "{}", PASSKEYS.len());
        assert!(BREACHES.len() > 500, "{}", BREACHES.len());
        assert!(CHANGE_URLS.len() > 800, "{}", CHANGE_URLS.len());
        assert!(SHARED_GROUPS.len() > 100, "{}", SHARED_GROUPS.len());
        // A lookup through each table finds its own first entry.
        let host = TFA.keys().next().unwrap();
        assert!(tfa_for_url(&format!("https://{host}/login")).is_some());
        let host = CHANGE_URLS.keys().next().unwrap();
        assert!(change_password_url(&format!("https://{host}/login")).is_some());
        let host = BREACHES.keys().next().unwrap();
        assert!(breach_for_url(&format!("https://{host}/login"), None).is_some());
        let host = PASSKEYS.keys().next().unwrap();
        assert!(passkey_for_url(&format!("https://{host}/login")).is_some());
        assert!(canonical_account_site("https://x.com/login").is_some());
    }

    #[test]
    fn rollups_pick_the_smallest_subdomain() {
        let exact: BTreeMap<String, u8> = [("b.example.com", 2), ("a.example.com", 1)]
            .into_iter()
            .map(|(host, value)| (host.to_string(), value))
            .collect();
        // Sorted by host, so the same value wins however the map iterated.
        assert_eq!(with_registrable_rollup(exact).get("example.com"), Some(&1));
    }

    #[test]
    fn a_moved_group_folds_onto_one_canonical_site() {
        // {"from":["twitter.com"],"to":["x.com"],"fromDomainsAreObsoleted":true}
        let moved = canonical_account_site("https://twitter.com/login").unwrap();
        assert_eq!(
            canonical_account_site("https://x.com/login"),
            Some(moved.clone())
        );
        assert_eq!(registrable_domain(&moved), moved);
    }

    #[test]
    fn every_shared_group_folds_onto_one_canonical_site() {
        for group in shared::groups() {
            let sites: Vec<&String> = match group {
                Group::Shared(sites) => sites.iter().collect(),
                Group::Moved { from, to } => from.iter().chain(to).collect(),
            };
            let canonicals: BTreeSet<String> = sites
                .iter()
                .filter_map(|site| canonical_account_site(&format!("https://{site}/login")))
                .collect();
            let mut canonicals = canonicals.into_iter();
            let canonical = canonicals.next().expect("a site with a canonical");
            assert!(canonicals.next().is_none(), "{group:?} folds onto many");
            assert_eq!(registrable_domain(&canonical), canonical, "{group:?}");
        }
    }
}
