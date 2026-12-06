use serde::{Deserialize, Serialize};

use super::{AskTargetSpec, wire};
use crate::{ItemId, VaultId, site};

/// Metadata collected inside an unlocked approval host; never sent to an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateSummary {
    #[serde(with = "wire::vault")]
    pub vault: VaultId,
    #[serde(with = "wire::item")]
    pub item: ItemId,
    pub title: String,
    pub kind: String,
    pub urls: Vec<String>,
    pub tags: Vec<String>,
    pub username: String,
    pub field_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RankedCandidate {
    pub candidate: CandidateSummary,
    pub score: u32,
}

/// Stable ranking: registrable domain > item kind > text match, then immutable
/// `(vault, item)` identity. Ranking is a UI suggestion, never authorization to
/// reveal a credential.
pub fn rank_candidates(
    spec: &AskTargetSpec,
    candidates: &[CandidateSummary],
    limit: usize,
) -> Vec<RankedCandidate> {
    let mut ranked: Vec<_> = candidates
        .iter()
        .filter_map(|c| {
            let score = score(spec, c);
            (score > 0).then(|| RankedCandidate {
                candidate: c.clone(),
                score,
            })
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.candidate.vault.cmp(&b.candidate.vault))
            .then(a.candidate.item.cmp(&b.candidate.item))
    });
    ranked.truncate(limit.min(100));
    ranked
}

fn score(spec: &AskTargetSpec, c: &CandidateSummary) -> u32 {
    let (query, host, kind, field) = match spec {
        AskTargetSpec::Exact { item, field, .. } => {
            let matches_item = item.eq_ignore_ascii_case(&c.title) || item == &c.item.to_string();
            return u32::from(matches_item && c.field_names.iter().any(|n| n == field));
        }
        AskTargetSpec::Fuzzy {
            query,
            destination_host,
            kind_hint,
            field_hint,
        } => (query, destination_host, kind_hint, field_hint),
    };
    if field
        .as_ref()
        .is_some_and(|f| !c.field_names.iter().any(|n| n.eq_ignore_ascii_case(f)))
    {
        return 0;
    }
    let domain = site::url_site(host);
    let domain_match = domain.as_deref().is_some_and(|d| {
        c.urls
            .iter()
            .any(|u| site::url_site(u).as_deref() == Some(d))
    });

    let query = query.trim().to_lowercase();
    let query_words: Vec<&str> = query
        .split(|ch: char| !ch.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let mut text_score = 0u32;
    if !query.is_empty() {
        for value in std::iter::once(&c.title)
            .chain(c.tags.iter())
            .chain(std::iter::once(&c.username))
            .chain(c.field_names.iter())
        {
            let lower = value.trim().to_lowercase();
            if lower.is_empty() {
                continue;
            }
            let s = if lower == query {
                900
            } else if lower.starts_with(&query) {
                600
            } else {
                let words: Vec<&str> = lower
                    .split(|ch: char| !ch.is_alphanumeric())
                    .filter(|w| !w.is_empty())
                    .collect();
                let mut word_pts = 0u32;
                for qw in &query_words {
                    if words.contains(qw) {
                        word_pts += 100;
                    } else if qw.len() >= 3 && words.iter().any(|w| w.starts_with(qw)) {
                        word_pts += 40;
                    }
                }
                word_pts.min(500)
            };
            text_score = text_score.max(s);
        }
    }

    // Items matching neither the destination's registrable domain nor the query
    // text are excluded rather than surfacing unrelated logins.
    if !domain_match && text_score == 0 {
        return 0;
    }

    let kind_score = match kind.as_deref() {
        Some(k) if k.eq_ignore_ascii_case(&c.kind) => 30_000,
        Some(_) => 0,
        None => match c.kind.as_str() {
            "api" => 30_000,
            "secret" => 20_000,
            "login" => 10_000,
            _ => 0,
        },
    };

    u32::from(domain_match) * 100_000 + kind_score + text_score
}
