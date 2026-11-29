//! `deadbolt health`: password health audit, dismissal management, and opt-in
//! breach-check settings.

use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::{Args, Subcommand};

use crate::config::{Config, set_breach_checks};
use crate::paths::Paths;
use crate::protocol::{
    Command, Finding, FindingKind, HealthCounts, HealthReport, ItemHealth, Reply, RiskLevel,
};

#[derive(Args)]
pub struct HealthArgs {
    #[command(subcommand)]
    pub command: Option<HealthCommand>,
    /// Include two-factor and passkey upgrade opportunities alongside risks.
    #[arg(long)]
    pub all: bool,
    /// Show only these comma-separated kinds (`breached`, `site-breach`,
    /// `reused`, `weak`, `2fa`, `passkeys`, `ignored`).
    #[arg(long, value_delimiter = ',')]
    pub only: Vec<String>,
    /// Query Have I Been Pwned's padded k-anonymity range API for this run.
    #[arg(long)]
    pub online: bool,
    /// Inspect every unlocked vault on this device instead of only `--vault`.
    #[arg(long)]
    pub all_vaults: bool,
    /// Print the report as JSON (never contains secret values or hashes).
    /// `health breaches` also takes it, there or after the subcommand.
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand)]
pub enum HealthCommand {
    /// Silence a finding (`weak`, `reused`, `breached`, `site-breach`, `2fa`,
    /// `passkey`) on an item. Password findings re-arm automatically if the
    /// item's password changes.
    Ignore {
        /// Item title, host, username, or id prefix (must match one item).
        item: String,
        /// Finding kind to ignore (`weak`, `reused`, `breached`, `site-breach`,
        /// `2fa`, `passkey`).
        kind: String,
    },
    /// Restore a previously ignored finding on an item.
    Unignore { item: String, kind: String },
    /// Enable, disable, or check opt-in Have I Been Pwned breach checks.
    Breaches {
        #[arg(value_parser = ["on", "off", "status"])]
        action: Option<String>,
        /// Print the answer as JSON: `{"breach_checks":"on"|"off"}`.
        #[arg(long)]
        json: bool,
    },
}

/// The first flag that only shapes the report, when a subcommand is given:
/// `ignore`, `unignore` and `breaches` would silently drop it. `--json`
/// shapes `breaches`' own answer, so it stays there.
fn report_only_flag(args: &HealthArgs) -> Option<&'static str> {
    let command = args.command.as_ref()?;
    let json = args.json && !matches!(command, HealthCommand::Breaches { .. });
    [
        ("--all", args.all),
        ("--only", !args.only.is_empty()),
        ("--online", args.online),
        ("--all-vaults", args.all_vaults),
        ("--json", json),
    ]
    .into_iter()
    .find_map(|(flag, set)| set.then_some(flag))
}

fn parse_kind(raw: &str) -> Result<FindingKind> {
    FindingKind::parse(&raw.trim().to_ascii_lowercase()).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown finding kind {raw:?} (expected breached, site-breach, reused, weak, 2fa, or passkey)"
        )
    })
}

pub async fn run(
    paths: &Paths,
    vault: Option<String>,
    passphrase_stdin: bool,
    args: HealthArgs,
) -> Result<ExitCode> {
    // Each of these would otherwise drop what it was given: every vault is
    // not one vault, and a breach-check setting is the device's.
    if args.all_vaults && vault.is_some() {
        bail!("--all-vaults checks every vault: pass --vault or --all-vaults, not both");
    }
    if vault.is_some() && matches!(args.command.as_ref(), Some(HealthCommand::Breaches { .. })) {
        bail!(
            "--vault does not apply to `health breaches`: breach checks are one setting for this device"
        );
    }
    if let Some(flag) = report_only_flag(&args) {
        bail!("{flag} only applies to the health report, not to a subcommand");
    }
    match args.command {
        Some(HealthCommand::Ignore { item, kind }) => {
            let kind = parse_kind(&kind)?;
            let query: Vec<String> = item.split_whitespace().map(String::from).collect();
            let cmd = Command::HealthIgnore {
                vault,
                query,
                kind,
                ignored: true,
            };
            crate::client::ensure_running(paths).await?;
            let Reply::Health { .. } = crate::request(paths, cmd, passphrase_stdin).await? else {
                bail!("unexpected reply");
            };
            println!("ignored {} warning on {item}", kind.as_str());
            Ok(ExitCode::SUCCESS)
        }
        Some(HealthCommand::Unignore { item, kind }) => {
            let kind = parse_kind(&kind)?;
            let query: Vec<String> = item.split_whitespace().map(String::from).collect();
            let cmd = Command::HealthIgnore {
                vault,
                query,
                kind,
                ignored: false,
            };
            crate::client::ensure_running(paths).await?;
            let Reply::Health { .. } = crate::request(paths, cmd, passphrase_stdin).await? else {
                bail!("unexpected reply");
            };
            println!("restored {} warning on {item}", kind.as_str());
            Ok(ExitCode::SUCCESS)
        }
        Some(HealthCommand::Breaches { action, json }) => {
            let json = json || args.json;
            let mode = action.as_deref().unwrap_or("status");
            let enabled = match mode {
                "status" => Config::load(&paths.config)?.breach_checks(),
                "on" | "off" => {
                    let enabled = mode == "on";
                    if deadbolt_client::status(paths)
                        .await
                        .is_some_and(|st| st.unlocked)
                    {
                        let cmd = Command::BreachChecksSet { enabled };
                        let _ = crate::request(paths, cmd, passphrase_stdin).await?;
                    } else {
                        set_breach_checks(&paths.config, enabled)?;
                    }
                    enabled
                }
                _ => unreachable!(),
            };
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "breach_checks": if enabled { "on" } else { "off" } })
                );
            } else if mode != "status" {
                println!("breach checks: {mode}");
            } else {
                println!(
                    "breach checks: {}",
                    if enabled {
                        "on (5-char SHA-1 prefixes via api.pwnedpasswords.com with padding)"
                    } else {
                        "off (offline checks only)"
                    }
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        None => {
            // Checked before the daemon is started or asked: a typo in
            // --only is a usage error, not a round trip.
            let show_ignored = args.only.iter().any(|k| k == "ignored");
            let filter_kinds: Vec<FindingKind> = args
                .only
                .iter()
                .filter(|k| k.as_str() != "ignored")
                .map(|k| parse_kind(k))
                .collect::<Result<_>>()?;
            let target = if args.all_vaults {
                Some("*".to_owned())
            } else {
                vault
            };
            crate::client::ensure_running(paths).await?;
            let cmd = Command::Health {
                vault: target,
                online: args.online,
            };
            let Reply::Health { mut report } = crate::request(paths, cmd, passphrase_stdin).await?
            else {
                bail!("unexpected reply");
            };

            filter_report(&mut report, args.all, &filter_kinds, show_ignored);

            if args.json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                print_report(&report, args.all || !filter_kinds.is_empty(), show_ignored);
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn filter_report(
    report: &mut HealthReport,
    include_upgrades: bool,
    only: &[FindingKind],
    show_ignored: bool,
) {
    let total_ignored = report.counts.ignored;
    let keep_finding = |f: &Finding| {
        if !only.is_empty() {
            only.contains(&f.kind())
        } else if include_upgrades {
            true
        } else {
            f.kind().is_risk()
        }
    };
    report.items.retain_mut(|item| {
        if show_ignored && only.is_empty() {
            item.findings.clear();
            !item.ignored.is_empty()
        } else {
            item.findings.retain(keep_finding);
            if !show_ignored {
                item.ignored.clear();
            }
            !item.findings.is_empty() || (show_ignored && !item.ignored.is_empty())
        }
    });
    // The daemon counted before anything was filtered out: report what's
    // left, including each item's risk level, which may have dropped from
    // danger to caution or nothing.
    let mut counts = HealthCounts::default();
    for item in &mut report.items {
        let mut danger = false;
        let mut caution = false;
        for finding in &item.findings {
            match finding.kind() {
                FindingKind::Breached => {
                    counts.breached += 1;
                    danger = true;
                }
                FindingKind::SiteBreach => {
                    counts.site_breach += 1;
                    danger = true;
                }
                FindingKind::Reused => {
                    counts.reused += 1;
                    danger = true;
                }
                FindingKind::Weak => {
                    counts.weak += 1;
                    caution = true;
                }
                FindingKind::MissingTwoFactor => counts.missing_two_factor += 1,
                FindingKind::PasskeyAvailable => counts.passkeys_available += 1,
            }
        }
        counts.ignored += item.ignored.len();
        item.risk = if danger {
            counts.risk_items += 1;
            Some(RiskLevel::Danger)
        } else if caution {
            counts.risk_items += 1;
            Some(RiskLevel::Caution)
        } else {
            None
        };
    }
    if !show_ignored && only.is_empty() {
        counts.ignored = total_ignored;
    }
    report.counts = counts;
}

fn print_report(report: &HealthReport, show_upgrades: bool, show_ignored: bool) {
    let c = &report.counts;
    let mut parts = Vec::new();
    if c.breached > 0 {
        parts.push(format!("{} breached", c.breached));
    }
    if c.site_breach > 0 {
        parts.push(format!("{} site breach", c.site_breach));
    }
    if c.reused > 0 {
        parts.push(format!("{} reused", c.reused));
    }
    if c.weak > 0 {
        parts.push(format!("{} weak", c.weak));
    }
    if show_upgrades {
        if c.missing_two_factor > 0 {
            parts.push(format!("{} missing 2FA", c.missing_two_factor));
        }
        if c.passkeys_available > 0 {
            parts.push(format!("{} passkey available", c.passkeys_available));
        }
    }
    if show_ignored && c.ignored > 0 {
        parts.push(format!("{} ignored", c.ignored));
    }

    if parts.is_empty() && report.items.is_empty() {
        println!("no password health issues found");
        return;
    }
    println!("{}", parts.join(", "));
    for item in &report.items {
        print_item(item, show_ignored);
    }
}

fn print_item(item: &ItemHealth, show_ignored: bool) {
    let who = match &item.detail {
        Some(d) => format!("{} ({d})", item.label),
        None => item.label.clone(),
    };
    let short = &item.id[..item.id.len().min(8)];
    for f in &item.findings {
        println!(
            "  {short}  {:<11}  {who} · {}",
            f.kind().as_str(),
            f.summary()
        );
    }
    if show_ignored {
        for f in &item.ignored {
            println!(
                "  {short}  {:<11}  {who} · {} (ignored)",
                f.kind().as_str(),
                f.summary()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every flag a subcommand would silently drop is refused when one is
    /// given.
    #[test]
    fn report_only_flags_need_the_report() {
        let args = |command| HealthArgs {
            command,
            all: true,
            only: Vec::new(),
            online: false,
            all_vaults: false,
            json: false,
        };
        assert_eq!(report_only_flag(&args(None)), None);
        let unignore = HealthCommand::Unignore {
            item: "github".into(),
            kind: "weak".into(),
        };
        assert_eq!(report_only_flag(&args(Some(unignore))), Some("--all"));
        let mut only = args(Some(HealthCommand::Breaches {
            action: None,
            json: false,
        }));
        only.all = false;
        only.only = vec!["weak".into()];
        assert_eq!(report_only_flag(&only), Some("--only"));

        // `breaches` prints a value of its own, so `--json` shapes it too.
        let mut breaches = args(Some(HealthCommand::Breaches {
            action: None,
            json: false,
        }));
        breaches.all = false;
        breaches.json = true;
        assert_eq!(report_only_flag(&breaches), None);
        let mut ignore = args(Some(HealthCommand::Unignore {
            item: "github".into(),
            kind: "weak".into(),
        }));
        ignore.all = false;
        ignore.json = true;
        assert_eq!(report_only_flag(&ignore), Some("--json"));
    }

    /// Counts and risk describe what is shown, not what the daemon saw
    /// before the report was filtered.
    #[test]
    fn filtering_recomputes_counts_and_risk() {
        let item = |id: &str, findings: Vec<Finding>, ignored: Vec<Finding>| ItemHealth {
            vault: "v".into(),
            vault_name: "Vault".into(),
            id: id.into(),
            kind: "login".into(),
            label: id.into(),
            detail: None,
            site_url: None,
            change_url: None,
            password_changed: None,
            risk: Some(RiskLevel::Danger),
            findings,
            ignored,
        };
        let mut report = HealthReport {
            vault: None,
            counts: HealthCounts {
                risk_items: 2,
                breached: 1,
                missing_two_factor: 1,
                weak: 1,
                ..Default::default()
            },
            items: vec![
                item(
                    "a",
                    vec![
                        Finding::Breached { count: 2 },
                        Finding::MissingTwoFactor { doc_url: None },
                    ],
                    vec![],
                ),
                item(
                    "b",
                    vec![Finding::Weak {
                        score: 1,
                        reason: crate::protocol::WeakReason::Common,
                    }],
                    vec![],
                ),
            ],
            breach_checks_enabled: false,
            breach_last_checked: None,
        };
        filter_report(
            &mut report,
            false,
            &[FindingKind::Breached, FindingKind::MissingTwoFactor],
            false,
        );
        assert_eq!(report.items.len(), 1);
        assert_eq!(
            (report.counts.breached, report.counts.missing_two_factor),
            (1, 1)
        );
        assert_eq!(
            (report.counts.weak, report.counts.risk_items),
            (0, 1),
            "only the breached item is a risk now"
        );
        assert_eq!(report.items[0].risk, Some(RiskLevel::Danger));
    }
}
