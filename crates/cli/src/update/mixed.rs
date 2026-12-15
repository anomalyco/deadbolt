//! Keeping a standalone macOS `deadbolt` in step with a separately installed
//! Deadbolt.app in the standard Applications folders.

use std::future::Future;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use url::Url;

use super::method::{Install, Manager, classify_with_receipt};
use super::protocol::{Decision, Running, Target, VERSION, decide, is_version, validated};
use super::service::{Manifest, Service};
use super::state::{UpdateState, check_sequence_floor};

const PLIST_LIMIT: u64 = 128 * 1024;
const TEST_APPLICATIONS_DIR: &str = "DEADBOLT_TEST_APPLICATIONS_DIR";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AppKind {
    Direct,
    Managed(Manager),
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StandardApp {
    pub(super) bundle: PathBuf,
    pub(super) kind: AppKind,
    pub(super) version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AppState {
    pub(super) bundle: PathBuf,
    pub(super) current: String,
    pub(super) version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DesktopUpdate {
    pub(super) app: AppState,
    pub(super) manifest: Url,
    pub(super) target: Target,
    pub(super) manifest_text: String,
}

/// The one mixed-install plan derived from the CLI decision.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Plan {
    /// No desktop update is needed; the CLI decision proceeds normally.
    None,
    /// Verify and replace Deadbolt.app first, then run the CLI update path.
    Desktop(DesktopUpdate),
    /// The desktop release is still rolling out; nothing changes yet.
    Deferred { message: String, app: AppState },
    /// Coordination is unsafe; nothing changes and the message says what to do.
    Blocked(String),
}

fn deny(message: impl Into<String>) -> Result<Plan> {
    Ok(Plan::Blocked(message.into()))
}

pub(super) fn detect_standard_app() -> Option<StandardApp> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let roots = if let Some(dir) =
        crate::config::test_env(TEST_APPLICATIONS_DIR).filter(|d| !d.is_empty())
    {
        vec![PathBuf::from(dir)]
    } else {
        let mut roots = vec![PathBuf::from("/Applications")];
        if let Some(home) = crate::config::env("HOME")
            .ok()
            .filter(|home| !home.is_empty())
        {
            roots.push(Path::new(&home).join("Applications"));
        }
        roots
    };
    detect_in(&roots)
}

fn detect_in(roots: &[PathBuf]) -> Option<StandardApp> {
    roots.iter().find_map(|root| {
        let bundle = root.join("Deadbolt.app").canonicalize().ok()?;
        if !bundle.is_dir() {
            return None;
        }
        let named = bundle
            .file_name()
            .is_some_and(|name| name == std::ffi::OsStr::new("Deadbolt.app"));
        let plist = bundle_plist(&bundle).unwrap_or_default();
        let version = plist_value(&plist, "CFBundleShortVersionString").filter(|v| is_version(v));
        let recognized = named && identity_ok(&bundle, &plist);
        let kind = if !recognized {
            AppKind::Unsupported
        } else {
            match classify_with_receipt(
                &bundle.join("Contents/Helpers/deadbolt"),
                true,
                Path::exists,
            ) {
                Install::App(_) => AppKind::Direct,
                Install::Managed(manager) => AppKind::Managed(manager),
                Install::Unmovable(_) | Install::Standalone(_) => AppKind::Unsupported,
            }
        };
        Some(StandardApp {
            version,
            bundle,
            kind,
        })
    })
}

fn bundle_plist(bundle: &Path) -> Option<String> {
    use std::io::Read;
    let file = deadbolt_os::fs::open_read_no_follow(&bundle.join("Contents/Info.plist")).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > PLIST_LIMIT {
        return None;
    }
    let mut text = String::new();
    file.take(PLIST_LIMIT + 1).read_to_string(&mut text).ok()?;
    Some(text)
}

fn regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && !meta.is_symlink())
}

/// Deadbolt.app identity and executable/helper layout, checked before replacement.
fn identity_ok(bundle: &Path, plist: &str) -> bool {
    plist_value(plist, "CFBundleIdentifier").as_deref() == Some(crate::app::BUNDLE_ID)
        && plist_value(plist, "CFBundleExecutable").as_deref() == Some("Deadbolt")
        && plist_value(plist, "CFBundlePackageType").as_deref() == Some("APPL")
        && regular_file(&bundle.join("Contents/MacOS/Deadbolt"))
        && regular_file(&bundle.join("Contents/Helpers/deadbolt"))
}

fn plist_value(text: &str, key: &str) -> Option<String> {
    let rest = text
        .split_once(&format!("<key>{key}</key>"))?
        .1
        .trim_start();
    let value = rest
        .strip_prefix("<string>")?
        .split_once("</string>")?
        .0
        .trim();
    (!value.is_empty()).then(|| value.to_string())
}

/// `0.0.0-dev-<run>[.<attempt>]` is dev, `X.Y.Z` (not 0.0.0) stable, else unknown.
fn infer_channel(version: &str) -> Option<&'static str> {
    let numeric = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if let Some(rest) = version.strip_prefix("0.0.0-dev-") {
        let mut parts = rest.split('.');
        return (parts.next().is_some_and(numeric)
            && parts.next().is_none_or(numeric)
            && parts.next().is_none())
        .then_some("dev");
    }
    let mut parts = version.split('.');
    (version != "0.0.0"
        && parts.next().is_some_and(numeric)
        && parts.next().is_some_and(numeric)
        && parts.next().is_some_and(numeric)
        && parts.next().is_none())
    .then_some("stable")
}

pub(super) struct Planner<'a> {
    pub(super) service: &'a Service,
    pub(super) state: &'a UpdateState,
    pub(super) channel: &'a str,
    pub(super) target: &'a str,
    pub(super) bucket: u8,
    pub(super) allow_rollback: bool,
}

impl Planner<'_> {
    /// Derives the desktop part of an update from the CLI decision.
    pub(super) async fn plan(
        &self,
        app: &StandardApp,
        decision: &Decision,
        manifest_version: &str,
    ) -> Result<Plan> {
        let target = match decision {
            Decision::Install { version, .. } => version.as_str(),
            Decision::None("up_to_date") => {
                if manifest_version != VERSION {
                    return deny(format!(
                        "this deadbolt is {VERSION}, not {} {manifest_version}; deadbolt was not changed",
                        self.channel
                    ));
                }
                VERSION
            }
            _ => return Ok(Plan::None),
        };
        let bundle = app.bundle.display();
        if app.kind == AppKind::Unsupported {
            return deny(format!(
                "Deadbolt.app at {bundle} isn't a recognized bundle; update or reinstall it. deadbolt was not changed"
            ));
        }
        if app.version.as_deref() == Some(target) {
            return Ok(Plan::None);
        }
        if let AppKind::Managed(manager) = &app.kind {
            let action = match manager {
                Manager::BrewCask => {
                    "update it with `brew upgrade --cask anomalyco/tap/deadbolt`".to_string()
                }
                Manager::Package => "reinstall it with its JavaScript package manager".to_string(),
                other => format!("update it with `{}`", other.hint(self.channel)),
            };
            return deny(format!(
                "Deadbolt.app at {bundle} is managed by {}; {action}, then rerun `deadbolt update`. deadbolt was not changed",
                manager.name()
            ));
        }
        let Some(app_version) = app.version.as_deref() else {
            return deny(format!(
                "couldn't read Deadbolt.app's version at {bundle}; deadbolt was not changed"
            ));
        };
        let Some(app_channel) = infer_channel(app_version) else {
            return deny(format!(
                "couldn't tell Deadbolt.app {app_version}'s channel at {bundle}; deadbolt was not changed"
            ));
        };
        if app_channel != self.channel {
            return deny(format!(
                "Deadbolt.app {app_version} is on {app_channel}, not {}; use --channel {app_channel} or update it first. deadbolt was not changed",
                self.channel
            ));
        }
        let Some(manifest) = self.service.manifest("desktop", self.channel, None).await? else {
            return deny(format!(
                "the {} release has no Deadbolt.app; deadbolt was not updated",
                self.channel
            ));
        };
        let Manifest::Found(manifest) = manifest else {
            bail!("the service answered 304 to a manifest request without an ETag");
        };
        self.desktop_plan(
            app,
            app_version,
            app_channel,
            target,
            manifest.url,
            manifest.text,
        )
    }

    fn desktop_plan(
        &self,
        app: &StandardApp,
        app_version: &str,
        app_channel: &'static str,
        target: &str,
        manifest: Url,
        manifest_text: String,
    ) -> Result<Plan> {
        let desktop = match validated("desktop", self.channel, &manifest_text) {
            Ok(desktop) => desktop,
            Err(reason) => {
                return deny(format!(
                    "{manifest} is not usable ({reason}); deadbolt was not changed"
                ));
            }
        };
        let got = desktop.release_version();
        if got != target {
            return deny(format!(
                "the {} release has Deadbolt.app {got}, not deadbolt {target}; deadbolt was not changed",
                self.channel
            ));
        }
        check_sequence_floor(
            self.state,
            "desktop",
            self.channel,
            &manifest_text,
            self.allow_rollback,
        )?;
        let running = Running {
            version: app_version,
            target: self.target,
            distribution: "direct",
            bucket: self.bucket,
            sha256: None,
            channel: Some(app_channel),
        };
        let state = |version: &str| AppState {
            bundle: app.bundle.clone(),
            current: app_version.to_string(),
            version: version.to_string(),
        };
        match decide("desktop", self.channel, &manifest_text, &running) {
            Decision::Install {
                version, target, ..
            } => Ok(Plan::Desktop(DesktopUpdate {
                app: state(&version),
                manifest,
                target,
                manifest_text,
            })),
            Decision::None("rollout_deferred") => Ok(Plan::Deferred {
                message: format!(
                    "Deadbolt.app {target} is still rolling out; try again later. nothing was changed"
                ),
                app: state(target),
            }),
            Decision::None(reason) => deny(format!(
                "the {} release has no usable Deadbolt.app for {} ({reason}); deadbolt was not changed",
                self.channel, self.target
            )),
            Decision::Reject(reason) => deny(format!(
                "{manifest} is not usable ({reason}); deadbolt was not changed"
            )),
            Decision::Notify { .. } => deny(format!(
                "the {} release can't update Deadbolt.app directly; deadbolt was not changed",
                self.channel
            )),
        }
    }
}

fn question(
    app: &DesktopUpdate,
    cli_update: bool,
    switch_from: Option<&str>,
    channel: &str,
) -> (String, String) {
    let (bundle, current, version) = (app.app.bundle.display(), &app.app.current, &app.app.version);
    if !cli_update {
        return (
            format!(
                "Update Deadbolt.app at {bundle} ({current}) to {version}? deadbolt is already {version}"
            ),
            format!(
                "pass --yes to update Deadbolt.app at {bundle} from {current} to {version} (or run in a terminal). Deadbolt.app was not changed"
            ),
        );
    }
    let lead = switch_from
        .map(|from| format!("This build is from {from}. Switch to {channel} {version} and "))
        .unwrap_or_default();
    let prompt = if lead.is_empty() {
        format!(
            "Update Deadbolt.app at {bundle} ({current}) and deadbolt to {version}? Deadbolt.app is updated first"
        )
    } else {
        format!(
            "{lead}update Deadbolt.app at {bundle} ({current}) and deadbolt together? Deadbolt.app is updated first"
        )
    };
    let unconfirmed = match switch_from {
        Some(from) => format!(
            "this build is from {from}; pass --yes to switch to {channel} {version} and update both. deadbolt was not changed"
        ),
        None => format!(
            "Deadbolt.app at {bundle} is installed separately; pass --yes to update both to {version} (or run in a terminal). deadbolt was not changed"
        ),
    };
    (prompt, unconfirmed)
}

/// Asks, unless `yes`, to update both Deadbolt.app and deadbolt (or only the
/// app when `cli_update` is false); noninteractive/JSON without `--yes` fails.
pub(super) fn confirm(
    app: &DesktopUpdate,
    cli_update: bool,
    switch_from: Option<&str>,
    channel: &str,
    yes: bool,
    json: bool,
) -> Result<()> {
    let (prompt, unconfirmed) = question(app, cli_update, switch_from, channel);
    ask_update(
        yes,
        json,
        crate::prompt::interactive(),
        &prompt,
        unconfirmed,
        crate::prompt::confirm,
    )
}

fn ask_update(
    yes: bool,
    json: bool,
    interactive: bool,
    prompt: &str,
    unconfirmed: String,
    ask: impl FnOnce(&str) -> Result<bool>,
) -> Result<()> {
    if yes {
        return Ok(());
    }
    if json || !interactive {
        bail!("{unconfirmed}");
    }
    if ask(prompt)? {
        Ok(())
    } else {
        bail!("cancelled")
    }
}

/// Turns a CLI failure after the desktop update into a recovered error: the
/// old app is restored when its Trash backup exists, otherwise the error says
/// how to finish. Rollback only runs when there is a backup.
pub(super) async fn cli_failure<B, F, Fut>(
    app: &AppState,
    old_app: Option<B>,
    error: anyhow::Error,
    rollback: F,
) -> anyhow::Error
where
    F: FnOnce(B) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let Some(old_app) = old_app else {
        return error.context(format!(
            "Deadbolt.app was updated to {}, but deadbolt wasn't; rerun `deadbolt update`",
            app.version
        ));
    };
    match rollback(old_app).await {
        Ok(()) => error.context(format!(
            "Deadbolt.app was rolled back to {}; deadbolt was not changed",
            app.current
        )),
        Err(rollback) => error.context(format!(
            "Deadbolt.app is still {}; rolling back failed: {rollback:#}. rerun `deadbolt update`",
            app.version
        )),
    }
}
#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::fs;
    use std::sync::{Arc, Mutex};

    use super::super::protocol::Reason;
    use super::*;

    const OLD: &str = "0.0.0-dev-1";
    const NEW: &str = "0.0.0-dev-2";
    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn manifest(channel: &str, version: &str, rollout: u8, targets: serde_json::Value) -> String {
        format!(
            r#"{{"schema":1,"app":"deadbolt","artifact":"desktop","channel":"{channel}","sequence":1,"published_at":"2026-11-01T00:00:00Z","release":{{"version":"{version}","rollout_percent":{rollout},"targets":{targets},"distributions":[{{"kind":"direct"}}]}}}}"#
        )
    }

    fn targets() -> serde_json::Value {
        serde_json::json!({"macos-arm64":{"url":"f","size":1,"sha256":SHA}})
    }

    fn install(version: &str) -> Decision {
        Decision::Install {
            reason: Reason::Update,
            version: version.into(),
            target: Target {
                url: "f".into(),
                size: 1,
                sha256: SHA.into(),
            },
        }
    }

    fn blocked(plan: Plan) -> String {
        match plan {
            Plan::Blocked(message) => message,
            other => panic!("expected blocked: {other:?}"),
        }
    }

    fn direct(version: Option<&str>) -> StandardApp {
        StandardApp {
            bundle: PathBuf::from("/Applications/Deadbolt.app"),
            kind: AppKind::Direct,
            version: version.map(str::to_string),
        }
    }

    fn desktop_update() -> DesktopUpdate {
        DesktopUpdate {
            app: AppState {
                bundle: PathBuf::from("/Applications/Deadbolt.app"),
                current: OLD.into(),
                version: NEW.into(),
            },
            manifest: Url::parse("https://anoma.ly/release/deadbolt/desktop/dev.json").unwrap(),
            target: Target {
                url: "f".into(),
                size: 1,
                sha256: SHA.into(),
            },
            manifest_text: String::new(),
        }
    }

    #[test]
    fn validates_identity_structure_and_infers_channels() {
        for (version, channel) in [
            ("0.0.0-dev-42", Some("dev")),
            ("0.0.0-dev-42.2", Some("dev")),
            ("1.2.3", Some("stable")),
            ("0.0.0", None),
            ("0.0.0-dev-abc", None),
            ("0.0.0-dev-1.x", None),
            ("1.2.3-beta.1", None),
        ] {
            assert_eq!(infer_channel(version), channel, "{version}");
        }
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("Deadbolt.app");
        fs::create_dir_all(bundle.join("Contents/MacOS")).unwrap();
        fs::create_dir_all(bundle.join("Contents/Helpers")).unwrap();
        let good = "<key>CFBundleIdentifier</key><string>anomaly.deadbolt</string>\
            <key>CFBundleExecutable</key><string>Deadbolt</string>\
            <key>CFBundlePackageType</key><string>APPL</string>";
        assert!(!identity_ok(&bundle, good));
        fs::write(bundle.join("Contents/MacOS/Deadbolt"), "x").unwrap();
        fs::write(bundle.join("Contents/Helpers/deadbolt"), "x").unwrap();
        assert!(identity_ok(&bundle, good));
        assert!(!identity_ok(
            &bundle,
            &good.replace("anomaly.deadbolt", "com.example.other")
        ));
        assert!(!identity_ok(&bundle, &good.replace("Deadbolt", "Other")));
        assert!(!identity_ok(&bundle, &good.replace("APPL", "BNDL")));
        fs::remove_file(bundle.join("Contents/Helpers/deadbolt")).unwrap();
        assert!(!identity_ok(&bundle, good));
    }

    async fn plan_offline(
        channel: &'static str,
        app: &StandardApp,
        d: &Decision,
        mv: &str,
    ) -> Plan {
        let dir = tempfile::tempdir().unwrap();
        let state = UpdateState::open(dir.path()).unwrap();
        let service = Service::at(Url::parse("http://127.0.0.1:1/release/").unwrap());
        Planner {
            service: &service,
            state: &state,
            channel,
            target: "macos-arm64",
            bucket: 0,
            allow_rollback: false,
        }
        .plan(app, d, mv)
        .await
        .unwrap()
    }

    fn desktop_plan_with(channel: &'static str, old: &str, target: &str, text: String) -> Plan {
        let dir = tempfile::tempdir().unwrap();
        let state = UpdateState::open(dir.path()).unwrap();
        let service = Service::at(Url::parse("http://127.0.0.1:1/release/").unwrap());
        let url = Url::parse("https://anoma.ly/release/deadbolt/desktop/x.json").unwrap();
        Planner {
            service: &service,
            state: &state,
            channel,
            target: "macos-arm64",
            bucket: 0,
            allow_rollback: false,
        }
        .desktop_plan(
            &direct(Some(old)),
            old,
            infer_channel(old).unwrap(),
            target,
            url,
            text,
        )
        .unwrap()
    }

    #[test]
    fn plans_or_blocks_desktop_releases() {
        for (channel, old, new) in [("dev", OLD, NEW), ("stable", "1.0.0", "2.0.0")] {
            let Plan::Desktop(update) =
                desktop_plan_with(channel, old, new, manifest(channel, new, 100, targets()))
            else {
                panic!("expected desktop update");
            };
            assert_eq!(
                (update.app.current.as_str(), update.app.version.as_str()),
                (old, new)
            );
            assert_eq!(
                update.app.bundle,
                PathBuf::from("/Applications/Deadbolt.app")
            );
        }
        let message = blocked(desktop_plan_with(
            "dev",
            OLD,
            NEW,
            manifest("dev", "0.0.0-dev-3", 100, targets()),
        ));
        assert!(message.contains("not deadbolt 0.0.0-dev-2"), "{message}");
        let message = blocked(desktop_plan_with(
            "dev",
            OLD,
            NEW,
            manifest("dev", NEW, 100, serde_json::json!({})),
        ));
        assert!(
            message.contains("no usable Deadbolt.app for macos-arm64"),
            "{message}"
        );
        let Plan::Deferred { message, app } =
            desktop_plan_with("dev", OLD, NEW, manifest("dev", NEW, 0, targets()))
        else {
            panic!("expected deferral");
        };
        assert_eq!((app.current.as_str(), app.version.as_str()), (OLD, NEW));
        assert!(message.contains("still rolling out"), "{message}");
    }

    #[tokio::test]
    async fn blocks_unsafe_identity_channel_and_cli_manifest_mismatch() {
        assert!(matches!(
            plan_offline("dev", &direct(Some(NEW)), &install(NEW), NEW).await,
            Plan::None
        ));
        let mut bad = direct(Some(NEW));
        bad.kind = AppKind::Unsupported;
        assert!(
            blocked(plan_offline("dev", &bad, &install(NEW), NEW).await)
                .contains("isn't a recognized bundle")
        );
        let message =
            blocked(plan_offline("stable", &direct(Some(OLD)), &install("2.0.0"), "2.0.0").await);
        assert!(
            message.contains("is on dev") && message.contains("--channel dev"),
            "{message}"
        );
        assert!(
            blocked(plan_offline("dev", &direct(Some("1.2.3-beta.1")), &install(NEW), NEW).await)
                .contains("couldn't tell")
        );
        let message = blocked(
            plan_offline(
                "dev",
                &direct(Some(OLD)),
                &Decision::None("up_to_date"),
                "9.9.9",
            )
            .await,
        );
        assert!(
            message.contains(VERSION) && message.contains("9.9.9"),
            "{message}"
        );
        assert!(matches!(
            plan_offline(
                "dev",
                &direct(Some(VERSION)),
                &Decision::None("up_to_date"),
                VERSION
            )
            .await,
            Plan::None
        ));
        let managed = StandardApp {
            bundle: PathBuf::from("/Applications/Deadbolt.app"),
            kind: AppKind::Managed(Manager::BrewCask),
            version: Some(OLD.into()),
        };
        assert!(
            blocked(plan_offline("dev", &managed, &install(NEW), NEW).await)
                .contains("brew upgrade --cask anomalyco/tap/deadbolt")
        );
        assert!(
            blocked(plan_offline("dev", &direct(None), &install(NEW), NEW).await)
                .contains("couldn't read")
        );
    }

    #[test]
    fn confirmation_requires_explicit_consent_and_names_both() {
        let update = desktop_update();
        let (prompt, unconfirmed) = question(&update, true, None, "dev");
        assert!(prompt.contains("Deadbolt.app at /Applications/Deadbolt.app (0.0.0-dev-1)"));
        assert!(prompt.contains("deadbolt to 0.0.0-dev-2") && prompt.contains("updated first"));
        assert!(unconfirmed.contains("--yes") && unconfirmed.contains("deadbolt was not changed"));
        let (prompt, unconfirmed) = question(&update, true, Some("stable"), "dev");
        assert!(prompt.contains("This build is from stable") && prompt.contains("Switch to dev"));
        assert!(unconfirmed.contains("--yes") && unconfirmed.contains("switch to dev"));
        let (app_prompt, app_unconfirmed) = question(&update, false, None, "dev");
        assert!(
            app_prompt.contains("to 0.0.0-dev-2") && app_prompt.contains("already 0.0.0-dev-2")
        );
        assert!(
            app_unconfirmed.contains("--yes")
                && app_unconfirmed.contains("Deadbolt.app was not changed")
        );
        let (prompt, unconfirmed) = question(&update, true, None, "dev");
        assert!(
            ask_update(
                true,
                false,
                false,
                &prompt,
                unconfirmed.clone(),
                |_| panic!()
            )
            .is_ok()
        );
        for (json, interactive) in [(false, false), (true, true)] {
            assert_eq!(
                ask_update(
                    false,
                    json,
                    interactive,
                    &prompt,
                    unconfirmed.clone(),
                    |_| panic!()
                )
                .unwrap_err()
                .to_string(),
                unconfirmed
            );
        }
        assert_eq!(
            ask_update(false, false, true, &prompt, unconfirmed, |_| Ok(false))
                .unwrap_err()
                .to_string(),
            "cancelled"
        );
        assert!(confirm(&update, true, None, "dev", true, false).is_ok());
    }

    #[tokio::test]
    async fn cli_failure_rolls_back_desktop_when_possible() {
        let app = desktop_update().app;
        let old = PathBuf::from("/Trash/old.app");
        let calls = Arc::new(Mutex::new(0));
        let events = calls.clone();
        let expected = old.clone();
        let text = format!(
            "{:#}",
            cli_failure(
                &app,
                Some(old),
                anyhow::anyhow!("cli failed"),
                move |path| {
                    let events = events.clone();
                    async move {
                        assert_eq!(path, expected);
                        *events.lock().unwrap() += 1;
                        Ok(())
                    }
                }
            )
            .await
        );
        assert_eq!(*calls.lock().unwrap(), 1);
        assert!(
            text.contains("Deadbolt.app was rolled back to 0.0.0-dev-1")
                && text.contains("deadbolt was not changed")
        );
        let text = format!(
            "{:#}",
            cli_failure(
                &app,
                Some(PathBuf::from("/Trash/old.app")),
                anyhow::anyhow!("cli failed"),
                |_| async { bail!("trash locked") }
            )
            .await
        );
        assert!(
            text.contains("still 0.0.0-dev-2")
                && text.contains("rolling back failed")
                && text.contains("trash locked")
        );
        let text = format!(
            "{:#}",
            cli_failure(
                &app,
                None,
                anyhow::anyhow!("cli failed"),
                |_: PathBuf| async { panic!() }
            )
            .await
        );
        assert!(text.contains("rerun `deadbolt update`") && text.contains("cli failed"));
    }
}
