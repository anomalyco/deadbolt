//! Mixed-update orchestration: planning, desktop installation, CLI rollback
//! routing, check output and JSON report decoration.

use std::future::Future;
use std::path::Path;

use anyhow::{Context, Result, bail};
use url::Url;

use super::super::extension::extension;
use super::super::install::UpdateArgs;
use super::super::method::{Install, upgrade_command};
use super::super::protocol::{Decision, Reason, Target, VERSION};
use super::super::replace::{AppBackup, refuse_foreign_root, update_app, update_cli};
use super::super::report::{AppReport, UpdateReport, build_report};
use super::super::service::Service;
use super::super::state::{UpdateState, check_sequence};
use super::{AppState, DesktopUpdate, Plan, Planner, cli_failure, confirm, detect_standard_app};
use crate::config::ExtensionDir;
use crate::paths::Paths;

pub(in crate::update) struct Planned {
    pub(in crate::update) plan: Plan,
    pub(in crate::update) app: Option<AppReport>,
}

/// The mixed-update orchestration context shared by install and update paths.
pub(in crate::update) struct Run<'a> {
    pub(in crate::update) paths: &'a Paths,
    pub(in crate::update) service: &'a Service,
    pub(in crate::update) state: &'a UpdateState,
    pub(in crate::update) install: &'a Install,
    pub(in crate::update) exe: &'a Path,
    pub(in crate::update) args: &'a UpdateArgs,
    pub(in crate::update) dirs: &'a [ExtensionDir],
    pub(in crate::update) channel: &'a str,
    pub(in crate::update) bucket: u8,
    pub(in crate::update) built: Option<&'a str>,
    pub(in crate::update) platform: &'a str,
    pub(in crate::update) what: &'a str,
    pub(in crate::update) shown: &'a str,
    pub(in crate::update) url: &'a Url,
}

fn app_report(app: &AppState) -> AppReport {
    AppReport {
        path: app.bundle.display().to_string(),
        current: app.current.clone(),
        latest: app.version.clone(),
    }
}

impl Run<'_> {
    pub(in crate::update) async fn extension(&self) -> Result<bool> {
        extension(
            self.dirs,
            self.service,
            self.state,
            self.channel,
            self.bucket,
            self.built,
            self.args.check,
            self.args.allow_rollback,
            self.args.json,
        )
        .await
    }

    pub(in crate::update) async fn plan(
        &self,
        decision: &Decision,
        manifest_version: &str,
    ) -> Result<Planned> {
        let standard_app =
            if cfg!(target_os = "macos") && matches!(self.install, Install::Standalone(_)) {
                detect_standard_app()
            } else {
                None
            };
        let plan = if let Some(app) = &standard_app {
            Planner {
                service: self.service,
                state: self.state,
                channel: self.channel,
                target: self.platform,
                bucket: self.bucket,
                allow_rollback: self.args.allow_rollback,
            }
            .plan(app, decision, manifest_version)
            .await?
        } else {
            Plan::None
        };
        // Only an install of deadbolt is held back; a check, or a deadbolt with
        // nothing to install, just says why the app can't follow.
        let plan = match plan {
            Plan::Blocked(message)
                if !self.args.check && !matches!(decision, Decision::None("up_to_date")) =>
            {
                bail!("{message}")
            }
            Plan::Blocked(message) => {
                eprintln!("warning: {message}");
                Plan::None
            }
            plan => plan,
        };
        let app = match &plan {
            Plan::Desktop(desktop) => Some(app_report(&desktop.app)),
            Plan::Deferred { app, .. } => Some(app_report(app)),
            Plan::None => match (&standard_app, decision) {
                (Some(app), Decision::Install { version, .. }) => {
                    app.version.as_ref().map(|current| AppReport {
                        path: app.bundle.display().to_string(),
                        current: current.clone(),
                        latest: version.clone(),
                    })
                }
                _ => None,
            },
            Plan::Blocked(_) => None,
        };
        Ok(Planned { plan, app })
    }

    pub(in crate::update) async fn desktop_only(
        &self,
        desktop: &DesktopUpdate,
    ) -> Result<Option<bool>> {
        if self.args.check {
            if !self.args.json {
                println!(
                    "Deadbolt.app {} is available on {} (this is {} at {}; deadbolt {} is already {})",
                    desktop.app.version,
                    self.channel,
                    desktop.app.current,
                    desktop.app.bundle.display(),
                    self.shown,
                    desktop.app.version
                );
            }
            return Ok(None);
        }
        let (ext, backup) = self.install_desktop(desktop, false, None).await?;
        backup.finish(self.args.json);
        Ok(Some(ext))
    }

    pub(in crate::update) async fn install_both(
        &self,
        desktop: &DesktopUpdate,
        switch_from: Option<&str>,
        cli_target: &Target,
    ) -> Result<bool> {
        let Install::Standalone(dir) = self.install else {
            bail!("unexpected install for {}", self.what);
        };
        let (paths, service, exe, built, url) =
            (self.paths, self.service, self.exe, self.built, self.url);
        let quiet = self.args.json;
        run_install_both(
            dir,
            quiet,
            &desktop.app,
            || self.install_desktop(desktop, true, switch_from),
            refuse_foreign_root,
            || async move {
                update_cli(
                    paths,
                    service,
                    url,
                    cli_target,
                    exe,
                    dir,
                    built,
                    cfg!(target_os = "macos"),
                    quiet,
                )
                .await
            },
            |backup, quiet| backup.finish(quiet),
            |backup| async move { backup.restore(paths, quiet).await },
        )
        .await
    }

    async fn install_desktop(
        &self,
        desktop: &DesktopUpdate,
        cli_update: bool,
        switch_from: Option<&str>,
    ) -> Result<(bool, AppBackup)> {
        confirm(
            desktop,
            cli_update,
            switch_from,
            self.channel,
            self.args.yes,
            self.args.json,
        )?;
        if cli_update {
            let Install::Standalone(dir) = self.install else {
                bail!("unexpected install for deadbolt");
            };
            refuse_foreign_root(dir)?;
        }
        refuse_foreign_root(desktop.app.bundle.parent().unwrap_or(&desktop.app.bundle))?;
        check_sequence(
            self.state,
            "desktop",
            self.channel,
            &desktop.manifest_text,
            self.args.allow_rollback,
        )?;
        if !self.args.json {
            let both = if cli_update { "and deadbolt " } else { "" };
            println!(
                "Updating Deadbolt.app {} at {} {both}to {} ({})...",
                desktop.app.current,
                desktop.app.bundle.display(),
                desktop.app.version,
                self.channel
            );
        }
        let ext = self.extension().await?;
        let backup = update_app(
            self.paths,
            self.service,
            &desktop.manifest,
            &desktop.target,
            &desktop.app.bundle,
            &desktop.app.version,
            self.args.json,
        )
        .await
        .context(if cli_update {
            "Deadbolt.app couldn't be updated; deadbolt was not changed"
        } else {
            "Deadbolt.app couldn't be updated"
        })?;
        Ok((ext, backup))
    }

    pub(in crate::update) fn up_to_date(&self, plan: &Plan, how: &str) {
        if matches!(plan, Plan::Deferred { .. }) {
            self.print_deferred(plan);
        } else if !self.args.json {
            println!(
                "{} {} is up to date on {} ({how})",
                self.what, self.shown, self.channel
            );
            if let Install::Managed(manager) = self.install
                && upgrade_command(*manager, "").is_none()
            {
                println!(
                    "{} updates it: {}",
                    manager.name(),
                    manager.hint(self.channel)
                );
            }
        }
    }

    pub(in crate::update) fn print_deferred(&self, plan: &Plan) {
        if let Plan::Deferred { message, .. } = plan
            && !self.args.json
        {
            println!("{message}");
        }
    }

    pub(in crate::update) fn report(
        &self,
        manifest_version: &str,
        decision: &Decision,
        plan: &Plan,
        ext_available: bool,
        mixed_app: Option<AppReport>,
    ) -> UpdateReport {
        let mut report = build_report(
            VERSION,
            manifest_version,
            self.channel,
            self.install,
            decision,
            self.args.check,
            ext_available,
        );
        self.apply_report(&mut report, decision, plan, ext_available, mixed_app);
        report
    }

    pub(in crate::update) fn print_install_check(
        &self,
        reason: Reason,
        version: &str,
        plan: &Plan,
        how: &str,
    ) {
        if let Plan::Desktop(desktop) = plan {
            println!(
                "deadbolt {version} is available on {} (this is {}, {how}); Deadbolt.app {} at {} updates to {version} first",
                self.channel,
                self.shown,
                desktop.app.current,
                desktop.app.bundle.display()
            );
        } else if reason == Reason::Switch {
            println!(
                "{} {version} is on {} (this is {})",
                self.what, self.channel, self.shown
            );
        } else {
            println!(
                "{} {version} is available on {} (this is {})",
                self.what, self.channel, self.shown
            );
        }
    }

    fn apply_report(
        &self,
        report: &mut UpdateReport,
        decision: &Decision,
        plan: &Plan,
        ext_available: bool,
        mixed_app: Option<AppReport>,
    ) {
        match (decision, plan) {
            (Decision::None("up_to_date"), Plan::Desktop(desktop)) => {
                report.available = true;
                report.action = if self.args.check {
                    "install"
                } else {
                    "updated"
                };
                report.reason = Some("app_update");
                report.latest = desktop.app.version.clone();
                report.app = Some(app_report(&desktop.app));
            }
            (_, Plan::Deferred { app, .. }) => {
                report.available = ext_available;
                report.action = if !ext_available {
                    "none"
                } else if self.args.check {
                    "install"
                } else {
                    "updated"
                };
                report.reason = Some("rollout_deferred");
                report.latest = app.version.clone();
                report.app = Some(app_report(app));
            }
            _ => report.app = mixed_app,
        }
    }
}

/// Runs the CLI preflight and replacement after a desktop update and routes
/// every CLI error, including early preflight errors, to rollback. The
/// closures are the test seam for exercising this routing without apps.
#[expect(
    clippy::too_many_arguments,
    reason = "test seam over the desktop replacement and CLI steps"
)]
async fn run_install_both<B, D, DF, P, C, CF, F, R, RF>(
    dir: &Path,
    quiet: bool,
    app: &AppState,
    desktop: D,
    preflight: P,
    cli: C,
    finish: F,
    rollback: R,
) -> Result<bool>
where
    D: FnOnce() -> DF,
    DF: Future<Output = Result<(bool, B)>>,
    P: FnOnce(&Path) -> Result<()>,
    C: FnOnce() -> CF,
    CF: Future<Output = Result<()>>,
    F: FnOnce(B, bool),
    R: FnOnce(B) -> RF,
    RF: Future<Output = Result<()>>,
{
    let (ext, backup) = desktop().await?;
    match async {
        preflight(dir)?;
        cli().await
    }
    .await
    {
        Ok(()) => {
            finish(backup, quiet);
            Ok(ext)
        }
        Err(error) => Err(cli_failure(app, Some(backup), error, rollback).await),
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::cell::Cell;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;

    use super::*;

    const OLD: &str = "0.0.0-dev-1";
    const NEW: &str = "0.0.0-dev-2";

    fn app_state() -> AppState {
        AppState {
            bundle: PathBuf::from("/Applications/Deadbolt.app"),
            current: OLD.into(),
            version: NEW.into(),
        }
    }

    /// The production routing seam finalizes only on CLI success and rolls
    /// back the staged backup for every CLI error, including an early
    /// preflight failure before the CLI replacement starts.
    #[tokio::test]
    async fn install_both_routes_success_early_errors_and_rollback() {
        let app = app_state();
        let dir = Path::new("/unused/bundle");

        let finished = Rc::new(Cell::new(false));
        let rolled_back = Rc::new(Cell::new(false));
        let finish = finished.clone();
        let rollback = rolled_back.clone();
        let ext = run_install_both(
            dir,
            true,
            &app,
            || async { Ok((true, "backup")) },
            |path| {
                assert_eq!(path, dir);
                Ok(())
            },
            || async { Ok(()) },
            move |backup, quiet| {
                assert_eq!(backup, "backup");
                assert!(quiet);
                finish.set(true);
            },
            move |backup| {
                let rollback = rollback.clone();
                async move {
                    assert_eq!(backup, "backup");
                    rollback.set(true);
                    Ok(())
                }
            },
        )
        .await
        .unwrap();
        assert!(ext);
        assert!(finished.get());
        assert!(!rolled_back.get());

        let finished = Rc::new(Cell::new(false));
        let rolled_back = Rc::new(Cell::new(false));
        let finish = finished.clone();
        let rollback = rolled_back.clone();
        let error = run_install_both(
            dir,
            false,
            &app,
            || async { Ok((false, "backup")) },
            |_| bail!("preflight denied"),
            || async { panic!("CLI must not run after failed preflight") },
            move |_, _| finish.set(true),
            move |backup| {
                let rollback = rollback.clone();
                async move {
                    assert_eq!(backup, "backup");
                    rollback.set(true);
                    Ok(())
                }
            },
        )
        .await
        .unwrap_err();
        assert!(!finished.get());
        assert!(rolled_back.get());
        let text = format!("{error:#}");
        assert!(text.contains("preflight denied"), "{text}");
        assert!(text.contains(OLD), "{text}");

        let error = run_install_both(
            dir,
            false,
            &app,
            || async { Err::<(bool, &str), _>(anyhow::anyhow!("desktop failed")) },
            |_| panic!("preflight must not run after desktop error"),
            || async { panic!("CLI must not run after desktop error") },
            |_, _| panic!("finish must not run"),
            |_| async { panic!("rollback must not run") },
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("desktop failed"));

        let rolled_back = Rc::new(Cell::new(false));
        let rollback = rolled_back.clone();
        let error = run_install_both(
            dir,
            true,
            &app,
            || async { Ok((true, "backup")) },
            |_| Ok(()),
            || async { bail!("cli failed") },
            |_, _| panic!("finish must not run"),
            move |backup| {
                let rollback = rollback.clone();
                async move {
                    assert_eq!(backup, "backup");
                    rollback.set(true);
                    Ok(())
                }
            },
        )
        .await
        .unwrap_err();
        assert!(rolled_back.get());
        let text = format!("{error:#}");
        assert!(text.contains("cli failed"), "{text}");
        assert!(text.contains(OLD), "{text}");

        let error = run_install_both(
            dir,
            true,
            &app,
            || async { Ok((true, "backup")) },
            |_| Ok(()),
            || async { bail!("cli failed") },
            |_, _| panic!("finish must not run"),
            |_| async { bail!("stage locked") },
        )
        .await
        .unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains(NEW), "{text}");
        assert!(text.contains("stage locked"), "{text}");
    }
}
