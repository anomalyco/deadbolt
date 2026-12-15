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

fn app_report(bundle: &Path, current: &str, latest: &str) -> AppReport {
    AppReport {
        path: bundle.display().to_string(),
        current: current.to_string(),
        latest: latest.to_string(),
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
            Plan::Desktop(desktop) => Some(app_report(
                &desktop.app.bundle,
                &desktop.app.current,
                &desktop.app.version,
            )),
            Plan::Deferred { app, .. } => Some(app_report(&app.bundle, &app.current, &app.version)),
            Plan::None => match (&standard_app, decision) {
                (Some(app), Decision::Install { version, .. }) => app
                    .version
                    .as_deref()
                    .map(|current| app_report(&app.bundle, current, version)),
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
        install_both_route(
            &desktop.app,
            self.install_desktop(desktop, true, switch_from),
            async {
                refuse_foreign_root(dir)?;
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
            |backup| backup.finish(quiet),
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

    /// Handles the mixed desktop-rollout deferral, distinct from the CLI
    /// rollout decision; returns whether this was a deferred plan.
    pub(in crate::update) fn deferred(&self, plan: &Plan) -> bool {
        let Plan::Deferred { message, .. } = plan else {
            return false;
        };
        if !self.args.json {
            println!("{message}");
        }
        true
    }

    pub(in crate::update) fn up_to_date(&self, plan: &Plan, how: &str) {
        if !self.deferred(plan) && !self.args.json {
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
                report.app = Some(app_report(
                    &desktop.app.bundle,
                    &desktop.app.current,
                    &desktop.app.version,
                ));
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
                report.app = Some(app_report(&app.bundle, &app.current, &app.version));
            }
            _ => report.app = mixed_app,
        }
    }
}

/// Routes a desktop update and lazy CLI update: success finalizes the staged
/// backup; any CLI error, including an early preflight error, rolls it back.
async fn install_both_route<B, D, C, F, R, RF>(
    app: &AppState,
    desktop: D,
    cli: C,
    finish: F,
    rollback: R,
) -> Result<bool>
where
    D: Future<Output = Result<(bool, B)>>,
    C: Future<Output = Result<()>>,
    F: FnOnce(B),
    R: FnOnce(B) -> RF,
    RF: Future<Output = Result<()>>,
{
    let (ext, backup) = desktop.await?;
    match cli.await {
        Ok(()) => {
            finish(backup);
            Ok(ext)
        }
        Err(error) => Err(cli_failure(app, backup, error, rollback).await),
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::cell::RefCell;
    use std::path::PathBuf;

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

    /// Routing finalizes only on CLI success, and sends desktop/CLI errors
    /// (including an early CLI preflight error) through the staged rollback.
    #[tokio::test]
    async fn install_both_route_orders_success_errors_and_rollback() {
        let app = app_state();

        let events = RefCell::new(Vec::new());
        let ext = install_both_route(
            &app,
            async {
                events.borrow_mut().push("desktop");
                Ok((true, "backup"))
            },
            async {
                events.borrow_mut().push("cli");
                Ok(())
            },
            |backup| {
                assert_eq!(backup, "backup");
                events.borrow_mut().push("finish");
            },
            |backup| {
                let events = &events;
                async move {
                    assert_eq!(backup, "backup");
                    events.borrow_mut().push("rollback");
                    Ok(())
                }
            },
        )
        .await
        .unwrap();
        assert!(ext);
        assert_eq!(*events.borrow(), ["desktop", "cli", "finish"]);

        let events = RefCell::new(Vec::new());
        let error = install_both_route(
            &app,
            async {
                events.borrow_mut().push("desktop");
                Ok((false, "backup"))
            },
            async {
                events.borrow_mut().push("preflight");
                bail!("preflight denied")
            },
            |_| events.borrow_mut().push("finish"),
            |backup| {
                let events = &events;
                async move {
                    assert_eq!(backup, "backup");
                    events.borrow_mut().push("rollback");
                    Ok(())
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(*events.borrow(), ["desktop", "preflight", "rollback"]);
        let text = format!("{error:#}");
        assert!(text.contains("preflight denied"), "{text}");
        assert!(text.contains(OLD), "{text}");

        let events = RefCell::new(Vec::new());
        let error = install_both_route(
            &app,
            async {
                events.borrow_mut().push("desktop");
                Err::<(bool, &str), _>(anyhow::anyhow!("desktop failed"))
            },
            async {
                events.borrow_mut().push("cli");
                Ok(())
            },
            |_| events.borrow_mut().push("finish"),
            |_: &str| {
                let events = &events;
                async move {
                    events.borrow_mut().push("rollback");
                    Ok(())
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(*events.borrow(), ["desktop"]);
        assert!(error.to_string().contains("desktop failed"));

        let events = RefCell::new(Vec::new());
        let error = install_both_route(
            &app,
            async {
                events.borrow_mut().push("desktop");
                Ok((true, "backup"))
            },
            async {
                events.borrow_mut().push("preflight");
                events.borrow_mut().push("cli");
                bail!("cli failed")
            },
            |_| events.borrow_mut().push("finish"),
            |backup| {
                let events = &events;
                async move {
                    assert_eq!(backup, "backup");
                    events.borrow_mut().push("rollback");
                    Ok(())
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            *events.borrow(),
            ["desktop", "preflight", "cli", "rollback"]
        );
        let text = format!("{error:#}");
        assert!(text.contains("cli failed"), "{text}");
        assert!(text.contains(OLD), "{text}");

        let events = RefCell::new(Vec::new());
        let error = install_both_route(
            &app,
            async {
                events.borrow_mut().push("desktop");
                Ok((true, "backup"))
            },
            async {
                events.borrow_mut().push("preflight");
                events.borrow_mut().push("cli");
                bail!("cli failed")
            },
            |_| events.borrow_mut().push("finish"),
            |backup| {
                let events = &events;
                async move {
                    assert_eq!(backup, "backup");
                    events.borrow_mut().push("rollback");
                    bail!("stage locked")
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            *events.borrow(),
            ["desktop", "preflight", "cli", "rollback"]
        );
        let text = format!("{error:#}");
        assert!(text.contains(NEW), "{text}");
        assert!(text.contains("stage locked"), "{text}");
    }
}
