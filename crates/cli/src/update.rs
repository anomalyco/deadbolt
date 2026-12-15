//! `deadbolt update`: updates this Deadbolt from the Anomaly release service
//! (docs/releasing.md, "Updater"), following the service's client rules
//! (`anomalyco/release` docs/protocol.md). What it updates depends on how
//! this binary is installed ([`method`]): Deadbolt.app (the `desktop`
//! artifact) or a standalone CLI (`cli`) replace themselves; npm, pnpm, bun,
//! yarn and Homebrew installs run that manager, pinned to the version it
//! serves; Nix, Cargo and system installs get their manager's command. An
//! unpacked browser extension registered with `deadbolt browser install
//! --extension-dir` is updated too (`extension`).
//!
//! The daemon checks in the background ([`available`]) and only ever says
//! so: nothing is installed unless the user runs `deadbolt update`.
//!
//! Nothing downloaded runs or replaces anything before its size and SHA-256
//! match the manifest and, on macOS, its code signature satisfies what the
//! running install would ([`APP_REQUIREMENT`]). Each replacement is staged
//! beside its destination and renamed into place.

mod app;
mod extension;
mod install;
mod method;
mod mixed;
mod notice;
mod protocol;
mod replace;
mod report;
mod service;
mod state;

pub use self::extension::extension_dir_ok;
pub(crate) use self::extension::{
    extension_version_in, registered_extension_dirs, registered_extension_version,
};
pub use self::install::{Checked, Etags, UpdateArgs, available, run};
pub use self::notice::notice;
pub(crate) use self::protocol::build_channel;

#[cfg(test)]
#[cfg(unix)]
use anyhow::Result;
#[cfg(test)]
#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(test)]
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(test)]
#[cfg(unix)]
use std::process::Command;
#[cfg(test)]
#[cfg(unix)]
use url::Url;

#[cfg(test)]
#[cfg(unix)]
use crate::protocol::UpdateInfo;

#[cfg(test)]
#[cfg(unix)]
use self::extension::{
    EXTENSION_LIMIT, EXTENSION_MARKER, MANIFEST_LIMIT, extension_version, manifest_version,
    unpack_extension,
};
#[cfg(test)]
#[cfg(unix)]
use self::install::{
    OUTPUT_LINES, npm_from_release, output_tail, platform_package, served_by_npm, static_for,
    upgrade_failure, user_link,
};
#[cfg(test)]
#[cfg(unix)]
use self::method::{
    CASKROOMS, Install, Manager, PACKAGE, PLATFORM_PACKAGES, classify, installed_with,
    lists_package, manager_order, package_of, upgrade_command,
};
#[cfg(test)]
#[cfg(unix)]
use self::notice::{NOTICE_EVERY, notice_due, notice_line};
#[cfg(test)]
#[cfg(unix)]
use self::protocol::{Decision, Reason, Running, Target, decide, rollout_bucket};
#[cfg(test)]
#[cfg(unix)]
use self::replace::{
    CODESIGN, check_app_zip, link_inside, pax_path, requirement, root_may_update, satisfies,
    signature_required, swap, unpack_cli, verify_cli_signatures,
};
#[cfg(test)]
#[cfg(unix)]
use self::service::{SERVICE, SERVICE_OVERRIDE, file_url, loopback_or};
#[cfg(test)]
#[cfg(unix)]
use self::state::{UpdateState, check_sequence};

/// What `Deadbolt.app` must satisfy (identifier, team, Developer ID,
/// notarized), the release's `verify-macos` check.
const APP_REQUIREMENT: &str = include_str!("../../app/update-requirement.txt");

#[cfg(test)]
#[cfg(unix)]
mod conformance_tests;
#[cfg(test)]
#[cfg(unix)]
mod tests;
