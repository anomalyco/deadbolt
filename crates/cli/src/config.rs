//! `$XDG_CONFIG_HOME/deadbolt/config.toml`:
//!
//! ```toml
//! # Lock the daemon after this long without a deadbolt command (idle timeout).
//! # "never" (the default) keeps it unlocked until `deadbolt lock`, the daemon
//! # stops, or the machine reboots. Units: s, m, h, d.
//! unlock_timeout = "8h"
//!
//! # Lock when this computer sleeps or its screen locks (default true).
//! # macOS sees both as they happen; Linux sees sleep on wake.
//! lock_on_sleep = true
//!
//! # Unlock with Touch ID on macOS after unlocking once with your passphrase
//! # (default false).
//! touch_id = true
//!
//! # Check saved passwords against Have I Been Pwned's k-anonymity range
//! # lookups (default false).
//! breach_checks = true
//!
//! # How long a copied secret stays on the clipboard, 10 to 300 seconds
//! # (default 30).
//! clipboard_clear_secs = 30
//!
//! # Post OTLP traces to a local Motel collector at 127.0.0.1:27686, never
//! # off this computer (default false). `deadbolt debug telemetry on` sets it.
//! telemetry = true
//!
//! # Unpacked copies of the browser extension that `deadbolt update` keeps
//! # current (`deadbolt browser install --extension-dir <dir>` adds one,
//! # `deadbolt browser uninstall --extension-dir <dir>` removes it).
//! [[extensions]]
//! dir = "/Users/me/Deadbolt Extension"
//! ```
//!
//! The daemon writes this file atomically (a temp file renamed over it,
//! readable only by its owner), so a crash never leaves half a setting. It's
//! the one source of truth for the CLI, the app's windows and the daemon: no
//! client keeps its own copy.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use deadbolt_client::telemetry;
use serde::{Deserialize, Serialize};

/// How long a copied secret stays on the clipboard by default, in seconds.
pub const CLIPBOARD_CLEAR_DEFAULT_SECS: u64 = 30;
/// The shortest and longest time a copy may stay on the clipboard.
pub const CLIPBOARD_CLEAR_MIN_SECS: u64 = 10;
pub const CLIPBOARD_CLEAR_MAX_SECS: u64 = 300;

/// The longest idle timeout a file or a setting may hold: a year.
pub const UNLOCK_TIMEOUT_MAX_SECS: u64 = 365 * 86_400;

/// Runtime switches are read once when the daemon starts. Both are for
/// tests and development only ([`test_env`]).
pub struct Environment {
    pub local_net: bool,
    pub kdf: crate::disk::KdfParams,
}

impl Environment {
    pub fn load() -> Self {
        Self {
            local_net: test_env("DEADBOLT_NET").as_deref() == Some("local"),
            kdf: if test_env("DEADBOLT_KDF").as_deref() == Some("fast") {
                crate::disk::KdfParams {
                    m_cost_kib: 64,
                    t_cost: 1,
                    p_cost: 1,
                }
            } else {
                crate::disk::KdfParams::DEFAULT
            },
        }
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "configuration boundary for process environment"
)]
pub fn env(name: &str) -> Result<String, std::env::VarError> {
    std::env::var(name)
}

/// A switch for tests and development (`DEADBOLT_NET`, `DEADBOLT_KDF`,
/// `DEADBOLT_TEST_*`): read only in debug builds, so nothing in a release
/// build's environment, which a caller can set for the daemon it starts,
/// weakens the store's KDF, cuts it off the network or makes it claim
/// another build. Release builds always act as if it's unset.
pub fn test_env(name: &str) -> Option<String> {
    if cfg!(any(debug_assertions, test)) {
        env(name).ok()
    } else {
        None
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "wall-clock adapter for display and address-book timestamps"
)]
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

#[expect(
    clippy::disallowed_methods,
    reason = "wall-clock adapter for noticing that the computer slept, and for one-time codes"
)]
pub fn wall_clock() -> Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// The system's wall clock, for the engine.
pub struct SystemClock;

impl deadbolt_engine::Clock for SystemClock {
    fn now(&self) -> Duration {
        #[cfg(test)]
        if let Some(now) = TEST_NOW.get() {
            return now;
        }
        wall_clock()
    }
}

#[cfg(test)]
thread_local! {
    /// A fixed now for the engines this thread opens: the simulator's, so
    /// the frames it signs replay byte for byte.
    pub static TEST_NOW: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct Config {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlock_timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_on_sleep: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub touch_id: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breach_checks: Option<bool>,
    /// How long a copied secret stays on the clipboard, 10 to 300 seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clipboard_clear_secs: Option<u64>,
    /// Post OTLP traces to the loopback Motel collector. Only labels,
    /// counts, flags and durations: never a value anyone stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<ExtensionDir>,
}

/// An unpacked extension `deadbolt update` keeps current.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ExtensionDir {
    pub dir: PathBuf,
}

impl ExtensionDir {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }
}

impl PartialEq for ExtensionDir {
    fn eq(&self, other: &Self) -> bool {
        self.dir == other.dir
    }
}

impl Eq for ExtensionDir {}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).with_context(|| format!("reading {}", path.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Parses `config.toml` and checks what it can't hold.
    fn parse(text: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(text)?;
        cfg.check()?;
        Ok(cfg)
    }

    /// Refuses a value outside its bounds, saying which setting and which
    /// numbers it takes.
    fn check(&self) -> Result<()> {
        if let Some(secs) = self.clipboard_clear_secs
            && !(CLIPBOARD_CLEAR_MIN_SECS..=CLIPBOARD_CLEAR_MAX_SECS).contains(&secs)
        {
            bail!(
                "clipboard_clear_secs is {secs}; it should be {CLIPBOARD_CLEAR_MIN_SECS} to \
                 {CLIPBOARD_CLEAR_MAX_SECS} seconds"
            );
        }
        if let Some(timeout) = self.unlock_timeout()? {
            ensure_unlock_timeout(timeout.as_secs())?;
        }
        Ok(())
    }

    /// The registered extension directory `dir` (absolute, as registered).
    pub fn extension(&self, dir: &Path) -> Option<&ExtensionDir> {
        self.extensions.iter().find(|e| e.dir == dir)
    }

    /// The configured idle timeout; `None` means never.
    pub fn unlock_timeout(&self) -> Result<Option<Duration>> {
        self.unlock_timeout
            .as_deref()
            .map_or(Ok(None), parse_timeout)
    }

    /// Whether to lock when the computer sleeps or its screen locks.
    pub fn lock_on_sleep(&self) -> bool {
        self.lock_on_sleep.unwrap_or(true)
    }

    /// Whether Touch ID unlock is enabled in `config.toml`.
    pub fn touch_id(&self) -> bool {
        self.touch_id.unwrap_or(false)
    }
    /// Whether opt-in Have I Been Pwned breach checks are enabled in `config.toml`.
    pub fn breach_checks(&self) -> bool {
        self.breach_checks.unwrap_or(false)
    }

    /// Whether traces go to the loopback Motel collector (`telemetry = true`).
    pub fn telemetry(&self) -> bool {
        self.telemetry.unwrap_or(false)
    }

    /// How long a copied secret stays on the clipboard, in seconds, within
    /// the bounds a file edited by hand may step outside.
    pub fn clipboard_clear_secs(&self) -> u64 {
        self.clipboard_clear_secs
            .unwrap_or(CLIPBOARD_CLEAR_DEFAULT_SECS)
            .clamp(CLIPBOARD_CLEAR_MIN_SECS, CLIPBOARD_CLEAR_MAX_SECS)
    }
}

/// Where this process posts OTLP traces. `setting` is
/// `OTEL_EXPORTER_OTLP_ENDPOINT` when the environment has one: it wins,
/// and a value that isn't a loopback collector turns telemetry off rather
/// than sending a trace anywhere else. Without one, `config.toml`'s
/// `telemetry = true` posts to the loopback Motel default.
pub fn telemetry_endpoint(config: &Config, setting: Option<&str>) -> Option<SocketAddr> {
    match setting {
        Some(setting) => telemetry::endpoint(setting),
        None if config.telemetry() => telemetry::endpoint(telemetry::LOOPBACK_DEFAULT),
        None => None,
    }
}

/// Updates `touch_id` in `path` (`config.toml`), preserving other settings.
pub fn set_touch_id(path: &Path, enabled: bool) -> Result<()> {
    change(path, |cfg| cfg.touch_id = Some(enabled))
}

/// Updates `breach_checks` in `path` (`config.toml`), preserving other settings.
pub fn set_breach_checks(path: &Path, enabled: bool) -> Result<()> {
    change(path, |cfg| cfg.breach_checks = Some(enabled))
}

/// Updates `telemetry` in `path` (`config.toml`), preserving other settings.
/// A running daemon reads it when it next starts.
pub fn set_telemetry(path: &Path, enabled: bool) -> Result<()> {
    change(path, |cfg| cfg.telemetry = Some(enabled))
}

/// Changes what Settings holds: the idle timeout (`Some(0)` never locks),
/// locking on sleep, and how long a copy stays on the clipboard. A setting
/// left as `None` is untouched.
pub fn set_settings(
    path: &Path,
    unlock_timeout_secs: Option<u64>,
    lock_on_sleep: Option<bool>,
    clipboard_clear_secs: Option<u64>,
) -> Result<()> {
    if let Some(secs) = clipboard_clear_secs
        && !(CLIPBOARD_CLEAR_MIN_SECS..=CLIPBOARD_CLEAR_MAX_SECS).contains(&secs)
    {
        bail!(
            "a copied secret stays {CLIPBOARD_CLEAR_MIN_SECS} to {CLIPBOARD_CLEAR_MAX_SECS} \
             seconds on the clipboard, not {secs}"
        );
    }
    if let Some(secs) = unlock_timeout_secs {
        ensure_unlock_timeout(secs)?;
    }
    change(path, |cfg| {
        if let Some(secs) = unlock_timeout_secs {
            cfg.unlock_timeout = Some(format_timeout(secs));
        }
        if let Some(on) = lock_on_sleep {
            cfg.lock_on_sleep = Some(on);
        }
        if let Some(secs) = clipboard_clear_secs {
            cfg.clipboard_clear_secs = Some(secs);
        }
    })
}

/// Refuses an idle timeout past a year, or past what this computer's clock
/// can hold, rather than storing a value that can never be counted down.
fn ensure_unlock_timeout(secs: u64) -> Result<()> {
    if secs > UNLOCK_TIMEOUT_MAX_SECS {
        bail!(
            "unlock_timeout is {secs} seconds; it should be at most {} days",
            UNLOCK_TIMEOUT_MAX_SECS / 86_400
        );
    }
    if std::time::Instant::now()
        .checked_add(Duration::from_secs(secs))
        .is_none()
    {
        bail!("unlock_timeout is {secs} seconds, further than this computer's clock goes");
    }
    Ok(())
}

/// A timeout as `config.toml` writes it: `never`, `8h`, `30s`.
pub fn format_timeout(secs: u64) -> String {
    match secs {
        0 => "never".to_owned(),
        s if s % 86_400 == 0 => format!("{}d", s / 86_400),
        s if s % 3600 == 0 => format!("{}h", s / 3600),
        s if s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

/// Records an extension directory `deadbolt update` keeps current.
pub fn set_extension_dir(path: &Path, dir: &Path) -> Result<()> {
    change(path, |cfg| {
        if !cfg.extensions.iter().any(|e| e.dir == dir) {
            cfg.extensions.push(ExtensionDir::new(dir.to_path_buf()));
        }
    })
}

/// Stops `deadbolt update` keeping `dir` current; false if it wasn't
/// registered.
pub fn remove_extension_dir(path: &Path, dir: &Path) -> Result<bool> {
    if Config::load(path)?.extension(dir).is_none() {
        return Ok(false);
    }
    change(path, |cfg| cfg.extensions.retain(|e| e.dir != dir))?;
    Ok(true)
}

/// Changes `path` (`config.toml`) with `edit`, preserving other settings.
fn change(path: &Path, edit: impl FnOnce(&mut Config)) -> Result<()> {
    let mut cfg = Config::load(path)?;
    edit(&mut cfg);
    cfg.check()?;
    let body = toml::to_string_pretty(&cfg).context("serializing config.toml")?;
    write_atomic(path, &body)
}

/// Writes `body` to `path` through a temp file in the same directory,
/// renamed over it, then syncs that directory: a crash leaves either the old
/// file or the new one, never half of either, and never the old name back.
/// On Unix the file is readable only by its owner.
fn write_atomic(path: &Path, body: &str) -> Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nth = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let fresh = parent.join(format!(".config-{}-{nth}.toml", std::process::id()));
    let written = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&fresh)
            .with_context(|| format!("writing {}", fresh.display()))?;
        file.write_all(body.as_bytes())
            .with_context(|| format!("writing {}", fresh.display()))?;
        file.sync_all()
            .with_context(|| format!("writing {}", fresh.display()))?;
        drop(file);
        std::fs::rename(&fresh, path).with_context(|| format!("writing {}", path.display()))?;
        // The rename's new name, not just the bytes it names: a crash right
        // after must not find the old config back.
        deadbolt_os::fs::sync_dir(parent).with_context(|| format!("writing {}", path.display()))
    })();
    if written.is_err() {
        std::fs::remove_file(&fresh).ok();
    }
    written
}

/// Parses `30s`, `15m`, `8h`, `1d` (a bare number is seconds), or
/// `never`/`off`/`0` for no timeout.
pub fn parse_timeout(text: &str) -> Result<Option<Duration>> {
    let text = text.trim();
    if matches!(text, "never" | "off" | "none" | "0") {
        return Ok(None);
    }
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let Ok(number) = number.parse::<u64>() else {
        bail!("invalid duration '{text}' (try 30s, 15m, 8h, 1d or never)");
    };
    let scale = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => bail!("invalid duration '{text}' (try 30s, 15m, 8h, 1d or never)"),
    };
    let secs = number.saturating_mul(scale);
    if std::time::Instant::now()
        .checked_add(Duration::from_secs(secs))
        .is_none()
    {
        bail!("invalid duration '{text}' (further than this computer's clock goes)");
    }
    Ok(Some(Duration::from_secs(secs)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeouts() {
        assert_eq!(parse_timeout("never").unwrap(), None);
        assert_eq!(parse_timeout("0").unwrap(), None);
        assert_eq!(parse_timeout("90").unwrap(), Some(Duration::from_secs(90)));
        assert_eq!(
            parse_timeout("15m").unwrap(),
            Some(Duration::from_secs(900))
        );
        assert_eq!(
            parse_timeout("2h").unwrap(),
            Some(Duration::from_secs(7200))
        );
        assert!(parse_timeout("2x").is_err());
        assert!(parse_timeout("m").is_err());
        // Past what the clock can hold, rather than a deadline that panics.
        assert!(parse_timeout("18446744073709551615d").is_err());
    }

    /// A year is the longest idle timeout a file may hold: a larger one is
    /// refused when the file is read and when Settings writes it.
    #[test]
    fn an_unlock_timeout_past_a_year_is_refused() {
        assert_eq!(
            Config::parse("unlock_timeout = \"365d\"\n")
                .unwrap()
                .unlock_timeout()
                .unwrap(),
            Some(Duration::from_secs(UNLOCK_TIMEOUT_MAX_SECS))
        );
        assert!(Config::parse("unlock_timeout = \"400d\"\n").is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        assert!(
            set_settings(&path, Some(UNLOCK_TIMEOUT_MAX_SECS + 1), None, None).is_err(),
            "a Settings write past a year is refused"
        );
        assert!(!path.exists(), "and nothing is written");
        set_settings(&path, Some(8 * 3600), None, None).unwrap();
        assert_eq!(
            Config::load(&path).unwrap().unlock_timeout().unwrap(),
            Some(Duration::from_secs(8 * 3600))
        );
    }

    /// Traces only ever go to a collector on this computer, whether the
    /// setting came from `config.toml` or the environment, and off is off.
    #[test]
    fn traces_only_ever_go_to_loopback() {
        let local = telemetry::endpoint("http://127.0.0.1:4318");
        let default = telemetry::endpoint(telemetry::LOOPBACK_DEFAULT);
        assert_eq!(telemetry_endpoint(&Config::default(), None), None);
        assert_eq!(
            telemetry_endpoint(&Config::parse("telemetry = false").unwrap(), None),
            None
        );
        assert_eq!(
            telemetry_endpoint(&Config::parse("telemetry = true").unwrap(), None),
            default
        );
        // The environment wins, and only a loopback collector is taken.
        assert_eq!(
            telemetry_endpoint(&Config::default(), Some("http://127.0.0.1:4318")),
            local
        );
        for off in ["0", "http://10.0.0.2:4318", "https://otel.example.com"] {
            assert_eq!(
                telemetry_endpoint(&Config::default(), Some(off)),
                None,
                "{off:?}"
            );
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deadbolt/config.toml");
        set_telemetry(&path, true).unwrap();
        assert!(Config::load(&path).unwrap().telemetry());
        set_telemetry(&path, false).unwrap();
        assert!(!Config::load(&path).unwrap().telemetry());
    }

    #[test]
    fn lock_on_sleep_is_on_unless_turned_off() {
        let parse = |text: &str| toml::from_str::<Config>(text).unwrap().lock_on_sleep();
        assert!(parse(""));
        assert!(parse("lock_on_sleep = true"));
        assert!(!parse("lock_on_sleep = false\nunlock_timeout = \"8h\""));
    }

    #[test]
    fn registers_and_removes_extension_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "touch_id = true\n\n[[extensions]]\ndir = \"/ext\"\n").unwrap();
        let first = ExtensionDir::new("/ext".into());
        assert_eq!(Config::load(&path).unwrap().extensions, vec![first.clone()]);

        set_extension_dir(&path, Path::new("/other")).unwrap();
        let cfg = Config::load(&path).unwrap();
        assert!(cfg.touch_id());
        let other = ExtensionDir::new("/other".into());
        assert_eq!(cfg.extensions, [first, other.clone()]);

        assert!(remove_extension_dir(&path, Path::new("/ext")).unwrap());
        assert!(!remove_extension_dir(&path, Path::new("/ext")).unwrap());
        assert_eq!(Config::load(&path).unwrap().extensions, [other]);
    }

    /// Retired or future settings in `config.toml` never brick unlock or
    /// `deadbolt update`: known settings load cleanly and unknown keys are
    /// dropped on the next write.
    #[test]
    fn unknown_settings_are_ignored_and_dropped_on_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deadbolt/config.toml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "touch_id = true\nextension_build = \"standalone\"\nssh_agent = true\n\n[[extensions]]\ndir = \"/ext\"\nbuild = \"native\"\n",
        )
        .unwrap();
        let cfg = Config::load(&path).unwrap();
        assert!(cfg.touch_id());
        assert_eq!(cfg.extensions, vec![ExtensionDir::new("/ext".into())]);

        set_touch_id(&path, false).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("extension_build"), "{saved}");
        assert!(!saved.contains("ssh_agent"), "{saved}");
        assert!(!saved.contains("build ="), "{saved}");
        assert_eq!(
            Config::load(&path).unwrap().extensions,
            vec![ExtensionDir::new("/ext".into())]
        );
    }

    #[test]
    fn settings_round_trip_through_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deadbolt/config.toml");
        set_settings(&path, Some(3600), Some(false), Some(90)).unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(
            cfg.unlock_timeout().unwrap(),
            Some(Duration::from_secs(3600))
        );
        assert!(!cfg.lock_on_sleep());
        assert_eq!(cfg.clipboard_clear_secs(), 90);

        // Omitted settings are untouched; Some(0) is never.
        set_settings(&path, Some(0), None, None).unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.unlock_timeout().unwrap(), None);
        assert!(!cfg.lock_on_sleep());
        assert_eq!(cfg.clipboard_clear_secs(), 90);

        let error = format!(
            "{:#}",
            set_settings(&path, None, None, Some(5)).unwrap_err()
        );
        assert!(error.contains("10 to 300 seconds"), "{error}");
        std::fs::write(&path, "clipboard_clear_secs = 3600\n").unwrap();
        let error = format!("{:#}", Config::load(&path).unwrap_err());
        assert!(error.contains("clipboard_clear_secs"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_written_atomically_and_privately() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        set_touch_id(&path, true).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{mode:o}");
        // No temp file is left behind.
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .filter(|name| name != "config.toml")
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[test]
    fn set_touch_id_preserves_existing_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deadbolt/config.toml");
        set_touch_id(&path, true).unwrap();
        assert!(Config::load(&path).unwrap().touch_id());

        std::fs::write(&path, "unlock_timeout = \"4h\"\nlock_on_sleep = false\n").unwrap();
        set_touch_id(&path, true).unwrap();
        let cfg = Config::load(&path).unwrap();
        assert!(cfg.touch_id());
        assert!(!cfg.lock_on_sleep());
        assert_eq!(cfg.unlock_timeout.as_deref(), Some("4h"));

        set_touch_id(&path, false).unwrap();
        let cfg = Config::load(&path).unwrap();
        assert!(!cfg.touch_id());
        assert!(!cfg.lock_on_sleep());
        assert_eq!(cfg.unlock_timeout.as_deref(), Some("4h"));
    }
}
