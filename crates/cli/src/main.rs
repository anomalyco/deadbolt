mod app;
mod ask;
mod binary;
mod broker;
mod browser;
mod caller;
mod client;
mod config;
mod daemon;
mod debug;
mod desktop;
mod disk;
mod health;
mod import;
mod items;
mod mcp;
// DELETABLE(v1-migrate): remove once existing v1 users have migrated to v2.
mod migrate;
mod mobile_pair;
mod prompt;
mod receive;
mod recovery;
mod remote;
mod reply;
mod secrets;
mod send;
mod streaming;
use deadbolt_core::site;
mod update;
use deadbolt_core::webauthn;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Mutex, MutexGuard, PoisonError};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use deadbolt_client::{export, paths};
use deadbolt_net::PairingCode;
use deadbolt_proto::daemon as protocol;
use zeroize::Zeroizing;

use crate::paths::Paths;
use crate::protocol::{
    Answer, Command, DeviceInfo, ErrorCode, Event, QrPairMode, Reply, Secret, VaultInfo,
};
use crate::reply::ReplyExt;
use deadbolt_client::telemetry;

/// Counts the heap in dev builds, so `procwatch`'s lines say how much of
/// the footprint is Rust's own.
#[cfg(all(unix, debug_assertions))]
#[global_allocator]
static ALLOC: procwatch::alloc::Counting = procwatch::alloc::Counting::system();

#[derive(Parser)]
#[command(
    name = "deadbolt",
    version,
    long_version = env!("DEADBOLT_LONG_VERSION"),
    about = "A decentralized password manager",
    long_about = "A decentralized password manager.\n\nEverything can be driven with \
flags, env and stdin. The passphrase comes from DEADBOLT_PASSPHRASE or \
--passphrase-stdin. Only when stdin and stderr are terminals does deadbolt ask for \
what is missing; otherwise it fails, with exit code 3 if the store is locked and 4 \
if the daemon refused the request."
)]
struct Cli {
    /// Read the passphrase from the first line of stdin instead of
    /// DEADBOLT_PASSPHRASE (init, join, unlock).
    #[arg(long, global = true)]
    passphrase_stdin: bool,
    /// Vault to act on (default: this device's default vault).
    #[arg(short, long, global = true, action = clap::ArgAction::Append, value_delimiter = ',')]
    vault: Vec<String>,
    #[command(subcommand)]
    command: Commands,
}

/// A mutex's guard, even if a panic poisoned it: a locked vault that
/// outlives one bad request must still answer, and every use below is
/// written to leave what it guards consistent.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Exit code when the store is locked.
const EXIT_LOCKED: u8 = 3;
/// Exit code when the daemon refused the request (forbidden).
const EXIT_DENIED: u8 = 4;

#[derive(Subcommand)]
enum Commands {
    /// Set up this device (first run) and create a vault.
    Init {
        /// Vault name.
        #[arg(default_value = "personal")]
        name: String,
        /// This device's name, shown to your other devices (default: hostname).
        #[arg(long)]
        device_name: Option<String>,
        /// Print {vault, name, default, recovery_kit} as one JSON line.
        #[arg(long)]
        json: bool,
    },
    /// Join a vault: type the code `deadbolt devices add` (or Add device in
    /// the app) shows on a device with the vault.
    ///
    /// Codes work once, for 5 minutes. On a device that isn't set up yet,
    /// the passphrase for this device is asked once it has joined (or taken
    /// from DEADBOLT_PASSPHRASE or --passphrase-stdin), and nothing is saved
    /// before then.
    Join {
        /// The code, such as violin-garden-tiger-lamp.
        #[arg(required = true, num_args = 1.., value_name = "CODE")]
        code: Vec<String>,
        /// This device's name, shown to your other devices (default: hostname).
        #[arg(long)]
        device_name: Option<String>,
    },
    /// List the devices in a vault.
    Devices(DevicesArgs),
    /// Manage vaults.
    #[command(subcommand)]
    Vault(VaultCommand),
    /// Unlock the store.
    Unlock {
        /// Lock again after this long without a deadbolt command (30s, 15m,
        /// 8h, 1d, never). Default: `unlock_timeout` in config.toml, else never.
        #[arg(long)]
        timeout: Option<String>,
    },
    /// DELETABLE(v1-migrate): remove once existing v1 users have migrated to v2.
    ///
    /// Move this device's v1 vaults (store.redb) to v2, under the same
    /// passphrase. Any unlock does this too. Shows each vault's new recovery
    /// kit, and keeps store.redb as store.redb.v1.bak.
    #[cfg(feature = "v1-migrate")]
    Migrate {
        /// Print {migrated: [{vault, name, default, items, recovery_kit}], backup} as one JSON line.
        #[arg(long)]
        json: bool,
    },
    /// Lock the store.
    Lock,
    /// Each vault's state: why it is parked, frames no key opens yet, its
    /// newest pack and its remote.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// A vault's blind remote: S3, R2, MinIO or WebDAV.
    #[command(subcommand)]
    Remote(remote::RemoteCommand),
    /// Rebuild a vault on this device from its recovery kit and its remote
    /// alone, when every device is lost. Removes every other device.
    Recover(remote::RecoverArgs),
    /// The vault's recovery kit.
    #[command(subcommand)]
    Recovery(remote::RecoveryCommand),
    /// Sync now with every device (or only the devices in --vault).
    Sync,
    /// List what callers asked Deadbolt for, and what the app showed or
    /// copied, newest first. Names items and fields, never values.
    Activity {
        /// Only entries this recent (30m, 1h, 7d).
        #[arg(long)]
        since: Option<String>,
        /// At most this many entries (default 500).
        #[arg(long)]
        limit: Option<u32>,
        /// One JSON object per line.
        #[arg(long)]
        json: bool,
    },
    /// Run Deadbolt's background daemon in the foreground. Clients start it.
    #[command(hide = true)]
    Daemon,
    /// The daemon under its old name, as an update from an older build
    /// starts it.
    #[command(name = "agent", hide = true)]
    OldDaemon,
    /// Enable, disable or check Touch ID (macOS) or Windows Hello (Windows) unlock.
    #[command(name = "touchid", visible_aliases = ["touch-id", "hello"])]
    TouchId {
        #[command(subcommand)]
        command: Option<TouchIdCommand>,
    },
    #[command(flatten)]
    Item(items::ItemCommand),
    /// Run a command with secrets in its environment, concealed in its
    /// output.
    ///
    ///   deadbolt run --env GH_TOKEN=deadbolt://personal/GitHub/token -- gh release create v1
    ///   deadbolt run --env-file .env.tpl -- bun run dev
    ///
    /// A reference is deadbolt://[vault/]item/field: the item by its title
    /// or short id (exactly one must match), the vault optional (default:
    /// the default vault). Inherited variables whose value is a reference
    /// are resolved too. The command's stdin passes through, its stdout and
    /// stderr have each value (and its URL and base64 forms) replaced with
    /// <concealed by deadbolt>, signals go on to it, and deadbolt exits with
    /// its code. Masking makes its stdout and stderr pipes: it sees no
    /// terminal (no colors or full-screen UIs; its pager may change), and
    /// output held back as a possible value goes out after 100 ms of quiet.
    /// --no-mask keeps the terminal. Masking stops accidents, not a
    /// command that means to show a value.
    #[command(verbatim_doc_comment)]
    Run(secrets::RunArgs),
    /// Ask for one brokered credential use (or auto-approve via
    /// `auto_approve_vaults` / 15-minute session lease) and run COMMAND with
    /// placeholders only, never exposing the raw secret.
    ///
    ///   deadbolt ask --service openai --item "OpenAI API" --for "run eval" -- python eval.py
    #[command(verbatim_doc_comment)]
    Ask(ask::AskArgs),
    /// Fill a template's {{ deadbolt://… }} references and write it 0600.
    ///
    ///   deadbolt inject -i config.tpl -o config.json
    ///
    /// Replaces an existing output file only if `deadbolt inject` wrote it
    /// and it hasn't changed since, or with --force.
    #[command(verbatim_doc_comment)]
    Inject(secrets::InjectArgs),
    /// Print the value a reference names (deadbolt://[vault/]item/field).
    /// Prefer `deadbolt run` or `inject`, which keep values out of your
    /// terminal and scrollback.
    Read(secrets::ReadArgs),
    /// Import logins, cards, secure notes, SSH keys, identities, API
    /// credentials, documents and the rest from 1Password, Apple Passwords,
    /// Bitwarden, KeePass (a .kdbx database, as Passbolt exports it) or CSV.
    ///
    /// The format is detected from the file. To export:
    ///
    ///   1Password 8: File › Export › (account) › 1PUX (or CSV, logins only)
    ///
    ///   Apple Passwords (macOS 15+): File › Export All Passwords…
    ///   (Safari: File › Export › Passwords…)
    ///
    ///   Bitwarden: Tools › Export vault › .json
    ///
    ///   KeePass: File › Export, or Passbolt's export to .kdbx. Its passphrase
    ///   is the database's own: DEADBOLT_KDBX_PASSPHRASE, or asked here. A
    ///   database protected by a key file alone takes --key-file instead.
    ///
    /// Any other CSV with a password column also works (title, url,
    /// username, password, notes, otpauth). 1Password categories map to
    /// their types (API credentials, databases, servers, Wi-Fi, software
    /// licenses, bank accounts, documents, passports, driver's licenses,
    /// memberships, crypto wallets, social security numbers); the others
    /// become secure notes with their fields kept. A .1pux's documents and
    /// attachments come along, up to 10 MiB each. Favorites and tags (and
    /// Bitwarden folders) carry over; other item types and password history
    /// are skipped and counted.
    ///
    /// Items already in the vault are skipped, so importing the same export
    /// again changes nothing. Importing a newer .1pux updates the items it
    /// imported before in place, when they changed only in 1Password; an
    /// item edited in Deadbolt too is kept as it is, with a warning.
    ///
    /// Everything goes into one vault (--vault, or the default). With
    /// --by-vault, each 1Password vault's items go into the vault here of
    /// the same name (Personal goes into personal), which is created, with
    /// its recovery kit shown once, if there is none.
    ///
    /// Delete the export file afterwards: it is not encrypted.
    #[command(verbatim_doc_comment)]
    Import {
        /// The export file; stdin if omitted or `-`.
        #[arg(value_name = "FILE")]
        file: Option<PathBuf>,
        /// Show what would be imported without writing anything.
        #[arg(long)]
        dry_run: bool,
        /// Import a .1pux's items into the vaults named like their 1Password
        /// vaults, creating those missing.
        #[arg(long, conflicts_with = "vault")]
        by_vault: bool,
        /// A KeePass database's key file, for a database protected by one
        /// (with or without a passphrase).
        #[arg(long, value_name = "FILE")]
        key_file: Option<PathBuf>,
    },
    /// Send files, a secret or vault items through a one-time link: open it
    /// with `deadbolt receive <link>` or in any browser (deadbolt.pw/r, no
    /// Deadbolt needed).
    ///
    /// The link is the key: whoever opens it first gets the contents,
    /// decrypted on their computer. Nothing is uploaded anywhere; the
    /// Deadbolt daemon on this computer serves the link live until it is
    /// opened, expires (default 1h) or is revoked, and only while it runs.
    ///
    ///   deadbolt send ./report.pdf ./keys/          files and folders
    ///   deadbolt send                               asks for a secret (hidden)
    ///   cat key.pem | deadbolt send -               stdin
    ///   deadbolt send --item "Stripe"               a vault item's fields
    ///   deadbolt send --item Stripe --field secret  one field
    ///
    /// Arguments are files or folders and must exist; vault items are only
    /// ever sent with --item, by exact name or ID. Each --field applies to
    /// the nearest --item before it. Shows what will be sent and asks
    /// first; scripts pass --yes (--json and no terminal require it).
    /// Prints the link.
    ///
    ///   deadbolt send ls                            what was sent
    ///   deadbolt send show <id>                     one send and its opens
    ///   deadbolt send revoke <id>                   stop a link working
    ///
    /// A first argument of ls, show or revoke is the subcommand, never a
    /// path: send a file named ls as ./ls.
    #[command(verbatim_doc_comment)]
    Send(send::SendArgs),
    /// Open a Deadbolt Send link: a secret or an item's fields go to stdout,
    /// files to --output.
    ///
    ///   deadbolt receive 'https://deadbolt.pw/r#…'
    ///   deadbolt receive '…#…' --output ./downloads
    ///
    /// Takes the whole link or only the part after `#`, so it can be shared
    /// terminal to terminal. Connects straight to the sender's computer over
    /// iroh, end to end; nothing is uploaded anywhere, deadbolt.pw is never
    /// contacted, and no vault or daemon is needed. Opening the link spends
    /// one of its opens.
    ///
    /// Short text values go to stdout: one alone as is, several as
    /// name<TAB>value (a group's fields as group/field). The title and note
    /// go to stderr. Other entries are written under --output (default: the
    /// current directory), never over an existing file without --force, and
    /// never outside it. --json prints {title, note, values, files} on one
    /// line instead. Fails, without retrying, when the link is malformed,
    /// the sender is offline, or the link expired, was already opened or was
    /// revoked.
    #[command(verbatim_doc_comment)]
    Receive(receive::ReceiveArgs),
    /// Audit saved passwords for weak, reused, and breached credentials, and
    /// sites supporting authenticator codes or passkeys.
    Health(health::HealthArgs),
    /// Open the desktop app, or bring the running one forward (bare
    /// `deadbolt` does too when started from an app launcher rather than a
    /// terminal; DEADBOLT_NO_UI=1 stops that). On Linux its first opening
    /// adds Deadbolt to the app launcher.
    App,
    /// Add Deadbolt to the Linux app launcher, opening `deadbolt app`, or
    /// take it out.
    #[command(subcommand)]
    Desktop(DesktopCommand),
    /// Connect Deadbolt's browser extension to this computer's Deadbolt.
    #[command(subcommand)]
    Browser(BrowserCommand),
    /// Ask Deadbolt to sign in to ORIGIN in your visible browser tab, printing
    /// only how it went (never a credential, title or username).
    BrowserFill(browser::fill::BrowserFillArgs),
    /// Generate, save and fill a new password in a visible browser tab after one approval.
    BrowserSetPassword(browser::fill::SetPasswordArgs),
    /// Check where a `deadbolt browser-fill` sign-in stands.
    BrowserFillStatus(browser::fill::BrowserFillStatusArgs),
    /// Update this Deadbolt from its release channel: Deadbolt.app when
    /// this is its `deadbolt`, else this standalone `deadbolt`, plus an
    /// unpacked extension registered with `browser install --extension-dir`.
    ///
    /// Downloads are checked against the release's size and SHA-256 and, on
    /// macOS, its code signature before anything is replaced. Installs from
    /// Homebrew or another package manager get its command instead. The daemon
    /// restarts on the new build, locked. Works while the vault is locked.
    Update(update::UpdateArgs),
    /// Serve AI coding agents over MCP (stdin/stdout): vault and item
    /// metadata, status, a health summary and `deadbolt run --broker`
    /// commands, never a secret value.
    ///
    /// Add it to an agent as a stdio server running `deadbolt mcp`. It
    /// neither starts the daemon nor unlocks the store: while locked its
    /// tools say so.
    #[command(verbatim_doc_comment)]
    Mcp,
    /// Diagnostics: how the daemon sees you, its live change stream, the
    /// daemon itself, its log and where its traces go.
    #[command(subcommand)]
    Debug(DebugCommand),
    /// Serve the browser extension at ORIGIN over stdin/stdout. Browsers
    /// run this; `deadbolt browser install` sets it up.
    #[command(hide = true)]
    BrowserHost {
        origin: String,
        /// Windows Chromium passes `--parent-window=<digits>` after the origin.
        #[arg(long)]
        parent_window: Option<String>,
    },
}

#[derive(Subcommand)]
enum DebugCommand {
    /// Show how the daemon sees this process: its class (the app, the
    /// browser host, macOS AutoFill or a caller), verified program, terminal
    /// and parents.
    Whoami {
        #[arg(long)]
        json: bool,
    },
    /// Print what changes in the daemon as JSON lines: lock state, items,
    /// vaults and devices, never values. Ends when the daemon stops.
    Watch,
    /// For tests: answer the next approval cards as Deadbolt's app would,
    /// printing each as a JSON line. Only a debug build's daemon takes an
    /// answer from anything but the app.
    #[command(hide = true)]
    Approve {
        /// Deny instead of allowing once.
        #[arg(long)]
        deny: bool,
        /// How many cards to answer before exiting.
        #[arg(long, default_value_t = 1)]
        count: usize,
        /// Candidate index to pick when a card offers multiple choices.
        #[arg(long, default_value_t = 0)]
        choose: usize,
    },
    /// Show whether the background daemon is running and locked, or stop it.
    Daemon {
        #[command(subcommand)]
        command: Option<DaemonCommand>,
    },
    /// Print the end of the daemon's log: its path, size, and the last
    /// lines. Never a value anyone stored.
    Logs {
        /// How many trailing lines to print.
        #[arg(long, default_value_t = 80, value_name = "N")]
        lines: usize,
    },
    /// Local OTLP traces for a Motel collector: show, turn on or turn off.
    Telemetry {
        /// Nothing to show, or `on` or `off` to change `config.toml`.
        #[command(subcommand)]
        command: Option<TelemetryCommand>,
    },
}

#[derive(Subcommand)]
pub(crate) enum TelemetryCommand {
    /// Post traces to the loopback Motel collector (default 127.0.0.1:27686).
    On,
    /// Stop posting traces.
    Off,
    /// Show where traces would go and what this process dropped.
    Status,
}

#[derive(Subcommand)]
enum DesktopCommand {
    /// Write the desktop entry and icon under ~/.local/share (again to update).
    Install,
    /// Remove the desktop entry and icon.
    Uninstall,
}

#[derive(Subcommand)]
enum BrowserCommand {
    /// Let the extension reach Deadbolt in Chrome, Brave, Arc, Edge,
    /// Chromium or Helium (default: those installed here).
    Install {
        #[arg(long, value_enum)]
        browser: Vec<browser::Browser>,
        /// Also keep an unpacked copy of the extension in DIR current with
        /// `deadbolt update` (a new or empty directory; update owns it).
        #[arg(long, value_name = "DIR")]
        extension_dir: Option<PathBuf>,
    },
    /// List the browser profiles connected to this computer's Deadbolt:
    /// each one asked to fill, and you approved it (Touch ID or Deadbolt's
    /// approval card).
    Profiles {
        /// One JSON object per line.
        #[arg(long)]
        json: bool,
    },
    /// Disconnect a browser profile, by its id or the first characters of
    /// it: it fills nothing until you approve it again.
    Forget { id: String },
    /// Stop the extension reaching Deadbolt (default: in every browser).
    Uninstall {
        #[arg(long, value_enum, conflicts_with = "extension_dir")]
        browser: Vec<browser::Browser>,
        /// Only stop `deadbolt update` keeping DIR current, leaving its
        /// files and the browsers' registration alone.
        #[arg(long, value_name = "DIR")]
        extension_dir: Option<PathBuf>,
    },
}

#[derive(Args)]
struct DevicesArgs {
    #[command(subcommand)]
    command: Option<DevicesCommand>,
}

#[derive(Subcommand)]
enum DevicesCommand {
    /// Add a device to the vault: shows a code to type on it with
    /// `deadbolt join` and a QR code a phone scans, then waits. The first
    /// device to use either joins.
    Add {
        /// Serve the QR exchange over a 1-shot LAN HTTP listener instead of
        /// the vault's configured remote store.
        #[arg(long, conflicts_with = "local")]
        lan: bool,
        /// Serve the QR exchange on an explicit local address (such as
        /// `127.0.0.1:0` for iOS Simulator).
        #[arg(long, value_name = "ADDR")]
        local: Option<String>,
    },
    /// Remove a device from the vault (by name or id).
    Remove {
        device: String,
        /// It was stolen: undo what it did to the membership, and count
        /// only its data written before --since.
        #[arg(long)]
        stolen: bool,
        /// With --stolen: when it was taken (Unix seconds); default: keep
        /// all of its data.
        #[arg(long, requires = "stolen")]
        since: Option<u64>,
    },
}

#[derive(Subcommand)]
enum VaultCommand {
    /// List vaults.
    Ls,
    /// Rename a vault.
    Rename { old: String, new: String },
    /// Make a vault the default.
    Default { name: String },
    /// Confirm that a removed device, now back, belongs: the vault stops
    /// being parked on it.
    ConfirmReinstated { device: String },
    /// Take this device out of a vault and delete it here. Another member
    /// gets this device's removal first. A vault only this device is in is
    /// deleted, items and all (asks to type its name unless --yes).
    Leave {
        /// Delete it here without handing the removal to another device;
        /// remove this device from another one later.
        #[arg(long)]
        force: bool,
        /// Delete a vault only this device is in without asking.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum DaemonCommand {
    /// Show whether the daemon is running, and whether it's locked: its
    /// pid, version, vaults, peers, Touch ID, sockets, log and telemetry.
    Status {
        /// Print one JSON object instead of lines.
        #[arg(long)]
        json: bool,
    },
    /// Stop the daemon (locks the store).
    Stop,
}

#[derive(Subcommand)]
enum TouchIdCommand {
    /// Enable Touch ID unlock (unlocks the store first if needed).
    On,
    /// Disable Touch ID unlock and remove the enrolled key slot.
    Off,
    /// Show whether Touch ID unlock is available, enabled and ready.
    Status,
}

fn main() -> ExitCode {
    // The broker hardens itself before anything else runs, telemetry included.
    if std::env::args_os()
        .nth(1)
        .is_some_and(|a| a == broker::COMMAND)
    {
        return broker::run(&std::env::args_os().skip(2).collect::<Vec<_>>());
    }
    let code = run_main();
    telemetry::flush();
    code
}

/// The filter this process's subscriber took, for the daemon's startup
/// breadcrumb. Empty until [`install_subscriber`] runs.
static FILTER: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The active tracing filter, as the daemon's log line reports it.
pub fn active_filter() -> &'static str {
    FILTER.get().map_or("", String::as_str)
}

/// Prints spans to stderr with `filter` (or, for nothing said,
/// `default`), and records what it took.
fn install_subscriber(default: &'static str) {
    let asked = config::env("RUST_LOG")
        .ok()
        .filter(|filter| !filter.is_empty())
        .unwrap_or_else(|| default.to_owned());
    // A filter this build can't parse falls back to the default rather than
    // leaving the process with no subscriber at all.
    let (taken, filter) = match tracing_subscriber::EnvFilter::try_new(&asked) {
        Ok(filter) => (asked, filter),
        Err(_) => (default.to_owned(), default.into()),
    };
    #[cfg(windows)]
    let ansi =
        std::io::stderr().is_terminal() && deadbolt_os::console::enable_virtual_terminal_stderr();
    #[cfg(not(windows))]
    let ansi = std::io::stderr().is_terminal();
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(ansi)
        .init();
    drop(FILTER.set(taken));
}

fn run_main() -> ExitCode {
    // Traces to a local OpenTelemetry collector, only when asked for: the
    // environment, else `config.toml`'s `telemetry = true` (so the app's
    // Finder-launched daemon needs no terminal).
    let paths = Paths::get();
    let (setting, config) = (
        config::env("OTEL_EXPORTER_OTLP_ENDPOINT").ok(),
        config::Config::load(&paths.config).unwrap_or_default(),
    );
    telemetry::start(
        "deadbolt",
        &client::version(),
        config::telemetry_endpoint(&config, setting.as_deref()),
    );
    let mut args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // `deadbolt ui [flags]` is `deadbolt-ui [flags]`, the app's own program.
    if args.get(1).is_some_and(|a| a == app::UI) {
        return app::run_ui(&args[2..]);
    }
    // A browser runs a native messaging host with the caller's origin (and on
    // Windows Chromium, an additional `--parent-window=<digits>`), which can't
    // name a subcommand.
    let is_native_host = args
        .get(1)
        .and_then(|a| a.to_str())
        .is_some_and(|a| a.starts_with("chrome-extension://"))
        && match args.len() {
            2 => true,
            3 => args[2].to_str().is_some_and(daemon::is_parent_window_arg),
            _ => false,
        };
    if is_native_host {
        args.insert(1, "browser-host".into());
    }
    // Bare `deadbolt` from an app launcher opens the app; from a terminal,
    // or when the app can't be opened, it prints usage as before.
    if args.len() == 1
        && app::bare_opens_app(
            app::from_terminal(),
            cfg!(any(target_os = "macos", windows)),
            |name| config::env(name).ok(),
        )
        && open_app()
    {
        return ExitCode::SUCCESS;
    }
    let json = args.iter().any(|a| a == "--json");
    let cli = Cli::parse_from(args);
    let daemon = matches!(cli.command, Commands::Daemon | Commands::OldDaemon);
    // The daemon's update notice: only to a person at a terminal.
    let notice = !json && notices_updates(&cli.command) && prompt::interactive();
    // Commands die quietly when piped into `head`. The daemon and the browser
    // host keep Rust's ignored SIGPIPE: a client hanging up mid-reply must
    // not kill them before they clean up.
    #[cfg(unix)]
    if !daemon && !matches!(cli.command, Commands::BrowserHost { .. }) {
        sigpipe::reset();
    }
    // The daemon also says what each sync session did (`deadbolt_net=info`):
    // peers, outcomes and counts, never a value anyone stored.
    install_subscriber(if daemon {
        "warn,deadbolt=info,deadbolt_net=info"
    } else {
        "warn"
    });
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(4 * 1024 * 1024)
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        let result = Box::pin(run(cli)).await;
        if notice {
            update::notice(&Paths::get()).await;
        }
        result
    });
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            match client::code(&error) {
                Some(ErrorCode::Locked) => ExitCode::from(EXIT_LOCKED),
                Some(ErrorCode::Forbidden | ErrorCode::Denied) => ExitCode::from(EXIT_DENIED),
                _ => ExitCode::FAILURE,
            }
        }
    }
}

/// `deadbolt vault leave`: a vault only this device is in is deleted, once
/// its name is typed (or `--yes`); any other hands this device's removal to
/// another member first, unless `--force`.
async fn leave_vault(
    paths: &Paths,
    vault: Option<String>,
    force: bool,
    yes: bool,
    from_stdin: bool,
) -> Result<()> {
    let vaults = request(paths, Command::VaultList, from_stdin)
        .await?
        .vaults()?;
    let held = match &vault {
        Some(query) => vaults
            .iter()
            .find(|v| v.name == *query || v.id.starts_with(query.as_str())),
        None => vaults.iter().find(|v| v.default),
    };
    let sole = held.is_some_and(|v| v.member && v.members == 1);
    if sole && !yes {
        let name = held.map(|v| v.name.clone()).unwrap_or_default();
        if !prompt::interactive() {
            bail!(
                "this device is the only member of {name}; pass --yes to delete it and its items"
            );
        }
        eprintln!(
            "This device is the only member of {name}. Deleting it deletes its items, unless a sync store holds a copy."
        );
        let typed = prompt::ask_value(&format!("Type {name} to delete it"), false)?;
        if typed.trim() != name {
            bail!("not deleted");
        }
    }
    let command = Command::VaultLeave {
        vault,
        force,
        delete: sole,
    };
    let reply = match request(paths, command, from_stdin).await {
        Err(error) if client::code(&error) == Some(ErrorCode::Unreachable) => {
            bail!("{error:#}; run again with --force to delete it here anyway")
        }
        reply => reply?,
    };
    let Reply::VaultLeft { vault, handed_off } = reply else {
        bail!("unexpected reply");
    };
    if sole {
        println!("deleted {}", vault.name);
    } else if handed_off {
        println!("left {}", vault.name);
    } else {
        println!(
            "deleted {} here; remove this device from another one",
            vault.name
        );
    }
    Ok(())
}

/// Whether `--vault` names what `command` acts on. Every other command
/// refuses it, so a vault given by mistake is an error rather than silently
/// dropped.
fn takes_vault(command: &Commands) -> bool {
    match command {
        Commands::Item(_)
        | Commands::Import { .. }
        | Commands::Status { .. }
        | Commands::Remote(_)
        | Commands::Recovery(_)
        | Commands::Sync
        | Commands::Devices(_)
        | Commands::Health(_)
        | Commands::Ask(_)
        | Commands::BrowserSetPassword(_)
        | Commands::BrowserFill(_)
        | Commands::Vault(VaultCommand::ConfirmReinstated { .. } | VaultCommand::Leave { .. }) => {
            true
        }
        Commands::Send(args) => !args.manages(),
        _ => false,
    }
}

/// Whether `command` may end with the daemon's update notice: not the
/// daemon, hosts and helpers other programs run, `update` (which says it
/// itself), `debug watch`, the app, `run`, whose output is its program's, or
/// `mcp`, whose stdout is its protocol.
fn notices_updates(command: &Commands) -> bool {
    !matches!(
        command,
        Commands::Daemon
            | Commands::OldDaemon
            | Commands::BrowserHost { .. }
            | Commands::Update(_)
            | Commands::Debug(DebugCommand::Watch | DebugCommand::Approve { .. })
            | Commands::App
            | Commands::Run(_)
            | Commands::Ask(_)
            | Commands::BrowserSetPassword(_)
            | Commands::BrowserFill(_)
            | Commands::BrowserFillStatus(_)
            | Commands::Mcp
    )
}

/// Bare `deadbolt`'s `deadbolt app`, before the CLI's runtime exists.
fn open_app() -> bool {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .is_ok_and(|runtime| runtime.block_on(app::open(&Paths::get())).is_ok())
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let paths = Paths::get();
    let from_stdin = cli.passphrase_stdin;
    let mut vaults: Vec<String> = cli
        .vault
        .into_iter()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .collect();
    if !vaults.is_empty() && !takes_vault(&cli.command) {
        bail!("--vault does not apply to this command");
    }
    if vaults.len() > 1 {
        bail!("--vault may only be given once for this command");
    }
    let vault = vaults.pop();
    caller::install();
    match cli.command {
        // DELETABLE(v1-migrate)
        #[cfg(feature = "v1-migrate")]
        Commands::Migrate { json } => migrate::run(&paths, json, from_stdin).await?,
        Commands::Send(args) => return send::send(&paths, args, vault, from_stdin).await,
        Commands::Receive(args) => return receive::run(args).await,
        Commands::Mcp => mcp::run(&paths).await?,
        Commands::Item(command) => {
            client::ensure_running(&paths).await?;
            items::run(&paths, command, vault, from_stdin).await?;
        }
        Commands::Import {
            file,
            dry_run,
            by_vault,
            key_file,
        } => {
            // A `.kdbx` is not text: the daemon opens it with its own
            // passphrase, so it never goes through `export::read`.
            let kdbx = file
                .as_deref()
                .filter(|path| path.as_os_str() != "-" && import::keepass::is_kdbx(path));
            let (report, created) = if let Some(kdbx) = kdbx {
                if by_vault {
                    bail!("--by-vault is for a 1Password .1pux, not a KeePass .kdbx");
                }
                let path = std::fs::canonicalize(kdbx)
                    .with_context(|| format!("opening {}", kdbx.display()))?;
                let key_file = key_file
                    .map(|path| {
                        std::fs::canonicalize(&path)
                            .map(|path| path.to_string_lossy().into_owned())
                            .with_context(|| format!("opening the key file {}", path.display()))
                    })
                    .transpose()?;
                let passphrase = kdbx_passphrase(key_file.is_some())?;
                client::ensure_running(&paths).await?;
                let command = Command::ImportKeepass {
                    vault,
                    path: path.to_string_lossy().into_owned(),
                    passphrase: Secret::new(passphrase.as_str()),
                    key_file,
                    apply: !dry_run,
                };
                request(&paths, command, from_stdin).await?.import()?
            } else {
                if key_file.is_some() {
                    bail!("--key-file is for a KeePass .kdbx database");
                }
                let export = match file.filter(|f| f.as_os_str() != "-") {
                    Some(file) => export::read(&file)?,
                    None => {
                        if std::io::stdin().is_terminal() {
                            bail!("pass the export file, or pipe it on stdin");
                        }
                        if from_stdin {
                            bail!(
                                "--passphrase-stdin cannot be used when the export comes from stdin"
                            );
                        }
                        export::read_from(std::io::stdin().lock())?
                    }
                };
                client::ensure_running(&paths).await?;
                let command = Command::Import {
                    vault,
                    export: export.text.into(),
                    files: export.files,
                    apply: !dry_run,
                    by_vault,
                };
                request(&paths, command, from_stdin).await?.import()?
            };
            for line in report.lines(!dry_run) {
                println!("{line}");
            }
            for created in created {
                println!("\ncreated vault {}", created.vault.name);
                print!(
                    "{}",
                    recovery::kit_text(&created.vault.id, created.recovery_kit.expose()).as_str()
                );
            }
        }
        Commands::Daemon => daemon::serve(paths, false).await?,
        Commands::OldDaemon => daemon::serve(paths, true).await?,
        Commands::Run(args) => return secrets::run(&paths, args, from_stdin).await,
        Commands::Ask(args) => return ask::run(&paths, args, vault, from_stdin).await,
        Commands::Inject(args) => secrets::inject(&paths, args, from_stdin).await?,
        Commands::Read(args) => secrets::read(&paths, args, from_stdin).await?,
        Commands::Health(args) => return health::run(&paths, vault, from_stdin, args).await,
        Commands::App => app::open(&paths).await?,
        Commands::Desktop(DesktopCommand::Install) => desktop::install()?,
        Commands::Desktop(DesktopCommand::Uninstall) => desktop::uninstall()?,
        Commands::Browser(BrowserCommand::Install {
            browser,
            extension_dir,
        }) => browser::install(&browser, extension_dir.as_deref(), &paths.config)?,
        Commands::Update(args) => return update::run(&paths, args).await,
        Commands::Browser(BrowserCommand::Profiles { json }) => {
            browser::profiles::list(&paths, json).await?;
        }
        Commands::Browser(BrowserCommand::Forget { id }) => {
            browser::profiles::forget(&paths, &id).await?;
        }
        Commands::Browser(BrowserCommand::Uninstall {
            browser,
            extension_dir: None,
        }) => browser::uninstall(&browser)?,
        Commands::Browser(BrowserCommand::Uninstall {
            browser: _,
            extension_dir: Some(dir),
        }) => browser::unregister_extension_dir(&dir, &paths.config)?,
        Commands::BrowserSetPassword(args) => {
            return browser::fill::set_password(&paths, args, vault).await;
        }
        Commands::BrowserFill(args) => return browser::fill::run(&paths, args, vault).await,
        Commands::BrowserFillStatus(args) => return browser::fill::status(&paths, args).await,
        Commands::BrowserHost {
            origin,
            parent_window,
        } => {
            if let Some(window) = parent_window.as_deref()
                && (window.is_empty() || !window.bytes().all(|b| b.is_ascii_digit()))
            {
                bail!("invalid --parent-window value");
            }
            browser::host::run(paths, &origin).await?;
        }
        Commands::Debug(DebugCommand::Daemon {
            command: Some(DaemonCommand::Stop),
        }) => {
            let stopped = client::stop(&paths).await?;
            println!("{}", if stopped { "stopped" } else { "not running" });
        }
        Commands::Debug(DebugCommand::Daemon {
            command: None | Some(DaemonCommand::Status { json: false }),
        }) => return debug::daemon_status(&paths, false).await,
        Commands::Debug(DebugCommand::Daemon {
            command: Some(DaemonCommand::Status { json: true }),
        }) => return debug::daemon_status(&paths, true).await,
        Commands::Debug(DebugCommand::Telemetry { command }) => {
            debug::telemetry(&paths, command)?;
        }
        Commands::Debug(DebugCommand::Logs { lines }) => debug::logs(&paths, lines)?,
        Commands::TouchId { command } => {
            let status = client::ensure_running(&paths).await?;
            match command.unwrap_or(TouchIdCommand::Status) {
                TouchIdCommand::On => {
                    if !status.initialized {
                        bail!("this device is not set up; run `deadbolt init` or `deadbolt join`");
                    }
                    let reply =
                        request(&paths, Command::TouchIdSet { enabled: true }, from_stdin).await?;
                    reply::done(reply)?;
                    if cfg!(windows) {
                        println!("Windows Hello unlock enabled");
                    } else {
                        println!("Touch ID unlock enabled");
                    }
                }
                TouchIdCommand::Off => {
                    request(&paths, Command::TouchIdSet { enabled: false }, from_stdin).await?;
                    if cfg!(windows) {
                        println!("Windows Hello unlock disabled");
                    } else {
                        println!("Touch ID unlock disabled");
                    }
                }
                TouchIdCommand::Status => {
                    let state = if !status.touch_id_available {
                        "unavailable"
                    } else if !status.touch_id_enabled {
                        "disabled"
                    } else if !status.initialized {
                        "enabled (not set up)"
                    } else if status.touch_id_ready {
                        "enabled (enrolled)"
                    } else if status.touch_id_reset {
                        "enabled (reset; enter passphrase once)"
                    } else {
                        "enabled (enter passphrase once to finish turning on)"
                    };
                    println!("touchid\t{state}");
                }
            }
        }
        Commands::Init {
            name,
            device_name,
            json,
        } => {
            let status = client::ensure_running(&paths).await?;
            // DELETABLE(v1-migrate): never a new vault over a v1 store.
            #[cfg(feature = "v1-migrate")]
            if status.v1_store {
                bail!(daemon::migrate_v1::FOUND_V1);
            }
            // Refuse a bad name before setting up the device or asking to unlock it.
            deadbolt_engine::state::check_vault_name(&name)?;
            if !status.initialized {
                setup(&paths, device_name, from_stdin).await?;
            }
            let (vault, recovery_kit) = request(&paths, Command::VaultCreate { name }, from_stdin)
                .await?
                .vault_created()?;
            if json {
                let line = recovery::kit_json(
                    &vault.id,
                    &vault.name,
                    vault.default,
                    recovery_kit.expose(),
                )?;
                println!("{}", line.as_str());
            } else {
                let default = if vault.default { " (default)" } else { "" };
                println!("created vault {}{default}", vault.name);
                print!(
                    "{}",
                    recovery::kit_text(&vault.id, recovery_kit.expose()).as_str()
                );
            }
        }
        Commands::Join { code, device_name } => {
            let code = code.join(" ");
            code.parse::<PairingCode>()?;
            let status = client::ensure_running(&paths).await?;
            // A new device gets its passphrase last, once it has joined. One
            // supplied up front goes with the request; without one and without
            // a terminal to ask on, fail before the code is spent.
            let passphrase = if status.initialized {
                None
            } else {
                let supplied = prompt::supplied_passphrase(from_stdin)?;
                if supplied.is_none() && !prompt::interactive() {
                    bail!(
                        "a passphrase is needed for this device: set DEADBOLT_PASSPHRASE or pass --passphrase-stdin"
                    );
                }
                supplied.map(|p| Secret::new(p.as_str()))
            };
            let command = Command::Join {
                code,
                device_name: Some(prompt::device_name(device_name)),
                passphrase,
            };
            join(&paths, command, from_stdin).await?.vault()?;
        }
        Commands::Devices(args) => {
            client::ensure_running(&paths).await?;
            match args.command {
                Some(DevicesCommand::Add { lan, local }) => {
                    let mode = match (lan, local) {
                        (_, Some(addr)) => QrPairMode::Local { addr },
                        (true, None) => QrPairMode::Lan,
                        (false, None) => QrPairMode::Auto,
                    };
                    let vault = match vault {
                        Some(vault) => Some(vault),
                        None => choose_vault(&paths, from_stdin).await?,
                    };
                    add_device(&paths, Command::DeviceAdd { vault, mode }, from_stdin).await?;
                }
                None => {
                    let devices = request(&paths, Command::Devices { vault }, from_stdin)
                        .await?
                        .devices()?;
                    for device in &devices {
                        println!(
                            "{}\t{}\t{}",
                            device_name(device),
                            short(&device.id),
                            presence(device)
                        );
                    }
                }
                Some(DevicesCommand::Remove {
                    device,
                    stolen,
                    since,
                }) => {
                    let command = if stolen {
                        Command::DeviceRemoveStolen {
                            vault,
                            device,
                            since_secs: since,
                        }
                    } else {
                        Command::DeviceRemove { vault, device }
                    };
                    let (vault, device) = request(&paths, command, from_stdin).await?.device()?;
                    println!("removed {} from {}", device_name(&device), vault.name);
                }
            }
        }
        Commands::Vault(command) => {
            client::ensure_running(&paths).await?;
            match command {
                VaultCommand::Ls => {
                    let vaults = request(&paths, Command::VaultList, from_stdin)
                        .await?
                        .vaults()?;
                    for vault in &vaults {
                        println!("{}", vault_line(vault));
                    }
                }
                VaultCommand::Rename { old, new } => {
                    let command = Command::VaultRename {
                        vault: old.clone(),
                        name: new,
                    };
                    let vault = request(&paths, command, from_stdin).await?.vault()?;
                    println!("renamed {old} to {}", vault.name);
                }
                VaultCommand::ConfirmReinstated { device } => {
                    let command = Command::VaultConfirmReinstated { vault, device };
                    let vault = request(&paths, command, from_stdin).await?.vault()?;
                    println!("{} is no longer parked", vault.name);
                }
                VaultCommand::Default { name } => {
                    let command = Command::VaultDefault { vault: name };
                    let vault = request(&paths, command, from_stdin).await?.vault()?;
                    println!("default vault {}", vault.name);
                }
                VaultCommand::Leave { force, yes } => {
                    leave_vault(&paths, vault, force, yes, from_stdin).await?;
                }
            }
        }
        Commands::Unlock { timeout } => {
            let timeout_secs = match timeout {
                Some(text) => Some(config::parse_timeout(&text)?.map_or(0, |d| d.as_secs().max(1))),
                None => None,
            };
            let status = client::ensure_running(&paths).await?;
            if !status.initialized {
                bail!("this device is not set up; run `deadbolt init` or `deadbolt join`");
            }
            if status.unlocked && timeout_secs.is_none() {
                println!("unlocked");
                return Ok(ExitCode::SUCCESS);
            }
            let migrated = unlock(&paths, timeout_secs, from_stdin).await?;
            // DELETABLE(v1-migrate)
            migrate::print(&migrated, false)?;
            println!("unlocked");
        }
        Commands::Status { json } => remote::status(&paths, vault, json, from_stdin).await?,
        Commands::Remote(command) => remote::remote(&paths, vault, command, from_stdin).await?,
        Commands::Recover(args) => remote::recover(&paths, args, from_stdin).await?,
        Commands::Recovery(command) => remote::recovery(&paths, vault, command, from_stdin).await?,
        Commands::Lock => {
            client::ensure_running(&paths).await?;
            client::simple(&paths, Command::Lock).await?;
            println!("locked");
        }
        Commands::Debug(DebugCommand::Whoami { json }) => caller::whoami(&paths, json).await?,
        Commands::Activity { since, limit, json } => {
            caller::activity(&paths, since, limit, json, from_stdin).await?;
        }
        Commands::Debug(DebugCommand::Approve {
            deny,
            count,
            choose,
        }) => {
            debug::approve(&paths, deny, count, choose).await?;
        }
        Commands::Debug(DebugCommand::Watch) => {
            client::ensure_running(&paths).await?;
            let mut changes = deadbolt_client::watch(&paths, false).await?;
            while let Some(change) = changes.next().await? {
                println!("{}", serde_json::to_string(&change)?);
            }
        }
        Commands::Sync => {
            client::ensure_running(&paths).await?;
            let peers = request(&paths, Command::Sync { vault }, from_stdin)
                .await?
                .sync()?;
            if peers.is_empty() {
                eprintln!("no other devices");
                return Ok(ExitCode::SUCCESS);
            }
            for peer in &peers {
                let result = match &peer.error {
                    None => format!("ok sent {} received {}", peer.sent, peer.received),
                    Some(error) => format!("error: {error}"),
                };
                println!(
                    "{}\t{}\t{result}",
                    device_name(&peer.device),
                    short(&peer.device.id)
                );
            }
            if peers.iter().all(|peer| peer.error.is_some()) {
                return Ok(ExitCode::FAILURE);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn setup(paths: &Paths, device_name: Option<String>, from_stdin: bool) -> Result<()> {
    let passphrase = prompt::passphrase(from_stdin, true)?;
    let device_name = prompt::device_name(device_name);
    client::simple(
        paths,
        Command::Setup {
            passphrase: passphrase.into(),
            device_name,
        },
    )
    .await?;
    Ok(())
}

/// Unlocks, returning the vaults it moved from a v1 store first
/// (DELETABLE(v1-migrate): back to `Result<()>` with it).
async fn unlock(
    paths: &Paths,
    timeout_secs: Option<u64>,
    from_stdin: bool,
) -> Result<Vec<crate::protocol::MigratedVault>> {
    if can_try_quick_unlock(from_stdin)
        && let Some(status) = client::status(paths).await
        && (!status.unlocked || timeout_secs.is_some())
    {
        if status.quick_unlock_ready {
            match client::simple(paths, Command::UnlockBiometric { timeout_secs }).await {
                Ok(_) => return Ok(Vec::new()),
                Err(err) => {
                    if std::io::stderr().is_terminal() {
                        if let Some(after) = client::status(paths).await
                            && after.quick_unlock_reset
                        {
                            eprintln!("{}", quick_unlock_reset_line(&after));
                        } else if err.code() != Some(ErrorCode::Cancelled) {
                            eprintln!("{err:#}");
                        }
                    }
                }
            }
        } else if !status.unlocked && std::io::stderr().is_terminal() {
            if status.quick_unlock_reset {
                eprintln!("{}", quick_unlock_reset_line(&status));
            } else if status.unlock_method != crate::protocol::UnlockMethod::Passphrase
                && (status.touch_id_enabled || status.enclave_available)
            {
                eprintln!("Enter your passphrase once to finish setting up quick unlock.");
            }
        }
    }
    let passphrase = prompt::passphrase(from_stdin, false)?;
    let reply = client::simple(
        paths,
        Command::Unlock {
            passphrase: passphrase.into(),
            timeout_secs,
        },
    )
    .await?;
    Ok(migrate::migrated(reply))
}

fn quick_unlock_reset_line(status: &crate::protocol::Status) -> &'static str {
    match status.unlock_method {
        crate::protocol::UnlockMethod::DeviceSession => {
            "Quick unlock expired or this Mac restarted; enter your passphrase."
        }
        _ => "Touch ID was reset; enter your passphrase.",
    }
}

/// Quick unlock (Touch ID or With this Mac) is tried locally when the user did
/// not supply a passphrase via flags/env and is not connected over SSH.
fn can_try_quick_unlock(from_stdin: bool) -> bool {
    !from_stdin
        && config::env("DEADBOLT_PASSPHRASE").is_err()
        && config::env("SSH_CONNECTION").is_err()
}

/// A KeePass database's own passphrase, which is not the vault's:
/// `DEADBOLT_KDBX_PASSPHRASE`, else asked on a terminal. A database protected
/// by a key file may have no passphrase.
fn kdbx_passphrase(key_file: bool) -> Result<Zeroizing<String>> {
    let passphrase = match config::env("DEADBOLT_KDBX_PASSPHRASE") {
        Ok(value) => Zeroizing::new(value),
        Err(_) if prompt::interactive() => {
            let prompt = if key_file {
                "KeePass database passphrase (empty if it uses only a key file): "
            } else {
                "KeePass database passphrase: "
            };
            Zeroizing::new(rpassword::prompt_password(prompt)?)
        }
        // With a key file, an absent passphrase means the database is
        // protected by the key file alone.
        Err(_) if key_file => Zeroizing::new(String::new()),
        Err(_) => bail!(
            "set DEADBOLT_KDBX_PASSPHRASE to the KeePass database's passphrase, or run on a terminal"
        ),
    };
    if passphrase.is_empty() && !key_file {
        bail!("a KeePass database's passphrase cannot be empty without a key file");
    }
    Ok(passphrase)
}

/// Sends a request. If the store is locked, unlocks inline when it may
/// prompt or quick-unlock; otherwise fails with [`ErrorCode::Locked`].
pub async fn request(paths: &Paths, command: Command, from_stdin: bool) -> Result<Reply> {
    request_with(paths, command, from_stdin, &mut |event| {
        bail!("unexpected event {event:?}")
    })
    .await
}

async fn request_with(
    paths: &Paths,
    command: Command,
    from_stdin: bool,
    on_event: &mut impl FnMut(Event) -> Result<Option<Answer>>,
) -> Result<Reply> {
    match client::call(paths, command.clone(), &mut *on_event).await {
        Err(error) if client::code(&error) == Some(ErrorCode::Locked) => {
            if prompt::interactive() {
                let migrated = unlock(paths, None, from_stdin).await?;
                // DELETABLE(v1-migrate): on stderr, beside this command's output.
                migrate::print(&migrated, true)?;
                client::call(paths, command, on_event).await
            } else if can_try_quick_unlock(from_stdin)
                && client::status(paths)
                    .await
                    .is_some_and(|s| !s.unlocked && s.quick_unlock_ready)
            {
                client::simple(paths, Command::UnlockBiometric { timeout_secs: None }).await?;
                client::call(paths, command, on_event).await
            } else {
                Err(error)
            }
        }
        result => result,
    }
}

/// Runs `join`: the code and the outcome go to stdout, what to do with the
/// once it has joined, unless the request carries one.
async fn join(paths: &Paths, command: Command, from_stdin: bool) -> Result<Reply> {
    request_with(paths, command, from_stdin, &mut |event| {
        Ok(match event {
            Event::Joined {
                vault,
                inviter,
                passphrase,
            } => {
                println!("✓ joined \"{vault}\" from {}", device_name(&inviter));
                if passphrase {
                    let passphrase = prompt::new_passphrase("Passphrase for this device", "Again")?;
                    Some(Answer::passphrase(Secret::new(passphrase.as_str())))
                } else {
                    None
                }
            }
            other => bail!("unexpected event {other:?}"),
        })
    })
    .await
}

/// Runs `devices add`: the code (and, on a terminal, the QR code a phone
/// scans) to stdout, then who joined.
async fn add_device(paths: &Paths, command: Command, from_stdin: bool) -> Result<()> {
    let terminal = std::io::stdout().is_terminal();
    let (vault, device) = request_with(paths, command, from_stdin, &mut |event| {
        match event {
            Event::Code { code, .. } => {
                println!("Code: {code}");
                eprintln!("On the new device, run: deadbolt join {code}");
            }
            // The QR code is a secret too: only a terminal shows it.
            Event::QrReady(ready) if terminal => {
                let rendered = zeroize::Zeroizing::new(deadbolt_net::render_qr(
                    ready.uri.expose(),
                    deadbolt_net::QrStyle::DarkOnLight,
                )?);
                println!("{}", *rendered);
                eprintln!(
                    "Or scan it with Deadbolt on a phone. Codes work for 5 minutes. Waiting…"
                );
            }
            Event::QrReady(_) => {}
            other => bail!("unexpected event {other:?}"),
        }
        Ok(None)
    })
    .await?
    .device()?;
    println!("✓ {} joined {}", device_name(&device), vault.name);
    Ok(())
}

/// The vault `devices add` adds to when `--vault` isn't given: the only one, else
/// asked on a terminal (the default first), else an error.
async fn choose_vault(paths: &Paths, from_stdin: bool) -> Result<Option<String>> {
    let mut vaults: Vec<VaultInfo> = request(paths, Command::VaultList, from_stdin)
        .await?
        .vaults()?
        .into_iter()
        .filter(|v| v.member)
        .collect();
    if vaults.len() < 2 {
        return Ok(None);
    }
    vaults.sort_by_key(|v| !v.default);
    let names: Vec<&str> = vaults.iter().map(|v| v.name.as_str()).collect();
    if !prompt::interactive() {
        bail!(
            "this device holds several vaults ({}); choose one with --vault",
            names.join(", ")
        );
    }
    prompt::choose("Add to which vault?", &names).map(Some)
}

fn short(id: &str) -> &str {
    &id[..id.len().min(8)]
}

fn device_name(device: &DeviceInfo) -> &str {
    device.name.as_deref().unwrap_or("-")
}

fn ago(unix: u64) -> String {
    let secs = config::now().saturating_sub(unix);
    match secs {
        0..60 => format!("{secs}s ago"),
        60..3600 => format!("{}m ago", secs / 60),
        3600..86400 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86400),
    }
}

fn presence(device: &DeviceInfo) -> String {
    if device.this {
        return "this device".into();
    }
    if device.connected {
        return "connected".into();
    }
    match device.last_seen {
        Some(seen) => format!("last seen {}", ago(seen)),
        None => "never seen".into(),
    }
}

fn vault_line(vault: &VaultInfo) -> String {
    let mut line = format!("{}\t{}", vault.name, short(&vault.id));
    if vault.error.is_none() {
        line.push_str(&format!(
            "\t{} device{}",
            vault.members,
            if vault.members == 1 { "" } else { "s" }
        ));
    }
    if vault.default {
        line.push_str("\tdefault");
    }
    if let Some(error) = &vault.error {
        line.push_str(&format!("\tunavailable: {error}"));
    } else if !vault.member {
        line.push_str("\tremoved");
    }
    line
}

/// A countdown a person reads: `28799` is `7h 58m`, not `28799s`.
pub(crate) fn duration_words(secs: u64) -> String {
    let (hours, minutes, seconds) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    match (hours, minutes, seconds) {
        (0, 0, s) => format!("{s}s"),
        (0, m, 0) => format!("{m}m"),
        (0, m, s) => format!("{m}m {s}s"),
        (h, 0, _) => format!("{h}h"),
        (h, m, _) => format!("{h}h {m}m"),
    }
}
