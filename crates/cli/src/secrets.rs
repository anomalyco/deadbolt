//! `deadbolt run`, `inject` and `read` (`docs/secrets.md`): secret
//! references (`deadbolt://[vault/]item/field`) resolved by the daemon, into
//! a command's environment, a 0600 file, or printed. This side never logs,
//! echoes or passes a value on argv.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{IsTerminal, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};

use anyhow::{Context, Result, anyhow, bail};
use clap::Args;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use zeroize::Zeroizing;

use crate::broker::launch::{self, RouteSpec};
use crate::paths::Paths;
use crate::protocol::{Command, Purpose, Reference, ResolvedSecret, SCHEME, Secret};
use crate::reply::ReplyExt;
use crate::streaming::StreamingMatcher;
use crate::{client, request};

/// What a masked value becomes in a command's output.
pub const CONCEALED: &[u8] = b"<concealed by deadbolt>";
/// Values shorter than this aren't masked: replacing every "a" or "42" in
/// the output would wreck it and hide nothing worth hiding.
const MIN_MASKED: usize = 3;

#[derive(Args)]
pub struct RunArgs {
    /// Set NAME to the value REF names (deadbolt://[vault/]item/field);
    /// repeat for more.
    #[arg(long = "env", value_name = "NAME=REF")]
    env: Vec<String>,
    /// Read NAME=VALUE lines from FILE (`#` comments, `export`, quotes):
    /// values that are references are resolved, others set as they are.
    #[arg(long, value_name = "FILE")]
    env_file: Vec<PathBuf>,
    /// Don't conceal the values in the command's output. Masking makes the
    /// command's stdout and stderr pipes, so it sees no terminal (no
    /// colors or full-screen UIs, and its pager may change); --no-mask
    /// leaves them on the terminal.
    #[arg(long)]
    no_mask: bool,
    /// Serve each --route through a broker on 127.0.0.1 that holds the real
    /// secrets: the command gets placeholders and the broker's URL, never a
    /// value, and only processes inside this run can use them
    /// (docs/broker.md).
    #[arg(long, requires = "route")]
    broker: bool,
    /// With --broker: ALIAS=URL[,KEY=VALUE…]. Requests to
    /// $DEADBOLT_BROKER_URL/ALIAS/… go to URL/… with the secret. Keys:
    /// bearer=REF with env=NAME (and header=NAME for a bare header like
    /// x-api-key), or sigv4=REGION/SERVICE with access-key=REF,
    /// secret-key=REF and session-token=REF; base-env=NAME for the route's
    /// URL; method=, prefix= and glob= (each repeatable) to scope it;
    /// max-body=BYTES.
    #[arg(long, value_name = "ALIAS=URL[,…]", requires = "broker")]
    route: Vec<String>,
    /// The command and its arguments, after `--`.
    #[arg(last = true, required = true, value_name = "COMMAND")]
    command: Vec<OsString>,
}

#[derive(Args)]
pub struct InjectArgs {
    /// The template, with `{{ deadbolt://… }}` where values go (default:
    /// stdin).
    #[arg(short = 'i', long = "in-file", value_name = "FILE")]
    input: Option<PathBuf>,
    /// Where to write (default: stdout, which counts as reading the values,
    /// in Activity). Written 0600, replacing it only if
    /// `deadbolt inject` wrote it and it hasn't changed since.
    #[arg(short = 'o', long = "out-file", value_name = "FILE")]
    output: Option<PathBuf>,
    /// Replace the output file whoever wrote it.
    #[arg(short, long)]
    force: bool,
}

#[derive(Args)]
pub struct ReadArgs {
    /// deadbolt://[vault/]item/field
    reference: String,
    /// Don't print a newline after the value.
    #[arg(short, long)]
    no_newline: bool,
}

/// An environment variable's value: a reference to resolve, or as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EnvValue {
    Reference(String),
    Literal(Zeroizing<String>),
}

impl EnvValue {
    fn of(value: &str) -> Result<Self> {
        if value.trim_start().starts_with(SCHEME) {
            Reference::parse(value).map_err(|e| anyhow!(e))?;
            Ok(Self::Reference(value.trim().to_string()))
        } else {
            Ok(Self::Literal(Zeroizing::new(value.to_string())))
        }
    }
}

fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name.contains(['=', '\0']) || name.chars().any(char::is_whitespace) {
        bail!("{name:?} isn't an environment variable name");
    }
    Ok(())
}

/// The `NAME=VALUE` lines of an env file, values unquoted. Errors name the
/// line, never its value.
fn env_file(text: &str, file: &Path) -> Result<Vec<(String, EnvValue)>> {
    let mut vars = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(line);
        let Some((name, value)) = line.split_once('=') else {
            bail!("{}:{}: not NAME=VALUE", file.display(), n + 1);
        };
        let name = name.trim();
        check_name(name).with_context(|| format!("{}:{}", file.display(), n + 1))?;
        let value = value.trim();
        let value = match value.as_bytes() {
            [q @ (b'"' | b'\''), .., last] if last == q && value.len() >= 2 => {
                &value[1..value.len() - 1]
            }
            _ => value,
        };
        let value = EnvValue::of(value).with_context(|| format!("{}:{}", file.display(), n + 1))?;
        vars.push((name.to_string(), value));
    }
    Ok(vars)
}

/// Vault passphrase env var: never resolved as a reference and always scrubbed
/// from child processes.
const PASSPHRASE_ENV: &str = "DEADBOLT_PASSPHRASE";

fn collect_inherited_refs(
    env_vars: impl IntoIterator<Item = (OsString, OsString)>,
    vars: &mut IndexMap<String, EnvValue>,
) -> Result<()> {
    for (name, value) in env_vars {
        let (Some(name), Some(value)) = (name.to_str(), value.to_str()) else {
            continue;
        };
        if name.eq_ignore_ascii_case(PASSPHRASE_ENV) {
            continue;
        }
        if value.trim_start().starts_with(SCHEME) {
            let value =
                EnvValue::of(value).with_context(|| format!("the environment variable {name}"))?;
            vars.insert(name.to_string(), value);
        }
    }
    Ok(())
}

/// The command's environment changes, later ones winning: inherited
/// variables whose value is a reference, then `--env-file`s, then `--env`.
fn environment(args: &RunArgs) -> Result<IndexMap<String, EnvValue>> {
    let mut vars: IndexMap<String, EnvValue> = IndexMap::new();
    collect_inherited_refs(std::env::vars_os(), &mut vars)?;
    for file in &args.env_file {
        let text = Zeroizing::new(
            std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?,
        );
        for (name, value) in env_file(&text, file)? {
            vars.insert(name, value);
        }
    }
    for pair in &args.env {
        let Some((name, value)) = pair.split_once('=') else {
            bail!("--env takes NAME=deadbolt://vault/item/field");
        };
        check_name(name)?;
        // Never echo a value that isn't a reference: it may be a secret.
        if !value.trim_start().starts_with(SCHEME) {
            bail!("--env {name}: the value isn't a deadbolt:// reference");
        }
        let reference = Reference::parse(value).map_err(|e| anyhow!("--env {name}: {e}"))?;
        vars.insert(name.to_string(), EnvValue::Reference(reference.to_string()));
    }
    Ok(vars)
}

/// The values `refs` name, from the daemon, by reference.
async fn resolve(
    paths: &Paths,
    refs: Vec<String>,
    purpose: Purpose,
    from_stdin: bool,
) -> Result<HashMap<String, ResolvedSecret>> {
    for reference in &refs {
        Reference::parse(reference).map_err(|e| anyhow!(e))?;
    }
    if refs.is_empty() {
        return Ok(HashMap::new());
    }
    client::ensure_running(paths).await?;
    let command = Command::Resolve {
        refs: refs.clone(),
        purpose,
    };
    let secrets = request(paths, command, from_stdin).await?.secrets()?;
    if secrets.len() != refs.len() {
        bail!(
            "the daemon answered {} of {} references",
            secrets.len(),
            refs.len()
        );
    }
    Ok(refs.into_iter().zip(secrets).collect())
}

/// Replaces secret values in a stream with [`CONCEALED`], as they pass:
/// each value, its URL encoding and its base64. A value split across reads
/// is held back until the next read says whether it completes, so output
/// flows unless its tail could be the start of a value.
pub struct Masker {
    matcher: StreamingMatcher,
}

pub(crate) fn url_encoded(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// `text` with each `%XX` escape's hex in lower case: servers and clients
/// write either case, and a secret masked in one must be masked in the other.
fn lower_escapes(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            out.push(b'%');
            out.push(bytes[i + 1].to_ascii_lowercase());
            out.push(bytes[i + 2].to_ascii_lowercase());
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

impl Masker {
    pub fn new<'a>(values: impl IntoIterator<Item = &'a str>) -> Self {
        let mut patterns: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        for value in values {
            if value.len() < MIN_MASKED {
                continue;
            }
            let url = url_encoded(value);
            let forms = [
                Zeroizing::new(value.as_bytes().to_vec()),
                Zeroizing::new(url.as_bytes().to_vec()),
                // %2F and %2f are the same escape: mask either case.
                Zeroizing::new(lower_escapes(&url)),
                Zeroizing::new(
                    data_encoding::BASE64_NOPAD
                        .encode(value.as_bytes())
                        .into_bytes(),
                ),
            ];
            for form in forms {
                if !patterns.contains(&form) {
                    patterns.push(form);
                }
            }
        }
        Masker {
            matcher: StreamingMatcher::new(patterns),
        }
    }

    /// What of `chunk` (after what was held) can be written now.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.matcher
            .push(chunk, |out, _| out.extend_from_slice(CONCEALED))
    }

    /// Whether output is held back, waiting for the next read.
    pub fn holding(&self) -> bool {
        self.matcher.holding()
    }

    /// The rest, at the end of the stream (or after a quiet spell).
    pub fn finish(&mut self) -> Vec<u8> {
        self.matcher
            .finish(|out, _| out.extend_from_slice(CONCEALED))
    }
}

/// How long held-back output waits for the rest of a value before it goes
/// out as it is: a prompt ending in what could start a value mustn't stall.
const QUIET: std::time::Duration = std::time::Duration::from_millis(100);

/// Copies `from` to `to`, masked, flushing as it goes.
async fn pump(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    mut masker: Option<Masker>,
) -> std::io::Result<()> {
    let mut buf = Zeroizing::new(vec![0u8; 16 * 1024]);
    loop {
        let holding = masker.as_ref().is_some_and(Masker::holding);
        let n = if holding {
            match tokio::time::timeout(QUIET, from.read(&mut buf)).await {
                Ok(read) => read?,
                Err(_) => {
                    // Quiet: write what was held. A value written in pieces
                    // further apart than this may show.
                    if let Some(m) = &mut masker {
                        to.write_all(&m.finish()).await?;
                        to.flush().await?;
                    }
                    continue;
                }
            }
        } else {
            from.read(&mut buf).await?
        };
        let out = match (&mut masker, n) {
            (Some(m), 0) => m.finish(),
            (Some(m), n) => m.push(&buf[..n]),
            (None, 0) => Vec::new(),
            (None, n) => buf[..n].to_vec(),
        };
        to.write_all(&out).await?;
        to.flush().await?;
        if n == 0 {
            return Ok(());
        }
    }
}

/// Hardens this process before holding any secret in memory.
pub(crate) fn harden(label: &str) {
    // No core dump, not dumpable (Linux), no debugger (macOS, release builds).
    // The command gets none of it but the core limit: Linux resets dumpable on
    // its `execve`, macOS drops `PT_DENY_ATTACH` on the fork.
    let hardening = deadbolt_os::mem::harden_process(deadbolt_os::mem::HardeningOptions {
        deny_debugger: !cfg!(any(debug_assertions, test)),
        gui: false,
    });
    for (protection, outcome) in hardening.failures() {
        tracing::warn!("{label}: {protection}: {outcome}");
    }
}

/// Populates route placeholder env vars into `vars` and returns the
/// deduplicated references needed by `vars` and `routes`.
pub(crate) fn route_env_vars(
    routes: &[RouteSpec],
    vars: &mut IndexMap<String, EnvValue>,
) -> Vec<String> {
    let inherited = |name: &str| crate::config::env(name).is_ok() || vars.contains_key(name);
    let placeholders: Vec<(String, String)> = routes
        .iter()
        .flat_map(|route| route.placeholders(inherited))
        .collect();
    for (name, value) in placeholders {
        vars.insert(name, EnvValue::Literal(Zeroizing::new(value)));
    }
    let mut refs: Vec<String> = Vec::new();
    let route_refs = routes.iter().flat_map(RouteSpec::refs);
    for r in vars
        .values()
        .filter_map(|value| match value {
            EnvValue::Reference(r) => Some(r),
            EnvValue::Literal(_) => None,
        })
        .chain(route_refs)
    {
        if !refs.contains(r) {
            refs.push(r.clone());
        }
    }
    refs
}

/// Pairs resolved secrets back with their requested reference URIs.
pub(crate) fn by_reference(
    refs: Vec<String>,
    secrets: Vec<ResolvedSecret>,
) -> Result<HashMap<String, ResolvedSecret>> {
    if secrets.len() != refs.len() {
        bail!(
            "daemon returned {} secrets for {} references",
            secrets.len(),
            refs.len()
        );
    }
    Ok(refs.into_iter().zip(secrets).collect())
}

/// Taints this process tree, starts the local broker (if `routes` is
/// non-empty), drops broker-only secrets from memory, supervises the child,
/// stops the broker, and ends the taint.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn broker_and_supervise(
    paths: &Paths,
    routes: &[RouteSpec],
    program: &OsString,
    rest: &[OsString],
    vars: &mut IndexMap<String, EnvValue>,
    mut values: HashMap<String, ResolvedSecret>,
    mask: bool,
    from_stdin: bool,
) -> Result<ExitCode> {
    // From here until the command exits, this process and everything it
    // starts get nothing from the daemon (`daemon/taint.rs`). Registering
    // before the spawn leaves the command no moment untainted.
    let run = taint(paths, from_stdin).await?;
    let result = async {
        // The broker is started after the taint, so it and the command are
        // both inside the run; its root is this process.
        let mut unset: Vec<&str> = Vec::new();
        let broker = if routes.is_empty() {
            None
        } else {
            let running = launch::launch(launch::config(routes, &values)?).await?;
            // The broker has its secrets now. Those only it uses go: the
            // command never sees them, so its output can't hold them, and
            // they aren't left in this process to mask.
            only_in_env(&mut values, vars);
            let url = format!("http://127.0.0.1:{}", running.port);
            vars.insert(
                launch::BROKER_URL.to_string(),
                EnvValue::Literal(Zeroizing::new(url)),
            );
            for (name, url) in routes.iter().filter_map(|r| r.base_url(running.port)) {
                vars.insert(name, EnvValue::Literal(Zeroizing::new(url)));
            }
            unset.extend(routes.iter().flat_map(|r| r.unset()));
            Some(running)
        };
        let result = supervise(program, rest, vars, &unset, values, mask).await;
        if let Some(broker) = broker {
            broker.stop().await;
        }
        result
    }
    .await;
    let untaint = Command::RunUntaint { run };
    if let Err(error) = request(paths, untaint, from_stdin).await {
        // The daemon drops the run itself once this process is gone.
        tracing::debug!("ending the run: {error:#}");
    }
    result
}

/// `deadbolt run`: resolves the references, runs the command with them in
/// its environment and exits with its code (128 + the signal if one ended
/// it).
pub async fn run(paths: &Paths, args: RunArgs, from_stdin: bool) -> Result<ExitCode> {
    harden("deadbolt run");
    let mut vars = environment(&args)?;
    let routes = args
        .route
        .iter()
        .map(|route| RouteSpec::parse(route))
        .collect::<Result<Vec<_>>>()?;
    let refs = route_env_vars(&routes, &mut vars);
    let values = resolve(paths, refs, Purpose::Run, from_stdin).await?;
    let (program, rest) = args
        .command
        .split_first()
        .context("name a command to run after --")?;
    broker_and_supervise(
        paths,
        &routes,
        program,
        rest,
        &mut vars,
        values,
        !args.no_mask,
        from_stdin,
    )
    .await
}

/// Drops (and so wipes) the values no variable in `vars` references.
fn only_in_env(values: &mut HashMap<String, ResolvedSecret>, vars: &IndexMap<String, EnvValue>) {
    values.retain(|reference, _| {
        vars.values()
            .any(|value| matches!(value, EnvValue::Reference(r) if r == reference))
    });
}

/// Registers this process as a run's (`run-taint`); the id ends it.
async fn taint(paths: &Paths, from_stdin: bool) -> Result<Secret> {
    client::ensure_running(paths).await?;
    let run = request(paths, Command::RunTaint, from_stdin)
        .await?
        .run_tainted()?;
    Ok(run)
}

fn build_child_command(
    program: &OsString,
    rest: &[OsString],
    vars: &IndexMap<String, EnvValue>,
    unset: &[&str],
    values: &HashMap<String, ResolvedSecret>,
    mask: bool,
) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(program);
    command.args(rest).stdin(Stdio::inherit());
    for name in unset {
        command.env_remove(name);
    }
    for (name, value) in vars {
        match value {
            EnvValue::Reference(r) => {
                command.env(name, values[r].value.expose());
            }
            EnvValue::Literal(value) => {
                command.env(name, value.as_str());
            }
        }
    }
    command.env_remove(PASSPHRASE_ENV);
    if mask {
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
    }
    command
}

/// Runs the command with `vars` set, masking `values` in its output, and
/// returns its exit code.
async fn supervise(
    program: &OsString,
    rest: &[OsString],
    vars: &IndexMap<String, EnvValue>,
    unset: &[&str],
    values: HashMap<String, ResolvedSecret>,
    mask: bool,
) -> Result<ExitCode> {
    let mut command = build_child_command(program, rest, vars, unset, &values, mask);
    let masker = || mask.then(|| Masker::new(values.values().map(|s| s.value.expose())));
    let mut child = command
        .spawn()
        .with_context(|| format!("running {}", program.to_string_lossy()))?;
    drop(command);
    let out = child
        .stdout
        .take()
        .map(|from| tokio::spawn(pump(from, tokio::io::stdout(), masker())));
    let err = child
        .stderr
        .take()
        .map(|from| tokio::spawn(pump(from, tokio::io::stderr(), masker())));
    drop(values);

    #[cfg(unix)]
    let forwarding = {
        // Signals go on to the command. From a terminal, Ctrl-C and Ctrl-\
        // already reached it (it shares our process group): sending them again
        // would make it see two.
        let terminal = std::io::stdin().is_terminal();
        let mut forwarding = Vec::new();
        if let Some(pid) = child
            .id()
            .and_then(|pid| rustix::process::Pid::from_raw(pid as i32))
        {
            use rustix::process::Signal;
            for (kind, sig, from_terminal) in [
                (SignalKind::terminate(), Signal::TERM, false),
                (SignalKind::hangup(), Signal::HUP, false),
                (SignalKind::user_defined1(), Signal::USR1, false),
                (SignalKind::user_defined2(), Signal::USR2, false),
                (SignalKind::interrupt(), Signal::INT, true),
                (SignalKind::quit(), Signal::QUIT, true),
            ] {
                let mut stream = signal(kind)?;
                let skip = terminal && from_terminal;
                forwarding.push(AbortOnDrop(tokio::spawn(async move {
                    while stream.recv().await.is_some() {
                        if !skip && let Err(error) = rustix::process::kill_process(pid, sig) {
                            // It has exited, and is about to be reaped.
                            tracing::debug!("forwarding a signal: {error}");
                        }
                    }
                })));
            }
        }
        forwarding
    };
    #[cfg(windows)]
    let _job = {
        let job = deadbolt_os::process::JobObject::new_kill_on_close().ok();
        if let (Some(job), Some(pid)) = (job.as_ref(), child.id())
            && let Err(error) = job.assign_pid(pid)
        {
            tracing::debug!("assigning child pid {pid} to Job Object: {error}");
        }
        job
    };
    #[cfg(windows)]
    let _ctrl_c = AbortOnDrop(tokio::spawn(async move {
        // Keep `deadbolt` alive while Ctrl-C propagates to the console child so
        // the child can exit cleanly and report `STATUS_CONTROL_C_EXIT` (130).
        let _ctrl = tokio::signal::ctrl_c().await;
    }));
    let status = child.wait().await?;
    #[cfg(unix)]
    drop(forwarding);
    #[cfg(windows)]
    drop(_ctrl_c);
    for task in [out, err].into_iter().flatten() {
        drop(task.await);
    }
    #[cfg(unix)]
    let exit_u8 = {
        let code = match (status.code(), status.signal()) {
            (Some(code), _) => code,
            (None, Some(signal)) => 128 + signal,
            (None, None) => 1,
        };
        code.clamp(0, 255) as u8
    };
    #[cfg(windows)]
    let exit_u8 = map_windows_exit_code(status.code());
    #[cfg(not(any(unix, windows)))]
    let exit_u8 = map_windows_exit_code(status.code());
    Ok(ExitCode::from(exit_u8))
}

/// Maps a Windows child exit code (`i32`) to a process `ExitCode` byte without
/// clamping negative NTSTATUS codes (like `0xC0000005` crash or `0xC000013A`
/// Ctrl-C) down to `0` (success!).
#[cfg_attr(
    all(unix, not(test)),
    expect(dead_code, reason = "Windows exit mapping tested on all platforms")
)]
fn map_windows_exit_code(code: Option<i32>) -> u8 {
    const STATUS_CONTROL_C_EXIT: u32 = 0xC000_013A;
    match code {
        None => 1,
        Some(0) => 0,
        Some(c) if (c as u32) == STATUS_CONTROL_C_EXIT => 130,
        Some(c) if (1..=255).contains(&c) => c as u8,
        Some(c) => (c as u8).max(1),
    }
}

/// Aborts a task when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A template, split at its `{{ deadbolt://… }}` references.
#[derive(Debug, PartialEq, Eq)]
enum Part<'a> {
    Text(&'a str),
    Reference(String),
}

fn template(text: &str) -> Result<Vec<Part<'_>>> {
    let mut parts = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let inner = &rest[start + 2..];
        let Some(end) = inner.find("}}") else {
            if inner.trim_start().starts_with(SCHEME) {
                bail!("a {{{{ deadbolt://… reference isn't closed with }}}}");
            }
            break;
        };
        let content = inner[..end].trim();
        if content.starts_with(SCHEME) {
            let reference = Reference::parse(content).map_err(|e| anyhow!(e))?;
            parts.push(Part::Text(&rest[..start]));
            parts.push(Part::Reference(reference.to_string()));
        } else if content.contains(SCHEME) {
            bail!(
                "a {{{{ … }}}} holds a deadbolt:// reference beside other text; a reference must be all of it: {{{{ deadbolt://vault/item/field }}}}"
            );
        } else {
            // Another templating language's: left as it is.
            parts.push(Part::Text(&rest[..start + 2 + end + 2]));
        }
        rest = &inner[end + 2..];
    }
    parts.push(Part::Text(rest));
    parts.retain(|p| *p != Part::Text(""));
    Ok(parts)
}

/// A file `deadbolt inject` wrote, as it left it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Written {
    path: PathBuf,
    dev: u64,
    ino: u64,
    #[serde(default)]
    file_id: Option<[u8; 16]>,
    len: u64,
    mtime_ns: i128,
}

impl Written {
    fn of(path: &Path, meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let (dev, ino, file_id, mtime_ns) = (
            meta.dev(),
            meta.ino(),
            None,
            i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
        );
        #[cfg(windows)]
        let (dev, ino, file_id, mtime_ns) = {
            let (dev, ino, file_id) = match deadbolt_os::fs::file_id_no_follow(path) {
                Ok(id) => {
                    let low = u64::from_le_bytes([
                        id.file_id[0],
                        id.file_id[1],
                        id.file_id[2],
                        id.file_id[3],
                        id.file_id[4],
                        id.file_id[5],
                        id.file_id[6],
                        id.file_id[7],
                    ]);
                    (id.volume_serial, low, Some(id.file_id))
                }
                Err(_) => (0, 0, None),
            };
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos() as i128);
            (dev, ino, file_id, mtime_ns)
        };
        #[cfg(not(any(unix, windows)))]
        let (dev, ino, file_id, mtime_ns) = (0, 0, None, 0);
        Written {
            path: path.to_path_buf(),
            dev,
            ino,
            file_id,
            len: meta.len(),
            mtime_ns,
        }
    }
}

/// The most files remembered.
const MAX_WRITTEN: usize = 256;

/// Where `deadbolt inject` remembers what it wrote: no values, only each
/// file's identity, size and time.
fn written_list(paths: &Paths) -> PathBuf {
    paths.data.join("injected.json")
}

fn read_written(paths: &Paths) -> Vec<Written> {
    let list = written_list(paths);
    let read = std::fs::read(&list)
        .map_err(|e| (e.kind() != std::io::ErrorKind::NotFound).then(|| e.to_string()))
        .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|e| Some(e.to_string())));
    match read {
        Ok(written) => written,
        Err(None) => Vec::new(),
        Err(Some(error)) => {
            eprintln!(
                "warning: {} is unreadable ({error}); existing outputs count as not written by inject: delete it, or pass --force",
                list.display()
            );
            Vec::new()
        }
    }
}

/// The output path, its directory resolved, so one file has one name.
fn canonical_output(path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .with_context(|| format!("{} isn't a file name", path.display()))?;
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let dir = dir
        .canonicalize()
        .with_context(|| format!("finding {}", dir.display()))?;
    Ok(dir.join(name))
}

/// Writes `text` to `out`, 0600, replacing a file only if inject wrote it
/// (and it is unchanged since) or with `force`.
fn write_output(paths: &Paths, out: &Path, text: &[u8], force: bool) -> Result<()> {
    let path = canonical_output(out)?;
    let mut written = read_written(paths);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            let ours = written.contains(&Written::of(&path, &meta));
            if !force && !ours {
                bail!(
                    "{} exists and wasn't written by `deadbolt inject` (or changed since): pass --force to replace it",
                    out.display()
                );
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("checking {}", out.display())),
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    #[cfg(windows)]
    {
        let (mut file, tmp) = deadbolt_os::fs::create_private_temp_file(dir, ".deadbolt-inject-")
            .with_context(|| format!("writing in {}", dir.display()))?;
        let written_out = (|| -> Result<()> {
            file.write_all(text)?;
            deadbolt_os::fs::sync_file(&file)?;
            drop(file);
            deadbolt_os::fs::replace_file_atomic(&tmp, &path)
                .with_context(|| format!("writing {}", out.display()))
        })();
        if written_out.is_err() {
            let _removed = deadbolt_os::fs::delete_posix(&tmp);
        }
        written_out?;
    }
    #[cfg(not(windows))]
    {
        let mut builder = tempfile::Builder::new();
        builder.prefix(".deadbolt-inject");
        #[cfg(unix)]
        builder.permissions(std::fs::Permissions::from_mode(0o600));
        let mut file = builder
            .tempfile_in(dir)
            .with_context(|| format!("writing in {}", dir.display()))?;
        file.write_all(text)?;
        file.as_file().sync_all()?;
        file.persist(&path)
            .map_err(|e| e.error)
            .with_context(|| format!("writing {}", out.display()))?;
    }
    let meta = std::fs::symlink_metadata(&path)?;
    written.retain(|w| w.path != path);
    written.push(Written::of(&path, &meta));
    let excess = written.len().saturating_sub(MAX_WRITTEN);
    written.drain(..excess);
    let list = written_list(paths);
    let list_dir = list.parent().unwrap_or(Path::new("."));
    #[cfg(windows)]
    {
        deadbolt_os::fs::create_private_dir_all(list_dir)?;
        let (mut record, tmp) = deadbolt_os::fs::create_private_temp_file(list_dir, ".injected-")?;
        let saved = (|| -> Result<()> {
            record.write_all(&serde_json::to_vec(&written)?)?;
            deadbolt_os::fs::sync_file(&record)?;
            drop(record);
            deadbolt_os::fs::replace_file_atomic(&tmp, &list)?;
            Ok(())
        })();
        if saved.is_err() {
            let _removed = deadbolt_os::fs::delete_posix(&tmp);
        }
        saved?;
    }
    #[cfg(not(windows))]
    {
        if let Some(dir) = list.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut record = tempfile::Builder::new()
            .prefix(".injected")
            .tempfile_in(list_dir)?;
        record.write_all(&serde_json::to_vec(&written)?)?;
        record.persist(&list).map_err(|e| e.error)?;
    }
    Ok(())
}

/// `deadbolt inject`: the template with each reference's value in place.
pub async fn inject(paths: &Paths, args: InjectArgs, from_stdin: bool) -> Result<()> {
    let text = Zeroizing::new(match &args.input {
        Some(file) if file.as_os_str() != "-" => {
            std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?
        }
        _ => {
            if std::io::stdin().is_terminal() {
                bail!("pass the template with -i, or pipe it on stdin");
            }
            if from_stdin {
                bail!("--passphrase-stdin cannot be used when the template comes from stdin");
            }
            std::io::read_to_string(std::io::stdin().lock())?
        }
    });
    let parts = template(&text)?;
    let mut refs: Vec<String> = Vec::new();
    for part in &parts {
        if let Part::Reference(r) = part
            && !refs.contains(r)
        {
            refs.push(r.clone());
        }
    }
    // Written to stdout, the values go to whoever runs this: that's a read.
    let to_stdout = args.output.as_ref().is_none_or(|f| f.as_os_str() == "-");
    let purpose = if to_stdout {
        Purpose::Read
    } else {
        Purpose::Inject
    };
    let values = resolve(paths, refs, purpose, from_stdin).await?;
    // A file field is written out whole and decoded, so it must be all of
    // the template (whitespace around it aside).
    if let Some(file) = values.values().find(|v| v.file) {
        let alone: Vec<&Part> = parts
            .iter()
            .filter(|p| !matches!(p, Part::Text(t) if t.trim().is_empty()))
            .collect();
        let [Part::Reference(r)] = alone.as_slice() else {
            bail!(
                "{} › {} is a file: a template can hold it only as its one reference, {{{{ deadbolt://… }}}} and nothing else",
                file.title,
                file.field
            );
        };
        let bytes = deadbolt_client::file::contents(values[r].value.expose())?;
        match &args.output {
            Some(path) if path.as_os_str() != "-" => {
                write_output(paths, path, &bytes, args.force)?;
            }
            _ => bail!("a file is written only to -o FILE"),
        }
        return Ok(());
    }
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    for part in &parts {
        match part {
            Part::Text(text) => out.push_str(text),
            Part::Reference(r) => out.push_str(values[r].value.expose()),
        }
    }
    match &args.output {
        Some(file) if file.as_os_str() != "-" => {
            write_output(paths, file, out.as_bytes(), args.force)?;
        }
        _ => {
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(out.as_bytes())?;
            stdout.flush()?;
        }
    }
    Ok(())
}

/// `deadbolt read`: prints one value.
pub async fn read(paths: &Paths, args: ReadArgs, from_stdin: bool) -> Result<()> {
    let reference = Reference::parse(&args.reference)
        .map_err(|e| anyhow!(e))?
        .to_string();
    let values = resolve(paths, vec![reference.clone()], Purpose::Read, from_stdin).await?;
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(values[&reference].value.expose().as_bytes())?;
    if !args.no_newline {
        stdout.write_all(b"\n")?;
    }
    stdout.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A secret only `--route` names goes to the broker and no further:
    /// `deadbolt run` keeps (and masks) only what the command's variables use.
    #[test]
    fn windows_exit_code_mapping_never_clamps_negative_ntstatus_to_zero() {
        assert_eq!(map_windows_exit_code(Some(0)), 0);
        assert_eq!(map_windows_exit_code(Some(1)), 1);
        assert_eq!(map_windows_exit_code(Some(42)), 42);
        assert_eq!(map_windows_exit_code(Some(255)), 255);
        assert_eq!(map_windows_exit_code(Some(256)), 1);
        assert_eq!(map_windows_exit_code(None), 1);
        // STATUS_CONTROL_C_EXIT (0xC000013A) -> 130
        assert_eq!(map_windows_exit_code(Some(0xC000_013A_u32 as i32)), 130);
        // STATUS_ACCESS_VIOLATION (0xC0000005) -> non-zero (never 0!)
        assert_ne!(map_windows_exit_code(Some(0xC000_0005_u32 as i32)), 0);
        // Negative NTSTATUS whose low byte is 0x00 -> 1 (never 0!)
        assert_eq!(map_windows_exit_code(Some(0xC000_0100_u32 as i32)), 1);
    }

    #[test]
    fn secrets_only_the_broker_uses_are_dropped() {
        let secret = |value: &str| ResolvedSecret {
            vault: "v".into(),
            item: "i".into(),
            title: "t".into(),
            field: "f".into(),
            value: Secret::new(value),
            file: false,
        };
        let mut values: HashMap<String, ResolvedSecret> = [
            ("deadbolt://v/env/f", "env-secret-0123"),
            ("deadbolt://v/both/f", "both-secret-0123"),
            ("deadbolt://v/route/f", "route-secret-0123"),
        ]
        .into_iter()
        .map(|(r, v)| (r.to_string(), secret(v)))
        .collect();
        let mut vars = IndexMap::new();
        for (name, reference) in [("A", "deadbolt://v/env/f"), ("B", "deadbolt://v/both/f")] {
            vars.insert(name.to_string(), EnvValue::Reference(reference.into()));
        }
        vars.insert(
            "API_KEY".into(),
            EnvValue::Literal(Zeroizing::new("db_ph_placeholder".into())),
        );
        only_in_env(&mut values, &vars);
        let mut kept: Vec<&str> = values.keys().map(String::as_str).collect();
        kept.sort_unstable();
        assert_eq!(kept, ["deadbolt://v/both/f", "deadbolt://v/env/f"]);
        let mut masker = Masker::new(values.values().map(|s| s.value.expose()));
        let mut out = masker.push(b"route-secret-0123 env-secret-0123");
        out.extend(masker.finish());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "route-secret-0123 <concealed by deadbolt>"
        );
    }

    fn masked(values: &[&str], chunks: &[&str]) -> String {
        let mut masker = Masker::new(values.iter().copied());
        let mut out = Vec::new();
        for chunk in chunks {
            out.extend(masker.push(chunk.as_bytes()));
        }
        out.extend(masker.finish());
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn values_are_concealed_even_split_across_reads() {
        let c = "<concealed by deadbolt>";
        assert_eq!(masked(&["hunter2"], &["pw=hunter2\n"]), format!("pw={c}\n"));
        // Split at every point, and byte by byte.
        let text = "a hunter2 b hunter2";
        for at in 0..text.len() {
            let (one, two) = text.split_at(at);
            assert_eq!(
                masked(&["hunter2"], &[one, two]),
                format!("a {c} b {c}"),
                "split at {at}"
            );
        }
        let bytes: Vec<String> = text.chars().map(String::from).collect();
        let bytes: Vec<&str> = bytes.iter().map(String::as_str).collect();
        assert_eq!(masked(&["hunter2"], &bytes), format!("a {c} b {c}"));
        // A value inside a longer one doesn't leave the rest showing.
        assert_eq!(
            masked(&["abc", "abcdef"], &["x abc", "def y"]),
            format!("x {c} y")
        );
        assert_eq!(
            masked(&["abc", "abcdef"], &["x abc", "xy"]),
            format!("x {c}xy")
        );
        // A prefix that never completes comes out at the end.
        assert_eq!(masked(&["hunter2"], &["hunt"]), "hunt");
        // URL-encoded and base64 forms, and short values left alone.
        assert_eq!(
            masked(&["p@ss word"], &["u=p%40ss%20word"]),
            format!("u={c}")
        );
        assert_eq!(masked(&["hunter2"], &["aHVudGVyMg=="]), format!("{c}=="));
        assert_eq!(masked(&["42"], &["42 is 42"]), "42 is 42");
        // A lower-case percent escape hides the value as the upper does.
        let value = "p@ss/word";
        assert_eq!(masked(&[value], &["v=p%40ss%2Fword"]), format!("v={c}"));
        assert_eq!(masked(&[value], &["v=p%40ss%2fword"]), format!("v={c}"));
        // Split across reads, either case still never shows part of it.
        assert_eq!(
            masked(&[value], &["v=p%40ss%", "2fword tail"]),
            format!("v={c} tail")
        );
        // Output that can't be a value's start flows straight through.
        let mut masker = Masker::new(["hunter2"]);
        assert_eq!(masker.push(b"ready> "), b"ready> ");
    }

    /// Held-back output goes out after a quiet spell, so a prompt ending
    /// in what could start a value doesn't stall.
    #[tokio::test]
    async fn held_output_flushes_when_the_command_goes_quiet() {
        let (mut child, from) = tokio::io::duplex(64);
        let (to, mut seen) = tokio::io::duplex(64);
        let pumping = tokio::spawn(pump(from, to, Some(Masker::new(["hunter2"]))));
        child.write_all(b"password? hunt").await.unwrap();
        let mut got = vec![0u8; 64];
        let mut text = Vec::new();
        while text.len() < b"password? hunt".len() {
            let n = tokio::time::timeout(std::time::Duration::from_secs(2), seen.read(&mut got))
                .await
                .expect("held output never flushed")
                .unwrap();
            text.extend_from_slice(&got[..n]);
        }
        assert_eq!(text, b"password? hunt");
        drop(child);
        pumping.await.unwrap().unwrap();
    }

    #[test]
    fn env_files_and_templates_parse_without_echoing_values() {
        let file = Path::new(".env.tpl");
        let vars = env_file(
            "# comment\n\nexport TOKEN=deadbolt://personal/GitHub/token\nPLAIN = 'x y'\nQ=\"deadbolt://a/b\"\n",
            file,
        )
        .unwrap();
        assert_eq!(
            vars,
            [
                (
                    "TOKEN".to_string(),
                    EnvValue::Reference("deadbolt://personal/GitHub/token".into())
                ),
                (
                    "PLAIN".to_string(),
                    EnvValue::Literal(Zeroizing::new("x y".into()))
                ),
                (
                    "Q".to_string(),
                    EnvValue::Reference("deadbolt://a/b".into())
                ),
            ]
        );
        let error = env_file("A=1\nsecret-without-equals\n", file).unwrap_err();
        assert_eq!(error.to_string(), ".env.tpl:2: not NAME=VALUE");
        assert!(env_file("A=deadbolt://only-item\n", file).is_err());

        let parts = template(
            "a: {{ deadbolt://GitHub/token }}\nb: {{deadbolt://work/x%2Fy/k}} {{ other }}",
        )
        .unwrap();
        assert_eq!(
            parts,
            [
                Part::Text("a: "),
                Part::Reference("deadbolt://GitHub/token".into()),
                Part::Text("\nb: "),
                Part::Reference("deadbolt://work/x%2Fy/k".into()),
                Part::Text(" {{ other }}"),
            ]
        );
        assert!(template("{{ deadbolt://GitHub/token").is_err());
        assert!(template("{{ deadbolt://GitHub }}").is_err());
        assert!(template("{{ other {{ deadbolt://x/y }}").is_err());
        assert_eq!(
            template("{{ unclosed").unwrap(),
            [Part::Text("{{ unclosed")]
        );
    }

    #[test]
    fn passphrase_env_is_skipped_in_inherited_refs_and_scrubbed_from_child_commands() {
        let mut inherited = IndexMap::new();
        collect_inherited_refs(
            [
                (
                    OsString::from("DEADBOLT_PASSPHRASE"),
                    OsString::from("deadbolt://personal/GitHub/token"),
                ),
                (
                    OsString::from("deadbolt_passphrase"),
                    OsString::from("deadbolt://personal/GitHub/token"),
                ),
                (
                    OsString::from("API_KEY"),
                    OsString::from("deadbolt://personal/GitHub/token"),
                ),
            ],
            &mut inherited,
        )
        .unwrap();
        assert!(!inherited.contains_key("DEADBOLT_PASSPHRASE"));
        assert!(!inherited.contains_key("deadbolt_passphrase"));
        assert!(inherited.contains_key("API_KEY"));

        let mut vars = IndexMap::new();
        vars.insert(
            "DEADBOLT_PASSPHRASE".into(),
            EnvValue::Literal(Zeroizing::new("leaked-pass".into())),
        );
        vars.insert(
            "OPENAI_API_KEY".into(),
            EnvValue::Literal(Zeroizing::new("db_ph_test".into())),
        );
        let cmd = build_child_command(
            &OsString::from("echo"),
            &[],
            &vars,
            &[],
            &HashMap::new(),
            false,
        );
        let envs: Vec<_> = cmd.as_std().get_envs().collect();
        assert!(
            envs.iter()
                .any(|(k, v)| *k == std::ffi::OsStr::new("DEADBOLT_PASSPHRASE") && v.is_none()),
            "DEADBOLT_PASSPHRASE must be scrubbed even if present in vars: {envs:?}"
        );
        assert!(
            envs.iter().any(|(k, v)| {
                *k == std::ffi::OsStr::new("OPENAI_API_KEY")
                    && *v == Some(std::ffi::OsStr::new("db_ph_test"))
            }),
            "ordinary child env vars must remain intact: {envs:?}"
        );
    }
}
