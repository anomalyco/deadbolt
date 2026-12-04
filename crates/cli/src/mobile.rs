//! `deadbolt mobile export`: a vault for the iOS app, sealed to the key
//! the phone shows (docs/ios.md).

use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Subcommand;
use data_encoding::BASE64;

use crate::paths::Paths;
use crate::protocol::{Command, Reply};
use crate::{client, request};

#[derive(Subcommand)]
pub enum MobileCommand {
    /// Write the vault for the iOS app, readable only by the phone whose key
    /// you give. Checkpoints the vault first. The phone's keys last 30 days.
    Export {
        /// The phone key the app shows (dbphone1…).
        #[arg(long = "to", value_name = "PHONE_KEY")]
        phone_key: String,
        /// Where to write it (default `<vault name>.dbmobile` here). Never
        /// replaces a file.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Print {path, vault, generation, expires_unix, fingerprint} as one JSON line.
        #[arg(long)]
        json: bool,
    },
}

pub async fn mobile(
    paths: &Paths,
    vault: Option<String>,
    command: MobileCommand,
    from_stdin: bool,
) -> Result<()> {
    let MobileCommand::Export {
        phone_key,
        output,
        json,
    } = command;
    // A typo fails here, before the daemon checkpoints anything.
    deadbolt_viewer::parse_phone_key(&phone_key)?;
    client::ensure_running(paths).await?;
    let reply = request(
        paths,
        Command::MobileExport { vault, phone_key },
        from_stdin,
    )
    .await?;
    let Reply::MobileExport {
        vault,
        export,
        generation,
        expires_unix,
        fingerprint,
    } = reply
    else {
        anyhow::bail!("unexpected reply");
    };
    let bytes = BASE64
        .decode(export.as_bytes())
        .context("reading the export")?;
    let path =
        output.unwrap_or_else(|| PathBuf::from(format!("{}.dbmobile", file_name(&vault.name))));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "path": path,
                "vault": vault.id,
                "generation": generation,
                "expires_unix": expires_unix,
                "fingerprint": fingerprint,
            })
        );
    } else {
        println!(
            "wrote {} ({} pack {generation})",
            path.display(),
            vault.name
        );
        println!("sealed to the phone key {fingerprint}: check the app shows the same");
        eprintln!("Send it to the phone (AirDrop, or Files) and open it in Deadbolt.");
    }
    Ok(())
}

/// A vault name as a file name: path separators and leading dots dropped.
fn file_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if matches!(c, '/' | '\\' | ':') || c.is_control() {
                '-'
            } else {
                c
            }
        })
        .collect();
    match cleaned.trim_start_matches('.').trim() {
        "" => "vault".to_owned(),
        name => name.to_owned(),
    }
}
