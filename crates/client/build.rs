//! Compiles in platform signing identities so the daemon and its clients know
//! Deadbolt's own code:
//!
//! - Apple (`DEADBOLT_TEAM_ID`): from `DEADBOLT_APPLE_TEAM_ID`, else
//!   `DEADBOLT_TEAM_ID` (the Release workflow's, which builds unsigned and
//!   signs later), else the signing identity's name. Empty for ad-hoc builds.
//! - Windows (`DEADBOLT_WIN_SIGNER_SHA256`): one or more comma-separated
//!   64-hex SHA-256 leaf certificate thumbprints for offline Authenticode
//!   verification. Empty for unsigned dev builds.

#[expect(
    clippy::disallowed_methods,
    reason = "build script reads the signing identity Cargo was given"
)]
fn main() {
    println!("cargo:rerun-if-env-changed=DEADBOLT_APPLE_TEAM_ID");
    println!("cargo:rerun-if-env-changed=DEADBOLT_TEAM_ID");
    println!("cargo:rerun-if-env-changed=DEADBOLT_APPLE_SIGNING_IDENTITY");
    println!("cargo:rerun-if-env-changed=DEADBOLT_WIN_SIGNER_SHA256");

    let given = |name| {
        std::env::var(name)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty() && v != "-")
    };

    // Apple team ID validation (scoped strictly to Apple signing variables).
    let identity = given("DEADBOLT_APPLE_SIGNING_IDENTITY");
    let team = given("DEADBOLT_APPLE_TEAM_ID")
        .or_else(|| given("DEADBOLT_TEAM_ID"))
        .or_else(|| identity.as_deref().and_then(team_of));
    if let (Some(identity), None) = (&identity, &team) {
        panic!(
            "DEADBOLT_APPLE_SIGNING_IDENTITY ({identity}) names no team: set DEADBOLT_APPLE_TEAM_ID"
        );
    }
    if let Some(team) = &team
        && !(team.len() == 10 && team.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        panic!("{team} isn't an Apple team ID");
    }
    println!(
        "cargo:rustc-env=DEADBOLT_TEAM_ID={}",
        team.unwrap_or_default()
    );

    // Windows Authenticode primary signer leaf SHA-256 thumbprint pin(s).
    let win_pins = match given("DEADBOLT_WIN_SIGNER_SHA256") {
        Some(raw) => {
            let mut normalized = Vec::new();
            for entry in raw.split(',') {
                let hex = entry.trim().to_ascii_lowercase();
                if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    panic!(
                        "DEADBOLT_WIN_SIGNER_SHA256 entry ({entry}) must be a 64-char hex SHA-256 thumbprint"
                    );
                }
                normalized.push(hex);
            }
            normalized.join(",")
        }
        None => String::new(),
    };
    println!("cargo:rustc-env=DEADBOLT_WIN_SIGNER_SHA256={win_pins}");
}

/// The team in "Developer ID Application: Name (TEAM123456)".
fn team_of(identity: &str) -> Option<String> {
    let open = identity.rfind('(')?;
    let team = identity.get(open + 1..)?.strip_suffix(')')?;
    Some(team.to_string())
}
