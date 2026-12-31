//! Writes the golden fixture vaults `deadbolt-legacy` reads: three devices'
//! real data directories, written by the production engine, stores and sync
//! handlers (through the simulator's in-memory links), then reopened with the
//! production unlock to dump what this app reads from them as JSON.
//!
//! Ignored by default. Run it with:
//!
//! ```sh
//! DEADBOLT_FIXTURE_OUT=<fixtures dir> DEADBOLT_FIXTURE_SCRATCH=<scratch dir> \
//!   cargo test -p deadbolt-cli --bin deadbolt daemon::sim::fixtures:: -- --ignored --nocapture
//! ```
use super::device::{Device, Loaded};
use super::*;
use crate::disk::KdfParams;
use crate::protocol::FieldInput;
use deadbolt_core::v2::{DeviceKeys, NetPublic};
use deadbolt_engine::items;
use deadbolt_net::{MembershipGate, PeerId};
use serde_json::{Value, json};
use sha2::Digest;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, atomic::AtomicBool};

const A: usize = 0;
const B: usize = 1;
const C: usize = 2;

/// Cheap but real Argon2id: the parameters are recorded in the slot.
const LOW: KdfParams = KdfParams {
    m_cost_kib: 1024,
    t_cost: 2,
    p_cost: 1,
};

struct Spec {
    dir: &'static str,
    name: &'static str,
    pass: &'static str,
    params: KdfParams,
    seed: u8,
}

const SPECS: [Spec; 3] = [
    Spec {
        dir: "alpha",
        name: "alpha",
        pass: "fixture-alpha-pass",
        params: LOW,
        seed: 0xa1,
    },
    Spec {
        dir: "beta",
        name: "beta",
        pass: "fixture-beta-pass",
        // The shipped default, so one fixture unlocks at production cost.
        params: KdfParams::DEFAULT,
        seed: 0xb2,
    },
    Spec {
        dir: "gamma",
        name: "gamma",
        pass: "fixture-gamma-pass",
        params: LOW,
        seed: 0xc3,
    },
];

const SSH_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACA6HMlxDu9BxHY4i1xZBgI1HMiQW42Msb1vIWvMjHG8hgAAAJhHK/QkRyv0
JAAAAAtzc2gtZWQyNTUxOQAAACA6HMlxDu9BxHY4i1xZBgI1HMiQW42Msb1vIWvMjHG8hg
AAAEBdSOCuKpbk0nI9qAD+CS3Dyaf+jPXqQTaEEhzT3bVDhTocyXEO70HEdjiLXFkGAjUc
yJBbjYyxvW8ha8yMcbyGAAAADmRlcGxveUBmaXh0dXJlAQIDBAUGBw==
-----END OPENSSH PRIVATE KEY-----
";

const PASSKEY_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgkWf5XYx1A72QWuW8KrUeh2T_dsLHoni_SpHy2lYkMNKhRANCAATaAx_H3ZMBcOOsQoRoi-B-Z_2k9FPqnAINQdeAOV9mR_NE5LWVcS9yrGGqGKw4V4nN1MLX3_M0XTAhgtdXSX0r";

fn device(scratch: &Path, spec: &Spec) -> Result<Device> {
    let dir = tempfile::Builder::new()
        .prefix(spec.dir)
        .tempdir_in(scratch)?;
    let seed = [spec.seed; 32];
    let keys = DeviceKeys::from_seed(&seed);
    let loaded = Loaded::setup_with(
        dir.path(),
        spec.pass.as_bytes(),
        spec.name,
        spec.params,
        &seed,
    )?;
    let state = Arc::new(Mutex::new(Some(loaded)));
    struct Gate(Arc<Mutex<Option<Loaded>>>);
    impl deadbolt_net::Membership for Gate {
        fn is_member(&self, peer: &PeerId) -> bool {
            self.0
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|s| s.admitted_nets().contains(&NetPublic::from_bytes(*peer)))
        }
        fn admits_introductions(&self) -> bool {
            self.0
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|s| s.vaults.values().any(|v| v.is_member(&s.id)))
        }
        fn can_approve(&self, peer: &PeerId) -> bool {
            self.0.lock().unwrap().as_ref().is_some_and(|s| {
                s.active_approval_nets()
                    .contains(&NetPublic::from_bytes(*peer))
            })
        }
    }
    let gate = MembershipGate::new(Arc::new(Gate(state.clone())));
    Ok(Device {
        dir,
        state,
        gate,
        id: keys.device_id(),
        net: *keys.net_public().as_bytes(),
        ready: Arc::new(AtomicBool::new(true)),
        offer: Mutex::default(),
        unreported: Arc::default(),
    })
}

fn field(name: &str, value: impl Into<String>) -> FieldInput {
    FieldInput {
        name: name.into(),
        kind: None,
        value: value.into(),
    }
}

fn typed(name: &str, kind: &str, value: impl Into<String>) -> FieldInput {
    FieldInput {
        name: name.into(),
        kind: Some(kind.into()),
        value: value.into(),
    }
}

fn file(name: &str, file_name: &str, contents: &[u8]) -> FieldInput {
    let value = deadbolt_core::item::file_value(file_name, contents);
    typed(name, "file", value.as_str())
}

struct Script {
    world: World,
}

impl Script {
    fn vault_arg(&self, vault: VaultId) -> String {
        vault.to_string()
    }

    fn create(
        &self,
        i: usize,
        vault: VaultId,
        kind: &str,
        name: &str,
        fields: Vec<FieldInput>,
        favorite: bool,
        tags: &[&str],
    ) -> Result<String> {
        let v = self.vault_arg(vault);
        self.world.devices[i].with(|s| {
            let info = items::create_with(
                s,
                Some(&v),
                kind,
                Some(name.into()),
                fields,
                favorite,
                tags.iter().map(|t| (*t).to_string()).collect(),
            )?;
            Ok(info.id)
        })
    }

    #[expect(clippy::too_many_arguments, reason = "mirrors items::set_with")]
    fn set(
        &self,
        i: usize,
        vault: VaultId,
        id: &str,
        fields: Vec<FieldInput>,
        favorite: Option<bool>,
        add: &[&str],
        remove: &[&str],
    ) -> Result<()> {
        let v = self.vault_arg(vault);
        let add: Vec<String> = add.iter().map(|t| (*t).to_string()).collect();
        let remove: Vec<String> = remove.iter().map(|t| (*t).to_string()).collect();
        self.world.devices[i].with(|s| {
            items::set_with(
                s,
                Some(&v),
                &[id.to_string()],
                fields,
                None,
                &[],
                favorite,
                &add,
                &remove,
            )?;
            Ok(())
        })
    }

    fn delete(&self, i: usize, vault: VaultId, id: &str) -> Result<()> {
        let v = self.vault_arg(vault);
        self.world.devices[i].with(|s| {
            items::remove(s, Some(&v), &[id.to_string()])?;
            Ok(())
        })
    }

    fn sync(&mut self, a: usize, b: usize, seed: u64) -> Result<()> {
        let attempt = self.world.sync(a, b, seed, None, None)?;
        ensure!(
            attempt == sync::Attempt::Complete,
            "sync {a}<->{b} did not complete: {attempt:?}"
        );
        Ok(())
    }

    fn sync_all(&mut self, members: &[usize], seed: u64) -> Result<()> {
        // Two passes so whatever one pair brings reaches the rest.
        for pass in 0..2u64 {
            for (n, &a) in members.iter().enumerate() {
                for &b in &members[n + 1..] {
                    self.sync(a, b, seed * 100 + pass * 10 + (a * 3 + b) as u64)?;
                }
            }
        }
        self.world.check()
    }
}

fn run(out: &Path, scratch: &Path) -> Result<()> {
    std::fs::create_dir_all(scratch)?;
    let devices = SPECS
        .iter()
        .map(|s| device(scratch, s))
        .collect::<Result<Vec<_>>>()?;
    deadbolt_core::rng::deterministic(Some(4242));
    crate::config::TEST_NOW.set(Some(NOW));
    let vault = devices[A].with(|s| s.create_vault("personal"))?;
    let mut script = Script {
        world: World {
            devices,
            vault,
            blocked: BTreeSet::new(),
            removals: vec![],
            voided: BTreeSet::new(),
            forbidden: BTreeMap::new(),
            scanned: BTreeMap::new(),
            digest: blake3::Hasher::new(),
        },
    };
    let s = &mut script;
    let v = vault;

    // Device A fills the vault.
    let github = s.create(
        A,
        v,
        "login",
        "GitHub",
        vec![
            field("username", "octocat"),
            field("password", "gh-pass-1"),
            field("url", "https://github.com/login"),
            field("notes", "Main dev account\nsecond line"),
            field(
                "otp",
                "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
            ),
        ],
        true,
        &["dev"],
    )?;
    let aws = s.create(
        A,
        v,
        "login",
        "AWS Console",
        vec![
            field("username", "admin@example.com"),
            field("password", "aws-pass-1"),
            field("url", "https://signin.aws.amazon.com/"),
            typed("account-id", "text", "123456789012"),
            file(
                "recovery-codes",
                "aws-recovery.txt",
                b"AAAA-1111\nBBBB-2222\nCCCC-3333\n",
            ),
        ],
        false,
        &["Work/AWS"],
    )?;
    let card = s.create(
        A,
        v,
        "card",
        "Visa",
        vec![
            field("number", "4111111111111111"),
            field("expiry", "2029-04"),
            field("cvv", "123"),
            field("cardholder", "Ada Lovelace"),
            field("brand", "visa"),
        ],
        false,
        &[],
    )?;
    let note = s.create(
        A,
        v,
        "note",
        "Server notes",
        vec![field(
            "notes",
            "root shell: ssh deploy@10.0.0.5\nrestart: systemctl restart app",
        )],
        false,
        &["Work"],
    )?;
    let _ssh = s.create(
        A,
        v,
        "ssh",
        "Deploy key",
        vec![field("private-key", SSH_KEY)],
        false,
        &["Work/Infra"],
    )?;
    let identity = s.create(
        A,
        v,
        "identity",
        "Me",
        vec![
            field("given-name", "Ada"),
            field("family-name", "Lovelace"),
            field("email", "ada@example.com"),
            field("phone", "+15550100"),
            field("city", "London"),
            field("country", "GB"),
            field("birthday", "1815-12-10"),
        ],
        false,
        &[],
    )?;
    let _passkey = s.create(
        A,
        v,
        "passkey",
        "example.com passkey",
        vec![
            field("rp-id", "example.com"),
            field("credential-id", "AAECAwQFBgcICQoLDA0ODw"),
            field("user-handle", "dXNlci1oYW5kbGUtMQ"),
            field("private-key", PASSKEY_KEY),
            field("username", "ada"),
            field("display-name", "Ada Lovelace"),
        ],
        false,
        &[],
    )?;
    let stripe = s.create(
        A,
        v,
        "api",
        "Stripe",
        vec![
            field("credential", "sk_test_fixture_0123456789"),
            field("host", "api.stripe.com"),
            field("url", "https://dashboard.stripe.com/"),
            field("environment", "test"),
        ],
        false,
        &[],
    )?;
    let wifi = s.create(
        A,
        v,
        "wifi",
        "Home WiFi",
        vec![
            field("ssid", "Lovelace-5G"),
            field("security", "WPA2"),
            field("password", "correct horse battery staple"),
        ],
        false,
        &[],
    )?;
    let _doc = s.create(
        A,
        v,
        "document",
        "Passport scan",
        vec![
            file("file", "passport.bin", &(0u8..=255).collect::<Vec<u8>>()),
            field("notes", "scanned 2023"),
        ],
        true,
        &["Personal/Docs"],
    )?;
    let doomed = s.create(
        A,
        v,
        "login",
        "Old forum",
        vec![field("username", "ada"), field("password", "forum-pass")],
        false,
        &[],
    )?;

    // B and C join.
    s.world.pair(B)?;
    s.world.pair(C)?;
    s.sync_all(&[A, B, C], 1)?;

    // Edits from every device.
    s.set(B, v, &github, vec![field("password", "gh-pass-2")], None, &[], &[])?;
    s.set(B, v, &stripe, vec![], None, &["personal"], &[])?;
    s.set(B, v, &wifi, vec![], Some(true), &[], &[])?;
    s.set(
        C,
        v,
        &note,
        vec![field("notes", "root shell: ssh deploy@10.0.0.6\nedited on gamma")],
        None,
        &[],
        &[],
    )?;
    s.set(C, v, &card, vec![], None, &["Finance"], &[])?;
    s.sync_all(&[A, B, C], 2)?;

    // A concurrent edit of one field, on A and B before they meet.
    s.set(A, v, &aws, vec![field("password", "aws-from-alpha")], None, &[], &[])?;
    s.set(B, v, &aws, vec![field("password", "aws-from-beta")], None, &[], &[])?;
    s.sync_all(&[A, B, C], 3)?;

    s.delete(A, v, &doomed)?;
    s.set(A, v, &github, vec![], Some(false), &[], &["dev"])?;
    s.set(C, v, &card, vec![], Some(true), &[], &[])?;
    s.sync_all(&[A, B, C], 4)?;

    // Compaction on A: gen-<n>.pack plus its Checkpoint frame.
    s.world.devices[A].with(|s| s.checkpoint(vault).map(drop))?;
    s.sync_all(&[A, B, C], 5)?;

    // Edits after the pack, so the WAL after it matters.
    s.set(B, v, &identity, vec![field("email", "ada@lovelace.example")], None, &[], &[])?;
    let _post = s.create(
        A,
        v,
        "login",
        "Post-pack login",
        vec![field("username", "pp"), field("password", "post-pack-pass")],
        false,
        &["Work/AWS"],
    )?;
    s.set(A, v, &stripe, vec![], None, &["Work/AWS"], &[])?;
    s.sync_all(&[A, B, C], 6)?;

    // A removes C: a clean-tip rotation C never hears about.
    s.world.remove(A, C)?;
    ensure!(s.world.removals.len() == 1, "the removal of C was not written");
    s.sync_all(&[A, B], 7)?;
    s.set(A, v, &github, vec![field("password", "gh-pass-3")], None, &[], &[])?;
    let _after = s.create(
        B,
        v,
        "login",
        "After rotation",
        vec![field("username", "rot"), field("password", "after-rotation-pass")],
        false,
        &[],
    )?;
    s.set(B, v, &stripe, vec![], None, &[], &["personal"])?;
    s.set(A, v, &wifi, vec![], Some(false), &[], &[])?;
    s.sync_all(&[A, B], 8)?;
    // C, offline and unaware, edits under the epoch it still holds.
    s.set(
        C,
        v,
        &note,
        vec![field("notes", "gamma offline edit after removal")],
        None,
        &[],
        &[],
    )?;
    s.world.check()?;

    // A second vault, on A alone.
    let work = s.world.devices[A].with(|s| s.create_vault("work"))?;
    s.create(
        A,
        work,
        "login",
        "Jira",
        vec![
            field("username", "ada@corp.example"),
            field("password", "jira-pass"),
            field("url", "https://corp.atlassian.net/"),
        ],
        true,
        &["Work"],
    )?;
    s.create(
        A,
        work,
        "note",
        "Oncall runbook",
        vec![field("notes", "1. page\n2. fix\n3. postmortem")],
        false,
        &[],
    )?;

    // Lock everything, then copy each data dir out without its locks.
    for d in &s.world.devices {
        d.state.lock().unwrap().take();
    }
    std::fs::create_dir_all(out)?;
    for (d, spec) in s.world.devices.iter().zip(&SPECS) {
        let to = out.join(spec.dir);
        if to.exists() {
            std::fs::remove_dir_all(&to)?;
        }
        copy_tree(d.dir.path(), &to)?;
    }

    // Ground truth: reopen copies of the fixtures with the production unlock.
    let removed = s.world.devices[C].id;
    let mut report = serde_json::Map::new();
    for spec in &SPECS {
        let copy = scratch.join(format!("verify-{}", spec.dir));
        if copy.exists() {
            std::fs::remove_dir_all(&copy)?;
        }
        copy_tree(&out.join(spec.dir), &copy)?;
        let loaded = Loaded::open(&copy, spec.pass.as_bytes())?;
        let mut entry = describe(&loaded, &removed)?;
        entry["passphrase"] = json!(spec.pass);
        entry["kdf"] = json!({
            "algorithm": "argon2id-v13",
            "m_cost_kib": spec.params.m_cost_kib,
            "t_cost": spec.params.t_cost,
            "p_cost": spec.params.p_cost,
        });
        entry["files"] = list_files(&out.join(spec.dir))?;
        drop(loaded);
        std::fs::remove_dir_all(&copy)?;
        report.insert(spec.dir.into(), entry);
    }
    let expected = json!({
        "generator": "deadbolt rust-final, crates/cli/src/daemon/sim/fixtures.rs",
        "note": "Values read back from the fixture dirs with the old app's own unlock and fold. Field lists in `concurrent` are every standing register write in canonical order; the last one wins and is `value`.",
        "devices": Value::Object(report),
    });
    std::fs::write(
        out.join("expected.json"),
        serde_json::to_string_pretty(&expected)? + "\n",
    )?;
    Ok(())
}

fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == deadbolt_pack::names::LOCK {
            continue;
        }
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            copy_tree(&path, &to.join(&name))?;
        } else {
            std::fs::copy(&path, to.join(&name))?;
        }
    }
    Ok(())
}

fn list_files(root: &Path) -> Result<Value> {
    let mut out = BTreeMap::new();
    let mut dirs: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                dirs.push(entry.path());
            } else {
                let rel = entry.path().strip_prefix(root)?.to_string_lossy().into_owned();
                out.insert(rel, entry.metadata()?.len());
            }
        }
    }
    Ok(json!(out))
}

fn file_json(value: &str) -> Value {
    let (name, contents) = deadbolt_core::item::file_parts(value);
    let bytes = contents
        .and_then(|c| data_encoding::BASE64.decode(c.as_bytes()).ok())
        .unwrap_or_default();
    json!({
        "name": name,
        "size": bytes.len(),
        "blake3": blake3::hash(&bytes).to_hex().to_string(),
        "sha256": data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(&bytes)),
    })
}

fn value_json(kind: &str, value: &str) -> Value {
    if kind == "file" {
        file_json(value)
    } else {
        json!(value)
    }
}

fn describe(s: &Loaded, removed: &deadbolt_core::DeviceId) -> Result<Value> {
    let mut vaults = vec![];
    for (id, v) in &s.vaults {
        let arg = id.to_string();
        let labels: BTreeMap<String, (String, Option<String>)> =
            items::list(s, Some(&arg), &[], None, false)?
                .into_iter()
                .chain(items::list(s, Some(&arg), &[], None, true)?)
                .map(|i| (i.id, (i.label, i.detail)))
                .collect();
        let folded = v.fixture_folded();
        let mut all: Vec<(deadbolt_core::Item, Option<u64>)> =
            v.items().into_iter().map(|i| (i, None)).collect();
        all.extend(v.deleted().into_iter().map(|d| (d.item, d.at)));
        all.sort_by_key(|(i, _)| i.id);
        let mut out = vec![];
        for (item, deleted_at) in all {
            let state = folded.items.get(&item.id);
            let mut fields = serde_json::Map::new();
            for (name, f) in &item.fields {
                let kind = f.kind.as_str().to_string();
                let mut entry = json!({
                    "type": kind,
                    "value": value_json(&kind, &f.value),
                });
                if let Some(reg) = state.and_then(|st| st.fields.get(name))
                    && reg.writes().len() > 1
                {
                    entry["concurrent"] = reg
                        .writes()
                        .iter()
                        .map(|w| match &w.value {
                            Some(fv) => json!({
                                "type": fv.kind,
                                "value": value_json(&fv.kind, &fv.value),
                                "author": w.dot.author.to_string(),
                                "seq": w.dot.seq,
                            }),
                            None => json!({
                                "cleared": true,
                                "author": w.dot.author.to_string(),
                                "seq": w.dot.seq,
                            }),
                        })
                        .collect();
                }
                fields.insert(name.clone(), entry);
            }
            let key = item.id.to_string();
            let (label, detail) = labels.get(&key).cloned().unwrap_or_default();
            out.push(json!({
                "id": key,
                "type": item.kind,
                "name": item.name,
                "label": label,
                "detail": detail,
                "favorite": item.favorite,
                "tags": item.tags,
                "deleted": item.deleted,
                "deleted_at": deleted_at,
                "password_changed": item.password_changed,
                "fields": fields,
            }));
        }
        let hex = |e: &[deadbolt_core::v2::EpochId]| -> Vec<String> {
            e.iter().map(ToString::to_string).collect()
        };
        let held: Vec<_> = v.fixture_held_epochs().into_iter().collect();
        let mut known = v.fixture_known_epochs();
        known.sort();
        vaults.push(json!({
            "id": arg,
            "name": v.name(),
            "self_is_member": v.is_member(&s.id),
            "self_removed_in_own_view": v.was_removed(&s.id),
            "members": v.members().map(|m| m.to_string()).collect::<Vec<_>>(),
            "removed_devices": v.removed_devices().map(|m| m.to_string()).collect::<Vec<_>>(),
            "fixture_removed_device_is_member": v.is_member(removed),
            "base_checkpoint": v.base_checkpoint().map(|f| f.to_string()),
            "epochs_known": hex(&known),
            "epochs_held": hex(&held),
            "authorized_tips": hex(&v.fixture_authorized_tips()),
            "clean_tips": hex(&v.fixture_clean_tips()),
            "items": out,
        }));
    }
    let unavailable: Vec<String> = s.unavailable.keys().map(ToString::to_string).collect();
    Ok(json!({
        "device_id": s.id.to_string(),
        "device_name": s.meta.device_name,
        "vaults": vaults,
        "unavailable_vaults": unavailable,
    }))
}

#[test]
#[ignore = "writes the deadbolt-legacy golden fixtures; run explicitly"]
fn write_legacy_fixtures() {
    let out = std::env::var_os("DEADBOLT_FIXTURE_OUT").expect("DEADBOLT_FIXTURE_OUT");
    let scratch = std::env::var_os("DEADBOLT_FIXTURE_SCRATCH").expect("DEADBOLT_FIXTURE_SCRATCH");
    run(Path::new(&out), Path::new(&scratch)).unwrap();
}