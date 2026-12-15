//! Synthetic scenes for headless snapshots, scripts and tests (`--scene`).

mod fixtures;

pub use fixtures::{LOOPBACK_COST, MANY};

use deadbolt_proto::daemon::{ImportReport, Status, UnlockMethod};
use rune::{SecretCopy, Tx};

use crate::daemon;
use crate::model::{App, Screen};
use crate::onboarding::worker::{Progress, Stage, Worker};
use crate::onboarding::{Flow, Pairing, Step};
use crate::panel::ask::Ask;
use crate::view::{Notice, Severity};
use crate::{import, install, shortcut};
use fixtures::{
    FIXTURE_PRIVATE_KEY, FIXTURE_PUBLIC_KEY, created, detail_for_selection, empty_vault,
    fixture_pairing_code, form, generated, import_preview, import_report, inviter, join_notice,
    kind_scene, locked, locked_error, locked_touch_id, locked_touch_id_reset, new_of,
    other_shortcut, panel_ask_remote_exact, panel_ask_remote_fuzzy, panel_vault, recovery,
    settings_touch_id, show_preview, status, trash, trash_item, typed, vault, vault_243,
    vault_info, vault_with_offered_installer, welcome, working,
};

pub(crate) type Scene = (&'static str, fn(&mut App));

/// Puts a copy in flight in a scene: the handler's write is never made, and
/// Rune's pending copy stands in for it, so the countdown runs and clears nothing.
fn staged(s: &mut App, copy: fn(&mut App, &mut Tx)) {
    copy(s, &mut Tx::default());
    if let Some(c) = &mut s.copy {
        c.copied = Some(SecretCopy::pending());
    }
}

/// Both of the vault's nudges at once: ⇧⌘Space is taken, and there's no
/// `deadbolt` command yet.
fn nudges(s: &mut App) {
    vault(s);
    s.installer = Some(install::Installer::fixture());
    s.hotkey = shortcut::Hotkey::new(Some(shortcut::default()), vec![shortcut::default()]);
    s.start_shortcut(false);
}

/// A join under way on a device that isn't set up.
fn joining_from(s: &mut App) {
    welcome(s);
    s.onboarding.step = Step::Working(Flow::Join);
    s.onboarding.plan = vec![Stage::Joining];
    s.onboarding.stage = Some(Stage::Joining);
}

/// A join whose vault waits for this device's passphrase.
fn join_passphrase(s: &mut App) {
    joining_from(s);
    s.onboarding.pairing = Some(Pairing {
        vault: "personal".into(),
        inviter: "studio".into(),
    });
    s.onboarding.step = Step::Passphrase;
}

fn failed(s: &mut App) {
    s.screen = Screen::Failed("connecting to the daemon: Connection refused (os error 61)".into());
}

pub(crate) const SCENES: &[Scene] = &[
    ("command-offer", |s| {
        vault(s);
        s.installer = Some(install::Installer::fixture());
    }),
    ("install-command", |s| {
        vault(s);
        s.installer = Some(install::Installer::fixture());
        s.show_installer();
    }),
    ("command-installed", |s| {
        vault(s);
        s.installer = Some(install::Installer::fixture());
        s.show_installer();
        if let Some(i) = &mut s.installer {
            i.apply();
        }
    }),
    ("connecting", |_| {}),
    ("vault-243", vault_243),
    ("welcome", welcome),
    // Set up, but holding no vault: the same welcome.
    ("welcome-set-up", |s| {
        welcome(s);
        s.onboarding.device_ready = true;
    }),
    ("create", |s| form(s, Flow::Create)),
    ("create-typing", |s| {
        form(s, Flow::Create);
        s.onboarding.passphrase.replace_text("correct horse");
        s.onboarding.repeat.replace_text("correct hose");
        s.onboarding.passphrase.focused = false;
        s.onboarding.repeat.focused = true;
    }),
    // The first typed, the repeat focused and still empty.
    ("create-ready", |s| {
        form(s, Flow::Create);
        s.onboarding
            .passphrase
            .replace_text("correct horse battery staple");
        s.onboarding.passphrase.focused = false;
        s.onboarding.repeat.focused = true;
    }),
    ("create-shown", |s| {
        form(s, Flow::Create);
        s.onboarding
            .passphrase
            .replace_text("correct horse battery staple");
        s.onboarding
            .repeat
            .replace_text("correct horse battery staple");
        s.onboarding.passphrase.focused = false;
        s.onboarding.repeat.focused = true;
        s.onboarding.passphrase_shown = true;
    }),
    ("create-invalid", |s| {
        form(s, Flow::Create);
        s.onboarding.passphrase.replace_text("hunter2");
        s.submit_create();
    }),
    ("create-failed", |s| {
        form(s, Flow::Create);
        s.onboarding.notice = Some(Notice::new(
            Severity::Neutral,
            "Couldn’t create the vault. Connecting to the daemon: connection refused.",
            "",
        ));
    }),
    // Creating, then created at 1.2 s: the moment, then the empty vault at 2.7 s.
    ("creating", |s| {
        working(
            s,
            Flow::Create,
            vec![Stage::Protecting, Stage::CreatingVault],
        );
        s.onboarding.worker = Worker::scripted(vec![
            (0.8, Progress::Stage(Stage::CreatingVault)),
            (1.2, Progress::Created(Ok(created("personal")))),
        ]);
    }),
    ("recovery", recovery),
    ("join", |s| form(s, Flow::Join)),
    // The other device's code, typed: Join lights up.
    ("code", |s| {
        form(s, Flow::Join);
        s.onboarding
            .code
            .replace_text(fixture_pairing_code().replace('-', " "));
    }),
    // Where to get a code, from a terminal.
    ("code-cli", |s| {
        form(s, Flow::Join);
        s.onboarding.source = crate::onboarding::Source::Cli;
    }),
    // Joining: the other device found.
    ("pairing", |s| {
        joining_from(s);
        s.onboarding.pairing = Some(Pairing {
            vault: "personal".into(),
            inviter: "studio".into(),
        });
    }),
    // Joined: the vault waits for this device's passphrase.
    ("join-passphrase", |s| {
        join_passphrase(s);
        s.onboarding
            .passphrase
            .replace_text("correct horse battery staple");
        s.onboarding.passphrase.focused = false;
        s.onboarding.repeat.focused = true;
    }),
    // The repeat doesn't match.
    ("join-passphrase-wrong", |s| {
        join_passphrase(s);
        s.onboarding
            .passphrase
            .replace_text("correct horse battery staple");
        s.onboarding
            .repeat
            .replace_text("correct horse battery stable");
        s.onboarding.passphrase.focused = false;
        s.onboarding.repeat.focused = true;
    }),
    // The other device admits this one at 0.4 s; the vault arrives at 0.6 s.
    ("joining", |s| {
        joining_from(s);
        s.onboarding.worker = Worker::scripted(vec![
            (
                0.4,
                Progress::Paired {
                    vault: "personal".into(),
                    inviter: inviter(),
                    passphrase: false,
                },
            ),
            (0.6, Progress::Joined(Ok(vault_info("personal")))),
        ]);
    }),
    // Joined personal from studio: the bolt thrown, before the vault opens.
    ("joined", |s| {
        joining_from(s);
        s.onboarding.pairing = Some(Pairing {
            vault: "personal".into(),
            inviter: "studio".into(),
        });
        s.onboarding.worker =
            Worker::scripted(vec![(0.0, Progress::Joined(Ok(vault_info("personal"))))]);
    }),
    ("join-wrong-code", |s| {
        join_notice(s, Severity::Neutral, "No device is showing that code.", "");
        s.onboarding
            .code
            .replace_text(fixture_pairing_code().replace('-', " "));
    }),
    ("join-cancelled", |s| {
        join_notice(
            s,
            Severity::Neutral,
            "Join cancelled. Nothing was saved.",
            "",
        );
    }),
    ("join-failed", |s| {
        join_notice(
            s,
            Severity::Neutral,
            "Couldn’t join. The daemon stopped.",
            "",
        );
    }),
    #[cfg(target_os = "macos")]
    ("moved", |s| {
        s.screen =
            Screen::Installation(daemon::Recovery::Moved("/Applications/Deadbolt.app".into()))
    }),
    #[cfg(target_os = "macos")]
    ("damaged", |s| {
        s.screen = Screen::Installation(daemon::Recovery::Damaged)
    }),
    #[cfg(target_os = "macos")]
    ("restart-failed", |s| {
        s.screen = Screen::Installation(daemon::Recovery::Failed(
            "/Applications/Deadbolt.app".into(),
        ))
    }),
    ("failed", failed),
    ("locked", locked),
    ("locked-error", locked_error),
    ("locked-touch-id", locked_touch_id),
    ("locked-touch-id-reset", locked_touch_id_reset),
    ("vault", vault),
    ("note", |s| kind_scene(s, "note")),
    ("note-revealed", |s| {
        kind_scene(s, "note");
        s.toggle_reveal("notes");
    }),
    ("ssh", |s| kind_scene(s, "ssh")),
    ("ssh-revealed", |s| {
        kind_scene(s, "ssh");
        s.toggle_reveal("private-key");
    }),
    ("identity", |s| kind_scene(s, "identity")),
    ("api", |s| kind_scene(s, "api")),
    ("database", |s| kind_scene(s, "database")),
    ("wifi", |s| kind_scene(s, "wifi")),
    ("document", |s| kind_scene(s, "document")),
    ("passport", |s| kind_scene(s, "passport")),
    ("passkey", |s| kind_scene(s, "passkey")),
    // ⇧⌘⌫: Recently Deleted, and one of its items opened.
    ("trash", trash),
    ("trash-item", trash_item),
    ("passkey-delete", |s| {
        kind_scene(s, "passkey");
        s.ask_delete();
    }),
    // "git" typed: what matches, the first of it selected beside them.
    ("vault-search", |s| {
        vault(s);
        s.search = rune::TextEdit::new("git");
        s.search.focused = true;
        s.keep_selection_visible();
        detail_for_selection(s);
    }),
    ("copied", |s| {
        vault(s);
        staged(s, |s, tx| s.copy_field("password", tx));
    }),
    ("revealed", |s| {
        vault(s);
        s.toggle_reveal("password");
    }),
    // ⌥⏎ just copied github.com's one-time code.
    ("code-copied", |s| {
        vault(s);
        staged(s, |s, tx| s.copy_field("otp", tx));
    }),
    ("empty", empty_vault),
    // A 1Password export dragged over the empty vault.
    ("import-hover", |s| {
        empty_vault(s);
        s.import.hover = true;
    }),
    // What a 1Password export would bring in.
    ("import-preview", |s| {
        empty_vault(s);
        show_preview(
            s,
            import_preview(ImportReport {
                new: [
                    ("login".into(), 214),
                    ("card".into(), 3),
                    ("note".into(), 12),
                    ("ssh".into(), 2),
                    ("identity".into(), 1),
                ]
                .into(),
                duplicates: 0,
                ..import_report()
            }),
        );
    }),
    // A second look at an export already imported, from a vault with items.
    ("import-nothing-new", |s| {
        vault(s);
        show_preview(
            s,
            import_preview(ImportReport {
                duplicates: 232,
                ..import_report()
            }),
        );
    }),
    // A newer 1Password export: a few new items, a few changed since.
    ("import-updates", |s| {
        vault(s);
        show_preview(
            s,
            import_preview(ImportReport {
                new: [("login".into(), 4)].into(),
                updated: [("login".into(), 3), ("card".into(), 1)].into(),
                duplicates: 228,
                ..import_report()
            }),
        );
    }),
    // An export of documents only: nothing Deadbolt takes.
    ("import-nothing-to-import", |s| {
        vault(s);
        show_preview(
            s,
            import_preview(ImportReport {
                duplicates: 0,
                warnings: Vec::new(),
                ..import_report()
            }),
        );
    }),
    // Import found the file changed since its preview: a fresh preview.
    ("import-changed", |s| {
        empty_vault(s);
        show_preview(
            s,
            import::Preview {
                changed: true,
                ..import_preview(ImportReport {
                    new: [("login".into(), 215), ("card".into(), 3)].into(),
                    duplicates: 0,
                    ..import_report()
                })
            },
        );
    }),
    ("import-error", |s| {
        empty_vault(s);
        s.import.error = Some(Notice::new(
            Severity::Caution,
            "Passwords.json isn't an export Deadbolt can read",
            "This is an encrypted export; export as unencrypted .json.",
        ));
    }),
    // ⇧⌘I in a vault with items.
    ("import", |s| {
        vault(s);
        s.show_import();
    }),
    // ⌘N: a new login, its password empty and the generator folded away
    // (its type list closed).
    ("new-login", |s| {
        vault(s);
        s.new_item();
        s.close_types();
    }),
    // Generate pressed: a password from the generator, shown, with its
    // length and symbols under it.
    ("new-login-generated", |s| {
        vault(s);
        s.new_item();
        s.close_types();
        s.generate();
        generated(s);
    }),
    // ⌘N as it opens: the type list, unfiltered, its filter focused.
    ("picker-open", |s| {
        vault(s);
        s.new_item();
    }),
    // The type list filtered by "key": SSH key, then API credential.
    ("picker-key", |s| {
        vault(s);
        s.new_item();
        s.edit.types.filter.replace_text("key");
        s.types_filtered();
    }),
    // A new card, its number typed.
    ("new-card", |s| {
        new_of(s, "card", "Visa");
        typed(s, "cardholder", "Sam Rivera");
        typed(s, "number", "4242 4242 4242 4242");
        typed(s, "expiry", "08/29");
    }),
    // A new identity: its name and address in parts.
    ("new-identity", |s| {
        new_of(s, "identity", "Home");
        typed(s, "given-name", "Sam");
        typed(s, "family-name", "Rivera");
        typed(s, "email", "sam@example.com");
        typed(s, "address-line1", "1 Main St");
        typed(s, "city", "Springfield");
    }),
    // A new secure note, its body typed (hidden: one row of dots).
    ("new-note", |s| {
        new_of(s, "note", "Alarm codes");
        typed(s, "notes", "Front door: 4417\nGarage: 0932\n");
    }),
    // A new SSH key, its private key pasted (hidden) and its public key wrapping.
    ("new-ssh", |s| {
        new_of(s, "ssh", "Deploy key");
        typed(s, "private-key", FIXTURE_PRIVATE_KEY);
        typed(s, "public-key", FIXTURE_PUBLIC_KEY);
    }),
    // A new API credential: its key hidden, what it's for typed.
    ("new-api", |s| {
        new_of(s, "api", "Stripe");
        typed(s, "credential", "sk_live_51HxY2c");
        typed(s, "username", "deploy-bot");
        typed(s, "type", "bearer");
        typed(s, "environment", "production");
    }),
    // A new database: where it is and how to sign in.
    ("new-database", |s| {
        new_of(s, "database", "Production");
        typed(s, "type", "postgres");
        typed(s, "host", "db.example.com");
        typed(s, "port", "5432");
        typed(s, "database", "app");
        typed(s, "username", "app");
        typed(s, "password", "pg-secret");
    }),
    // A new document, its file not chosen yet.
    ("new-document", |s| new_of(s, "document", "Passport scan")),
    // A new Wi-Fi network.
    ("new-wifi", |s| {
        new_of(s, "wifi", "Home");
        typed(s, "ssid", "Rivera Home 5G");
        typed(s, "password", "correct-horse");
        typed(s, "security", "WPA3");
    }),
    // ⌘E on an SSH key: its private key kept, empty under its placeholder.
    ("edit-ssh", |s| {
        kind_scene(s, "ssh");
        s.edit_selected();
    }),
    // The same, its private key shown and wrapping.
    ("edit-ssh-revealed", |s| {
        kind_scene(s, "ssh");
        s.edit_selected();
        s.toggle_shown(0);
    }),
    // ⌘E on github.com, its username changed.
    ("edit", |s| {
        vault(s);
        s.edit_selected();
        typed(s, "username", "alex@example.com");
    }),
    // The daemon refused a card number.
    ("edit-invalid", |s| {
        vault(s);
        s.new_item();
        s.pick_kind("card");
        typed(s, "number", "4242 4242");
        s.save();
        let seq = s.edit_seq();
        s.apply(
            daemon::Done::Saved {
                seq,
                result: Err(daemon::Failure::new(
                    "invalid value for number: must be 12-19 digits",
                )),
            },
            &mut Tx::default(),
        );
    }),
    // ⌘⌫ on github.com.
    ("delete-confirm", |s| {
        vault(s);
        s.ask_delete();
    }),
    // Another device changed github.com while it was open here.
    ("edit-conflict", |s| {
        vault(s);
        s.edit_selected();
        typed(s, "username", "alex@example.com");
        if let Some(mut item) = s.detail.clone() {
            if let Some(f) = item.fields.iter_mut().find(|f| f.name == "password") {
                f.value = "a-new-password-from-the-studio".into();
            }
            s.edit_item_landed(&item);
            s.detail = Some(item);
        }
    }),
    // macOS's Finder search holds ⌥⌘Space: recording it shows the conflict
    // in place (scripts/settings-shortcut.json).
    ("settings", |s| {
        vault_with_offered_installer(s);
        s.hotkey = shortcut::Hotkey::new(Some(shortcut::default()), vec![other_shortcut()])
            .taken_by("Finder search");
        s.start_shortcut(false);
        s.open_settings();
    }),
    // Changed to ⌥⌘Space: Settings offers the default back.
    ("settings-changed", |s| {
        vault(s);
        s.hotkey = shortcut::Hotkey::new(Some(other_shortcut()), Vec::new());
        s.start_shortcut(false);
        s.open_settings();
    }),
    ("shortcut-conflict", |s| {
        vault(s);
        s.hotkey = shortcut::Hotkey::new(Some(shortcut::default()), vec![shortcut::default()]);
        s.start_shortcut(false);
    }),
    ("nudges", nudges),
    // ⌘N under both nudges: they wait while the form is open.
    ("new-login-nudges", |s| {
        nudges(s);
        s.new_item();
        s.close_types();
    }),
    // ⇧⌘Space was taken at launch: Settings says so and offers to try again.
    ("settings-unavailable", |s| {
        vault(s);
        s.hotkey = shortcut::Hotkey::new(Some(shortcut::default()), vec![shortcut::default()]);
        s.start_shortcut(false);
        s.open_settings();
    }),
    // Settings on a Mac with Touch ID enabled.
    ("settings-touch-id", settings_touch_id),
    // The card, selected.
    ("card", |s| {
        vault(s);
        s.selected = s
            .items
            .iter()
            .find(|i| i.kind == "card")
            .map(|i| i.id.clone());
        detail_for_selection(s);
    }),
    // ⇥ moved into github.com's fields, on its password.
    ("field", |s| {
        vault(s);
        s.search.focused = false;
        s.nav.field = s.shown_fields().get(1).map(|f| f.name.clone());
    }),
    // ⌘K on github.com.
    ("actions", |s| {
        vault(s);
        s.open_palette();
    }),
    // ⌘K with "co" typed: every Copy, best first.
    ("actions-filtered", |s| {
        vault(s);
        s.open_palette();
        s.palette_query = rune::TextEdit::new("co");
        s.palette_query.focused = true;
    }),
    // ⌘K with nothing matching what's typed.
    ("actions-none", |s| {
        vault(s);
        s.open_palette();
        s.palette_query = rune::TextEdit::new("zebra");
        s.palette_query.focused = true;
    }),
    // ⌘K › Filter by tag….
    ("palette-tags", |s| {
        vault(s);
        s.open_tag_palette();
    }),
    // ?: every shortcut.
    ("sheet", |s| {
        vault(s);
        s.nav.sheet = true;
    }),
    // ⌘, on a Mac with Touch ID, the keys on its second row.
    ("settings-page", |s| {
        settings_touch_id(s);
        s.nav.row = 1;
    }),
    // Auto-lock's menu open under its field, from ↵ on its row.
    ("settings-menu", |s| {
        settings_touch_id(s);
        s.focus_row(crate::settings::Row::AutoLock);
        s.nav.menu = Some(crate::settings::Row::AutoLock);
    }),
    // Devices, beside the rail: this one, one online and one away.
    ("devices", devices),
    // Add device: its code and QR code, two thirds of the code's life left.
    ("devices-add", devices_add),
    // Add device, the new device in: who joined, and a quiet Remove.
    ("devices-joined", |s| {
        devices_add(s);
        s.devices.code = None;
        s.devices.qr = None;
        let romulus = deadbolt_proto::daemon::DeviceInfo {
            id: "9b1c".repeat(16),
            name: Some("romulus".into()),
            this: false,
            connected: true,
            last_seen: None,
        };
        s.devices.joined = Some((romulus, s.clock));
    }),
    // Join a vault, from the vault switcher: the code field.
    ("devices-join", |s| {
        devices(s);
        s.devices_mode(crate::devices::Mode::Join, &mut Tx::default());
    }),
    // New vault, from the vault switcher: its name typed.
    ("devices-create", |s| {
        devices(s);
        s.devices_mode(crate::devices::Mode::Create, &mut Tx::default());
        s.devices.field.replace_text("Work");
    }),
    // The keys on Chrome: its row lit, Remove… where its time would be.
    ("devices-selected", |s| {
        devices(s);
        s.devices.row = Some(1);
    }),
    // Removing serenity, asked first.
    ("devices-remove", |s| {
        devices(s);
        let id = "e5f6".repeat(16);
        s.confirm_remove(&id, &mut Tx::default());
    }),
    // The rail's vault switcher, on Personal of two.
    ("vault-switcher", two_vaults),
    // Its menu open: the vaults, then New vault… and Join a vault….
    ("vault-switcher-open", |s| {
        two_vaults(s);
        s.toggle_vault_menu();
    }),
    // Settings, the current vault's group first.
    ("settings-vault", |s| {
        two_vaults(s);
        s.open_settings();
    }),
    // Leave Personal?, which three devices are in.
    ("settings-leave", |s| {
        two_vaults(s);
        if let Some(status) = &mut s.status {
            status.vaults[0].members = 3;
        }
        s.open_settings();
        s.ask_leave(&mut Tx::default());
    }),
    // Leaving, and no other device took the removal.
    ("settings-leave-unreachable", |s| {
        two_vaults(s);
        if let Some(status) = &mut s.status {
            status.vaults[0].members = 3;
        }
        s.open_settings();
        s.ask_leave(&mut Tx::default());
        s.leave.unreachable = true;
    }),
    // Delete Personal?, this device alone in it: the name half typed.
    ("settings-delete-vault", |s| {
        two_vaults(s);
        if let Some(status) = &mut s.status {
            status.vaults[0].members = 1;
        }
        s.open_settings();
        s.ask_leave(&mut Tx::default());
        s.leave.field.replace_text("Pers");
    }),
    // Activity, beside the rail.
    ("activity", |s| {
        vault(s);
        s.open_activity();
        s.activity.loading = false;
        s.activity.entries = activity(crate::activity::now());
    }),
];

/// The vault scene with a second vault, Work, beside Personal.
fn two_vaults(s: &mut App) {
    vault(s);
    if let Some(status) = &mut s.status {
        status.vaults[0].name = "Personal".into();
        status.vaults.push(deadbolt_proto::daemon::VaultInfo {
            id: "v2".into(),
            name: "Work".into(),
            default: false,
            members: 2,
            member: true,
            error: None,
        });
    }
    s.sync_vault();
}

/// Devices with Add device's sheet up: a code with 234 of its 300 seconds left.
fn devices_add(s: &mut App) {
    devices(s);
    s.devices.mode = crate::devices::Mode::Add;
    let expires = crate::activity::now() + 234;
    s.devices.code = Some((
        zeroize::Zeroizing::new("violin-garden-tiger-lamp".into()),
        expires,
    ));
    s.devices.qr = crate::view::qr::QrMatrix::encode(
        "dbjoin1:AQAB3f7c9a2e5d1b4c8a0f6e2d9b7a5c3e1f0d8b6a4c2e0f9d7b5a3c1e9f7d5b3a",
    )
    .ok();
}

/// Devices with the default vault's devices listed.
fn devices(s: &mut App) {
    use deadbolt_proto::daemon::DeviceInfo;
    vault(s);
    s.open_devices();
    let now = crate::activity::now();
    let device = |id: &str, name: &str, this, connected, ago: Option<u64>| DeviceInfo {
        id: id.repeat(16),
        name: Some(name.into()),
        this,
        connected,
        last_seen: ago.map(|ago| now - ago),
    };
    s.devices.list = vec![
        device("a1b2", "apollo", true, true, None),
        device("c3d4", "Chrome", false, true, Some(60)),
        device("e5f6", "serenity", false, false, Some(37 * 86400)),
        device("f7a8", "Dax’s iPhone", false, false, Some(2 * 86400)),
    ];
    s.devices.loaded = true;
}

/// What Activity lists: a terminal's read, the browser's
/// fill, this app's copy and a refused request, newest first.
fn activity(now: u64) -> Vec<deadbolt_proto::daemon::ActivityEntry> {
    use deadbolt_proto::daemon::{ActivityEntry, ActivityItem, CallerInfo, Outcome, Tier};
    let entry =
        |id: u64, ago: u64, caller: &str, command: &str, title: &str, field: &str| ActivityEntry {
            id,
            time: now.saturating_sub(ago),
            caller: CallerInfo::unverified(caller),
            tier: Tier::Read,
            command: command.into(),
            items: vec![ActivityItem {
                vault: None,
                id: Some(format!("i{id}")),
                title: title.into(),
            }],
            fields: vec![field.into()],
            outcome: Outcome::Allowed,
            more: 0,
        };
    vec![
        entry(4, 40, "Deadbolt", "copy", "github.com", "password"),
        entry(
            3,
            130,
            "Ghostty › zsh › deadbolt",
            "item-get",
            "fly.io",
            "password",
        ),
        entry(
            2,
            9 * 60,
            "Brave › Deadbolt extension",
            "autofill",
            "Linear",
            "password",
        ),
        ActivityEntry {
            outcome: Outcome::Refused,
            ..entry(
                1,
                3 * 3600,
                "Terminal › python3",
                "item-get",
                "Hetzner",
                "password",
            )
        },
    ]
}

/// The quick panel's states (`--window panel --scene NAME`).
pub(crate) const PANEL_SCENES: &[Scene] = &[
    ("connecting", |_| {}),
    // Just opened: empty search, every item, the first selected.
    ("empty", panel_vault),
    ("filtering", |s| {
        panel_vault(s);
        s.search = rune::TextEdit::new("git");
        s.search.focused = true;
        s.keep_selection_visible();
        detail_for_selection(s);
    }),
    // ⌘K on github.com: the panel's compact actions.
    ("actions", |s| {
        panel_vault(s);
        s.selected = s
            .items
            .iter()
            .find(|i| i.label == "github.com")
            .map(|i| i.id.clone());
        detail_for_selection(s);
        s.open_palette();
    }),
    ("no-match", |s| {
        panel_vault(s);
        s.search = rune::TextEdit::new("bitbucket");
        s.search.focused = true;
        s.keep_selection_visible();
    }),
    // ⏎ just copied github.com's password: the confirmation, then it closes at 1.1 s.
    ("copied", |s| {
        panel_vault(s);
        staged(s, |s, tx| s.copy_selected("password", tx));
    }),
    ("locked", locked),
    ("locked-error", locked_error),
    ("locked-touch-id", locked_touch_id),
    ("locked-touch-id-reset", locked_touch_id_reset),
    ("not-set-up", |s| {
        s.status = Some(Status {
            initialized: false,
            device: None,
            vaults: Vec::new(),
            ..status(false)
        });
        s.screen = Screen::Onboarding;
    }),
    ("empty-vault", |s| {
        panel_vault(s);
        s.items.clear();
        s.select(None);
    }),
    ("failed", failed),
    // An agent asks to fill a saved login in the browser without getting the password.
    ("ask-browser-fill", |s| {
        panel_vault(s);
        s.search.focused = false;
        s.ask = Some(Ask::fixture_browser_fill());
    }),
    // Branded site (`stripe.com`) browser-fill approval card.
    ("ask-browser-fill-brand", |s| {
        panel_vault(s);
        s.search.focused = false;
        s.ask = Some(Ask::fixture_browser_fill_brand());
    }),
    // Monogram fallback + sibling-subdomain (`Saved for …`) browser-fill approval card.
    ("ask-browser-fill-subdomain", |s| {
        panel_vault(s);
        s.search.focused = false;
        s.ask = Some(Ask::fixture_browser_fill_subdomain());
    }),
    // Multiple saved logins match the site: the person picks which one right on the card.
    ("ask-browser-fill-picker", |s| {
        panel_vault(s);
        s.search.focused = false;
        s.ask = Some(Ask::fixture_browser_fill_picker());
    }),
    // A browser profile asks to connect to Deadbolt for the first time.
    ("ask-browser-enroll", |s| {
        panel_vault(s);
        s.search.focused = false;
        s.ask = Some(Ask::fixture_browser_enroll());
    }),
    // An agent asks to run one command with the OpenAI key brokered.
    ("ask-broker", |s| {
        panel_vault(s);
        s.search.focused = false;
        s.ask = Some(Ask::fixture_broker());
    }),
    ("ask-remote-exact", panel_ask_remote_exact),
    ("ask-remote-fuzzy", panel_ask_remote_fuzzy),
    // The broker ask arrives while Deadbolt is locked, on a Mac with quick
    // unlock (With this Mac) ready: it waits above the unlock prompt.
    ("ask-locked", |s| {
        locked(s);
        if let Some(st) = &mut s.status {
            st.enclave_available = true;
            st.unlock_method = UnlockMethod::DeviceSession;
            st.quick_unlock_ready = true;
        }
        s.ask = Some(Ask::fixture_broker());
    }),
];
