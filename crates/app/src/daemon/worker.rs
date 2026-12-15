//! The background worker and watch threads that speak the daemon's socket
//! protocol, posting replies into the UI's inbox and waking the window.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use deadbolt_client::export;
use deadbolt_client::{Error, Launch, Paths};
use deadbolt_proto::daemon::{Change, Code, Command, ItemInfo, Reply, Secret, Status, code_field};
use rune::Waker;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::{Done, Failure, ImportFailure, Imported, Job, Values, next_jobs};

/// The first wait before watching again after the daemon went away.
const RECONNECT_FIRST: Duration = Duration::from_millis(100);
/// The longest wait between attempts while no daemon is running.
const RECONNECT_MAX: Duration = Duration::from_secs(2);

/// Posts to the UI's inbox and wakes the window.
#[derive(Clone)]
pub(super) struct Post {
    pub(super) results: Sender<Done>,
    pub(super) waker: Arc<Mutex<Option<Waker>>>,
}

impl Post {
    /// False once the app is gone.
    fn send(&self, done: Done) -> bool {
        if self.results.send(done).is_err() {
            return false;
        }
        let wake = self.waker.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(wake) = wake {
            wake();
        }
        true
    }
}

/// Keeps a watch stream open until `stop` fires or the app is gone, as the
/// app's main window when `app`. It never starts the daemon: that's the
/// worker's `Connect` and `Unlock`.
pub(super) fn watch(paths: Paths, app: bool, post: Post, mut stop: oneshot::Receiver<()>) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    runtime.block_on(async {
        let mut delay = RECONNECT_FIRST;
        loop {
            tokio::select! {
                gone = follow(&paths, app, &post, &mut delay) => if gone { return },
                _ = &mut stop => return,
            }
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                _ = &mut stop => return,
            }
            delay = (delay * 2).min(RECONNECT_MAX);
        }
    });
}

/// Follows one watch stream to its end. True once the app is gone.
async fn follow(paths: &Paths, app: bool, post: &Post, delay: &mut Duration) -> bool {
    let Ok(mut stream) = deadbolt_client::watch(paths, app).await else {
        return false;
    };
    loop {
        match stream.next().await {
            Ok(Some(change)) => {
                // Only a daemon that accepted the watch resets the backoff; one
                // that refuses it (an older protocol) keeps it growing.
                if change == Change::Watching {
                    *delay = RECONNECT_FIRST;
                }
                if !post.send(Done::Changed(change)) {
                    return true;
                }
            }
            // The daemon said `stopping` before ending the stream.
            Ok(None) => return false,
            Err(_) => return !post.send(Done::WatchLost),
        }
    }
}

pub(super) fn work(
    paths: Paths,
    launch: Launch,
    vault: Arc<Mutex<Option<String>>>,
    requests: Receiver<Job>,
    main: Post,
) {
    #[cfg(target_os = "macos")]
    let installation = super::installation::Installation::capture(&launch.program);
    let vault = || vault.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let failure = Failure::new(format!("starting the daemon thread: {error}"));
            main.send(Done::Connected(Err(failure)));
            return;
        }
    };
    let request = |job| {
        run(
            &paths,
            &launch,
            vault(),
            job,
            #[cfg(target_os = "macos")]
            installation.as_ref(),
        )
    };
    let mut queue = VecDeque::new();
    loop {
        // A panicking job must never leave the window waiting forever on a
        // reply (a frozen "Touch ID…", a stale page). Catch it, tell the
        // inbox the daemon went away, drop what was queued, and take the
        // next request: unlocking starts a fresh connection.
        let next = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if queue.is_empty() {
                match requests.recv() {
                    Ok(job) => queue.push_back(job),
                    Err(_) => return false,
                }
            }
            queue.extend(requests.try_iter());
            let mut jobs = next_jobs(&mut queue);
            if jobs.len() > 1 {
                return all(&runtime, jobs, request, |done| main.send(done));
            }
            let Some(job) = jobs.pop() else {
                return true;
            };
            let done = runtime.block_on(request(job));
            #[cfg(target_os = "macos")]
            let done = match &installation {
                Some(app) => app.check(done),
                None => done,
            };
            main.send(done)
        }));
        match next {
            Ok(true) => {}
            Ok(false) => return,
            Err(_) => {
                queue.clear();
                if !main.send(Done::Status(None)) {
                    return;
                }
            }
        }
    }
}

/// Runs `jobs` at once, posting each reply as it comes; false once the app
/// has gone.
fn all<'a, F: Future<Output = Done> + 'a>(
    runtime: &tokio::runtime::Runtime,
    jobs: Vec<Job>,
    run: impl Fn(Job) -> F,
    mut post: impl FnMut(Done) -> bool,
) -> bool {
    let mut running: Vec<_> = jobs.into_iter().map(|job| Box::pin(run(job))).collect();
    let mut live = true;
    runtime.block_on(std::future::poll_fn(|cx| {
        running.retain_mut(|f| match f.as_mut().poll(cx) {
            std::task::Poll::Ready(done) => {
                live &= post(done);
                false
            }
            std::task::Poll::Pending => true,
        });
        if running.is_empty() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    }));
    live
}

async fn run(
    paths: &Paths,
    launch: &Launch,
    vault: Option<String>,
    job: Job,
    #[cfg(target_os = "macos")] installation: Option<&super::installation::Installation>,
) -> Done {
    match job {
        #[cfg(target_os = "macos")]
        Job::Restart(target) => super::installation::reopen(installation, target),
        Job::Connect => Done::Connected(
            deadbolt_client::ensure_running(paths, launch)
                .await
                .map_err(Failure::from),
        ),
        Job::Status => Done::Status(deadbolt_client::status(paths).await),
        // The daemon may have stopped while the unlock screen was up.
        Job::Unlock(passphrase) => {
            let command = Command::Unlock {
                passphrase: passphrase.into(),
                timeout_secs: None,
            };
            // DELETABLE(v1-migrate): back to `status_after`, as Touch ID.
            crate::onboarding::upgrade::unlock(paths, launch, command).await
        }
        Job::UnlockBiometric => {
            let command = Command::UnlockBiometric { timeout_secs: None };
            Done::UnlockedBiometric(status_after(paths, Some(launch), command, true).await)
        }
        Job::Lock => Done::Locked(
            deadbolt_client::simple(paths, Command::Lock)
                .await
                .map(drop)
                .map_err(Failure::from),
        ),
        Job::List { generation } => {
            let command = Command::ItemList {
                vault: vault.clone(),
                query: Vec::new(),
                kind: None,
                deleted: false,
                tags: Vec::new(),
                favorites: false,
            };
            let result = call(paths, command, |r| match r {
                Reply::Items { items } => Some(items),
                _ => None,
            })
            .await;
            Done::Items { generation, result }
        }
        Job::Get { id, seq, .. } => Done::Item {
            seq,
            result: values(paths, vault, id, true).await,
        },
        Job::Peek { id, epoch, .. } => Done::Peeked {
            id: id.clone(),
            epoch,
            result: values(paths, vault, id, false).await,
        },
        Job::Code { id, seq } => Done::Code {
            seq,
            result: code(paths, vault, id).await,
        },
        Job::Import { path, apply, seq } => {
            let mut applied = false;
            let result = import(paths, vault, &path, apply, &mut applied).await;
            Done::Imported {
                seq,
                applied,
                result,
            }
        }
        Job::Activity { seq } => crate::activity::list(paths, seq).await,
        Job::Devices { seq } => crate::devices::list(paths, vault, seq).await,
        Job::RemoveDevice { device } => crate::devices::remove(paths, vault, device).await,
        Job::Report {
            action,
            item,
            title,
            field,
        } => crate::activity::report(paths, vault, action, item, title, field).await,
        Job::AskDecide {
            id,
            decision,
            chosen,
        } => {
            let result = deadbolt_client::simple(
                paths,
                Command::AskDecide {
                    id: id.clone(),
                    decision,
                    chosen,
                },
            )
            .await
            .map(drop)
            .map_err(Failure::from);
            Done::AskDecided {
                id,
                decision,
                result,
            }
        }
        Job::BrowserFillFocus { request } => {
            drop(deadbolt_client::simple(paths, Command::BrowserFillFocus { request }).await);
            Done::Reported
        }
        Job::Trash { seq, restore } => crate::trash::run(paths, vault, seq, restore).await,
        Job::TrashItem { id, seq } => crate::trash::item(paths, vault, id, seq).await,
        Job::SettingsSet {
            key,
            unlock_timeout_secs,
            lock_on_sleep,
            lock_on_screen_lock,
            clipboard_clear_secs,
            unlock_method,
            passphrase_after_secs,
        } => Done::SettingsSet {
            key,
            result: status_after(
                paths,
                None,
                Command::SettingsSet {
                    unlock_timeout_secs,
                    lock_on_sleep,
                    lock_on_screen_lock,
                    clipboard_clear_secs,
                    unlock_method,
                    passphrase_after_secs,
                },
                false,
            )
            .await
            .map_err(|(failure, _)| failure),
        },
        Job::VaultLeave {
            vault,
            force,
            delete,
        } => {
            let command = Command::VaultLeave {
                vault: Some(vault),
                force,
                delete,
            };
            Done::VaultLeft {
                result: status_after(paths, None, command, false)
                    .await
                    .map_err(|(failure, _)| failure),
            }
        }
        Job::VaultRename { vault, name } => Done::SettingsSet {
            key: crate::settings::Row::VaultName.key(),
            result: status_after(paths, None, Command::VaultRename { vault, name }, false)
                .await
                .map_err(|(failure, _)| failure),
        },
        Job::Create {
            kind,
            name,
            fields,
            favorite,
            tags,
            seq,
        } => {
            let command = Command::ItemNew {
                vault: vault.clone(),
                kind,
                name,
                fields,
                favorite,
                tags,
            };
            Done::Saved {
                seq,
                result: item(paths, command).await,
            }
        }
        Job::Save {
            id,
            name,
            fields,
            unset,
            favorite,
            add_tags,
            remove_tags,
            seq,
        } => {
            let command = Command::ItemSet {
                vault: vault.clone(),
                query: vec![id],
                fields,
                name,
                unset,
                favorite,
                add_tags,
                remove_tags,
            };
            Done::Saved {
                seq,
                result: item(paths, command).await,
            }
        }
        Job::Favorite { id, favorite, seq } => {
            let command = Command::ItemSet {
                vault: vault.clone(),
                query: vec![id],
                fields: Vec::new(),
                name: None,
                unset: Vec::new(),
                favorite: Some(favorite),
                add_tags: Vec::new(),
                remove_tags: Vec::new(),
            };
            Done::Favorited {
                seq,
                result: item(paths, command).await,
            }
        }
        Job::SaveFile {
            id,
            title,
            field,
            path,
        } => {
            let result = save_file(paths, vault, id.clone(), &field, &path).await;
            Done::FileSaved {
                id,
                title,
                field,
                result,
            }
        }
        Job::Remove { id, seq } => {
            let command = Command::ItemRemove {
                vault: vault.clone(),
                query: vec![id],
            };
            Done::Removed {
                seq,
                result: item(paths, command).await,
            }
        }
        Job::Generate {
            length,
            symbols,
            url,
            seq,
        } => {
            let command = Command::Generate {
                length,
                symbols,
                url,
            };
            let result = call(paths, command, |r| match r {
                Reply::Password { password } => Some(password.into_inner()),
                _ => None,
            })
            .await;
            Done::Generated { seq, result }
        }
        Job::SshGenerate { kind, comment, seq } => {
            let command = Command::SshGenerate { kind, comment };
            let result = call(paths, command, ssh_key).await;
            Done::SshGenerated { seq, result }
        }
        Job::SshImportFile { path, comment, seq } => {
            let result = async {
                let raw = read_ssh_key_file(&path)?;
                let command = Command::SshInspect {
                    private_key: Secret::new(raw.as_str()),
                    passphrase: None,
                    comment,
                };
                call(paths, command, ssh_key).await
            }
            .await;
            Done::SshGenerated { seq, result }
        }
    }
}

/// Runs `command` (starting the daemon first when `launch` is given) and reads
/// back the fresh `Status`. When `status_on_err` is set, a failure still reads
/// `Status` so Touch ID sees whether its biometric slot was reset.
async fn status_after(
    paths: &Paths,
    launch: Option<&Launch>,
    command: Command,
    status_on_err: bool,
) -> Result<Status, (Failure, Option<Box<Status>>)> {
    let result = async {
        if let Some(launch) = launch {
            deadbolt_client::ensure_running(paths, launch).await?;
        }
        deadbolt_client::simple(paths, command).await?;
        Ok::<_, Error>(deadbolt_client::status(paths).await)
    }
    .await
    .map_err(Failure::from)
    .and_then(|status| status.ok_or_else(|| Failure::new("The daemon stopped.")));
    match result {
        Ok(status) => Ok(status),
        Err(failure) => {
            let status = if status_on_err {
                deadbolt_client::status(paths).await.map(Box::new)
            } else {
                None
            };
            Err((failure, status))
        }
    }
}

/// Sends `command` and extracts the expected `Reply` variant.
pub(crate) async fn call<T>(
    paths: &Paths,
    command: Command,
    take: impl FnOnce(Reply) -> Option<T>,
) -> Result<T, Failure> {
    let reply = deadbolt_client::simple(paths, command).await?;
    take(reply).ok_or_else(unexpected)
}

/// The key a `SshGenerated` reply carries: generated, or inspected from a
/// file the person picked.
fn ssh_key(reply: Reply) -> Option<crate::ssh::SshGeneratedKey> {
    let Reply::SshGenerated {
        private_key,
        public_key,
        fingerprint,
        comment,
    } = reply
    else {
        return None;
    };
    Some(crate::ssh::SshGeneratedKey {
        private_key: Zeroizing::new(private_key.expose().to_owned()),
        public_key,
        fingerprint,
        comment,
    })
}

/// One item with its values, and its one-time code if it has one.
async fn values(
    paths: &Paths,
    vault: Option<String>,
    id: String,
    ssh_private: bool,
) -> Result<Values, Failure> {
    let command = Command::ItemGet {
        vault: vault.clone(),
        query: vec![id.clone()],
        otp: false,
        ssh_private,
        files: Vec::new(),
        deleted: false,
    };
    let got = item(paths, command).await?;
    if code_field(&got.fields).is_some() {
        Ok(Values::with_code(got, code(paths, vault, id).await))
    } else {
        Ok(Values::new(got))
    }
}

/// Writes the item's file field `field` to `path`, and says its name.
async fn save_file(
    paths: &Paths,
    vault: Option<String>,
    id: String,
    field: &str,
    path: &Path,
) -> Result<String, Failure> {
    let command = Command::ItemGet {
        vault: vault.clone(),
        query: vec![id],
        otp: false,
        ssh_private: false,
        files: vec![field.to_owned()],
        deleted: false,
    };
    let mut got = item(paths, command).await?;
    let file = got
        .fields
        .iter()
        .find(|f| f.name == field && f.kind == "file")
        .ok_or_else(|| Failure::new(format!("{} has no file {field}", got.label)))?;
    let written = deadbolt_client::file::write(&file.value, path)
        .map_err(|e| Failure::new(crate::daemon::error_chain(&e)));
    let name = deadbolt_client::file::name(&file.value).to_owned();
    crate::model::forget(&mut got);
    written.map(|()| name)
}

/// A write or read that replies with `Reply::Item`.
async fn item(paths: &Paths, command: Command) -> Result<ItemInfo, Failure> {
    call(paths, command, |r| match r {
        Reply::Item { item } => Some(item),
        _ => None,
    })
    .await
}

/// The export's text goes into the request, and with it is wiped once sent.
/// An import goes ahead only if the file still reads as it was previewed;
/// otherwise this previews it again.
async fn import(
    paths: &Paths,
    vault: Option<String>,
    path: &Path,
    apply: Option<blake3::Hash>,
    applied: &mut bool,
) -> Result<Imported, ImportFailure> {
    let export = export::read(path)?;
    let digest = export.digest();
    let changed = apply.is_some_and(|previewed| previewed != digest);
    *applied = apply.is_some() && !changed;
    let command = Command::Import {
        vault: vault.clone(),
        export: export.text.into(),
        files: export.files,
        apply: *applied,
        by_vault: false,
    };
    let report = call(paths, command, |r| match r {
        Reply::Import { report, .. } => Some(report),
        _ => None,
    })
    .await
    .map_err(ImportFailure::Daemon)?;
    Ok(if *applied {
        Imported::Done(report)
    } else {
        Imported::Preview {
            report,
            digest,
            changed,
        }
    })
}

async fn code(paths: &Paths, vault: Option<String>, id: String) -> Result<Code, Failure> {
    let command = Command::ItemCode {
        vault: vault.clone(),
        query: vec![id],
    };
    call(paths, command, |r| match r {
        Reply::Code { code } => Some(code),
        _ => None,
    })
    .await
}

/// Maximum size accepted for an imported SSH private key file (256 KiB).
const MAX_SSH_KEY_BYTES: usize = 256 * 1024;

/// Reads a regular UTF-8 SSH private key file up to [`MAX_SSH_KEY_BYTES`].
/// Uses `O_NONBLOCK` before `fstat` so opening a FIFO never blocks the
/// single-threaded daemon worker, and zeroizes temporary buffers on drop.
fn read_ssh_key_file(path: &Path) -> Result<Zeroizing<String>, Failure> {
    use std::io::Read;
    use zeroize::Zeroize;

    let err = |e: std::io::Error| Failure::new(e.to_string());
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
            .open(path)
            .map_err(err)?
    };
    #[cfg(windows)]
    let file = deadbolt_os::fs::open_read_no_follow(path).map_err(|e| {
        if deadbolt_os::fs::is_filesystem_loop(&e) {
            Failure::new(format!("{} is not a regular file", path.display()))
        } else {
            err(e)
        }
    })?;
    #[cfg(not(any(unix, windows)))]
    let file = deadbolt_os::fs::open_read_no_follow(path).map_err(err)?;
    let metadata = file.metadata().map_err(err)?;
    if !metadata.is_file() {
        return Err(Failure::new(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if metadata.len() > MAX_SSH_KEY_BYTES as u64 {
        return Err(Failure::new(format!(
            "{} is larger than {} KiB",
            path.display(),
            MAX_SSH_KEY_BYTES >> 10
        )));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    file.take(MAX_SSH_KEY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() > MAX_SSH_KEY_BYTES {
        return Err(Failure::new(format!(
            "{} is larger than {} KiB",
            path.display(),
            MAX_SSH_KEY_BYTES >> 10
        )));
    }
    String::from_utf8(std::mem::take(&mut *bytes))
        .map(Zeroizing::new)
        .map_err(|e| {
            let mut invalid = e.into_bytes();
            invalid.zeroize();
            Failure::new("SSH key file is not valid UTF-8")
        })
}

fn unexpected() -> Failure {
    Failure::new("unexpected reply from the daemon")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_ssh_key_file_reads_valid_file_up_to_cap() {
        let dir = tempfile::tempdir().unwrap();
        let small = dir.path().join("id_ed25519");
        std::fs::write(&small, "key-data\n").unwrap();
        assert_eq!(read_ssh_key_file(&small).unwrap().as_str(), "key-data\n");

        let exact = dir.path().join("exact");
        std::fs::write(&exact, vec![b'a'; MAX_SSH_KEY_BYTES]).unwrap();
        assert_eq!(read_ssh_key_file(&exact).unwrap().len(), MAX_SSH_KEY_BYTES);
    }

    #[test]
    fn read_ssh_key_file_rejects_oversized_directory_invalid_utf8_and_fifo() {
        let dir = tempfile::tempdir().unwrap();

        let big = dir.path().join("big");
        std::fs::write(&big, vec![b'a'; MAX_SSH_KEY_BYTES + 1]).unwrap();
        let err = read_ssh_key_file(&big).unwrap_err();
        assert!(err.message.contains("256 KiB"), "{err:?}");

        let err = read_ssh_key_file(dir.path()).unwrap_err();
        assert!(err.message.contains("regular file"), "{err:?}");

        let bad_utf8 = dir.path().join("bad");
        std::fs::write(&bad_utf8, [0xff, 0xfe, 0xfd]).unwrap();
        let err = read_ssh_key_file(&bad_utf8).unwrap_err();
        assert!(err.message.contains("UTF-8"), "{err:?}");

        #[cfg(unix)]
        {
            let fifo = dir.path().join("pipe");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo");
            assert!(status.success());
            let err = read_ssh_key_file(&fifo).unwrap_err();
            assert!(err.message.contains("regular file"), "{err:?}");
        }
    }
}
