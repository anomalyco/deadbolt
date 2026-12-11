//! `deadbolt-ui`, Deadbolt's desktop app: a client of the daemon the
//! headless `deadbolt` runs (docs/app.md). It takes Rune's flags (`--scene`,
//! `--snap`, `--list-scenes`, `--theme`, `--panel`, …). Deadbolt.app's
//! `Contents/MacOS/Deadbolt` is this program; `deadbolt app` and
//! `deadbolt ui` find and start it.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

/// Counts the heap in dev builds, so `procwatch`'s lines say how much of
/// the footprint is Rust's own.
#[cfg(debug_assertions)]
#[global_allocator]
static ALLOC: procwatch::alloc::Counting = procwatch::alloc::Counting::system();

/// Writes one line to `deadbolt-ui.log`, beside the daemon's (`0600`,
/// rotated at 8 MiB): this program has no tracing subscriber of its own, and
/// a launch that left no trace at all is the hardest kind to explain. A log
/// that can't be written never stops the app from opening.
fn log_breadcrumb(line: &str) {
    use deadbolt_client::{Paths, log};
    drop(log::append(&Paths::get().ui_log(), log::MAX_BYTES, line));
}

fn main() {
    use deadbolt_client::telemetry;
    let _hardening = deadbolt_os::mem::harden_process(deadbolt_os::mem::HardeningOptions {
        deny_debugger: !cfg!(debug_assertions),
        gui: true,
    });
    // Traces to a local OpenTelemetry collector, only when asked for.
    let endpoint = std::env::var_os("OTEL_EXPORTER_OTLP_ENDPOINT");
    telemetry::start(
        "deadbolt-ui",
        env!("CARGO_PKG_VERSION"),
        endpoint
            .as_deref()
            .and_then(|e| e.to_str())
            .and_then(telemetry::endpoint),
    );
    log_breadcrumb(&format!(
        "start pid={} version={}",
        std::process::id(),
        env!("CARGO_PKG_VERSION")
    ));
    let argv = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    #[cfg(target_os = "windows")]
    rune::set_app_icon_resource(1);
    deadbolt_app::run(argv);
    telemetry::flush();
    log_breadcrumb(&format!("exit pid={}", std::process::id()));
}
