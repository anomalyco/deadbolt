//! A model-based test suite for Deadbolt's mobile core, served to tear.
//!
//! Both models drive the real `deadbolt-mobile` `MobileSession`: real vaults,
//! real v2 frames, real crypto, real item rules and real approval sealing.
//! Sync frames move through `deadbolt_net::application`'s own exchange and
//! approvals through the same ingest/decide seams the network inbox uses, so
//! the only thing this crate simulates is the transport itself.

mod approval;
mod offline_peer;
mod util;
mod vault_sync;

fn main() {
    let tests: Vec<Box<dyn tear_host::ErasedTest>> = vec![
        Box::new(vault_sync::VaultSyncTest),
        Box::new(approval::ApprovalProtocolTest),
        Box::new(offline_peer::OfflinePeerTest),
    ];
    if let Err(error) = tear_host::serve_tests(tests) {
        eprintln!("deadbolt tear host error: {error}");
        std::process::exit(1);
    }
}
