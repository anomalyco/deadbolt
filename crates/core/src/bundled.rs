//! The JSON tables compiled into a build (`include_str!`).
//!
//! A bundled table that stops parsing is a defect in this build, not a
//! runtime condition, so loading one fails closed: a directory that silently
//! emptied would weaken every health and autofill answer built on it. A test
//! parses every table, so CI catches a broken asset before it ships.

use serde::de::DeserializeOwned;

/// Parses one bundled JSON table.
#[expect(
    clippy::expect_used,
    reason = "bundled JSON asset validated by the test that parses every table"
)]
pub(crate) fn load_table<T: DeserializeOwned>(json: &str) -> T {
    serde_json::from_str(json).expect("bundled JSON asset parses")
}
