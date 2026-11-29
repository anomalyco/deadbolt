//! Time, which the engine never reads itself: the host passes a [`Clock`].

use std::time::Duration;

/// The wall clock.
pub trait Clock: Send + Sync {
    /// Now, since the Unix epoch.
    fn now(&self) -> Duration;
}

/// A clock stopped at one instant, for tests and replays.
pub struct FixedClock(pub Duration);

impl Clock for FixedClock {
    fn now(&self) -> Duration {
        self.0
    }
}

/// `secs` (since the Unix epoch) as a UTC `YYYY-MM-DD` date.
pub fn utc_date(secs: u64) -> String {
    civil(i64::try_from(secs / 86_400).unwrap_or(i64::MAX))
}

/// A 1Password date, Unix seconds, as `YYYY-MM-DD`: the nearest day, so a
/// day's local midnight from UTC+11 to UTC-12, or its noon UTC, lands on it
/// rather than the day before.
pub fn nearest_date(secs: i64) -> String {
    civil((i128::from(secs) + 43_199).div_euclid(86_400) as i64)
}

fn civil(days: i64) -> String {
    let (year, month, day) = deadbolt_core::time::civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}
