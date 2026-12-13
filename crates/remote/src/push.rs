//! Best-effort notification hint. This boundary takes no request or vault data.
use std::sync::OnceLock;
use std::time::Duration;

use deadbolt_core::PushRegistration;
use reqwest::Client;

pub async fn wake(registration: &PushRegistration, expires_unix: u64) -> bool {
    // Normal and loopback relays share the no-redirect client. The registration
    // constructor allows cleartext only for literal loopback addresses.
    static CLIENT: OnceLock<Option<Client>> = OnceLock::new();
    let Some(client) = CLIENT.get_or_init(|| crate::http::client(false).ok()) else {
        return false;
    };
    let mut url = registration.relay().clone();
    url.set_path("/v1/wake");
    // routing_id was strictly parsed as 32 bytes of lowercase hex.
    let body = format!(
        r#"{{"routing_id":"{}","expires_unix":{expires_unix}}}"#,
        registration.routing_id()
    );
    client
        .post(url)
        .header("Content-Type", "application/json")
        .body(body)
        .timeout(Duration::from_secs(3))
        .send()
        .await
        .is_ok_and(|response| response.status().is_success())
}
