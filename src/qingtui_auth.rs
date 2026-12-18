use crate::common::get_arg_or;
use hbb_common::log;
use std::time::Duration;

const DEFAULT_TIMEOUT_MS: u64 = 3_000;

const DEFAULT_PEER_TTL_SECS: u64 = 7_200;

pub fn enabled() -> bool {
    get_arg_or("QINGTUI_AUTH_ENABLED", "N".to_owned())
        .trim()
        .eq_ignore_ascii_case("Y")
}

// Registered peer records (id/pk) older than this are removed periodically.
// 0 disables the cleanup.
pub fn peer_ttl_secs() -> u64 {
    get_arg_or(
        "QINGTUI_PEER_TTL_SECS",
        DEFAULT_PEER_TTL_SECS.to_string(),
    )
    .trim()
    .parse::<u64>()
    .ok()
    .unwrap_or(DEFAULT_PEER_TTL_SECS)
}

fn timeout() -> Duration {
    let ms = get_arg_or("QINGTUI_AUTH_TIMEOUT_MS", DEFAULT_TIMEOUT_MS.to_string())
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|ms| *ms > 0)
        .unwrap_or(DEFAULT_TIMEOUT_MS);
    Duration::from_millis(ms)
}

// POSTs to the qingtui verify endpoint with the token in the Authorization
// header. Returns the verified account id on success. The token is never logged.
pub async fn verify(token: &str) -> Option<String> {
    let url = get_arg_or("QINGTUI_AUTH_URL", String::new());
    let url = url.trim();
    if url.is_empty() {
        log::error!(
            "qingtui auth is enabled but QINGTUI_AUTH_URL is not configured, reject registration"
        );
        return None;
    }
    let client = match reqwest::Client::builder().timeout(timeout()).build() {
        Ok(client) => client,
        Err(err) => {
            log::error!("qingtui auth: failed to build http client: {}", err);
            return None;
        }
    };
    let resp = match client.post(url).bearer_auth(token).send().await {
        Ok(resp) => resp,
        Err(err) => {
            log::warn!("qingtui auth: request failed: {}", err);
            return None;
        }
    };
    if !resp.status().is_success() {
        log::warn!(
            "qingtui auth: unexpected http status {}",
            resp.status().as_u16()
        );
        return None;
    }
    let body = match resp.json::<serde_json::Value>().await {
        Ok(body) => body,
        Err(err) => {
            log::warn!("qingtui auth: invalid response body: {}", err);
            return None;
        }
    };
    if body.get("code").and_then(|code| code.as_i64()) != Some(0) {
        log::warn!("qingtui auth: verify rejected, code={:?}", body.get("code"));
        return None;
    }
    let account_id = body
        .get("data")
        .and_then(|data| data.get("accountId"))
        .and_then(|id| match id {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .unwrap_or_default();
    Some(account_id)
}
