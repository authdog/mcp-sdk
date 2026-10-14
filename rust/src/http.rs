//! Shared HTTP plumbing: clock, bounded retry.

use chrono::{DateTime, Utc};
use reqwest::{Client, RequestBuilder};
use std::sync::Arc;
use std::time::Duration;

/// Injectable clock.
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

pub(crate) fn now_ms(clock: &Option<Clock>) -> i64 {
    match clock {
        Some(f) => f().timestamp_millis(),
        None => Utc::now().timestamp_millis(),
    }
}

pub(crate) struct Response {
    pub status: u16,
    pub body: String,
}

pub(crate) struct Http {
    pub client: Client,
    pub max_retries: u32,
    pub retry_base_delay: Duration,
}

fn jitter() -> f64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    f64::from(nanos % 1000) / 1000.0
}

impl Http {
    /// Run an idempotent request, retrying transient failures (timeouts,
    /// 502, 503, 504) with bounded, jittered exponential backoff. A 401 or
    /// any other status is never retried.
    pub async fn send_with_retry<F>(&self, make: F) -> Result<Response, reqwest::Error>
    where
        F: Fn(&Client) -> RequestBuilder,
    {
        let mut attempt = 0u32;
        loop {
            let result = async {
                let resp = make(&self.client).send().await?;
                let status = resp.status().as_u16();
                let body = resp.text().await?;
                Ok::<_, reqwest::Error>(Response { status, body })
            }
            .await;
            let retry = attempt < self.max_retries
                && match &result {
                    Ok(r) => matches!(r.status, 502..=504),
                    Err(e) => e.is_timeout(),
                };
            if !retry {
                return result;
            }
            let factor = 2f64.powi(attempt.min(20) as i32) * (0.5 + jitter() / 2.0);
            tokio::time::sleep(self.retry_base_delay.mul_f64(factor)).await;
            attempt += 1;
        }
    }
}
