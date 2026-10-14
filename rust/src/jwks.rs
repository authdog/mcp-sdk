//! Issuer signing-key store: shared in-flight fetch, TTL refresh with
//! stale-if-error, kid-miss refresh bounded by a cooldown.

use crate::errors::AuthdogError;
use crate::http::{now_ms, Clock, Http};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

const MAX_STALE_MS: i64 = 24 * 60 * 60 * 1000;

struct State {
    keys: Option<Arc<Vec<Value>>>,
    fetched_at: i64,
    last_attempt: Option<i64>,
    /// Incremented after every fetch attempt finishes.
    generation: u64,
    last_ok: bool,
}

pub(crate) struct JwksStore {
    uri: String,
    http: Arc<Http>,
    clock: Option<Clock>,
    cache_ms: i64,
    cooldown_ms: i64,
    state: Mutex<State>,
    refresh_lock: AsyncMutex<()>,
}

fn fetch_error() -> AuthdogError {
    AuthdogError::api(
        "Token verification failed: could not reach the JWKS endpoint or it returned an invalid response",
    )
}

impl JwksStore {
    pub fn new(
        uri: String,
        http: Arc<Http>,
        clock: Option<Clock>,
        cache: Duration,
        cooldown: Duration,
    ) -> Self {
        Self {
            uri,
            http,
            clock,
            cache_ms: cache.as_millis() as i64,
            cooldown_ms: cooldown.as_millis() as i64,
            state: Mutex::new(State {
                keys: None,
                fetched_at: 0,
                last_attempt: None,
                generation: 0,
                last_ok: false,
            }),
            refresh_lock: AsyncMutex::new(()),
        }
    }

    pub async fn keys_for(&self, kid: Option<&str>) -> Result<Arc<Vec<Value>>, AuthdogError> {
        let now = now_ms(&self.clock);
        let (keys, fetched_at, last_attempt) = {
            let s = self.state.lock().unwrap();
            (s.keys.clone(), s.fetched_at, s.last_attempt)
        };
        let Some(keys) = keys else {
            self.refresh().await?;
            return self.current();
        };
        let stale = now - fetched_at >= self.cache_ms;
        let unknown_kid = kid
            .map(|k| !keys.iter().any(|key| key["kid"].as_str() == Some(k)))
            .unwrap_or(false);
        let cooldown_elapsed = !matches!(last_attempt, Some(t) if now - t < self.cooldown_ms);
        if (stale || unknown_kid) && cooldown_elapsed {
            if let Err(e) = self.refresh().await {
                if now - fetched_at > MAX_STALE_MS {
                    return Err(e);
                }
                // Otherwise keep serving the cached keys.
            }
        }
        self.current()
    }

    fn current(&self) -> Result<Arc<Vec<Value>>, AuthdogError> {
        self.state
            .lock()
            .unwrap()
            .keys
            .clone()
            .ok_or_else(fetch_error)
    }

    /// Concurrent callers share one fetch: whoever waited on the lock while
    /// an attempt finished adopts that attempt's outcome.
    async fn refresh(&self) -> Result<(), AuthdogError> {
        let seen = self.state.lock().unwrap().generation;
        let _guard = self.refresh_lock.lock().await;
        {
            let s = self.state.lock().unwrap();
            if s.generation != seen {
                return if s.last_ok {
                    Ok(())
                } else {
                    Err(fetch_error())
                };
            }
        }
        self.state.lock().unwrap().last_attempt = Some(now_ms(&self.clock));
        let result = self.fetch().await;
        let mut s = self.state.lock().unwrap();
        s.generation += 1;
        match result {
            Ok(keys) => {
                s.keys = Some(Arc::new(keys));
                s.fetched_at = now_ms(&self.clock);
                s.last_ok = true;
                Ok(())
            }
            Err(e) => {
                s.last_ok = false;
                Err(e)
            }
        }
    }

    async fn fetch(&self) -> Result<Vec<Value>, AuthdogError> {
        let uri = self.uri.clone();
        let resp = self
            .http
            .send_with_retry(|c| c.get(&uri))
            .await
            .map_err(|_| fetch_error())?;
        if !(200..300).contains(&resp.status) {
            return Err(fetch_error());
        }
        let doc: Value = serde_json::from_str(&resp.body).map_err(|_| fetch_error())?;
        match doc.get("keys") {
            Some(Value::Array(keys)) => Ok(keys.clone()),
            _ => Err(fetch_error()),
        }
    }
}
