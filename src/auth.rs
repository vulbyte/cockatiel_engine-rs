use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct AuthSession {
    pub module_name: String,
    pub instance_uuid7: String,
    // Written when a session is registered, never read: the engine validates a
    // module's token from the Container it arrives in, not from the session
    // table. Pre-existing dead field — annotated so the lint does not surface
    // it again the next time the query surface's HIR ordering shifts.
    #[allow(dead_code)]
    pub auth_token: String,
    pub position: String,
    pub priority: i32,
    pub authenticated: bool,
    pub connected_at: Option<i64>,
    pub shutdown_at: Option<i64>,
    /// Last time (ms epoch) any valid container arrived from this session.
    /// Proves liveness without a dedicated heartbeat.
    pub last_activity_ms: i64,
    /// Last time (ms epoch) an AuthVerify probe was sent.
    pub last_probe_at_ms: i64,
    /// Probe response deadline (ms epoch); 0 = no probe outstanding. Any
    /// inbound activity clears it — the module is alive.
    pub probe_deadline_ms: i64,
    /// Set when a probe window expired: the module is unresponsive.
    pub unresponsive: bool,
    /// Last measured engine <-> module AuthVerify round-trip latency in ms.
    /// 0 when unknown (never measured / reset on reconnect).
    pub ping_ms: u32,
    /// Time (ms epoch) the latest latency ping was sent; 0 = none outstanding.
    /// Kept separate from `last_probe_at_ms` so the latency ping task never
    /// starts a liveness deadline or evicts a module.
    pub ping_sent_at_ms: i64,
    /// Whether the peer connected from loopback (127.0.0.1/::1). Loopback
    /// TUI control-surface connections may exercise privileged userdb
    /// mutations with owner perms; remote connections must supply a verified
    /// actor (the remote TUI-login flow is deferred).
    pub peer_loopback: bool,
    /// Unique id of the socket currently bound to this session. A reconnect
    /// claims the session under a NEW socket; the old socket's disconnect
    /// cleanup then sees a mismatched token and must NOT evict the session.
    pub socket_token: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TokenClaims {
    pub sub: String,
    pub name: String,
    pub iat: i64,
    pub exp: i64,
}

const TOKEN_TTL_SECS: i32 = 30 * 24 * 60 * 60; // 30 days

#[derive(Clone)]
pub struct AuthStore {
    sessions: Arc<Mutex<HashMap<String, AuthSession>>>,
    secret: String,
}

impl AuthStore {
    pub fn new(secret: String) -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            secret,
        }
    }

    pub fn insert(&self, session: AuthSession) {
        let mut sessions = self.sessions.lock().unwrap();
        sessions.insert(session.instance_uuid7.clone(), session);
    }

    pub fn get(&self, instance_uuid7: &str) -> Option<AuthSession> {
        let sessions = self.sessions.lock().unwrap();
        sessions.get(instance_uuid7).cloned()
    }

    /// A session is only authorized to send payloads once it exists AND is
    /// marked authenticated (i.e. it has been approved and issued a token).
    pub fn is_authenticated(&self, instance_uuid7: &str) -> bool {
        let sessions = self.sessions.lock().unwrap();
        sessions
            .get(instance_uuid7)
            .map(|s| s.authenticated)
            .unwrap_or(false)
    }

    pub fn verify_token(&self, instance_uuid7: &str, token: &str, expected_name: &str) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let claims = decode::<TokenClaims>(
            token,
            &DecodingKey::from_secret(self.secret.as_bytes()),
            &Validation::default(),
        );

        match claims {
            // Bind the module name: the token was issued with the name the
            // module authenticated as, and every container must carry that
            // same name — a valid token can't be replayed under a trusted
            // name to reach gated capabilities.
            Ok(data) => {
                data.claims.sub == instance_uuid7
                    && data.claims.exp > now
                    && data.claims.name == expected_name
            }
            Err(_) => false,
        }
    }

    /// Record inbound activity for a session and clear any pending probe —
    /// any valid container is proof of life.
    pub fn update_activity(&self, instance_uuid7: &str, now_ms: i64) {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get_mut(instance_uuid7) {
            session.last_activity_ms = now_ms;
            session.probe_deadline_ms = 0;
        }
    }

    /// Update the recorded loopback status (e.g. after a reconnect from a
    /// different address).
    pub fn set_peer_loopback(&self, instance_uuid7: &str, peer_loopback: bool) {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get_mut(instance_uuid7) {
            session.peer_loopback = peer_loopback;
        }
    }

    /// Bind a session to a NEW socket after a reconnect: mark it live again and
    /// stamp it with the new socket's token so the old socket's cleanup can't
    /// evict it. No-op if the session no longer exists (handled by the caller).
    pub fn claim_socket(&self, instance_uuid7: &str, socket_token: u32, now_ms: i64) {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get_mut(instance_uuid7) {
            session.socket_token = socket_token;
            session.connected_at = Some(now_ms);
            session.shutdown_at = None;
            session.last_activity_ms = now_ms;
            session.probe_deadline_ms = 0;
            session.unresponsive = false;
            session.ping_ms = 0;
            session.ping_sent_at_ms = 0;
        }
    }

    /// Record that a latency-measurement AuthVerify was sent. Does NOT touch
    /// the liveness probe fields (`last_probe_at_ms` / `probe_deadline_ms`).
    pub fn mark_ping_sent(&self, instance_uuid7: &str, now_ms: i64) {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get_mut(instance_uuid7) {
            session.ping_sent_at_ms = now_ms;
        }
    }

    /// Clear an outstanding ping timestamp (send failed). Leaves the last
    /// measured `ping_ms` untouched.
    pub fn clear_ping_sent(&self, instance_uuid7: &str, sent_at_ms: i64) {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get_mut(instance_uuid7)
            && session.ping_sent_at_ms == sent_at_ms
        {
            session.ping_sent_at_ms = 0;
        }
    }

    /// Record an AuthVerify response and, if a latency ping was outstanding,
    /// update `ping_ms` with the round-trip time. Returns the new latency when
    /// updated. Does not affect liveness probe state or activity timestamps.
    pub fn record_ping_response(&self, instance_uuid7: &str, now_ms: i64) -> Option<u32> {
        let mut sessions = self.sessions.lock().unwrap();
        let session = sessions.get_mut(instance_uuid7)?;
        if session.ping_sent_at_ms <= 0 {
            return None;
        }
        let rtt = now_ms.saturating_sub(session.ping_sent_at_ms).max(0);
        let rtt = rtt.min(u32::MAX as i64) as u32;
        session.ping_sent_at_ms = 0;
        session.ping_ms = rtt;
        Some(rtt)
    }

    /// True when `socket_token` is the connection currently authorized to
    /// speak for this session. Used on every inbound container so a socket
    /// superseded by a reconnect (bearer/JWT takeover) cannot keep sending.
    pub fn is_socket_owner(&self, instance_uuid7: &str, socket_token: u32) -> bool {
        let sessions = self.sessions.lock().unwrap();
        sessions
            .get(instance_uuid7)
            .map(|s| s.socket_token == socket_token)
            .unwrap_or(false)
    }

    /// Remove the session ONLY if it is still bound to the given socket. Used
    /// by a disconnecting socket so it can't evict a session a reconnect took
    /// over. Returns whether the session was removed.
    pub fn remove_if_socket(&self, instance_uuid7: &str, socket_token: u32) -> bool {
        let mut sessions = self.sessions.lock().unwrap();
        if sessions
            .get(instance_uuid7)
            .map(|s| s.socket_token == socket_token)
            .unwrap_or(false)
        {
            sessions.remove(instance_uuid7);
            true
        } else {
            false
        }
    }

    /// Mark shutdown ONLY if the session is still bound to the given socket.
    pub fn set_shutdown_if_socket(&self, instance_uuid7: &str, timestamp: i64, socket_token: u32) {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get_mut(instance_uuid7) {
            if session.socket_token == socket_token {
                session.shutdown_at = Some(timestamp);
            }
        }
    }

    /// Record that an AuthVerify probe was sent, opening a response window.
    pub fn mark_probed(&self, instance_uuid7: &str, now_ms: i64, deadline_ms: i64) {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get_mut(instance_uuid7) {
            session.last_probe_at_ms = now_ms;
            session.probe_deadline_ms = deadline_ms;
        }
    }

    /// Flag a session as unresponsive (its probe window expired).
    pub fn mark_unresponsive(&self, instance_uuid7: &str) {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get_mut(instance_uuid7) {
            session.unresponsive = true;
            session.probe_deadline_ms = 0;
        }
    }

    /// Remove sessions that were shut down (disconnected) but never cleaned up
    /// for longer than `max_age_ms`. A session whose connection task wedged
    /// before `remove_if_socket` ran would otherwise linger forever (inflating
    /// `module_list` and making UIs probe a dead module).
    pub fn sweep_shutdown_sessions(&self, now_ms: i64, max_age_ms: i64) {
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, s| match s.shutdown_at {
            Some(t) => now_ms - t < max_age_ms,
            None => true,
        });
    }

    pub fn values(&self) -> Vec<AuthSession> {
        let sessions = self.sessions.lock().unwrap();
        sessions.values().cloned().collect()
    }

    /// Drop every session named `module_name` EXCEPT `keep_instance`. Used when a
    /// module reconnects without a persisted token: the new connection reuses the
    /// name, and any dead session left by the previous socket's lagging cleanup
    /// must not linger as a phantom duplicate in the module list. Returns how many
    /// were removed.
    pub fn remove_other_sessions_named(&self, module_name: &str, keep_instance: &str) -> usize {
        let mut sessions = self.sessions.lock().unwrap();
        let before = sessions.len();
        sessions.retain(|k, s| !(s.module_name == module_name && k != keep_instance));
        before - sessions.len()
    }

    /// Look up the LIVE session by module name (the per-session key is the
    /// instance uuid7). With multiple instances of one module (a relaunch
    /// before the old session's cleanup runs), this returns the newest
    /// connected one — never an arbitrary/stale session, which would make
    /// liveness probes and `test_probe` measure the wrong instance. Returns
    /// the instance uuid + last activity timestamp.
    pub fn find_by_module(&self, module_name: &str) -> Option<(String, i64)> {
        let sessions = self.sessions.lock().unwrap();
        sessions
            .values()
            .filter(|s| s.module_name == module_name)
            .max_by_key(|s| s.connected_at.unwrap_or(0))
            .map(|s| (s.instance_uuid7.clone(), s.last_activity_ms))
    }

    /// Whether `module_name` has a live authenticated session (not shut down and
    /// not declared unresponsive). Used by the pipeline's connectivity check so
    /// a stale sender slot or removed/closed session never receives messages.
    pub fn has_live_session(&self, module_name: &str) -> bool {
        let sessions = self.sessions.lock().unwrap();
        sessions.values().any(|s| {
            s.module_name == module_name
                && s.authenticated
                && s.shutdown_at.is_none()
                && !s.unresponsive
        })
    }

    pub fn generate_token(&self, instance_uuid7: &str, module_name: &str) -> String {
        generate_auth_token(&self.secret, instance_uuid7, module_name)
    }
}

pub fn generate_auth_token(secret: &str, instance_uuid7: &str, module_name: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let claims = TokenClaims {
        sub: instance_uuid7.to_string(),
        name: module_name.to_string(),
        iat: now,
        exp: now + i64::from(TOKEN_TTL_SECS),
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap_or_else(|_| String::new())
}

pub fn verify_pin(pin: i32, config_pin: u32) -> bool {
    (pin as u32) == config_pin
}
