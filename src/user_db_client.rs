use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

use futures_util::{SinkExt, StreamExt};
use prost::Message;
use tokio_tungstenite::{connect_async, tungstenite::protocol::Message as WsMessage};

pub use cockatiel_proto::proto;

use proto::{
    AddChannelRequest, AddUserRequest, BanUserRequest, ChannelRef, DeleteUserRequest,
    GetAchievementStateRequest, GetUserRequest, GrantRewardsRequest, ListBannedUsersRequest,
    ListTimeoutsRequest, ListUserBansRequest, ListUserTimeoutsRequest, ListUsersRequest,
    RatingRequest, RecordDonationRequest, RecordStreamAttendanceRequest, RemoveChannelRequest,
    RemoveTimeoutRequest, ScoreRequest, SetEquippedRequest, SetRolesRequest, TimeoutRecord,
    TimeoutUserRequest, UnbanUserRequest, UpdateFlagsRequest, UserDbRequest, UserDbResponse,
    UserValueDeleteRequest, UserValueListRequest, UserValueRequest, user_db_request,
};

/// TEMPORARY bridge keys for the global-block feature.
///
/// The pinned `cockatiel-proto` revision has no `BlockUser`/`UnblockUser` op,
/// so block/unblock tunnel through `write_user_value` under these reserved keys
/// (the same pattern as the account-merge bridge). A write under
/// [`BLOCK_RESERVED_KEY`] sets the user's `"blocked"` flag; [`UNBLOCK_RESERVED_KEY`]
/// clears it. MUST stay byte-identical to the constants of the same name in the
/// user-db module's `src/main.rs`.
pub const BLOCK_RESERVED_KEY: &str = "\u{0}__cockatiel_block__";
pub const UNBLOCK_RESERVED_KEY: &str = "\u{0}__cockatiel_unblock__";

/// Write bridge key for per-user module config. A write under this key
/// deep-merges the JSON patch into the user's `"user_config"` object; it is
/// never stored as a user value. MUST stay byte-identical to the constant in
/// the user-db module's `src/main.rs` and in `src/queries.rs`.
pub const USER_CONFIG_RESERVED_KEY: &str = "\u{0}__cockatiel_user_config__";

/// Convenience result for a module-price deduction: the user's updated record,
/// or an "insufficient funds / user missing" marker.
#[derive(Debug, Clone)]
pub struct DeductOutcome {
    pub applied: bool,
    pub user: Option<crate::user_db_client::proto::User>,
}

pub struct UserDbClient {
    pub url: String,
    pub token: String,
    // None = not connected yet (lazy connect per request).
    conn: Mutex<
        Option<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
        >,
    >,
}

impl UserDbClient {
    pub fn new(host: &str, port: u16, token: &str) -> Self {
        Self {
            url: format!("ws://{}:{}", host, port),
            token: token.to_string(),
            conn: Mutex::new(None),
        }
    }

    async fn request(&self, op: user_db_request::Op) -> Result<UserDbResponse, String> {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            // Bounded connect: the user DB is on the engine's hot read-loop
            // path (message enrichment), so an unreachable service must never
            // hang a module's read loop for a TCP-connect timeout (~75s).
            let (ws, _) = tokio::time::timeout(Duration::from_secs(3), connect_async(&self.url))
                .await
                .map_err(|_| "UserDB connect timed out after 3s".to_string())?
                .map_err(|e| format!("UserDB connect failed: {}", e))?;
            *guard = Some(ws);
        }

        let req = UserDbRequest {
            auth_token: self.token.clone(),
            op: Some(op),
        };
        let mut buf = Vec::new();
        req.encode(&mut buf).map_err(|e| e.to_string())?;

        // Perform send + receive inside a scope so the split borrows drop
        // before we can reset the stored connection on failure.
        let (result, transport_failed) = {
            let ws = guard.as_mut().unwrap();
            let (mut write, mut read) = ws.split();

            let mut transport_failed = false;
            let result = match write.send(WsMessage::Binary(buf.into())).await {
                Ok(()) => {
                    let resp = tokio::time::timeout(Duration::from_secs(5), read.next()).await;
                    match resp {
                        Ok(Some(Ok(WsMessage::Binary(data)))) => {
                            UserDbResponse::decode(data.as_ref()).map_err(|e| e.to_string())
                        }
                        Ok(Some(Ok(_))) => Err("UserDB returned non-binary message".into()),
                        Ok(Some(Err(e))) => Err(format!("UserDB recv error: {}", e)),
                        Ok(None) => Err("UserDB closed connection".into()),
                        Err(_) => Err("UserDB request timed out".into()),
                    }
                }
                Err(e) => Err(format!("UserDB send failed: {}", e)),
            };
            if result.is_err() {
                transport_failed = true;
            }
            (result, transport_failed)
        };

        // Drop a stale/failed connection so the next request reconnects.
        if transport_failed {
            *guard = None;
        }
        result
    }

    pub async fn add_user(
        &self,
        username: &str,
        channel: Option<&ChannelRef>,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::AddUser(AddUserRequest {
            username: username.to_string(),
            channel: channel.cloned(),
        }))
        .await
    }

    pub async fn delete_user(
        &self,
        uuid7: &str,
        actor_uuid7: &str,
        actor_role: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::DeleteUser(DeleteUserRequest {
            uuid7: uuid7.to_string(),
            actor_uuid7: actor_uuid7.to_string(),
            actor_role: actor_role.to_string(),
        }))
        .await
    }

    pub async fn add_score(
        &self,
        uuid7: &str,
        delta: i32,
        reason: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::AddScore(ScoreRequest {
            uuid7: uuid7.to_string(),
            delta,
            reason: reason.to_string(),
        }))
        .await
    }

    pub async fn remove_score(
        &self,
        uuid7: &str,
        delta: i32,
        reason: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::RemoveScore(ScoreRequest {
            uuid7: uuid7.to_string(),
            delta,
            reason: reason.to_string(),
        }))
        .await
    }

    /// Score-only adjustment: changes `score` by `delta` WITHOUT incrementing
    /// the merits/demerits counters and WITHOUT the rating cooldown.
    /// Used by the automated scorer so real configured deltas apply without
    /// corrupting the human-rating counters.
    pub async fn adjust_score_only(
        &self,
        uuid7: &str,
        delta: i32,
        reason: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::AdjustScoreOnly(ScoreRequest {
            uuid7: uuid7.to_string(),
            delta,
            reason: reason.to_string(),
        }))
        .await
    }

    /// Deduct a module price from the user's CURRENT score (guarded: refused
    /// when the user lacks the funds). The lifetime `total_score` is untouched.
    pub async fn deduct_score(&self, uuid7: &str, amount: i32) -> Result<DeductOutcome, String> {
        let resp = self
            .request(user_db_request::Op::DeductScore(
                crate::user_db_client::proto::DeductScoreRequest {
                    uuid7: uuid7.to_string(),
                    amount,
                    reason: String::new(),
                },
            ))
            .await?;
        Ok(DeductOutcome {
            applied: resp.success,
            user: resp.user,
        })
    }

    /// Increment a user's `messages_sent` counter (the engine calls this on
    /// every chat message it ingests for that user).
    pub async fn increment_messages_sent(&self, uuid7: &str) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::IncrementMessagesSent(
            crate::user_db_client::proto::IncrementMessagesRequest {
                uuid7: uuid7.to_string(),
            },
        ))
        .await
    }

    /// A user's rating history (merits + demerits with giver, date and
    /// reason). Returns everything on record.
    pub async fn get_rating_history(
        &self,
        uuid7: &str,
        kind: &str,
        limit: i32,
        offset: i32,
    ) -> Result<Vec<crate::user_db_client::proto::RatingHistoryEntry>, String> {
        let resp = self
            .request(user_db_request::Op::GetRatingHistory(
                crate::user_db_client::proto::GetRatingHistoryRequest {
                    uuid7: uuid7.to_string(),
                    kind: kind.to_string(),
                    limit,
                    offset,
                },
            ))
            .await?;
        Ok(resp.rating_history)
    }

    /// A user's ban history (active and lifted), oldest first.
    pub async fn list_user_bans(
        &self,
        uuid7: &str,
    ) -> Result<Vec<crate::user_db_client::proto::BanRecord>, String> {
        let resp = self
            .request(user_db_request::Op::ListUserBans(
                ListUserBansRequest {
                    user_uuid7: uuid7.to_string(),
                },
            ))
            .await?;
        Ok(resp.bans)
    }

    /// A user's timeout history (active and removed), oldest first.
    pub async fn list_user_timeouts(
        &self,
        uuid7: &str,
    ) -> Result<Vec<crate::user_db_client::proto::TimeoutRecord>, String> {
        let resp = self
            .request(user_db_request::Op::ListUserTimeouts(
                ListUserTimeoutsRequest {
                    user_uuid7: uuid7.to_string(),
                },
            ))
            .await?;
        Ok(resp.timeouts)
    }

    /// Ban a user (canonical `user_bans` record).
    #[allow(clippy::too_many_arguments)]
    pub async fn ban_user(
        &self,
        uuid7: &str,
        issuer_uuid7: &str,
        reason: &str,
        platform: &str,
        channel_id: &str,
        handle: &str,
        source: &str,
        timeline_event_id: &str,
        correlation_id: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::BanUser(BanUserRequest {
            user_uuid7: uuid7.to_string(),
            issuer_uuid7: issuer_uuid7.to_string(),
            reason: reason.to_string(),
            platform: platform.to_string(),
            channel_id: channel_id.to_string(),
            handle: handle.to_string(),
            source: source.to_string(),
            timeline_event_id: timeline_event_id.to_string(),
            correlation_id: correlation_id.to_string(),
        }))
        .await
    }

    /// Lift a ban (or all active bans when `ban_id` is empty).
    pub async fn unban_user(
        &self,
        uuid7: &str,
        issuer_uuid7: &str,
        ban_id: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::UnbanUser(UnbanUserRequest {
            user_uuid7: uuid7.to_string(),
            issuer_uuid7: issuer_uuid7.to_string(),
            ban_id: ban_id.to_string(),
        }))
        .await
    }

    /// Timeout a user (canonical `user_timeouts` record).
    #[allow(clippy::too_many_arguments)]
    pub async fn timeout_user(
        &self,
        uuid7: &str,
        issuer_uuid7: &str,
        reason: &str,
        platform: &str,
        channel_id: &str,
        handle: &str,
        source: &str,
        timeline_event_id: &str,
        correlation_id: &str,
        duration_secs: i32,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::TimeoutUser(TimeoutUserRequest {
            user_uuid7: uuid7.to_string(),
            issuer_uuid7: issuer_uuid7.to_string(),
            reason: reason.to_string(),
            platform: platform.to_string(),
            channel_id: channel_id.to_string(),
            handle: handle.to_string(),
            source: source.to_string(),
            timeline_event_id: timeline_event_id.to_string(),
            correlation_id: correlation_id.to_string(),
            duration_secs,
        }))
        .await
    }

    /// Remove a timeout early (or all active timeouts when `timeout_id` is empty).
    pub async fn remove_timeout(
        &self,
        uuid7: &str,
        issuer_uuid7: &str,
        timeout_id: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::RemoveTimeout(RemoveTimeoutRequest {
            user_uuid7: uuid7.to_string(),
            issuer_uuid7: issuer_uuid7.to_string(),
            timeout_id: timeout_id.to_string(),
        }))
        .await
    }

    /// Every currently-banned user's canonical uuid7.
    pub async fn list_banned_users(&self) -> Result<Vec<String>, String> {
        let resp = self
            .request(user_db_request::Op::ListBannedUsers(ListBannedUsersRequest {}))
            .await?;
        Ok(resp.banned_user_uuids)
    }

    /// Every currently-active timeout record.
    pub async fn list_timeouts(&self) -> Result<Vec<TimeoutRecord>, String> {
        let resp = self
            .request(user_db_request::Op::ListTimeouts(ListTimeoutsRequest {}))
            .await?;
        Ok(resp.timeouts)
    }

    /// Merit or demerit a user (chat-command ratings). The user-db
    /// enforces the 24h demerit cooldown atomically; a denial comes back
    /// with success=false + the cooldown reason.
    pub async fn rate_user(
        &self,
        giver_uuid7: &str,
        recipient_uuid7: &str,
        is_merit: bool,
        platform: &str,
        handle: &str,
        reason: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::RateUser(RatingRequest {
            giver_uuid7: giver_uuid7.to_string(),
            recipient_uuid7: recipient_uuid7.to_string(),
            is_merit,
            platform: platform.to_string(),
            handle: handle.to_string(),
            reason: reason.to_string(),
        }))
        .await
    }

    pub async fn add_channel(
        &self,
        uuid7: &str,
        channel: Option<&ChannelRef>,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::AddChannel(AddChannelRequest {
            uuid7: uuid7.to_string(),
            channel: channel.cloned(),
        }))
        .await
    }

    pub async fn remove_channel(
        &self,
        uuid7: &str,
        platform: &str,
        channel_id: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::RemoveChannel(RemoveChannelRequest {
            uuid7: uuid7.to_string(),
            platform: platform.to_string(),
            channel_id: channel_id.to_string(),
        }))
        .await
    }

    pub async fn get_user(
        &self,
        uuid7: &str,
        platform: &str,
        channel_id: &str,
        handle: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::GetUser(GetUserRequest {
            uuid7: uuid7.to_string(),
            platform: platform.to_string(),
            channel_id: channel_id.to_string(),
            handle: handle.to_string(),
        }))
        .await
    }

    pub async fn list_users(
        &self,
        platform: &str,
        limit: i32,
        offset: i32,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::ListUsers(ListUsersRequest {
            platform: platform.to_string(),
            limit,
            offset,
        }))
        .await
    }

    pub async fn update_flags(&self, uuid7: &str, flags: &str) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::UpdateFlags(UpdateFlagsRequest {
            uuid7: uuid7.to_string(),
            flags: flags.to_string(),
        }))
        .await
    }

    /// Reserved WriteUserValue key for the temporary username-rename bridge.
    /// Must stay byte-identical to the user-db module's constant.
    pub const SET_USERNAME_RESERVED_KEY: &'static str = "\u{0}__cockatiel_set_username__";

    /// Reserved WriteUserValue key for the temporary avatar bridge.
    pub const SET_AVATAR_RESERVED_KEY: &'static str = "\u{0}__cockatiel_set_avatar__";

    /// Reserved WriteUserValue key for the temporary accent-color bridge.
    pub const SET_ACCENT_RESERVED_KEY: &'static str = "\u{0}__cockatiel_set_accent__";

    /// Reserved WriteUserValue key for the temporary primary/head-background
    /// color bridge.
    pub const SET_HEAD_BACKGROUND_RESERVED_KEY: &'static str =
        "\u{0}__cockatiel_set_head_background__";

    /// Set a user's avatar URL (tunnelled through `write_user_value`).
    pub async fn set_avatar(&self, uuid7: &str, url: &str) -> Result<UserDbResponse, String> {
        self.write_user_value(uuid7, Self::SET_AVATAR_RESERVED_KEY, url)
            .await
    }

    /// Set a user's accent color (tunnelled through `write_user_value`).
    pub async fn set_accent_color(
        &self,
        uuid7: &str,
        color: &str,
    ) -> Result<UserDbResponse, String> {
        self.write_user_value(uuid7, Self::SET_ACCENT_RESERVED_KEY, color)
            .await
    }

    /// Set a user's primary/head-background color (the `!user set color`
    /// user-info colour; tunnelled through `write_user_value`).
    pub async fn set_head_background_color(
        &self,
        uuid7: &str,
        color: &str,
    ) -> Result<UserDbResponse, String> {
        self.write_user_value(uuid7, Self::SET_HEAD_BACKGROUND_RESERVED_KEY, color)
            .await
    }

    /// Rename a user (tunnelled through `write_user_value` under the reserved
    /// key until a proto `SetUsername` op exists).
    pub async fn set_username(
        &self,
        uuid7: &str,
        username: &str,
    ) -> Result<UserDbResponse, String> {
        self.write_user_value(uuid7, Self::SET_USERNAME_RESERVED_KEY, username)
            .await
    }

    /// Set a user's global block (tunnelled through `write_user_value` under
    /// [`BLOCK_RESERVED_KEY`] until a dedicated proto op ships). `by_json` is
    /// the acting moderator as JSON; it is embedded structured when it parses
    /// and as a plain string otherwise.
    pub async fn block_user(
        &self,
        uuid7: &str,
        reason: &str,
        by_json: &str,
    ) -> Result<UserDbResponse, String> {
        let by = serde_json::from_str::<serde_json::Value>(by_json)
            .unwrap_or_else(|_| serde_json::Value::String(by_json.to_string()));
        let value = serde_json::json!({ "reason": reason, "by": by }).to_string();
        self.write_user_value(uuid7, BLOCK_RESERVED_KEY, &value)
            .await
    }

    /// Clear a user's global block (tunnelled through `write_user_value` under
    /// [`UNBLOCK_RESERVED_KEY`]).
    pub async fn unblock_user(&self, uuid7: &str) -> Result<UserDbResponse, String> {
        self.write_user_value(uuid7, UNBLOCK_RESERVED_KEY, "").await
    }

    pub async fn set_roles(
        &self,
        uuid7: &str,
        actor_uuid7: &str,
        actor_role: &str,
        is_sponsor: bool,
        is_moderator: bool,
        is_admin: bool,
        is_owner: bool,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::SetRoles(SetRolesRequest {
            uuid7: uuid7.to_string(),
            actor_uuid7: actor_uuid7.to_string(),
            actor_role: actor_role.to_string(),
            is_sponsor,
            is_moderator,
            is_admin,
            is_owner,
        }))
        .await
    }

    pub async fn read_user_value(&self, uuid7: &str, key: &str) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::ReadUserValue(UserValueRequest {
            uuid7: uuid7.to_string(),
            key: key.to_string(),
            value: String::new(),
        }))
        .await
    }

    pub async fn write_user_value(
        &self,
        uuid7: &str,
        key: &str,
        value: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::WriteUserValue(UserValueRequest {
            uuid7: uuid7.to_string(),
            key: key.to_string(),
            value: value.to_string(),
        }))
        .await
    }

    /// Read a user's per-module config object. Missing/malformed values yield
    /// an empty object so callers can treat absent config uniformly.
    pub async fn get_user_config(&self, uuid7: &str) -> Result<serde_json::Value, String> {
        let resp = self.read_user_value(uuid7, "user_config").await?;
        if !resp.success {
            return Ok(serde_json::json!({}));
        }
        let raw = resp
            .value
            .map(|v| v.value)
            .unwrap_or_default();
        if raw.trim().is_empty() {
            return Ok(serde_json::json!({}));
        }
        Ok(match serde_json::from_str::<serde_json::Value>(&raw) {
            Ok(v) if v.is_object() => v,
            _ => serde_json::json!({}),
        })
    }

    /// Deep-merge a JSON patch into the user's per-module config through the
    /// reserved write bridge. The response carries the merged config as
    /// `value.value` (key `"user_config"`).
    pub async fn update_user_config(
        &self,
        uuid7: &str,
        patch_json: &str,
    ) -> Result<UserDbResponse, String> {
        self.write_user_value(uuid7, USER_CONFIG_RESERVED_KEY, patch_json)
            .await
    }

    pub async fn delete_user_value(
        &self,
        uuid7: &str,
        key: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::DeleteUserValue(
            UserValueDeleteRequest {
                uuid7: uuid7.to_string(),
                key: key.to_string(),
            },
        ))
        .await
    }

    pub async fn list_user_values(&self, uuid7: &str) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::ListUserValues(UserValueListRequest {
            uuid7: uuid7.to_string(),
        }))
        .await
    }

    /// Atomically grant permanent achievements/unlocks (idempotent; already
    /// granted IDs are ignored). The response carries the newly granted IDs.
    pub async fn grant_rewards(
        &self,
        uuid7: &str,
        achievement_ids: &[String],
        unlock_ids: &[String],
        source: &str,
    ) -> Result<UserDbResponse, String> {
        self.grant_rewards_with_grants(uuid7, achievement_ids, unlock_ids, &[], source)
            .await
    }

    pub async fn grant_rewards_with_grants(
        &self,
        uuid7: &str,
        achievement_ids: &[String],
        unlock_ids: &[String],
        unlock_grants: &[proto::UserUnlockGrant],
        source: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::GrantRewards(GrantRewardsRequest {
            uuid7: uuid7.to_string(),
            achievement_ids: achievement_ids.to_vec(),
            unlock_ids: unlock_ids.to_vec(),
            unlock_grants: unlock_grants.to_vec(),
            source: source.to_string(),
        }))
        .await
    }

    /// Add a donation amount already normalized to PPP spending power.
    pub async fn record_donation_ppp(
        &self,
        uuid7: &str,
        ppp_micros: i64,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::RecordDonation(RecordDonationRequest {
            uuid7: uuid7.to_string(),
            ppp_micros,
        }))
        .await
    }

    /// Record that a user attended a stream (idempotent per user + stream).
    pub async fn record_stream_attendance(
        &self,
        uuid7: &str,
        stream_uuid7: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::RecordStreamAttendance(
            RecordStreamAttendanceRequest {
                uuid7: uuid7.to_string(),
                stream_uuid7: stream_uuid7.to_string(),
            },
        ))
        .await
    }

    /// Equip an unlock in a slot; an empty unlock_id clears the slot.
    pub async fn set_equipped(
        &self,
        uuid7: &str,
        slot: &str,
        unlock_id: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::SetEquipped(SetEquippedRequest {
            uuid7: uuid7.to_string(),
            slot: slot.to_string(),
            unlock_id: unlock_id.to_string(),
        }))
        .await
    }

    /// Read a user's achievements, permanent unlocks and equipped slots.
    pub async fn get_achievement_state(
        &self,
        uuid7: &str,
    ) -> Result<UserDbResponse, String> {
        self.request(user_db_request::Op::GetAchievementState(
            GetAchievementStateRequest {
                uuid7: uuid7.to_string(),
            },
        ))
        .await
    }

    /// Candidate users for achievements: the full user list with no platform
    /// filter, paginated by limit/offset.
    pub async fn list_achievement_candidates(
        &self,
        limit: i32,
        offset: i32,
    ) -> Result<UserDbResponse, String> {
        self.list_users("", limit, offset).await
    }
}

/// Serialize one `User` record to JSON for module queries.
pub fn user_to_json(u: &proto::User) -> serde_json::Value {
    serde_json::json!({
        "uuid7": u.uuid7,
        "username": u.username,
        "is_sponsor": u.is_sponsor,
        "is_moderator": u.is_moderator,
        "is_admin": u.is_admin,
        "is_owner": u.is_owner,
        "score": u.score,
        "merits": u.merits,
        "demerits": u.demerits,
        "channels": u.channels.iter().map(|c| {
            serde_json::json!({
                "platform": c.platform,
                "channel_id": c.channel_id,
                "handle": c.handle,
            })
        }).collect::<Vec<_>>(),
        "flags": u.flags,
        "created_at": u.created_at,
        "updated_at": u.updated_at,
        "total_score": u.total_score,
        "messages_sent": u.messages_sent,
        "rank": u.rank,
        "head_background_color": u.head_background_color,
        "accent_color": u.accent_color,
        "message_animation": u.message_animation,
        "avatar_url": u.avatar_url,
        "donation_total_ppp_micros": u.donation_total_ppp_micros,
        "streams_attended": u.streams_attended,
        "achievement_count": u.achievement_count,
        "badge_count": u.badge_count,
        "badge_shelf": u.badge_shelf.iter().map(user_badge_to_json).collect::<Vec<_>>(),
    })
}

/// Serialize one equipped badge-shelf entry to JSON.
pub fn user_badge_to_json(b: &proto::UserBadge) -> serde_json::Value {
    serde_json::json!({
        "slot": b.slot,
        "unlock_id": b.unlock_id,
        "name": b.name,
    })
}

/// Serialize one achievement grant to JSON.
pub fn user_achievement_to_json(a: &proto::UserAchievement) -> serde_json::Value {
    serde_json::json!({
        "achievement_id": a.achievement_id,
        "awarded_at": a.awarded_at,
        "source": a.source,
    })
}

/// Serialize one unlock to JSON.
pub fn user_unlock_to_json(u: &proto::UserUnlock) -> serde_json::Value {
    serde_json::json!({
        "unlock_id": u.unlock_id,
        "unlocked_at": u.unlocked_at,
        "source": u.source,
        "slot": u.slot,
        "name": u.name,
    })
}

/// Serialize one equipped slot to JSON.
pub fn user_equipped_to_json(e: &proto::UserEquipped) -> serde_json::Value {
    serde_json::json!({
        "slot": e.slot,
        "unlock_id": e.unlock_id,
        "updated_at": e.updated_at,
    })
}

/// Serialize a UserDbResponse to JSON for returning to the TUI.
pub fn userdb_response_to_json(resp: &UserDbResponse) -> String {
    let user = resp.user.as_ref().map(user_to_json);
    serde_json::json!({
        "success": resp.success,
        "error": resp.error,
        "user": user,
        "users": resp.users.iter().map(user_to_json).collect::<Vec<_>>(),
        "message": resp.message,
        "value": resp.value.as_ref().map(|v| serde_json::json!({
            "key": v.key,
            "value": v.value,
        })),
        "values": resp.values.iter().map(|v| serde_json::json!({
            "key": v.key,
            "value": v.value,
        })).collect::<Vec<_>>(),
        "rating_history": resp.rating_history.iter().map(|e| serde_json::json!({
            "uuid7": e.uuid7,
            "giver_uuid7": e.giver_uuid7,
            "kind": e.kind,
            "platform": e.platform,
            "handle": e.handle,
            "reason": e.reason,
            "created_at": e.created_at,
        })).collect::<Vec<_>>(),
        "achievements": resp
            .achievements
            .iter()
            .map(user_achievement_to_json)
            .collect::<Vec<_>>(),
        "unlocks": resp
            .unlocks
            .iter()
            .map(user_unlock_to_json)
            .collect::<Vec<_>>(),
        "equipped": resp
            .equipped
            .iter()
            .map(user_equipped_to_json)
            .collect::<Vec<_>>(),
        "newly_granted_achievements": resp.newly_granted_achievements,
        "newly_granted_unlocks": resp.newly_granted_unlocks,
        "newly_recorded": resp.newly_recorded,
    })
    .to_string()
}

pub type SharedUserDbClient = Arc<UserDbClient>;
