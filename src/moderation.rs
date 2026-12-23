//! Engine-side chat moderation core: canonical ban/timeout actions, fuzzy
//! target resolution with chat confirmation, role-hierarchy checks, and the
//! pending-confirmation store.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::cockatiel_protobuf::{
    ChatMessage, ContainerForModule, DatabaseQueryResult, ChannelRef,
    container_for_module::Payload as ModulePayload,
};
use crate::module_manager::ModuleRegistry;
use crate::pipeline::PipelineOrchestrator;
use crate::user_db_client::{SharedUserDbClient, proto, userdb_response_to_json};
use crate::EngineState;

pub(crate) const MOD_CONFIRM_TIMEOUT_SECS: u64 = 60;
pub(crate) const MAX_TIMEOUT_SECS: i32 = 2_592_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModActionKind {
    Ban,
    Kick,
    Timeout,
    Unban,
    Untimeout,
}

impl ModActionKind {
    pub(crate) fn from_query_id(query_id: &str) -> Option<Self> {
        match query_id {
            "mod_ban" => Some(Self::Ban),
            "mod_kick" => Some(Self::Kick),
            "mod_timeout" => Some(Self::Timeout),
            "mod_unban" => Some(Self::Unban),
            "mod_untimeout" => Some(Self::Untimeout),
            _ => None,
        }
    }

    pub(crate) fn verb(self) -> &'static str {
        match self {
            Self::Ban => "ban",
            Self::Kick => "kick",
            Self::Timeout => "timeout",
            Self::Unban => "unban",
            Self::Untimeout => "untimeout",
        }
    }

    pub(crate) fn source(self) -> &'static str {
        match self {
            Self::Kick => "kick",
            Self::Ban | Self::Timeout | Self::Unban | Self::Untimeout => "internal",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ModAction {
    pub kind: ModActionKind,
    pub target_uuid7: String,
    pub target_name: String,
    pub target_handle: String,
    pub platform: String,
    pub channel_id: String,
    pub actor_uuid7: String,
    pub reason: String,
    pub duration_secs: i32,
    pub timeline_event_id: String,
    pub correlation_id: String,
}

/// Strip decoration from a handle/username and lowercase the ASCII alphanumerics.
pub(crate) fn normalize_handle(raw: &str) -> String {
    let trimmed = raw.trim();
    let trimmed = trimmed.strip_prefix('@').unwrap_or(trimmed);
    trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FuzzyCandidate {
    pub uuid7: String,
    pub display: String,
    pub names: Vec<String>,
}

/// Prefix matches win; if none, fall back to substring matches. Deduplicated by
/// uuid7 and ranked by shorter display name, then alphabetically.
pub(crate) fn fuzzy_match_users(
    query: &str,
    candidates: &[FuzzyCandidate],
) -> Vec<FuzzyCandidate> {
    let query = normalize_handle(query);
    if query.is_empty() {
        return Vec::new();
    }
    let mut prefix: Vec<&FuzzyCandidate> = Vec::new();
    let mut substring: Vec<&FuzzyCandidate> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for candidate in candidates {
        if !seen.insert(candidate.uuid7.as_str()) {
            continue;
        }
        let names: Vec<String> = candidate
            .names
            .iter()
            .map(|name| normalize_handle(name))
            .filter(|name| !name.is_empty())
            .collect();
        if names.iter().any(|name| name.starts_with(&query)) {
            prefix.push(candidate);
        } else if names.iter().any(|name| name.contains(&query)) {
            substring.push(candidate);
        }
    }
    let mut matched = if !prefix.is_empty() { prefix } else { substring };
    matched.sort_by(|a, b| {
        let a_key = a.display.to_lowercase();
        let b_key = b.display.to_lowercase();
        a_key
            .chars()
            .count()
            .cmp(&b_key.chars().count())
            .then_with(|| a_key.cmp(&b_key))
            .then_with(|| a.display.cmp(&b.display))
            .then_with(|| a.uuid7.cmp(&b.uuid7))
    });
    matched.into_iter().cloned().collect()
}

pub(crate) fn format_age(age_ms: i64) -> String {
    let secs = age_ms.max(0) / 1000;
    if secs < 60 {
        format!("{}s ago", secs)
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86_400)
    }
}

pub(crate) fn format_confirmation_prompt(
    verb: &str,
    target_name: &str,
    platform: &str,
    last_message_at_ms: Option<i64>,
    now_ms: i64,
    confirm_secs: u64,
) -> String {
    let age = match last_message_at_ms {
        Some(timestamp) => format_age(now_ms.saturating_sub(timestamp)),
        None => "no recent message".to_string(),
    };
    format!(
        "Are you sure you would like to {verb} {target_name} on {platform}?\n>last message was {age}\nReply `y`/`yes` to confirm or `n`/`no` to cancel within {confirm_secs}s."
    )
}

pub(crate) fn role_rank(user: &proto::User) -> u8 {
    if user.is_owner {
        3
    } else if user.is_admin {
        2
    } else if user.is_moderator {
        1
    } else {
        0
    }
}

pub(crate) fn check_moderation_hierarchy(
    actor: &proto::User,
    target: &proto::User,
) -> Result<(), String> {
    if target.uuid7 == actor.uuid7 {
        return Err("cannot moderate yourself".to_string());
    }
    if role_rank(target) >= role_rank(actor) {
        return Err(
            "permission denied: cannot moderate a user with an equal or higher role".to_string(),
        );
    }
    Ok(())
}

pub(crate) fn platform_handle(user: &proto::User, platform: &str) -> Option<String> {
    user.channels
        .iter()
        .find(|channel| {
            (platform.is_empty() || channel.platform.eq_ignore_ascii_case(platform))
                && !channel.handle.trim().is_empty()
        })
        .map(|channel| channel.handle.trim().to_string())
}

pub(crate) fn display_name(user: &proto::User, fallback: &str) -> String {
    if !user.username.trim().is_empty() {
        user.username.trim().to_string()
    } else if !fallback.trim().is_empty() {
        fallback.trim().to_string()
    } else {
        user.uuid7.clone()
    }
}

/// Page the platform's user list (up to 20,000 users) and run the fuzzy matcher
/// against usernames and that platform's channel handles.
pub(crate) async fn find_fuzzy_users(
    client: &SharedUserDbClient,
    platform: &str,
    query: &str,
) -> Result<Vec<proto::User>, String> {
    const PAGE: i32 = 200;
    const MAX_USERS: usize = 20_000;
    let mut users: Vec<proto::User> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut offset = 0i32;
    while users.len() < MAX_USERS {
        let resp = client.list_users(platform, PAGE, offset).await?;
        if !resp.success {
            return Err(if resp.error.is_empty() {
                "failed to list users".to_string()
            } else {
                resp.error
            });
        }
        let returned = resp.users.len() as i32;
        for user in resp.users {
            if seen.insert(user.uuid7.clone()) {
                users.push(user);
            }
            if users.len() >= MAX_USERS {
                break;
            }
        }
        if returned < PAGE {
            break;
        }
        offset += PAGE;
    }
    let candidates: Vec<FuzzyCandidate> = users
        .iter()
        .map(|user| {
            let mut names = vec![user.username.clone()];
            for channel in &user.channels {
                if channel.platform.eq_ignore_ascii_case(platform)
                    && !channel.handle.trim().is_empty()
                {
                    names.push(channel.handle.clone());
                }
            }
            FuzzyCandidate {
                uuid7: user.uuid7.clone(),
                display: display_name(user, ""),
                names,
            }
        })
        .collect();
    let matched = fuzzy_match_users(query, &candidates);
    let by_id: HashMap<String, proto::User> = users
        .into_iter()
        .map(|user| (user.uuid7.clone(), user))
        .collect();
    Ok(matched
        .into_iter()
        .filter_map(|candidate| by_id.get(&candidate.uuid7).cloned())
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct PendingModKey {
    pub platform: String,
    pub channel_id: String,
    pub actor_uuid7: String,
}

#[derive(Debug, Clone)]
pub(crate) struct PendingMod {
    pub requester: String,
    pub action: String,
    pub target_uuid7: String,
    pub target_handle: String,
    pub target_username: String,
    pub platform: String,
    pub channel_id: String,
    pub actor_uuid7: String,
    #[allow(dead_code)]
    pub actor_username: String,
    #[allow(dead_code)]
    pub actor_platform: String,
    pub reason: String,
    pub duration_secs: i32,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, Default)]
pub struct PendingModStore {
    entries: HashMap<PendingModKey, PendingMod>,
}

impl PendingModStore {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn prune_expired(&mut self, now: Instant) {
        self.entries.retain(|_, pending| pending.expires_at > now);
    }

    pub(crate) fn insert(
        &mut self,
        platform: &str,
        channel_id: &str,
        pending: PendingMod,
        now: Instant,
    ) {
        self.prune_expired(now);
        let key = PendingModKey {
            platform: platform.to_string(),
            channel_id: channel_id.to_string(),
            actor_uuid7: pending.actor_uuid7.clone(),
        };
        self.entries.insert(key, pending);
    }

    pub(crate) fn take(
        &mut self,
        platform: &str,
        channel_id: &str,
        actor_uuid7: &str,
        now: Instant,
    ) -> Option<PendingMod> {
        self.prune_expired(now);
        let key = PendingModKey {
            platform: platform.to_string(),
            channel_id: channel_id.to_string(),
            actor_uuid7: actor_uuid7.to_string(),
        };
        self.entries.remove(&key)
    }

    pub(crate) fn has_pending_for_chat(
        &mut self,
        platform: &str,
        channel_id: &str,
        now: Instant,
    ) -> bool {
        self.prune_expired(now);
        self.entries
            .keys()
            .any(|key| key.platform == platform && key.channel_id == channel_id)
    }

    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[allow(dead_code)]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

pub(crate) async fn send_mod_execute(
    orchestrator: &PipelineOrchestrator,
    requester: &str,
    action: &ModAction,
    handle: &str,
    duration_secs: i32,
) {
    if requester.is_empty() {
        return;
    }
    let blob = serde_json::json!({
        "action": action.kind.verb(),
        "platform": action.platform,
        "handle": handle,
        "uuid7": action.target_uuid7,
        "reason": action.reason,
        "duration_secs": duration_secs,
        "channel_id": action.channel_id,
        "source_module": requester,
    })
    .to_string()
    .into_bytes();
    let container = ContainerForModule {
        version: 3,
        auth_token: String::new(),
        module_instance_uuid7: String::new(),
        payload: Some(ModulePayload::DatabaseQueryResult(DatabaseQueryResult {
            query_id: "mod_execute".to_string(),
            success: true,
            error: String::new(),
            result_blob: blob,
        })),
    };
    let _ = crate::pipeline::send_to_module(
        &orchestrator.module_senders,
        requester,
        container,
        "mod_execute",
    )
    .await;
}

/// Apply a ban/kick/timeout/unban/untimeout canonically, update the enforcement
/// caches, notify the requesting adapter (`mod_execute`), and reply to chat
/// when a channel is present. Chat replies are best-effort and never change the
/// action result.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_mod_action(
    client: &SharedUserDbClient,
    orchestrator: &PipelineOrchestrator,
    ui_state: &Arc<Mutex<EngineState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    action: &ModAction,
    requester: &str,
    notify_module: bool,
) -> (bool, Vec<u8>, String) {
    if action.target_uuid7.trim().is_empty() {
        return (false, Vec::new(), "moderation target is missing a uuid7".to_string());
    }
    let target_user = client
        .get_user(&action.target_uuid7, "", "", "")
        .await
        .ok()
        .and_then(|resp| resp.user);
    let effective_handle = if !action.target_handle.trim().is_empty() {
        action.target_handle.trim().to_string()
    } else {
        target_user
            .as_ref()
            .and_then(|user| platform_handle(user, &action.platform))
            .or_else(|| target_user.as_ref().map(|user| user.username.clone()))
            .unwrap_or_default()
    };
    let display = if !action.target_name.trim().is_empty() {
        action.target_name.trim().to_string()
    } else if let Some(user) = &target_user {
        if !user.username.trim().is_empty() {
            user.username.trim().to_string()
        } else if !effective_handle.is_empty() {
            effective_handle.clone()
        } else {
            action.target_uuid7.clone()
        }
    } else if !effective_handle.is_empty() {
        effective_handle.clone()
    } else {
        action.target_uuid7.clone()
    };
    let duration_secs = if action.kind == ModActionKind::Timeout {
        action.duration_secs.clamp(1, MAX_TIMEOUT_SECS)
    } else {
        action.duration_secs
    };

    let outcome = match action.kind {
        ModActionKind::Ban | ModActionKind::Kick => {
            client
                .ban_user(
                    &action.target_uuid7,
                    &action.actor_uuid7,
                    &action.reason,
                    &action.platform,
                    &action.channel_id,
                    &effective_handle,
                    action.kind.source(),
                    &action.timeline_event_id,
                    &action.correlation_id,
                )
                .await
        }
        ModActionKind::Timeout => {
            client
                .timeout_user(
                    &action.target_uuid7,
                    &action.actor_uuid7,
                    &action.reason,
                    &action.platform,
                    &action.channel_id,
                    &effective_handle,
                    action.kind.source(),
                    &action.timeline_event_id,
                    &action.correlation_id,
                    duration_secs,
                )
                .await
        }
        ModActionKind::Unban => {
            client
                .unban_user(&action.target_uuid7, &action.actor_uuid7, "")
                .await
        }
        ModActionKind::Untimeout => {
            client
                .remove_timeout(&action.target_uuid7, &action.actor_uuid7, "")
                .await
        }
    };

    match outcome {
        Ok(resp) => {
            if resp.success {
                let channels: &[ChannelRef] = target_user
                    .as_ref()
                    .map(|user| user.channels.as_slice())
                    .unwrap_or(&[]);
                match action.kind {
                    ModActionKind::Ban | ModActionKind::Kick => {
                        orchestrator.mark_user_banned(&action.target_uuid7, channels);
                    }
                    ModActionKind::Timeout => {
                        let expires_at = resp
                            .timeouts
                            .iter()
                            .map(|record| record.expires_at)
                            .max()
                            .unwrap_or_else(|| now_ms() + i64::from(duration_secs) * 1000);
                        orchestrator.mark_user_timed_out(
                            &action.target_uuid7,
                            channels,
                            expires_at,
                        );
                    }
                    ModActionKind::Unban => {
                        orchestrator.mark_user_unbanned(&action.target_uuid7, channels);
                    }
                    ModActionKind::Untimeout => {
                        orchestrator.mark_user_untimed_out(&action.target_uuid7, channels);
                    }
                }
                if notify_module {
                    send_mod_execute(
                        orchestrator,
                        requester,
                        action,
                        &effective_handle,
                        duration_secs,
                    )
                    .await;
                }
                if !action.channel_id.trim().is_empty() {
                    let reply = match action.kind {
                        ModActionKind::Ban => {
                            format!("Banned {} on {}", display, action.platform)
                        }
                        ModActionKind::Kick => {
                            format!("Kicked {} on {}", display, action.platform)
                        }
                        ModActionKind::Timeout => format!(
                            "Timed out {} for {}s on {}",
                            display, duration_secs, action.platform
                        ),
                        ModActionKind::Unban => {
                            format!("Unbanned {} on {}", display, action.platform)
                        }
                        ModActionKind::Untimeout => format!(
                            "Removed timeout for {} on {}",
                            display, action.platform
                        ),
                    };
                    crate::engine_reply_to_platform(
                        orchestrator,
                        ui_state,
                        discovered_registry,
                        &action.platform,
                        &action.channel_id,
                        &reply,
                    )
                    .await;
                }
            } else if !action.channel_id.trim().is_empty() {
                let reason = if resp.error.is_empty() {
                    "unknown error"
                } else {
                    resp.error.as_str()
                };
                let reply = format!(
                    "Failed to {} {} on {}: {}",
                    action.kind.verb(),
                    display,
                    action.platform,
                    reason
                );
                crate::engine_reply_to_platform(
                    orchestrator,
                    ui_state,
                    discovered_registry,
                    &action.platform,
                    &action.channel_id,
                    &reply,
                )
                .await;
            }
            let json = userdb_response_to_json(&resp);
            let error = if resp.success {
                String::new()
            } else {
                resp.error.clone()
            };
            (resp.success, json.into_bytes(), error)
        }
        Err(error) => {
            if !action.channel_id.trim().is_empty() {
                let reply = format!(
                    "Failed to {} {} on {}: {}",
                    action.kind.verb(),
                    display,
                    action.platform,
                    error
                );
                crate::engine_reply_to_platform(
                    orchestrator,
                    ui_state,
                    discovered_registry,
                    &action.platform,
                    &action.channel_id,
                    &reply,
                )
                .await;
            }
            crate::log_event(
                ui_state,
                format!("[mod] {} action failed: {}", action.kind.verb(), error),
            );
            (false, Vec::new(), error)
        }
    }
}

pub(crate) async fn handle_mod_confirmation(
    chat: &ChatMessage,
    user_data_trusted: bool,
    confirm: bool,
    client: &SharedUserDbClient,
    orchestrator: &PipelineOrchestrator,
    ui_state: &Arc<Mutex<EngineState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
) -> bool {
    let platform = chat.platform.clone();
    let channel_id = chat.channel_id.clone();
    let pending = ui_state.lock().unwrap().pending_mod_confirmations.take(
        &platform,
        &channel_id,
        &chat.user_uuid7,
        Instant::now(),
    );
    let Some(pending) = pending else {
        return false;
    };
    let still_moderator = user_data_trusted
        && chat
            .user_data
            .as_ref()
            .map(|user| user.is_moderator || user.is_admin || user.is_owner)
            .unwrap_or(false);
    if !still_moderator {
        let reply = "permission denied: only moderators/admins/owners can confirm moderation actions";
        crate::engine_reply_to_platform(
            orchestrator,
            ui_state,
            discovered_registry,
            &platform,
            &channel_id,
            reply,
        )
        .await;
        return true;
    }
    let Some(kind) = ModActionKind::from_query_id(&pending.action) else {
        return true;
    };
    if !confirm {
        let target = if pending.target_username.is_empty() {
            pending.target_handle.clone()
        } else {
            pending.target_username.clone()
        };
        let reply = format!(
            "Cancelled {} of {} on {}.",
            kind.verb(),
            target,
            pending.platform
        );
        crate::engine_reply_to_platform(
            orchestrator,
            ui_state,
            discovered_registry,
            &platform,
            &channel_id,
            &reply,
        )
        .await;
        return true;
    }
    let action = ModAction {
        kind,
        target_uuid7: pending.target_uuid7,
        target_name: pending.target_username,
        target_handle: pending.target_handle,
        platform: pending.platform,
        channel_id: pending.channel_id,
        actor_uuid7: pending.actor_uuid7,
        reason: pending.reason,
        duration_secs: pending.duration_secs,
        timeline_event_id: String::new(),
        correlation_id: String::new(),
    };
    let _ = execute_mod_action(
        client,
        orchestrator,
        ui_state,
        discovered_registry,
        &action,
        &pending.requester,
        true,
    )
    .await;
    true
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command_registry::CommandRegistry;
    use crate::database::{DatabaseConfig, DatabaseManager};
    use std::path::PathBuf;
    use std::time::Duration;

    fn user(uuid: &str, name: &str) -> proto::User {
        proto::User {
            uuid7: uuid.to_string(),
            username: name.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn normalization_strips_decoration_and_non_alphanumerics() {
        assert_eq!(normalize_handle("  @Some_User-42  "), "someuser42");
        assert_eq!(normalize_handle("@BOB!"), "bob");
    }

    #[test]
    fn fuzzy_prefers_prefix_then_falls_back_to_substring_and_ranks() {
        let candidates = vec![
            FuzzyCandidate {
                uuid7: "1".into(),
                display: "bobby".into(),
                names: vec!["bobby".into()],
            },
            FuzzyCandidate {
                uuid7: "2".into(),
                display: "bob".into(),
                names: vec!["bob".into()],
            },
            FuzzyCandidate {
                uuid7: "3".into(),
                display: "alicebob".into(),
                names: vec!["alicebob".into()],
            },
            FuzzyCandidate {
                uuid7: "1".into(),
                display: "bobby".into(),
                names: vec!["bobby".into()],
            },
        ];
        let matched = fuzzy_match_users("@BO", &candidates);
        let ids: Vec<&str> = matched.iter().map(|c| c.uuid7.as_str()).collect();
        assert_eq!(ids, vec!["2", "1"]);

        let matched = fuzzy_match_users("alice", &candidates);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].uuid7, "3");
    }

    #[test]
    fn fuzzy_falls_back_to_substring_when_no_prefix_exists() {
        let candidates = vec![FuzzyCandidate {
            uuid7: "1".into(),
            display: "alicebob".into(),
            names: vec!["alicebob".into()],
        }];
        let matched = fuzzy_match_users("bob", &candidates);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].uuid7, "1");
    }

    #[test]
    fn age_formatting_and_prompt_match_the_expected_shape() {
        assert_eq!(format_age(43_000), "43s ago");
        assert_eq!(format_age(5 * 60_000), "5m ago");
        assert_eq!(format_age(2 * 3_600_000), "2h ago");
        assert_eq!(format_age(3 * 86_400_000), "3d ago");
        let prompt = format_confirmation_prompt(
            "ban",
            "bob",
            "twitch",
            Some(1_000_000),
            1_043_000,
            60,
        );
        assert_eq!(
            prompt,
            "Are you sure you would like to ban bob on twitch?\n>last message was 43s ago\nReply `y`/`yes` to confirm or `n`/`no` to cancel within 60s."
        );
        let prompt = format_confirmation_prompt("kick", "bob", "twitch", None, 0, 60);
        assert!(prompt.contains(">last message was no recent message"));
    }

    #[test]
    fn hierarchy_blocks_self_and_equal_or_higher_roles() {
        let mut mod_user = user("mod", "mod");
        mod_user.is_moderator = true;
        let mut admin = user("admin", "admin");
        admin.is_admin = true;
        let target = user("target", "target");
        assert!(check_moderation_hierarchy(&mod_user, &target).is_ok());
        assert_eq!(
            check_moderation_hierarchy(&mod_user, &mod_user).unwrap_err(),
            "cannot moderate yourself"
        );
        assert!(check_moderation_hierarchy(&mod_user, &admin).is_err());
        let mut other_mod = user("mod2", "mod2");
        other_mod.is_moderator = true;
        assert!(check_moderation_hierarchy(&mod_user, &other_mod).is_err());
        assert!(check_moderation_hierarchy(&admin, &mod_user).is_ok());
        assert_eq!(role_rank(&admin), 2);
        assert_eq!(role_rank(&mod_user), 1);
        assert_eq!(role_rank(&target), 0);
    }

    #[test]
    fn pending_store_insert_take_and_expiry() {
        let now = Instant::now();
        let mut store = PendingModStore::new();
        let pending = PendingMod {
            requester: "twitch-adapter".into(),
            action: "mod_ban".into(),
            target_uuid7: "target".into(),
            target_handle: "bob".into(),
            target_username: "bob".into(),
            platform: "twitch".into(),
            channel_id: "c1".into(),
            actor_uuid7: "actor".into(),
            actor_username: "mod".into(),
            actor_platform: "twitch".into(),
            reason: "spam".into(),
            duration_secs: 0,
            expires_at: now + Duration::from_secs(MOD_CONFIRM_TIMEOUT_SECS),
        };
        store.insert("twitch", "c1", pending, now);
        assert_eq!(store.len(), 1);
        assert!(store.has_pending_for_chat("twitch", "c1", now));
        assert!(store.take("twitch", "c1", "other", now).is_none());
        let taken = store.take("twitch", "c1", "actor", now).unwrap();
        assert_eq!(taken.action, "mod_ban");
        assert!(store.is_empty());

        let pending = PendingMod {
            requester: "twitch-adapter".into(),
            action: "mod_timeout".into(),
            target_uuid7: "target".into(),
            target_handle: "bob".into(),
            target_username: "bob".into(),
            platform: "twitch".into(),
            channel_id: "c1".into(),
            actor_uuid7: "actor".into(),
            actor_username: "mod".into(),
            actor_platform: "twitch".into(),
            reason: "spam".into(),
            duration_secs: 60,
            expires_at: now + Duration::from_secs(MOD_CONFIRM_TIMEOUT_SECS),
        };
        store.insert("twitch", "c1", pending, now);
        let later = now + Duration::from_secs(MOD_CONFIRM_TIMEOUT_SECS + 1);
        assert!(!store.has_pending_for_chat("twitch", "c1", later));
        assert!(store.take("twitch", "c1", "actor", later).is_none());
    }

    #[test]
    fn timeout_cache_expires_and_matches_aliases() {
        let db = DatabaseManager::new(DatabaseConfig {
            local_path: PathBuf::from(":memory:"),
            remote_url: None,
            sync_interval_secs: 15,
            local_target_mb: 50,
            local_max_mb: 0,
            archive_path: None,
            archive_interval_hours: 0,
            log_min_severity: 0.3,
            integrity_check_on_open: false,
            integrity_check_on_backup: false,
            integrity_check_min_mb: 0,
        });
        let orchestrator = PipelineOrchestrator::new(
            db,
            crate::pipeline::PipelineConfig::default(),
            Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            Arc::new(std::sync::Mutex::new(CommandRegistry::default())),
        );
        let channels = vec![ChannelRef {
            platform: "twitch".into(),
            channel_id: "c1".into(),
            handle: "Bob".into(),
        }];
        orchestrator.mark_user_timed_out("uuid-target", &channels, 10_000);
        assert!(orchestrator.is_identifier_timed_out("twitch", "uuid-target", 9_999));
        assert!(orchestrator.is_identifier_timed_out("twitch", "Bob", 9_999));
        assert!(orchestrator.is_identifier_timed_out("twitch", "c1", 9_999));
        assert!(!orchestrator.is_identifier_timed_out("twitch", "uuid-target", 10_000));
        assert!(!orchestrator.is_identifier_timed_out("twitch", "Bob", 10_000));
    }

    fn test_orchestrator() -> PipelineOrchestrator {
        let db = DatabaseManager::new(DatabaseConfig {
            local_path: PathBuf::from(":memory:"),
            remote_url: None,
            sync_interval_secs: 15,
            local_target_mb: 50,
            local_max_mb: 0,
            archive_path: None,
            archive_interval_hours: 0,
            log_min_severity: 0.3,
            integrity_check_on_open: false,
            integrity_check_on_backup: false,
            integrity_check_min_mb: 0,
        });
        PipelineOrchestrator::new(
            db,
            crate::pipeline::PipelineConfig::default(),
            Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            Arc::new(std::sync::Mutex::new(CommandRegistry::default())),
        )
    }

    #[test]
    fn unban_and_untimeout_action_kind_mapping_and_metadata() {
        assert_eq!(
            ModActionKind::from_query_id("mod_unban"),
            Some(ModActionKind::Unban)
        );
        assert_eq!(
            ModActionKind::from_query_id("mod_untimeout"),
            Some(ModActionKind::Untimeout)
        );
        assert_eq!(ModActionKind::Unban.verb(), "unban");
        assert_eq!(ModActionKind::Untimeout.verb(), "untimeout");
        assert_eq!(ModActionKind::Unban.source(), "internal");
        assert_eq!(ModActionKind::Untimeout.source(), "internal");
    }

    #[test]
    fn replace_canonical_caches_leaves_block_and_module_bans_alone() {
        let orchestrator = test_orchestrator();
        let channels = vec![ChannelRef {
            platform: "twitch".into(),
            channel_id: "c1".into(),
            handle: "Old".into(),
        }];
        orchestrator.mark_user_blocked("blocked-uuid", &channels);
        orchestrator.replace_module_bans(
            "mod-a",
            HashSet::from(["module-banned".to_string()]),
        );
        orchestrator.mark_user_banned("old-banned", &channels);
        orchestrator.mark_user_timed_out("old-timeout", &channels, 10_000);

        let new_bans = HashSet::from(["new-banned".to_string()]);
        let new_timeouts = HashMap::from([("new-timeout".to_string(), 20_000i64)]);
        orchestrator.replace_banned_users(new_bans.clone());
        orchestrator.replace_timed_out_users(new_timeouts.clone());

        assert!(orchestrator.is_identifier_banned("twitch", "new-banned"));
        assert!(!orchestrator.is_identifier_banned("twitch", "old-banned"));
        assert!(!orchestrator.is_identifier_banned("twitch", "Old"));
        assert!(orchestrator.is_identifier_timed_out("twitch", "new-timeout", 1));
        assert!(!orchestrator.is_identifier_timed_out("twitch", "old-timeout", 1));
        assert!(!orchestrator.is_identifier_timed_out("twitch", "Old", 1));
        assert_eq!(orchestrator.banned_users.lock().unwrap().len(), 1);
        assert_eq!(orchestrator.timed_out_users.lock().unwrap().len(), 1);

        assert!(orchestrator.is_identifier_blocked("twitch", "blocked-uuid"));
        assert!(orchestrator.is_identifier_blocked("twitch", "c1"));
        assert!(orchestrator.is_module_banned("twitch", "module-banned"));
    }

    #[test]
    fn mark_user_untimed_out_removes_uuid_and_aliases_only() {
        let orchestrator = test_orchestrator();
        let channels = vec![ChannelRef {
            platform: "twitch".into(),
            channel_id: "c1".into(),
            handle: "Bob".into(),
        }];
        orchestrator.mark_user_timed_out("uuid-bob", &channels, 10_000);
        orchestrator.mark_user_timed_out("uuid-other", &channels, 10_000);

        orchestrator.mark_user_untimed_out("uuid-bob", &channels);

        assert!(!orchestrator.is_identifier_timed_out("twitch", "uuid-bob", 1));
        assert!(!orchestrator.is_identifier_timed_out("twitch", "Bob", 1));
        assert!(!orchestrator.is_identifier_timed_out("twitch", "c1", 1));
        assert!(orchestrator.is_identifier_timed_out("twitch", "uuid-other", 1));
    }
}
