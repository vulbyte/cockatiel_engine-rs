//! Prompt forwarding + approval rejection reporting.
//!
//! Module-originated prompts (OAuth/setup flows) are forwarded to the TUI. The
//! forwarding must preserve the prompt's `link` and `instructions`; dropping
//! them leaves the operator without the URL or context they need. Separately, a
//! prompt that times out must be reported as a timeout, not as the operator
//! denying the module.

use crate::cockatiel_protobuf::{
    ContainerForEngine, Prompt, PromptType, container_for_module::Payload as ModulePayload,
};

#[test]
fn forwarded_module_prompt_preserves_link_and_instructions() {
    let prompt = Prompt {
        prompt_id_uuid7: "prompt-1".into(),
        prompt: "Connect YouTube".into(),
        details: "The YouTube adapter needs approval".into(),
        yes_dialog: "Allow".into(),
        no_dialog: "Deny".into(),
        timeout: 120,
        origin: "youtube-adapter".into(),
        origin_uuid7: "uuid-1".into(),
        instructions: "Open the link, sign in, then paste the code here.".into(),
        link: "https://example.test/youtube/setup".into(),
        input_label: "Authorization code".into(),
        prompt_type: PromptType::Credential as i32,
        fields: Vec::new(),
    };

    let source = ContainerForEngine {
        version: 3,
        auth_token: "token-123".into(),
        module_name: "youtube-adapter".into(),
        module_instance_uuid7: "uuid-1".into(),
        payload: None,
    };

    let forwarded = crate::forwarded_prompt_container(&source, prompt.clone());

    // Envelope fields come from the origin connection.
    assert_eq!(forwarded.version, 3);
    assert_eq!(forwarded.auth_token, "token-123");
    assert_eq!(forwarded.module_instance_uuid7, "uuid-1");

    match forwarded.payload {
        Some(ModulePayload::Prompt(forwarded_prompt)) => {
            assert_eq!(forwarded_prompt, prompt, "the prompt must be forwarded verbatim");
            assert_eq!(
                forwarded_prompt.link,
                "https://example.test/youtube/setup",
                "the setup link must survive forwarding"
            );
            assert_eq!(
                forwarded_prompt.instructions,
                "Open the link, sign in, then paste the code here.",
                "the instructions must survive forwarding"
            );
        }
        other => panic!("expected a forwarded Prompt, got {other:?}"),
    }
}

#[test]
fn approval_timeout_is_reported_as_a_timeout_not_a_denial() {
    let (denied_report, denied_reason) =
        crate::approval_rejection_report("twitch-adapter", false);
    assert!(denied_report.contains("user denied"));
    assert_eq!(denied_reason, "user denied");

    let (timeout_report, timeout_reason) =
        crate::approval_rejection_report("twitch-adapter", true);
    assert!(timeout_report.contains("timed out"));
    assert!(
        !timeout_report.contains("user denied"),
        "a timeout must not be reported as an operator denial"
    );
    assert_eq!(timeout_reason, "approval timed out");
}
