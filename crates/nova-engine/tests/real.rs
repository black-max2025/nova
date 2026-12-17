//! REAL inference through NOVA's own supervisor. Ignored by default; needs a real engine and model:
//! NOVA_ENGINE_EXE=... NOVA_MODEL=... cargo test -p nova-engine --test real -- --ignored --nocapture
use nova_engine::{ChatEvent, ChatMessage, ChatRequest, Engine, EngineConfig};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

#[test]
#[ignore]
fn real_model_loads_and_answers() {
    let var = |k: &str| PathBuf::from(std::env::var_os(k).unwrap_or_else(|| panic!("{k} unset")));
    let cancel = AtomicBool::new(false);
    let engine = Engine::start(
        &EngineConfig {
            exe: var("NOVA_ENGINE_EXE"),
            model: var("NOVA_MODEL"),
            ctx: 2048,
            threads: 4,
            batch: 512,
            ubatch: 128,
            ready_timeout: Duration::from_secs(300),
        },
        &cancel,
    )
    .expect("engine start");
    for prompt in [
        "What is the capital of France? Answer in one word.",
        "ما هي عاصمة مصر؟",
    ] {
        let mut text = String::new();
        let stats = engine
            .chat_stream(
                &ChatRequest {
                    messages: vec![ChatMessage {
                        role: "user".into(),
                        content: prompt.into(),
                    }],
                    temperature: Some(0.0),
                    max_tokens: Some(48),
                    enable_thinking: Some(false),
                },
                &cancel,
                |e| {
                    if let ChatEvent::Token(t) = e {
                        text.push_str(&t);
                    }
                },
            )
            .expect("chat");
        println!("PROMPT: {prompt}\nREPLY: {text}\nSTATS: {stats:?}");
        assert!(!text.trim().is_empty(), "empty reply");
        if prompt.contains("France") {
            assert!(
                text.contains("Paris"),
                "model output is not sensible: {text}"
            );
        }
    }
}
