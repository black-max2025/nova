//! Process-level tests against the mock llama-server (real child process, real loopback HTTP).
//! They run on Linux and, in CI, natively on Windows (Job Object / priority / kill paths).

use nova_engine::*;
use nova_types::ErrorCode;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn mock() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_mock-llama-server"))
}

fn model(dir: &tempfile::TempDir) -> PathBuf {
    let p = dir.path().join("m.gguf");
    std::fs::write(&p, b"GGUF").unwrap();
    p
}

fn cfg(dir: &tempfile::TempDir) -> EngineConfig {
    EngineConfig {
        exe: mock(),
        model: model(dir),
        ctx: 2048,
        threads: 2,
        batch: 512,
        ubatch: 128,
        ready_timeout: Duration::from_secs(20),
    }
}

fn user(text: &str) -> ChatRequest {
    ChatRequest {
        messages: vec![ChatMessage {
            role: "user".into(),
            content: text.into(),
        }],
        ..Default::default()
    }
}

fn stats(port: u16) -> serde_json::Value {
    ureq::get(&format!("http://127.0.0.1:{port}/_stats"))
        .call()
        .unwrap()
        .into_json()
        .unwrap()
}

// All tests that set env vars read by the mock use a lock so they cannot interfere.
static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn starts_waits_for_health_streams_and_unloads() {
    let _g = ENV.lock().unwrap();
    std::env::remove_var("MOCK_EXIT_EARLY");
    std::env::remove_var("MOCK_CRASH_MS");
    std::env::set_var("MOCK_LOAD_MS", "400");
    std::env::set_var("MOCK_TOKENS", "5");
    std::env::set_var("MOCK_TOKEN_MS", "10");
    let d = tempfile::tempdir().unwrap();
    let t0 = Instant::now();
    let mut e = Engine::start(&cfg(&d), &AtomicBool::new(false)).unwrap();
    assert!(
        t0.elapsed() >= Duration::from_millis(350),
        "must wait for /health 200, not just spawn"
    );
    assert_eq!(e.state(), EngineState::Running);

    let mut text = String::new();
    let mut done = None;
    let s = e
        .chat_stream(&user("hi"), &AtomicBool::new(false), |ev| match ev {
            ChatEvent::Token(t) => text.push_str(&t),
            ChatEvent::Done(st) => done = Some(st),
            _ => {}
        })
        .unwrap();
    assert_eq!(text, "tok0 tok1 tok2 tok3 tok4 ");
    assert_eq!(s.completion_tokens, Some(5));
    assert_eq!(s.tokens_per_second, Some(42.5));
    assert_eq!(done, Some(s));
    assert_eq!(stats(e.port())["completed"], 1);

    let port = e.port();
    e.stop();
    assert!(matches!(e.state(), EngineState::Exited { .. }));
    assert!(
        ureq::get(&format!("http://127.0.0.1:{port}/health"))
            .timeout(Duration::from_millis(500))
            .call()
            .is_err(),
        "port must be closed after unload"
    );
}

#[test]
fn stop_generation_aborts_server_side() {
    let _g = ENV.lock().unwrap();
    std::env::remove_var("MOCK_EXIT_EARLY");
    std::env::remove_var("MOCK_CRASH_MS");
    std::env::set_var("MOCK_LOAD_MS", "0");
    std::env::set_var("MOCK_TOKENS", "200");
    std::env::set_var("MOCK_TOKEN_MS", "25");
    let d = tempfile::tempdir().unwrap();
    let e = Engine::start(&cfg(&d), &AtomicBool::new(false)).unwrap();
    let cancel = AtomicBool::new(false);
    let mut n = 0;
    let mut cancelled = false;
    let t0 = Instant::now();
    e.chat_stream(&user("long"), &cancel, |ev| match ev {
        ChatEvent::Token(_) => {
            n += 1;
            if n == 3 {
                cancel.store(true, Ordering::Relaxed);
            }
        }
        ChatEvent::Cancelled => cancelled = true,
        _ => {}
    })
    .unwrap();
    assert!(cancelled);
    assert!(n < 10, "stopped promptly, got {n} tokens");
    assert!(t0.elapsed() < Duration::from_secs(2));
    // The server must have noticed the disconnect and stopped (not run all 200 tokens = 5 s).
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let s = stats(e.port());
        if s["aborted"] == 1 {
            assert_eq!(s["completed"], 0);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "server never saw the disconnect: {s}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn api_key_not_in_argv_and_required_by_server() {
    let _g = ENV.lock().unwrap();
    std::env::remove_var("MOCK_EXIT_EARLY");
    std::env::remove_var("MOCK_CRASH_MS");
    std::env::set_var("MOCK_LOAD_MS", "0");
    std::env::set_var("MOCK_TOKENS", "1");
    let d = tempfile::tempdir().unwrap();
    let argv = d.path().join("argv.txt");
    std::env::set_var("MOCK_ARGV_OUT", &argv);
    let mut e = Engine::start(&cfg(&d), &AtomicBool::new(false)).unwrap();
    std::env::remove_var("MOCK_ARGV_OUT");
    let args = std::fs::read_to_string(&argv).unwrap();
    // Loopback only, single slot, no web UI, model passed as one argument.
    assert!(args.contains("--host\n127.0.0.1"), "{args}");
    assert!(args.contains("--parallel\n1"));
    assert!(args.contains("--no-webui"));
    assert!(args.contains(&format!("-m\n{}", d.path().join("m.gguf").display())));
    assert!(
        !args.to_lowercase().contains("api-key"),
        "key must not be on the command line"
    );
    // Unauthenticated request is refused by the server.
    let r = ureq::post(&format!(
        "http://127.0.0.1:{}/v1/chat/completions",
        e.port()
    ))
    .send_json(serde_json::json!({"messages": []}));
    assert!(matches!(r, Err(ureq::Error::Status(401, _))));
    // Authenticated path works through the client.
    assert!(e
        .chat_stream(&user("x"), &AtomicBool::new(false), |_| {})
        .is_ok());
    let p1 = e.port();
    e.stop();
    let mut e2 = Engine::start(&cfg(&d), &AtomicBool::new(false)).unwrap();
    assert!(e2
        .chat_stream(&user("x"), &AtomicBool::new(false), |_| {})
        .is_ok());
    let _ = p1;
    e2.stop();
}

#[test]
fn thinking_flag_is_forwarded() {
    let _g = ENV.lock().unwrap();
    std::env::remove_var("MOCK_EXIT_EARLY");
    std::env::remove_var("MOCK_CRASH_MS");
    std::env::set_var("MOCK_LOAD_MS", "0");
    std::env::set_var("MOCK_TOKENS", "1");
    let d = tempfile::tempdir().unwrap();
    let e = Engine::start(&cfg(&d), &AtomicBool::new(false)).unwrap();
    let mut req = user("x");
    req.enable_thinking = Some(true);
    let mut reasoning = String::new();
    e.chat_stream(&req, &AtomicBool::new(false), |ev| {
        if let ChatEvent::Reasoning(r) = ev {
            reasoning.push_str(&r)
        }
    })
    .unwrap();
    assert_eq!(reasoning, "hmm");
    reasoning.clear();
    req.enable_thinking = Some(false);
    e.chat_stream(&req, &AtomicBool::new(false), |ev| {
        if let ChatEvent::Reasoning(r) = ev {
            reasoning.push_str(&r)
        }
    })
    .unwrap();
    assert!(reasoning.is_empty());
}

#[test]
fn early_exit_reports_stderr_tail() {
    let _g = ENV.lock().unwrap();
    std::env::set_var("MOCK_EXIT_EARLY", "1");
    let d = tempfile::tempdir().unwrap();
    let e = Engine::start(&cfg(&d), &AtomicBool::new(false))
        .err()
        .unwrap();
    std::env::remove_var("MOCK_EXIT_EARLY");
    assert_eq!(e.code, ErrorCode::E_ENGINE_UNAVAILABLE);
    assert_eq!(e.message_key, "engine.exited_during_start");
    assert!(e.details.unwrap_or_default().contains("out of memory"));
}

#[test]
fn crash_after_start_is_detected() {
    let _g = ENV.lock().unwrap();
    std::env::remove_var("MOCK_EXIT_EARLY");
    std::env::set_var("MOCK_LOAD_MS", "0");
    std::env::set_var("MOCK_CRASH_MS", "600");
    let d = tempfile::tempdir().unwrap();
    let mut e = Engine::start(&cfg(&d), &AtomicBool::new(false)).unwrap();
    std::env::remove_var("MOCK_CRASH_MS");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let EngineState::Exited { code, stderr_tail } = e.state() {
            assert_eq!(code, Some(9));
            assert!(stderr_tail.contains("simulated crash"));
            break;
        }
        assert!(Instant::now() < deadline, "crash not detected");
        std::thread::sleep(Duration::from_millis(50));
    }
    // Using a dead engine fails cleanly rather than hanging.
    let r = e.chat_stream(&user("x"), &AtomicBool::new(false), |_| {});
    assert_eq!(r.unwrap_err().code, ErrorCode::E_ENGINE_UNAVAILABLE);
}

#[test]
fn ready_timeout_kills_child() {
    let _g = ENV.lock().unwrap();
    std::env::remove_var("MOCK_EXIT_EARLY");
    std::env::remove_var("MOCK_CRASH_MS");
    std::env::set_var("MOCK_LOAD_MS", "60000");
    let d = tempfile::tempdir().unwrap();
    let mut c = cfg(&d);
    c.ready_timeout = Duration::from_millis(700);
    let t0 = Instant::now();
    let e = Engine::start(&c, &AtomicBool::new(false)).err().unwrap();
    assert_eq!(e.code, ErrorCode::E_TIMEOUT);
    assert!(t0.elapsed() < Duration::from_secs(5));
}

#[test]
fn start_can_be_cancelled_while_loading() {
    let _g = ENV.lock().unwrap();
    std::env::remove_var("MOCK_EXIT_EARLY");
    std::env::remove_var("MOCK_CRASH_MS");
    std::env::set_var("MOCK_LOAD_MS", "60000");
    let d = tempfile::tempdir().unwrap();
    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let c2 = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(400));
        c2.store(true, Ordering::Relaxed);
    });
    let t0 = Instant::now();
    let e = Engine::start(&cfg(&d), &cancel).err().unwrap();
    assert_eq!(e.code, ErrorCode::E_CANCELLED);
    assert!(t0.elapsed() < Duration::from_secs(5));
}
