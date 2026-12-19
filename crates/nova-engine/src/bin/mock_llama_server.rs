//! Test double for `llama-server` used by nova-engine tests (NOT shipped in the installer).
//! Speaks just enough of the real HTTP API: /health (503 while "loading"), authenticated
//! /v1/chat/completions SSE streaming, and a mock-only /_stats endpoint so tests can verify that a
//! client disconnect really aborts generation. It records its argv when MOCK_ARGV_OUT is set so tests
//! can assert what NOVA passes to the engine.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn env_u64(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(d)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Ok(p) = std::env::var("MOCK_ARGV_OUT") {
        let _ = std::fs::write(p, args.join("\n"));
    }
    if std::env::var("MOCK_EXIT_EARLY").is_ok() {
        eprintln!("mock: error loading model: out of memory");
        std::process::exit(3);
    }
    let port: u16 = args
        .iter()
        .position(|a| a == "--port")
        .and_then(|i| args.get(i + 1))
        .and_then(|p| p.parse().ok())
        .expect("--port");
    let host = args
        .iter()
        .position(|a| a == "--host")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(|| "127.0.0.1".into());
    let key = std::env::var("LLAMA_API_KEY").unwrap_or_default();
    let load_ms = env_u64("MOCK_LOAD_MS", 300);
    let tokens = env_u64("MOCK_TOKENS", 8);
    let token_ms = env_u64("MOCK_TOKEN_MS", 20);
    if let Some(ms) = std::env::var("MOCK_CRASH_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(ms));
            eprintln!("mock: fatal: simulated crash");
            std::process::exit(9);
        });
    }
    let start = Instant::now();
    let completed = Arc::new(AtomicU64::new(0));
    let aborted = Arc::new(AtomicU64::new(0));
    let listener = TcpListener::bind((host.as_str(), port)).expect("bind");
    for conn in listener.incoming().flatten() {
        let (key, completed, aborted) = (key.clone(), completed.clone(), aborted.clone());
        std::thread::spawn(move || {
            let _ = handle(
                conn, &key, start, load_ms, tokens, token_ms, &completed, &aborted,
            );
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn handle(
    mut s: TcpStream,
    key: &str,
    start: Instant,
    load_ms: u64,
    tokens: u64,
    token_ms: u64,
    completed: &AtomicU64,
    aborted: &AtomicU64,
) -> std::io::Result<()> {
    let mut r = BufReader::new(s.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let (method, path) = (
        parts.next().unwrap_or("").to_string(),
        parts.next().unwrap_or("").to_string(),
    );
    let mut auth = String::new();
    let mut clen = 0usize;
    loop {
        let mut h = String::new();
        r.read_line(&mut h)?;
        let h = h.trim_end().to_string();
        if h.is_empty() {
            break;
        }
        let lower = h.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            clen = v.trim().parse().unwrap_or(0);
        }
        if lower.starts_with("authorization:") {
            auth = h[14..].trim().to_string();
        }
    }
    let mut body = vec![0u8; clen];
    r.read_exact(&mut body)?;
    let body = String::from_utf8_lossy(&body).to_string();
    let plain = |s: &mut TcpStream, code: &str, b: &str| -> std::io::Result<()> {
        write!(s, "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
    };
    match (method.as_str(), path.as_str()) {
        ("GET", "/health") => {
            if start.elapsed() < Duration::from_millis(load_ms) {
                plain(
                    &mut s,
                    "503 Service Unavailable",
                    r#"{"error":{"message":"Loading model"}}"#,
                )
            } else {
                plain(&mut s, "200 OK", r#"{"status":"ok"}"#)
            }
        }
        ("GET", "/_stats") => plain(
            &mut s,
            "200 OK",
            &format!(
                r#"{{"completed":{},"aborted":{}}}"#,
                completed.load(Ordering::SeqCst),
                aborted.load(Ordering::SeqCst)
            ),
        ),
        ("POST", "/v1/chat/completions") => {
            if !key.is_empty() && auth != format!("Bearer {key}") {
                return plain(
                    &mut s,
                    "401 Unauthorized",
                    r#"{"error":{"message":"Invalid API Key"}}"#,
                );
            }
            write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
            )?;
            let send = |s: &mut TcpStream, v: &str| -> std::io::Result<()> {
                write!(s, "data: {v}\r\n\r\n")?;
                s.flush()
            };
            // Test-fixture tool calling: with MOCK_TOOL_CALL={"name":..,"arguments":".."} the first turn asks for that tool
            // (streamed in fragments like llama-server); once a tool result is in the history the mock echoes it back.
            if let Ok(req) = serde_json::from_str::<serde_json::Value>(&body) {
                let msgs = req["messages"].as_array().cloned().unwrap_or_default();
                if let Some(last_tool) = msgs.iter().rev().find(|m| m["role"] == "tool") {
                    if msgs.last().is_some_and(|m| m["role"] == "tool") {
                        let echo = last_tool["content"].as_str().unwrap_or("");
                        let text =
                            serde_json::to_string(&format!("TOOL_RESULT_SEEN: {echo}")).unwrap();
                        send(
                            &mut s,
                            &format!(r#"{{"choices":[{{"delta":{{"content":{text}}}}}]}}"#),
                        )?;
                        send(
                            &mut s,
                            r#"{"choices":[],"usage":{"prompt_tokens":4,"completion_tokens":3},"timings":{"predicted_per_second":42.5}}"#,
                        )?;
                        send(&mut s, "[DONE]")?;
                        completed.fetch_add(1, Ordering::SeqCst);
                        return Ok(());
                    }
                }
                if req.get("tools").is_some() {
                    if let Ok(tc) = std::env::var("MOCK_TOOL_CALL") {
                        if let Ok(tc) = serde_json::from_str::<serde_json::Value>(&tc) {
                            let name = tc["name"].as_str().unwrap_or("");
                            let args = tc["arguments"].as_str().unwrap_or("{}");
                            let (a1, a2) = args.split_at(args.len() / 2);
                            let frag = |v: serde_json::Value| {
                                format!(r#"{{"choices":[{{"delta":{{"tool_calls":[{v}]}}}}]}}"#)
                            };
                            send(
                                &mut s,
                                &frag(
                                    serde_json::json!({"index":0,"id":"call_1","type":"function","function":{"name":name,"arguments":""}}),
                                ),
                            )?;
                            send(
                                &mut s,
                                &frag(serde_json::json!({"index":0,"function":{"arguments":a1}})),
                            )?;
                            send(
                                &mut s,
                                &frag(serde_json::json!({"index":0,"function":{"arguments":a2}})),
                            )?;
                            send(
                                &mut s,
                                r#"{"choices":[],"usage":{"prompt_tokens":4,"completion_tokens":2},"timings":{"predicted_per_second":42.5}}"#,
                            )?;
                            send(&mut s, "[DONE]")?;
                            completed.fetch_add(1, Ordering::SeqCst);
                            return Ok(());
                        }
                    }
                }
            }
            if body.contains("\"enable_thinking\":true") {
                send(
                    &mut s,
                    r#"{"choices":[{"delta":{"reasoning_content":"hmm"}}]}"#,
                )?;
            }
            for i in 0..tokens {
                if send(
                    &mut s,
                    &format!(r#"{{"choices":[{{"delta":{{"content":"tok{i} "}}}}]}}"#),
                )
                .is_err()
                {
                    aborted.fetch_add(1, Ordering::SeqCst);
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(token_ms));
            }
            send(
                &mut s,
                &format!(
                    r#"{{"choices":[],"usage":{{"prompt_tokens":4,"completion_tokens":{tokens}}},"timings":{{"predicted_per_second":42.5}}}}"#
                ),
            )?;
            send(&mut s, "[DONE]")?;
            completed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        _ => plain(&mut s, "404 Not Found", "{}"),
    }
}
