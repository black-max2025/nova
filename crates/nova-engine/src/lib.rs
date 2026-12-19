//! Supervisor for the separately managed `llama-server` process, plus a loopback-only streaming
//! chat client (ENG-004..012, CHT-001/003). The inference engine is never linked into NOVA.
//!
//! Security properties enforced here, in Rust:
//! * the server binds 127.0.0.1 only; the client refuses any other host;
//! * a random API key is generated per start and passed through the environment (not argv, which
//!   other local processes can read);
//! * on Windows the child runs in a kill-on-close Job Object at below-normal priority with no console
//!   window, so it cannot outlive NOVA;
//! * the model path is passed as a single argument — no shell is involved.

use nova_types::{ErrorCode, NovaError, NovaResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io::Read;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const STDERR_TAIL_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub exe: PathBuf,
    pub model: PathBuf,
    pub ctx: u32,
    pub threads: u32,
    pub batch: u32,
    pub ubatch: u32,
    pub ready_timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EngineState {
    Running,
    /// Process ended on its own (crash or external kill); includes the last stderr output.
    Exited {
        code: Option<i32>,
        stderr_tail: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
    /// Assistant turn that requested tools (OpenAI format), kept so the template can render the follow-up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Value>,
    /// For role "tool": which call this result answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

impl ChatMessage {
    pub fn new(role: &str, content: impl Into<String>) -> Self {
        ChatMessage {
            role: role.into(),
            content: content.into(),
            tool_calls: None,
            tool_call_id: None,
        }
    }
}

/// One tool invocation requested by the model (arguments are the raw JSON text the model produced).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChatRequest {
    pub messages: Vec<ChatMessage>,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
    /// `Some(true/false)` forces thinking on/off via `chat_template_kwargs.enable_thinking`.
    pub enable_thinking: Option<bool>,
    /// OpenAI-style `tools` array. Requires the engine to run with `--jinja`.
    pub tools: Option<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GenStats {
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub tokens_per_second: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ChatEvent {
    Token(String),
    Reasoning(String),
    /// Complete tool calls (assembled from streamed fragments) — emitted once, just before `Done`.
    ToolCalls(Vec<ToolCall>),
    Done(GenStats),
    Cancelled,
}

pub struct Engine {
    child: Child,
    port: u16,
    api_key: String,
    stderr_tail: Arc<Mutex<VecDeque<u8>>>,
    #[cfg(windows)]
    job: usize,
}

fn err(code: ErrorCode, key: &str) -> NovaError {
    NovaError::new(code, key)
}

fn free_loopback_port() -> NovaResult<u16> {
    let l = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|_| err(ErrorCode::E_INTERNAL, "engine.no_port"))?;
    l.local_addr()
        .map(|a| a.port())
        .map_err(|_| err(ErrorCode::E_INTERNAL, "engine.no_port"))
}

fn random_key() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

#[cfg(windows)]
fn create_kill_on_close_job() -> usize {
    use windows_sys::Win32::System::JobObjects::*;
    // SAFETY: plain Win32 calls with valid, zero-initialised structures.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return 0;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            windows_sys::Win32::Foundation::CloseHandle(job);
            return 0;
        }
        job as usize
    }
}

/// Arguments passed to llama-server. Memory mapping is left at the engine default (on); mlock is never requested.
/// Only flags confirmed against the pinned build's `--help` (CI step "Engine help") may be added here.
pub fn launch_args(cfg: &EngineConfig, port: u16) -> Vec<String> {
    let mut a: Vec<String> = vec!["-m".into(), cfg.model.to_string_lossy().into_owned()];
    for (k, v) in [
        ("-c", cfg.ctx.to_string()),
        ("-t", cfg.threads.max(1).to_string()),
        ("-b", cfg.batch.to_string()),
        ("-ub", cfg.ubatch.to_string()),
        ("--host", "127.0.0.1".to_string()),
        ("--port", port.to_string()),
        ("--parallel", "1".to_string()),
    ] {
        a.push(k.into());
        a.push(v);
    }
    a.push("--no-webui".into());
    // Required for OpenAI-style tool calling with the model's own chat template (confirmed in CI `--help` capture).
    a.push("--jinja".into());
    a
}

impl Engine {
    /// Start the engine and block until `/health` reports ready, the process dies, the timeout
    /// elapses, or `cancel` is set. On any failure the child is killed.
    pub fn start(cfg: &EngineConfig, cancel: &AtomicBool) -> NovaResult<Engine> {
        if !cfg.exe.is_file() {
            return Err(err(ErrorCode::E_ENGINE_UNAVAILABLE, "engine.exe_missing"));
        }
        if !cfg.model.is_file() {
            return Err(err(ErrorCode::E_NOT_FOUND, "model.cannot_open"));
        }
        let port = free_loopback_port()?;
        let api_key = random_key();
        let mut cmd = Command::new(&cfg.exe);
        cmd.args(launch_args(cfg, port))
            .env("LLAMA_API_KEY", &api_key)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(BELOW_NORMAL_PRIORITY_CLASS | CREATE_NO_WINDOW);
        }
        let mut child = cmd
            .spawn()
            .map_err(|_| err(ErrorCode::E_ENGINE_UNAVAILABLE, "engine.spawn_failed"))?;

        let tail: Arc<Mutex<VecDeque<u8>>> = Arc::default();
        if let Some(mut se) = child.stderr.take() {
            let t = tail.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = se.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let mut q = t.lock().unwrap();
                    q.extend(&buf[..n]);
                    while q.len() > STDERR_TAIL_BYTES {
                        q.pop_front();
                    }
                }
            });
        }

        #[cfg(windows)]
        let job = {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
            let job = create_kill_on_close_job();
            if job != 0 {
                // SAFETY: both handles are valid; the child handle is owned by `child`.
                unsafe { AssignProcessToJobObject(job as _, child.as_raw_handle() as _) };
            }
            job
        };

        let mut eng = Engine {
            child,
            port,
            api_key,
            stderr_tail: tail,
            #[cfg(windows)]
            job,
        };
        let deadline = Instant::now() + cfg.ready_timeout;
        loop {
            if cancel.load(Ordering::Relaxed) {
                eng.stop();
                return Err(err(ErrorCode::E_CANCELLED, "engine.start_cancelled"));
            }
            if let EngineState::Exited { stderr_tail, .. } = eng.state() {
                return Err(err(
                    ErrorCode::E_ENGINE_UNAVAILABLE,
                    "engine.exited_during_start",
                )
                .with_details(stderr_tail));
            }
            if eng.health_ok() {
                return Ok(eng);
            }
            if Instant::now() >= deadline {
                let tail = eng.stderr_text();
                eng.stop();
                return Err(err(ErrorCode::E_TIMEOUT, "engine.ready_timeout").with_details(tail));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    fn url(&self, path: &str) -> String {
        // Loopback only, by construction.
        format!("http://127.0.0.1:{}{}", self.port, path)
    }

    fn stderr_text(&self) -> String {
        let q = self.stderr_tail.lock().unwrap();
        String::from_utf8_lossy(&q.iter().copied().collect::<Vec<u8>>()).into_owned()
    }

    fn health_ok(&self) -> bool {
        ureq::get(&self.url("/health"))
            .timeout(Duration::from_secs(2))
            .call()
            .map(|r| r.status() == 200)
            .unwrap_or(false)
    }

    pub fn state(&mut self) -> EngineState {
        match self.child.try_wait() {
            Ok(Some(st)) => EngineState::Exited {
                code: st.code(),
                stderr_tail: self.stderr_text(),
            },
            _ => EngineState::Running,
        }
    }

    /// Stream a chat completion. `cancel` is polled at least every ~200 ms; on cancel the connection
    /// is closed (the server stops generating) and `ChatEvent::Cancelled` is emitted.
    pub fn chat_stream(
        &self,
        req: &ChatRequest,
        cancel: &AtomicBool,
        mut on_event: impl FnMut(ChatEvent),
    ) -> NovaResult<GenStats> {
        let mut body = json!({
            "model": "local",
            "messages": req.messages,
            "stream": true,
            "stream_options": {"include_usage": true},
        });
        if let Some(t) = req.temperature {
            body["temperature"] = json!(t);
        }
        if let Some(m) = req.max_tokens {
            body["max_tokens"] = json!(m);
        }
        if let Some(th) = req.enable_thinking {
            body["chat_template_kwargs"] = json!({"enable_thinking": th});
        }
        if let Some(t) = req
            .tools
            .as_ref()
            .filter(|t| t.as_array().is_some_and(|a| !a.is_empty()))
        {
            body["tools"] = t.clone();
            body["tool_choice"] = json!("auto");
            body["parallel_tool_calls"] = json!(false);
        }
        let agent = ureq::AgentBuilder::new()
            .timeout_read(Duration::from_millis(200))
            .timeout_connect(Duration::from_secs(5))
            .build();
        let resp = match agent
            .post(&self.url("/v1/chat/completions"))
            .set("Authorization", &format!("Bearer {}", self.api_key))
            .send_json(body)
        {
            Ok(r) => r,
            Err(ureq::Error::Status(401 | 403, _)) => {
                return Err(err(ErrorCode::E_PERM_DENIED, "engine.auth_failed"))
            }
            Err(ureq::Error::Status(c, r)) => {
                let t = r.into_string().unwrap_or_default();
                return Err(err(ErrorCode::E_ENGINE_UNAVAILABLE, "engine.http_error")
                    .with_details(format!("{c}: {t}")));
            }
            Err(_) => return Err(err(ErrorCode::E_ENGINE_UNAVAILABLE, "engine.unreachable")),
        };
        let mut reader = resp.into_reader();
        let mut buf = [0u8; 4096];
        let mut pending: Vec<u8> = Vec::new();
        let mut stats = GenStats::default();
        let mut tool_acc: Vec<ToolCall> = Vec::new();
        loop {
            if cancel.load(Ordering::Relaxed) {
                drop(reader);
                on_event(ChatEvent::Cancelled);
                return Ok(stats);
            }
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => pending.extend_from_slice(&buf[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue
                }
                Err(_) => return Err(err(ErrorCode::E_ENGINE_UNAVAILABLE, "engine.stream_broken")),
            }
            while let Some(pos) = pending.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = pending.drain(..=pos).collect();
                let line = String::from_utf8_lossy(&line);
                let line = line.trim();
                let Some(data) = line.strip_prefix("data:") else {
                    continue;
                };
                let data = data.trim();
                if data == "[DONE]" {
                    if !tool_acc.is_empty() {
                        on_event(ChatEvent::ToolCalls(std::mem::take(&mut tool_acc)));
                    }
                    on_event(ChatEvent::Done(stats.clone()));
                    return Ok(stats);
                }
                let Ok(v) = serde_json::from_str::<Value>(data) else {
                    continue;
                };
                collect_tool_deltas(&v, &mut tool_acc);
                parse_chunk(&v, &mut stats, &mut on_event);
            }
        }
        if !tool_acc.is_empty() {
            on_event(ChatEvent::ToolCalls(std::mem::take(&mut tool_acc)));
        }
        on_event(ChatEvent::Done(stats.clone()));
        Ok(stats)
    }

    /// Stop the engine and wait for the process to exit (model unload).
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Assemble streamed `delta.tool_calls` fragments (indexed; name/id arrive first, arguments in pieces).
pub fn collect_tool_deltas(v: &Value, acc: &mut Vec<ToolCall>) {
    let Some(arr) = v
        .pointer("/choices/0/delta/tool_calls")
        .and_then(Value::as_array)
    else {
        return;
    };
    for t in arr {
        let idx = t.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
        while acc.len() <= idx {
            acc.push(ToolCall {
                id: String::new(),
                name: String::new(),
                arguments: String::new(),
            });
        }
        let c = &mut acc[idx];
        if let Some(id) = t.get("id").and_then(Value::as_str) {
            if !id.is_empty() {
                c.id = id.to_string();
            }
        }
        if let Some(f) = t.get("function") {
            if let Some(n) = f.get("name").and_then(Value::as_str) {
                c.name.push_str(n);
            }
            if let Some(a) = f.get("arguments").and_then(Value::as_str) {
                c.arguments.push_str(a);
            }
        }
    }
    for (i, c) in acc.iter_mut().enumerate() {
        if c.id.is_empty() {
            c.id = format!("call_{i}");
        }
    }
}

fn parse_chunk(v: &Value, stats: &mut GenStats, on_event: &mut impl FnMut(ChatEvent)) {
    if let Some(d) = v.pointer("/choices/0/delta") {
        if let Some(t) = d.get("reasoning_content").and_then(Value::as_str) {
            if !t.is_empty() {
                on_event(ChatEvent::Reasoning(t.to_string()));
            }
        }
        if let Some(t) = d.get("content").and_then(Value::as_str) {
            if !t.is_empty() {
                on_event(ChatEvent::Token(t.to_string()));
            }
        }
    }
    if let Some(u) = v.get("usage") {
        stats.prompt_tokens = u
            .get("prompt_tokens")
            .and_then(Value::as_u64)
            .or(stats.prompt_tokens);
        stats.completion_tokens = u
            .get("completion_tokens")
            .and_then(Value::as_u64)
            .or(stats.completion_tokens);
    }
    if let Some(t) = v.get("timings") {
        stats.tokens_per_second = t
            .get("predicted_per_second")
            .and_then(Value::as_f64)
            .or(stats.tokens_per_second);
        stats.prompt_tokens = t
            .get("prompt_n")
            .and_then(Value::as_u64)
            .or(stats.prompt_tokens);
        stats.completion_tokens = t
            .get("predicted_n")
            .and_then(Value::as_u64)
            .or(stats.completion_tokens);
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        #[cfg(windows)]
        if self.job != 0 {
            // SAFETY: handle created by `create_kill_on_close_job` and closed exactly once.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.job as _) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launcher_args_are_exactly_the_confirmed_set() {
        let cfg = EngineConfig {
            exe: "llama-server.exe".into(),
            model: "m.gguf".into(),
            ctx: 2048,
            threads: 4,
            batch: 256,
            ubatch: 128,
            ready_timeout: Duration::from_secs(1),
        };
        let a = launch_args(&cfg, 8123);
        let joined = a.join(" ");
        assert_eq!(joined, "-m m.gguf -c 2048 -t 4 -b 256 -ub 128 --host 127.0.0.1 --port 8123 --parallel 1 --no-webui --jinja");
        // removed/unknown flags that broke b13326 must never come back, and mmap must not be disabled or mlock forced
        for bad in ["--mmap", "--no-mmap", "--mlock", "-march"] {
            assert!(!a.iter().any(|x| x == bad), "{bad}");
        }
    }

    #[test]
    fn tool_call_fragments_are_assembled() {
        let mut acc = vec![];
        for v in [
            json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"reminder_create","arguments":""}}]}}]}),
            json!({"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"text\":\"tea\","}}]}}]}),
            json!({"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"when\":\"in 5 minutes\"}"}}]}}]}),
        ] {
            collect_tool_deltas(&v, &mut acc);
        }
        assert_eq!(acc.len(), 1);
        assert_eq!(acc[0].name, "reminder_create");
        let a: Value = serde_json::from_str(&acc[0].arguments).unwrap();
        assert_eq!(a["when"], "in 5 minutes");
    }

    #[test]
    fn parse_chunk_extracts_tokens_reasoning_and_timings() {
        let mut ev = vec![];
        let mut st = GenStats::default();
        parse_chunk(
            &json!({"choices":[{"delta":{"reasoning_content":"think"}}]}),
            &mut st,
            &mut |e| ev.push(e),
        );
        parse_chunk(
            &json!({"choices":[{"delta":{"content":"Hi"}}]}),
            &mut st,
            &mut |e| ev.push(e),
        );
        parse_chunk(
            &json!({"choices":[{"delta":{"content":""}}]}),
            &mut st,
            &mut |e| ev.push(e),
        );
        parse_chunk(
            &json!({"usage":{"prompt_tokens":3,"completion_tokens":5},"timings":{"predicted_per_second":12.5}}),
            &mut st,
            &mut |e| ev.push(e),
        );
        assert_eq!(
            ev,
            vec![
                ChatEvent::Reasoning("think".into()),
                ChatEvent::Token("Hi".into())
            ]
        );
        assert_eq!(
            st,
            GenStats {
                prompt_tokens: Some(3),
                completion_tokens: Some(5),
                tokens_per_second: Some(12.5)
            }
        );
    }

    #[test]
    fn missing_exe_or_model_is_reported_without_spawning() {
        let cfg = EngineConfig {
            exe: PathBuf::from("/definitely/not/here/llama-server"),
            model: PathBuf::from("/nope.gguf"),
            ctx: 2048,
            threads: 2,
            batch: 512,
            ubatch: 128,
            ready_timeout: Duration::from_secs(1),
        };
        let c = AtomicBool::new(false);
        assert_eq!(
            Engine::start(&cfg, &c).err().unwrap().code,
            ErrorCode::E_ENGINE_UNAVAILABLE
        );
    }
}
