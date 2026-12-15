# NOVA_ARCHITECTURE.md

Terms follow MASTER_SPEC §3. Evidence tags per MASTER_SPEC §0.

## 1. Technology decisions (rationale in DECISIONS_AND_RISKS)
| Concern | Choice |
|---|---|
| Shell | Rust + Tauri 2, Windows WebView2 [K] |
| Frontend | TypeScript + Preact + Vite; no UI framework kit; CSS variables + logical properties; hand-rolled i18n JSON |
| Inference | llama.cpp `llama-server` as separate child process, REST on 127.0.0.1 [V: server provides OpenAI-compatible `/v1/chat/completions`, `/health`, `/props`; `--api-key` / `LLAMA_API_KEY`] |
| DB | SQLite via `rusqlite` (bundled, FTS5), WAL |
| HTTP | `reqwest` + `rustls`, streaming |
| System info | `sysinfo` (processes, memory, disks, CPU) + `windows` crate (DXGI GPU, Job Objects, Recycle Bin, Credential Manager) |
| CPU features | `std::is_x86_feature_detected!` |
| Hash | `sha2` (SHA-256) |
| ZIP | `zip` crate (deflate only; default features trimmed) |
| CSV/XLSX | `csv`, `rust_xlsxwriter` |
| Time | `jiff` (tz-aware, DST-safe) |
| Secrets | Windows Credential Manager (`keyring` crate or `windows` crate) |
| Bindings | `ts-rs` generates TS types from Rust IPC types |
| Notifications | `tauri-plugin-notification` (Rust-side use only) or `tauri-winrt-notification` [K] |

## 2. Process architecture
```
+-------------------------------- user session --------------------------------+
| nova.exe  (Rust core, Tauri host)                                             |
|  ├─ WebView2 renderer processes (UI only; no network, no FS, no shell)        |
|  ├─ Job Object "nova-children" (KILL_ON_JOB_CLOSE)                            |
|  │    └─ llama-server.exe  (127.0.0.1:<ephemeral>, below-normal priority)     |
|  │    └─ (P2) MCP stdio servers (allowlisted, pinned hash)                    |
|  └─ SQLite files: nova.db (data), audit.db (hash-chained audit)               |
+-------------------------------------------------------------------------------+
```
- The webview never talks to llama-server or the internet. All I/O goes UI → Tauri IPC → Rust core.
- The engine is launched with `LLAMA_API_KEY=<random 256-bit>` in the child environment only [V env var exists]. Rust attaches the bearer token to each request. Same-user processes could read the child environment; this is an accepted, documented residual risk (SECURITY §4).
- Engine bind: `--host 127.0.0.1 --port <ephemeral chosen by Rust, verified free>`; built-in web UI disabled (`--no-webui` [K, verify flag against pinned build]).

## 3. Rust workspace layout
```
nova/
  Cargo.toml                (workspace; resolver 2; lockfile committed)
  crates/
    nova-types/     shared types, error codes, IPC DTOs (ts-rs)
    nova-db/        migrations, repositories, FTS, backup
    nova-audit/     hash-chained audit writer/verifier
    nova-policy/    permission classes, grants, approvals, taint, path guard
    nova-hw/        CPU/RAM/GPU/disk detection, tier classification, budget
    nova-engine/    InferenceBackend trait, llama.cpp adapter, manifest, installer, supervisor
    nova-models/    GGUF parser, registry, downloader, capability profiles, benchmark
    nova-optimizer/ profiles, config derivation, benchmark orchestration
    nova-chat/      conversations, prompt assembly, context mgmt, streaming
    nova-memory/    memory store, secret detector, normalizer, retrieval
    nova-agent/     router, tool registry, validation, executor, verifier
    nova-tools/     sys, app, fs, zip, net, remind, export (feature-gated modules)
    nova-sched/     reminder scheduler
  src-tauri/        Tauri host: capabilities, commands, event bridge, tray, installer config
  ui/               Preact app, i18n/, themes/, components/
  engine-build/     CI scripts to build engine-x1/x2 packages, manifest signer, instruction scanner
  docs/             this package
  tests/            integration, e2e, security, fuzz corpora
```
Dependency rule: `nova-policy`, `nova-audit`, `nova-types` depend on nothing else in the workspace; tools depend on policy+audit; UI-facing commands live only in `src-tauri`. No tool crate may call another tool crate directly; composition happens in `nova-agent`.

## 4. Module boundaries and data flow
### 4.1 Tool execution pipeline (AGT-001)
1. **User request** (UI → `chat_send`).
2. **Intent identification:** deterministic matcher (regex/keyword, bilingual) first; if no match and the model is tool-capable by profile, a constrained-JSON LLM routing call; otherwise plain chat.
3. **Structured tool call:** `{tool, version, args}` generated under GBNF/JSON-schema constraint [K: llama.cpp supports grammars / `response_format` json_schema; verify].
4. **Schema validation:** JSON Schema per tool, `additionalProperties:false`, size limits.
5. **Permission verification:** `PolicyEngine::authorize(ToolRequest, Context)`; context includes taint flag (web-derived content in this turn).
6. **User approval** when required: approval bound to SHA-256 of canonical action plan, nonce, expiry (default 120 s). High-risk (S3/S4 destructive) approvals use a **native OS dialog opened by Rust**, not a webview button.
7. **Controlled execution** in a tool worker (tokio blocking task with cancellation token + timeout + resource caps).
8. **Result verification:** post-condition checks (file exists/size/hash, process present, etc.).
9. **Accurate response:** Rust builds a structured `ToolResult`; UI renders cards; LLM narration (optional) is verified against the result (numbers/paths must appear in result) else replaced by a template.
10. **Audit log** entry written before execution (intent) and after (outcome).

### 4.2 Chat flow
UI `chat_send` → nova-chat assembles prompt (system + retrieved memory ≤ budget + history within context) → nova-engine adapter streams SSE → Tauri `Channel<ChatEvent>` → UI. Stop = abort HTTP request and verify the slot is idle via `/slots` or `/health` [K]; partial text is persisted flagged `partial=true`.

### 4.3 Engine lifecycle state machine
`NotInstalled → Installed → Starting → Loading(model) → Ready → Busy ⇄ Ready → Stopping → Stopped`; `Crashed` from any running state → backoff restart (max 3 in 5 min, then `Failed` requiring user action). Exit code `0xC000001D` (illegal instruction) [K] marks the engine build as incompatible on this machine and triggers fallback to the next lower tier (ENG-008).

### 4.4 Data stores
- `%LOCALAPPDATA%\NOVA\` : `engines\<tag>-<tier>\`, `models\` (managed downloads), `db\nova.db`, `db\audit.db`, `logs\`, `exports\`, `tmp\`.
- Settings in `settings` table (versioned). Secrets only in Windows Credential Manager. No registry writes except opt-in login startup (REM-007).

## 5. SQLite schema (logical; migrations in nova-db)
`settings(key,value,schema_ver)` · `conversations(id,title,created,updated,archived,private)` · `messages(id,conv_id,role,content,reasoning,mode,model_id,partial,tokens_in,tokens_out,tps,created)` · `messages_fts` · `memory_items(id,kind,content,status,source,pinned,created,updated)` · `memory_fts` · `models(id,path,managed,size,mtime,sha256,arch,params,quant,ctx_train,meta_json,profile_json)` · `engines(id,tag,tier,path,sha256,verified,status)` · `benchmarks(id,fingerprint,model_id,engine_id,config_json,results_json,created)` · `grants(id,perm,scope_json,mode,expires,created)` · `approvals(id,action_hash,state,expires)` · `app_allowlist(id,name,path,sha256,signer)` · `fs_roots(id,path,mode)` · `file_journal(id,op_id,kind,src,dst,state,created)` · `reminders(id,title,rule_json,next_utc,tz,state)` · `reminder_history(...)` · `research_notes(...)` · `downloads(id,url,dest,state,bytes,sha256)` · `schema_migrations`. Audit separately in `audit.db`: `audit_log(seq,ts,session,actor,tool,args_redacted,perm,decision,approval_id,result,duration_ms,prev_hash,entry_hash)`.

## 6. Frontend ⇄ backend contract
All commands return `Result<T, NovaError>`; `NovaError{code, message_key, details?}` where `code` ∈ stable enum (`E_PERM_DENIED`, `E_APPROVAL_REQUIRED`, `E_APPROVAL_EXPIRED`, `E_VALIDATION`, `E_PATH_REJECTED`, `E_ENGINE_UNAVAILABLE`, `E_ENGINE_INCOMPATIBLE`, `E_OOM_RISK`, `E_NET_DISABLED`, `E_NET_BLOCKED`, `E_DOWNLOAD_HASH`, `E_CANCELLED`, `E_TIMEOUT`, `E_NOT_FOUND`, `E_CONFLICT`, `E_INTERNAL`). `message_key` is an i18n key; UI never shows raw backend text.

Streaming events via `Channel`: `ChatEvent::{Started, Token{text}, Reasoning{text}, Stats{prompt_tokens,gen_tokens,tps}, Finished{reason}, Error}`; `ProgressEvent{op_id, done, total, state}`; `ApprovalRequest{approval_id, summary_key, action_preview, risk, expires}`.

### Command catalog (all in `src-tauri`, thin wrappers over crates)
| Area | Commands |
|---|---|
| App | `app_get_info`, `settings_get`, `settings_set`, `i18n_set_language` |
| HW/Opt | `hw_detect`, `hw_pressure`, `opt_get_profile`, `opt_set_profile`, `opt_derive_config`, `opt_run_benchmark`, `opt_cancel`, `opt_list_benchmarks` |
| Engine | `engine_list`, `engine_import`, `engine_install_request`, `engine_remove`, `engine_start`, `engine_stop`, `engine_status` |
| Models | `model_register`, `model_unregister`, `model_inspect`, `model_download_request`, `model_set_active`, `model_test`, `model_delete_file_request` |
| Chat | `chat_new`, `chat_list`, `chat_search`, `chat_rename`, `chat_delete`, `chat_send`, `chat_stop`, `chat_regenerate`, `chat_export` |
| Memory | `mem_list`, `mem_add`, `mem_update`, `mem_archive`, `mem_delete`, `mem_pending_list`, `mem_pending_resolve`, `mem_wipe`, `mem_set_enabled` |
| Monitor | `mon_snapshot`, `mon_subscribe`, `mon_unsubscribe`, `mon_processes` |
| Apps | `app_allow_add`, `app_allow_list`, `app_launch`, `app_watch`, `app_unwatch`, `app_logs_tail`, `app_terminate_request` |
| Files | `fs_roots_list`, `fs_root_add`(picker, Rust-side), `fs_list`, `fs_inventory`, `fs_plan_*` (organize/rename/move/copy/mkdir), `fs_execute_plan`, `fs_undo`, `fs_dupes_scan`, `fs_dupes_resolve_request`, `zip_create`, `zip_verify`, `zip_extract`, `fs_cancel` |
| Net | `net_set_enabled`, `net_search_request`, `net_fetch_request`, `net_summarize`, `net_note_save`, `net_provider_set` |
| Browser | `browser_open_request` |
| Reminders | `rem_create`, `rem_list`, `rem_update`, `rem_delete`, `rem_history`, `rem_set_quiet_hours`, `rem_background_set` |
| Export | `export_table`, `export_report` |
| Approvals | `approval_list`, `approval_resolve` (UI-class approvals only) |
| Audit | `audit_list`, `audit_verify_chain`, `audit_export` |
No command accepts a raw filesystem path from the UI for read/write without passing through `nova-policy::PathGuard`.

## 7. Engine adapter contract (ENG-001, ENG-014)
```rust
trait InferenceBackend {
  fn id(&self) -> BackendId;
  fn probe(&self, hw: &HwInfo) -> Compatibility;
  async fn start(&mut self, cfg: LaunchConfig) -> Result<()>;
  async fn stop(&mut self) -> Result<()>;
  async fn health(&self) -> Health;
  fn chat_stream(&self, req: ChatRequest) -> BoxStream<'static, Result<ChatChunk>>;
  async fn tokenize(&self, text: &str) -> Result<usize>;
  async fn props(&self) -> Result<BackendProps>;
}
```
Only `LlamaCppBackend` is implemented in v1.

## 8. Engine acquisition & compatibility (summary; detail in PERFORMANCE §3)
- NOVA embeds an Ed25519 public key and a signed **engine manifest** (tag, asset names, SHA-256, tier, minimum OS, licence). Download is allowed only for manifest entries.
- Primary supply for tier X1: **NOVA-built** `engine-x1` (CMake `-DGGML_NATIVE=OFF -DGGML_AVX=ON -DGGML_AVX2=OFF -DGGML_FMA=OFF -DGGML_F16C=OFF -DGGML_BMI2=OFF` [V: these options exist; `GGML_NATIVE` defaults ON when not cross-compiling so must be set OFF explicitly]). Official release assets may be used for X2+ after verification that they are not required to run on X1.
- Imported engines are marked `verified=false`, probed with `--version`, and require an explicit warning acknowledgement.

## 9. Observability
Local structured logs (`tracing`, rotating, redacted); no telemetry; "Diagnostics" screen exports a redacted bundle only on user action.
