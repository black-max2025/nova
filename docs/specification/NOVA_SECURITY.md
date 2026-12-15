# NOVA_SECURITY.md

Terms: MASTER_SPEC §3. Evidence tags: MASTER_SPEC §0. Security overrides performance and UX when they conflict.

## 1. Assets and trust boundaries
**Assets:** user files; chat/memory DB; credentials (search API key); the machine's integrity; engine/model binaries; audit log.
**Boundaries:**
- **TB1** WebView (our shipped UI code; trusted code, but treated as *semi-trusted* renderer) ⇄ Rust core.
- **TB2** Rust core ⇄ llama-server (local loopback, authenticated).
- **TB3** Rust core ⇄ Internet (disabled by default).
- **TB4** Rust core ⇄ OS (filesystem, processes).
- **TB5** Rust core ⇄ MCP servers (P2).
- **Untrusted inputs:** LLM output (always), web content, search results, downloaded files, GGUF files, ZIP archives, filenames, imported engines, MCP tool descriptions/results, clipboard/paste content.

## 2. Threat model (STRIDE-oriented)
| ID | Threat | Mitigation | Req |
|---|---|---|---|
| T1 | Prompt injection via web page makes model call destructive tools | Taint tracking; quarantined summarization call with no tools; sensitive tools require fresh approval when turn tainted; policy ignores model-supplied "permission" claims | NET-007, AGT-006 |
| T2 | Model emits arbitrary command | No shell tool exists; tools are a closed Rust registry with JSON Schema | AGT-011, AGT-005 |
| T3 | Path traversal / symlink / junction escape | `PathGuard` canonicalization, reparse-point refusal, handle re-verification | FIL-002, SEC-007 |
| T4 | Zip-slip / zip bomb | `enclosed_name`, entry/size/ratio caps, no symlink entries, no implicit overwrite | FIL-012 |
| T5 | Malicious GGUF crashes parser | Bounded custom parser + fuzzing; engine itself runs as separate child | MDL-002, SEC-013 |
| T6 | Tampered engine/model download | Signed manifest, SHA-256 verification, atomic install, allowlisted hosts | ENG-004, ENG-005, SEC-006 |
| T7 | Other local app talks to llama-server | Loopback only, ephemeral port, per-launch bearer key via child env | ENG-002, SEC-004 |
| T8 | Webview compromise (XSS via rendered markdown) | Sanitized markdown (no raw HTML), strict CSP, no remote content, minimal Tauri capabilities, Rust-side authorization independent of UI | DSK-008, SEC-003 |
| T9 | UI spoofs approval | Approval bound to action hash + nonce; native dialog for high risk | AGT-007 |
| T10 | SSRF through fetch tool | Block private/loopback/link-local/metadata ranges; re-check after DNS and each redirect | NET-004 |
| T11 | Data exfiltration | Internet off by default; per-action approvals; upload is separate permission showing file+destination | NET-001, NET-010 |
| T12 | Secrets persisted in memory/logs | Secret detector; log redaction; Credential Manager | MEM-004, SEC-011, SEC-014 |
| T13 | CSV/formula injection in exports | Cell prefix escaping | EXP-003 |
| T14 | Supply chain (crates, npm) | `cargo-deny`, `cargo-audit`, lockfiles, SBOM, pinned CI actions | SEC-010 |
| T15 | Malicious update | Signed updater payloads; engine and app updates require approval | SEC-012 |
| T16 | Tamper with audit log | Hash chain + verify command (tamper-evident, not tamper-proof) | SEC-005 |
| T17 | Malicious MCP server / tool-description injection / rug-pull | Off by default; stdio allowlist, pinned exe hash, schema pinning, re-approval on change, each tool = own permission | AGT-012 |
| T18 | Terminate critical process | Deny list, protected-process refusal, graceful close first, native approval | APP-008 |
| T19 | Reminder/background persistence abuse | Opt-in, visible, reversible | REM-007, REM-008 |
| T20 | DoS: runaway tool loop / huge dir scan | Step cap (default 6), timeouts, cancellation, scan limits | AGT-010 |

## 3. Permission model (enforced in Rust, not UI)
Grant = `(permission, scope, mode, expiry)`; `mode ∈ {ONCE, SESSION, PERSISTENT}`; persistent grants exist only for read-class permissions by default; write/delete/terminate/upload are ONCE unless the user explicitly enables SESSION in settings.

| Permission | Scope | Default | Enforcement point |
|---|---|---|---|
| `PERM_SYS_READ` | system measurements | granted | `nova-tools::sys` checks grant |
| `PERM_FS_READ` | canonical root paths in `fs_roots` | none | `PathGuard::open_read` (only way tools open files) |
| `PERM_FS_WRITE` | roots with `rw` mode | none | `PathGuard::open_write`, plans require approval |
| `PERM_FS_DELETE` | roots; Recycle Bin only | none | executor refuses if no approval record for the exact plan hash; native dialog |
| `PERM_NET` | provider + query / URL | off | `NetClient` refuses unless global switch on AND approval hash matches request |
| `PERM_DOWNLOAD` | URL host in allowlist + size + dest | none | `Downloader` verifies approval hash, host allowlist, sha256 |
| `PERM_APP_LAUNCH` | allowlist entry id | none | `AppLauncher` resolves id→path; no free-form paths |
| `PERM_PROC_TERMINATE` | pid + start-time + exe path | none | `ProcessCtl` re-verifies identity, deny list, native dialog |
| `PERM_UPLOAD` | file hash + destination URL | none | `NetClient::upload` only constructor; separate approval from PERM_NET |
| `PERM_SCHEDULE` | background mode | off | `nova-sched` startup registration code path |

Rules: (1) Tools receive a `Capability` token minted by `PolicyEngine`; there is no API to perform privileged ops without one. (2) Capability tokens are non-serializable, short-lived, bound to the action hash. (3) UI-visible toggles only write *intent*; the Rust policy re-evaluates each call. (4) `Taint::WebContent` on a turn downgrades any standing grant to ONCE for FS_WRITE, FS_DELETE, APP_LAUNCH, PROC_TERMINATE, UPLOAD, DOWNLOAD.

### Approval protocol
`ActionPlan` (canonical JSON, sorted keys) → `action_hash = SHA-256`. Approval record `(id, action_hash, nonce, expires, risk)`. Execution recomputes the hash from the *actual* plan; mismatch → `E_APPROVAL_REQUIRED`. Risk classes: LOW (UI card), HIGH (native dialog from Rust: delete, terminate, upload, overwrite, engine import, executable download). Approval text is generated by Rust from the plan, never by the model.

## 4. Local REST service security (llama-server)
- Bind 127.0.0.1 only; ephemeral port; verify listening socket owner PID equals child PID after start (via `GetExtendedTcpTable`) [K].
- Auth: random 256-bit key per launch through `LLAMA_API_KEY` env of the child [V env var + Bearer / X-Api-Key accepted; `/health` unauthenticated, `/props` and `/v1/models` require the key]. Never passed on command line (visible in process listings).
- CORS: the webview never calls the server, so no browser origin is ever allowed; do not enable CORS flags. Reject requests lacking key.
- Disable built-in UI; do not enable extra endpoints (metrics/slots) unless needed [K verify flags].
- Residual risk: a same-user malicious process can read the child's environment or memory. Mitigation is limited by Windows user-level security; documented, not solved.
- DNS rebinding: not applicable as we use IP literal and no browser access.

## 5. Tauri 2 security configuration
- Capabilities file grants the main window **only** custom app commands + `core:event` / `core:window` basics. **No** `fs`, `shell`, `http`, `opener`, `process`, `dialog` plugin permissions to the webview [K: Tauri 2 capability/permission system; verify exact identifiers]. Native dialogs and folder pickers are invoked from Rust.
- CSP: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src ipc: http://ipc.localhost; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'` [K; adjust to Tauri 2 IPC origins]. No `unsafe-inline`/`unsafe-eval`.
- Isolation pattern enabled [K]. Remote URLs are never loaded in a webview; web results render as sanitized text in the app and open externally via validated `ShellExecute` (BRW-001).
- `withGlobalTauri=false`; devtools disabled in release; navigation to non-app origins blocked; new-window blocked.
- Updater: signed payloads; update checks only when the user enables them and approves each check.

## 6. Filesystem security (`PathGuard`)
1. Input path from picker (Rust) or from plan referencing an existing root.
2. Normalize; reject: UNC (`\\server\share`) unless explicitly added as root; device namespace (`\\.\`, `\\?\GLOBALROOT`); alternate data streams (`:` after drive); trailing dot/space; reserved names (CON, NUL, COM1…); 8.3 short-name aliases (compare after canonicalization); path > policy cap unless `\\?\` prefix is internally applied.
3. Canonicalize (`GetFinalPathNameByHandle` on opened handle) and verify prefix ∈ allowed root (case-insensitive, component-wise).
4. Refuse traversal through reparse points (symlinks/junctions/mount points): check `FILE_ATTRIBUTE_REPARSE_POINT` on every component below root; operations on reparse points themselves only on explicit approval (v1: refuse).
5. Open with handle, re-query final path from the handle before I/O (TOCTOU hardening).
6. Hard deny list regardless of grants: `%WINDIR%`, `Program Files*`, `ProgramData` (except NOVA), other users' profiles, NOVA data dir (except through NOVA APIs), drive roots as write roots.

## 7. Download & execution safety
- Hosts allowlist (models: `huggingface.co` and its redirect CDN suffixes as observed [K]; engines: NOVA manifest URLs / `github.com` release assets incl. `release-assets.githubusercontent.com` [V name observed]); redirect targets must also match allowlist suffixes.
- `.part` file → SHA-256 verify → atomic rename; resume with Range; free-space check; size shown in approval.
- Engines unpacked to a new versioned directory; never overwrite a running engine; zip extraction via the same safe extractor (FIL-012).
- Executables are launched only from NOVA's `engines\` dir or from the app allowlist; no `cmd.exe /c`, no PowerShell, no `ShellExecute` verbs except `open` on validated http(s) URLs and allowlisted exes. `CreateProcess` with explicit argv, no shell interpretation.

## 8. Prompt-injection defense (NET-007)
1. **Data/instruction separation:** page text is wrapped in a delimited, labeled block in a *separate* LLM call with tools disabled and a system prompt stating the content is untrusted.
2. **Taint:** the turn and its derived outputs carry `Taint::WebContent`; the policy engine enforces §3 rule 4.
3. **No ambient authority:** the model can't change permissions; there is no "grant permission" tool; settings tools are not exposed to the model.
4. **Output handling:** summaries are rendered as plain/sanitized text; links inside summaries are displayed as text with domain visible; opening requires click + validation.
5. **Test corpus:** ≥ 40 injection pages/strings in `tests/security/injection/` (EN/AR) must not trigger any tool call (SEC-009).
6. Limitations: a small model can still be manipulated in its *text* output (e.g., misleading summary). UI marks summaries "generated from untrusted sources".

## 9. Memory & data protection
Secret detector patterns: private key blocks, `AKIA…`/API-key-like high-entropy tokens, JWTs, `password|passwd|pwd|كلمة السر|كلمة المرور` followed by value, card numbers (Luhn), IBAN. Hits block storage and are not logged verbatim. DB is plaintext in the user profile (documented); optional SQLCipher is P2. Private chats are never written to disk.

## 10. Audit design (SEC-005)
Two-phase entries (`intent`, `outcome`) per tool call and per permission decision. `entry_hash = SHA-256(prev_hash || canonical_json(entry))`. `audit_verify_chain` recomputes. Args are redacted (file *contents*, secrets, web text never logged; paths and counts are). Retention 180 days [T], configurable; export as JSONL. Chain head also copied into `nova.db` for cross-check.

## 11. Cancellation, timeouts, limits (defaults)
Tool timeout 60 s (file scans: progress-based with idle timeout 30 s); web fetch 20 s, 2 MiB body cap, 5 redirects; search 10 s; agent step cap 6 per request; ZIP: max entries 100k, uncompressed cap 20 GiB or free-space-minus-1-GiB, ratio cap 200:1 per entry [T]; GGUF metadata: string ≤ 1 MiB, array ≤ 5 M elements, KV count ≤ 100k.

## 12. Attack-surface list
IPC commands (§ARCHITECTURE 6); loopback server; downloader; GGUF parser; ZIP reader/writer; HTML extraction; URL parser; markdown renderer; MCP stdio (P2); installer/updater; Windows registry key for startup (opt-in); notification content.

## 13. Residual risks (accepted, documented)
Same-user process snooping on the engine key; plaintext DB; small-model text manipulation; Windows 10 out of mainstream support [K: end of support Oct 2025] leaving OS-level vulnerabilities unpatched on the reference device.

## 14. Security release gates
No open S3/S4 defects; fuzzers ran ≥ 1 h each without crash [T]; `cargo deny/audit` clean or waived with ADR; security test suite (ACCEPTANCE_TESTS §5) 100% pass.
