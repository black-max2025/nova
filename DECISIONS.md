# Settled decisions (short)
- App logic lives in nova-core (no Tauri types); src-tauri is a thin command layer and is excluded from the Linux workspace.
- Engine/model paths come only from Rust-side native pickers; the UI never supplies paths.
- Engine runs as a child process, loopback-only, random API key via env var, Job Object kill-on-close on Windows.
- Roots are canonicalized before the 8.3-alias check (runner temp paths contain aliases).
- Engine tier never exceeds CPU tier; engine exe SHA-256 re-checked before each launch.
- CI is the only Windows build/verification path; skipped or unverified items are labelled, never reported as passed.
- llama.cpp pinned to tag b13326; CPU flags AVX on, AVX2/FMA/F16C/BMI2/AVX512 off, LLAMAFILE and OPENMP off, static CRT.
