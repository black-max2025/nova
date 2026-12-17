
## D-ENG-WUFFS: use upstream WUFFS_CONFIG__AVOID_CPU_ARCH for the X1 engine (2026-12-17)
Pinned llama.cpp b13326 `vendor/wuffs/wuffs-v0.4.c` documents `WUFFS_CONFIG__AVOID_CPU_ARCH` ("avoid any code tied to a specific CPU architecture, such as SSE SIMD for x86"). The X1 build defines it via compiler flags (no source patch). Effect is NOT yet verified: it must be confirmed by rescanning the produced binaries (the 487 Wuffs AVX2/BMI2 findings must disappear). Scanner coverage is unchanged (all .exe and .dll).
Dynamic MSVC CRT is a separate, not yet taken decision (needs runtime-dependency inspection and redistribution-license check).
