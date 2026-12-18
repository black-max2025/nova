/* Diagnostic only (never shipped): shows what the CPU, Windows and the VC runtime each think this machine supports.
   Build twice: /MD (VCRUNTIME140.dll dispatch) and /MT (static dispatch). Run natively and under Intel SDE -snb. */
#include <windows.h>
#include <intrin.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#ifdef _DLL
__declspec(dllimport) extern int __isa_available;
#else
extern int __isa_available;
#endif
static void cpuid_flags(void) {
    int r[4]; __cpuid(r, 0); int maxl = r[0];
    __cpuid(r, 1); int c1 = r[2];
    printf("CPUID.1:ECX AVX=%d FMA=%d F16C=%d OSXSAVE=%d\n", (c1 >> 28) & 1, (c1 >> 12) & 1, (c1 >> 29) & 1, (c1 >> 27) & 1);
    int avx2 = 0, avx512f = 0, bmi2 = 0, erms = 0;
    if (maxl >= 7) { __cpuidex(r, 7, 0); avx2 = (r[1] >> 5) & 1; bmi2 = (r[1] >> 8) & 1; erms = (r[1] >> 9) & 1; avx512f = (r[1] >> 16) & 1; }
    printf("CPUID.7:EBX AVX2=%d BMI2=%d ERMS=%d AVX512F=%d\n", avx2, bmi2, erms, avx512f);
    unsigned long long x = ((c1 >> 27) & 1) ? _xgetbv(0) : 0;
    printf("XCR0=0x%llx\n", x);
}
int main(void) {
    printf("probe build: %s\n",
#ifdef _DLL
        "/MD (dynamic CRT)"
#else
        "/MT (static CRT)"
#endif
    );
    cpuid_flags();
    int ids[] = {13, 36, 37, 38, 39, 40, 41};
    const char *nm[] = {"SSE3", "SSSE3", "SSE4.1", "SSE4.2", "AVX", "AVX2", "AVX512F"};
    for (int i = 0; i < 7; i++) printf("IsProcessorFeaturePresent(%d)=%d  %s\n", ids[i], IsProcessorFeaturePresent(ids[i]) ? 1 : 0, nm[i]);
    /* KUSER_SHARED_DATA.ProcessorFeatures[64] at 0x7FFE0274 (read-only user mapping) */
    volatile unsigned char *k = (volatile unsigned char *)0x7FFE0274;
    printf("KUSER ProcessorFeatures[39 AVX]=%d [40 AVX2]=%d [41 AVX512F]=%d\n", k[39], k[40], k[41]);
    printf("__isa_available=%d (CRT dispatch level)\n", __isa_available);
    fflush(stdout);
    /* Exercise the CRT paths that have AVX-512 variants. Under a correct dispatch these must not trap on SNB. */
    size_t n = 64u << 20; char *a = (char *)malloc(n), *b = (char *)malloc(n);
    memset(a, 7, n); memcpy(b, a, n); memset(b, 1, 4096); memcpy(a, b, 100);
    printf("memset/memcpy large+small OK %d\n", a[0] + b[0]);
    return 0;
}
