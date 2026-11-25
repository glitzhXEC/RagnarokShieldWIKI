// Print CPUID leaf 0 and 1 registers for the HWID fallback hash.
// Build: cl /nologo /O2 /Fe:cpuid_probe.exe cpuid_probe.c
#include <stdio.h>
#include <intrin.h>

int main(void) {
    int r[4];
    __cpuid(r, 0);
    printf("leaf0 %08x %08x %08x %08x\n", r[0], r[1], r[2], r[3]);
    __cpuid(r, 1);
    printf("leaf1 %08x %08x %08x %08x\n", r[0], r[1], r[2], r[3]);
    return 0;
}
