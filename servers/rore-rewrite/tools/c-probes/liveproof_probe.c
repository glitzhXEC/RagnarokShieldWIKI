// Call rog_shield's LiveProof blob processor (0x944C0 in build 7e2c3890)
// with caller-chosen inputs and print the 36-byte result block.
//
// Build (x86): cl /nologo /O2 /Fe:liveproof_probe.exe liveproof_probe.c
// Run: liveproof_probe.exe <dll> <rva-hex> <seed32-hex> <dword-hex> <hdr16-hex> <blob-hex>
//
// Signature (observed): __fastcall
//   ecx = seed[32]      edx = question dword
//   stack: const void* hdr16, const void* blob, unsigned count,
//          const void* out2, void* out1
// out1 = 52 bytes: [0] status, [1] fault index, [2..3] steps, [4..35] sha256,
//                  [36..51] program outputs (op24).
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int(__fastcall *lp_fn)(const void *seed, unsigned dword,
                               const void *hdr16, const void *blob,
                               unsigned count, const void *out2, void *out1);

/* Known target for memory ops in the self-test (64 bytes, 00..3f). */
static unsigned char g_buf[64];
#pragma comment(linker, "/DYNAMICBASE:NO")
#pragma comment(linker, "/FIXED:NO")

static int hex2bin(const char *hex, unsigned char *out, int cap) {
    int n = 0;
    while (hex[0] && hex[1] && n < cap) {
        unsigned v;
        if (sscanf(hex, "%2x", &v) != 1) return -1;
        out[n++] = (unsigned char)v;
        hex += 2;
    }
    return n;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc >= 2 && strcmp(argv[1], "--brute1") == 0) {
        /* --brute1 <dll> <rva> <seed32> <dword> <hdr16>
           Run every single-byte blob and print status/steps/digest. */
        if (argc < 7) { printf("bad args\n"); return 2; }
        unsigned char seed[32], hdr[16];
        unsigned dword = (unsigned)strtoul(argv[5], NULL, 16);
        if (hex2bin(argv[4], seed, 32) != 32) return 2;
        if (hex2bin(argv[6], hdr, 16) != 16) return 2;
        HMODULE m = LoadLibraryA(argv[2]);
        if (!m) { printf("load failed %lu\n", GetLastError()); return 3; }
        lp_fn f = (lp_fn)((unsigned char *)m + strtoul(argv[3], NULL, 16));
        unsigned char out1[52], out2[12] = {0};
        unsigned hv[3] = {0x11223344u, 0x55667788u, 0x99AABBCCu};
        memcpy(out2, hv, sizeof(hv));
        for (int b = 0; b < 256; b++) {
            unsigned char blob[1] = {(unsigned char)b};
            memset(out1, 0, sizeof(out1));
            int r = -1;
            __try {
                r = f(seed, dword, hdr, blob, 1, out2, out1);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                printf("%02x SEH=%08lx\n", b, GetExceptionCode());
                continue;
            }
            printf("%02x ret=%d status=%u fault=%u steps=%u digest=", b, r,
                   out1[0], out1[1],
                   (unsigned)out1[2] | ((unsigned)out1[3] << 8));
            for (int i = 4; i < 36; i++) printf("%02x", out1[i]);
            printf(" out=");
            for (int i = 36; i < 52; i++) printf("%02x", out1[i]);
            printf("\n");
        }
        TerminateProcess(GetCurrentProcess(), 0);
        return 0;
    }
    if (argc < 7) {
        printf("usage: %s <dll> <rva-hex> <seed32-hex> <dword-hex> <hdr16-hex> <blob-hex>\n",
               argv[0]);
        return 2;
    }
    unsigned long rva = strtoul(argv[2], NULL, 16);
    unsigned char seed[32], hdr[16], blob[512];
    unsigned dword = (unsigned)strtoul(argv[4], NULL, 16);
    if (hex2bin(argv[3], seed, 32) != 32) { printf("bad seed\n"); return 2; }
    if (hex2bin(argv[5], hdr, 16) != 16) { printf("bad hdr\n"); return 2; }
    int count = hex2bin(argv[6], blob, 512);
    if (count < 0) { printf("bad blob\n"); return 2; }

    HMODULE m = LoadLibraryA(argv[1]);
    if (!m) { printf("load failed %lu\n", GetLastError()); return 3; }

    unsigned char out1[52];
    unsigned char out2[12] = {0};
    memset(out1, 0, sizeof(out1));
    for (int i = 0; i < 64; i++) g_buf[i] = (unsigned char)i;
    printf("buf_va=%08x\n", (unsigned)(uintptr_t)g_buf);
    /* fixed host values so the test is reproducible */
    unsigned hv[3] = {0x11223344u, 0x55667788u, 0x99AABBCCu};
    memcpy(out2, hv, sizeof(hv));

    lp_fn f = (lp_fn)((unsigned char *)m + rva);
    int r = -1;
    __try {
        r = f(seed, dword, hdr, blob, (unsigned)count, out2, out1);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("SEH=%08lx\n", GetExceptionCode());
        r = -2;
    }
    printf("ret=%d status=%u fault=%u steps=%u\n", r, out1[0], out1[1],
           (unsigned)out1[2] | ((unsigned)out1[3] << 8));
    printf("digest=");
    for (int i = 4; i < 36; i++) printf("%02x", out1[i]);
    printf("\nout=");
    for (int i = 36; i < 52; i++) printf("%02x", out1[i]);
    printf("\n");
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}
