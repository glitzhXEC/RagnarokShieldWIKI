// Trace the BCryptHashData calls made by rog_shield's LiveProof blob processor
// (0x944C0 in build 7e2c3890), then print its 36-byte result block.
//
// Build (x86): cl /nologo /O2 /Fe:liveproof_trace.exe liveproof_trace.c bcrypt.lib
// Run: liveproof_trace.exe <dll> <rva-hex> <seed32-hex> <dword-hex> <hdr16-hex> <blob-hex>
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef NTSTATUS(WINAPI *hashdata_fn)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
typedef NTSTATUS(WINAPI *finish_fn)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
typedef int(__fastcall *lp_fn)(const void *seed, unsigned dword,
                               const void *hdr16, const void *blob,
                               unsigned count, const void *out2, void *out1);

static hashdata_fn g_real;
static finish_fn g_finish;
static int g_calls;
static BCRYPT_HASH_HANDLE g_seen[64];
static int g_dumped_table;
static unsigned char g_buf[64];

static NTSTATUS WINAPI hook_hashdata(BCRYPT_HASH_HANDLE h, PUCHAR in, ULONG len,
                                     ULONG flags) {
    int id = -1;
    for (int i = 0; i < g_calls; i++)
        if (g_seen[i] == h) { id = i; break; }
    if (id < 0 && g_calls < 64) { g_seen[g_calls] = h; id = g_calls++; }
    printf("HASH[%d] len=%lu flags=%lu data=", id, len, flags);
    for (ULONG i = 0; i < len && i < 64; i++) printf("%02x", in[i]);
    printf("\n");
    /* After the shuffle (first 0x4B keystream call), dump the 256-byte table
       and the 256-byte inverse table found on the caller's stack. */
    if (!g_dumped_table && len == 37 && in[32] == 0x4B) {
        unsigned char *sp = (unsigned char *)_AddressOfReturnAddress();
        for (int off = 0; off < 0x4000; off++) {
            unsigned char *q = sp + off;
            int seen[256] = {0}, ok = 1;
            for (int i = 0; i < 256; i++) {
                if (seen[q[i]]) { ok = 0; break; }
                seen[q[i]] = 1;
            }
            if (ok) {
                printf("TABLE@%p first=%02x ", (void *)q, q[0]);
                for (int i = 0; i < 16; i++) printf("%02x", q[i]);
                printf("\n");
            }
        }
    }
    return g_real(h, in, len, flags);
}

static NTSTATUS WINAPI hook_finish(BCRYPT_HASH_HANDLE h, PUCHAR out, ULONG len,
                                   ULONG flags) {
    NTSTATUS st = g_finish(h, out, len, flags);
    printf("FIN[%p] len=%lu data=", (void *)h, len);
    for (ULONG i = 0; i < len && i < 64; i++) printf("%02x", out[i]);
    printf("\n");
    return st;
}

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
    if (argc < 7) {
        printf("usage: %s <dll> <rva-hex> <seed32-hex> <dword-hex> <hdr16-hex> <blob-hex>\n",
               argv[0]);
        return 2;
    }
    unsigned char seed[32], hdr[16], blob[512];
    unsigned dword = (unsigned)strtoul(argv[4], NULL, 16);
    if (hex2bin(argv[3], seed, 32) != 32) return 2;
    if (hex2bin(argv[5], hdr, 16) != 16) return 2;
    int count = hex2bin(argv[6], blob, 512);
    if (count < 0) return 2;

    HMODULE m = LoadLibraryA(argv[1]);
    if (!m) { printf("load failed %lu\n", GetLastError()); return 3; }

    HMODULE bc = LoadLibraryA("bcrypt.dll");
    g_real = (hashdata_fn)(void *)GetProcAddress(bc, "BCryptHashData");
    g_finish = (finish_fn)(void *)GetProcAddress(bc, "BCryptFinishHash");
    if (!g_real || !g_finish) { printf("no bcrypt\n"); return 3; }

    /* patch the DLL's IAT slot (rva 0xA5758 in build 7e2c3890) */
    void **slot = (void **)((unsigned char *)m + 0xA5758);
    DWORD old;
    VirtualProtect(slot, sizeof(void *), PAGE_READWRITE, &old);
    void **prev = *slot;
    printf("iat_old=%p\n", (void *)prev);
    *slot = (void *)hook_hashdata;
    VirtualProtect(slot, sizeof(void *), old, &old);

    void **fslot = (void **)((unsigned char *)m + 0xA5738);
    VirtualProtect(fslot, sizeof(void *), PAGE_READWRITE, &old);
    *fslot = (void *)hook_finish;
    VirtualProtect(fslot, sizeof(void *), old, &old);

    for (int i = 0; i < 64; i++) g_buf[i] = (unsigned char)i;
    printf("buf_va=%08x\n", (unsigned)(uintptr_t)g_buf);
    unsigned char out1[52], out2[12] = {0};
    unsigned hv[3] = {0x11223344u, 0x55667788u, 0x99AABBCCu};
    memcpy(out2, hv, sizeof(hv));
    memset(out1, 0, sizeof(out1));

    lp_fn f = (lp_fn)((unsigned char *)m + strtoul(argv[2], NULL, 16));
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
