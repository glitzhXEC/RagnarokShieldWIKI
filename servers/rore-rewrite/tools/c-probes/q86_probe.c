// Offline oracle probe for the Patch 86 (783a6b6f) attestation |q= quote.
// Calls rog_shield!0x0EF080 (dispatcher) with synthetic public keys.
// No network, no game client.
//
// Build (x86):
//   cl /nologo /O2 /Fe:q86_probe.exe q86_probe.c
// Run:
//   q86_probe.exe <path-to-patch86-rog_shield.dll> [host-exe]

#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef int(__fastcall *q_fn)(void *server_pub, void *client_pub, void *out16);

static const uint32_t OFF_Q = 0x000EF080;

static void hex(const char *tag, const unsigned char *p, int n) {
    printf("%s=", tag);
    for (int i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *dll = argc > 1 ? argv[1] : "rog_shield.dll";
    HMODULE mod = LoadLibraryA(dll);
    printf("LoadLibrary=%p err=%lu\n", (void *)mod, GetLastError());
    if (!mod) return 3;
    unsigned char *base = (unsigned char *)mod;
    q_fn q = (q_fn)(base + OFF_Q);

    // Set A: variant 0..10, nibble 0..15. The dispatcher picks the variant
    // with server_pub[0x0D] % 11 and the B nibble with server_pub[0x16] & 0xF.
    for (int nib = 0; nib < 16; nib++) {
        for (int v = 0; v < 11; v++) {
            unsigned char spub[32], cpub[32], out[16];
            for (int i = 0; i < 32; i++) {
                spub[i] = (unsigned char)(0x10 + i);
                cpub[i] = (unsigned char)(0xA0 + i);
            }
            spub[0x0D] = (unsigned char)v;
            spub[0x16] = (unsigned char)nib;
            memset(out, 0xCC, sizeof(out));
            int r = 0;
            __try {
                r = q(spub, cpub, out);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                printf("A v=%02d n=%02d SEH=%08lx\n", v, nib, GetExceptionCode());
                continue;
            }
            printf("A v=%02d n=%02d ret=%d ", v, nib, r);
            hex("q", out, 16);
        }
    }

    // Set B: different publics (generalisation check).
    for (int nib = 0; nib < 16; nib++) {
        for (int v = 0; v < 11; v++) {
            unsigned char spub[32], cpub[32], out[16];
            for (int i = 0; i < 32; i++) {
                spub[i] = (unsigned char)(0x40 + i);
                cpub[i] = (unsigned char)(0x20 + i);
            }
            spub[0x0D] = (unsigned char)v;
            spub[0x16] = (unsigned char)nib;
            memset(out, 0xCC, sizeof(out));
            int r = 0;
            __try {
                r = q(spub, cpub, out);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                printf("B v=%02d n=%02d SEH=%08lx\n", v, nib, GetExceptionCode());
                continue;
            }
            printf("B v=%02d n=%02d ret=%d ", v, nib, r);
            hex("q", out, 16);
        }
    }
    return 0;
}
