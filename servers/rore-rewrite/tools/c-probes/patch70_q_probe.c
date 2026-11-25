// Offline probe for the patch-70 attestation |q= quote.
// Calls rog_shield!0xE7080 with synthetic public keys. No network, no game.
//
// Build (x86):
//   cl /nologo /O2 /Fe:patch70_q_probe.exe patch70_q_probe.c
// Run:
//   patch70_q_probe.exe <path-to-rog_shield.dll>

#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef int(__fastcall *q_fn)(void *server_pub, void *client_pub, void *out16);
typedef int(__fastcall *b_fn)(unsigned short t2, unsigned short t1, void *out16);

static const uint32_t OFF_Q = 0x000E7080;
static const uint32_t OFF_B = 0x000E6D50;

static void hex(const char *tag, const unsigned char *p, int n) {
    printf("%s=", tag);
    for (int i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *dll = argc > 1 ? argv[1]
        : "C:\\Users\\glitz\\OneDrive\\Desktop\\RoRe_v6\\rog_shield.dll";
    HMODULE mod = LoadLibraryA(dll);
    printf("LoadLibrary=%p err=%lu\n", (void *)mod, GetLastError());
    if (!mod) return 3;
    unsigned char *base = (unsigned char *)mod;
    q_fn q = (q_fn)(base + OFF_Q);

    for (int v = 0; v < 12; v++) {
        unsigned char spub[32], cpub[32], out[16];
        for (int i = 0; i < 32; i++) {
            spub[i] = (unsigned char)(0x10 + i);
            cpub[i] = (unsigned char)(0xA0 + i);
        }
        spub[0x17] = (unsigned char)v;
        spub[3] = 0x00;
        memset(out, 0xCC, sizeof(out));
        int r = 0;
        __try {
            r = q(spub, cpub, out);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            printf("v=%02d SEH=%08lx\n", v, GetExceptionCode());
            continue;
        }
        printf("v=%02d ret=%d ", v, r);
        hex("q", out, 16);
    }

    // Second input set: nibble 5, different publics (generalisation check).
    for (int v = 0; v < 12; v++) {
        unsigned char spub[32], cpub[32], out[16];
        for (int i = 0; i < 32; i++) {
            spub[i] = (unsigned char)(0x40 + i);
            cpub[i] = (unsigned char)(0x20 + i);
        }
        spub[0x17] = (unsigned char)v;
        spub[3] = 0x05;
        memset(out, 0xCC, sizeof(out));
        int r = 0;
        __try {
            r = q(spub, cpub, out);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            printf("w=%02d SEH=%08lx\n", v, GetExceptionCode());
            continue;
        }
        printf("w=%02d ret=%d ", v, r);
        hex("q", out, 16);
    }

    // B = the 16-byte value 0xE6D50 reads from the DLL file for each nibble.
    static const unsigned short T1[16] = {
        0x01af, 0x0120, 0x014f, 0x00f9, 0x008a, 0x0142, 0x00e4, 0x0083,
        0x01fa, 0x0066, 0x012f, 0x0157, 0x01a3, 0x01c7, 0x00cf, 0x0095,
    };
    static const unsigned short T2[16] = {
        0x4dd6, 0x256b, 0x547d, 0x2a61, 0xed4b, 0xd250, 0x3d78, 0x9070,
        0xa7d6, 0x0a38, 0xab50, 0xc381, 0xb7c2, 0xa684, 0xd134, 0x8756,
    };
    b_fn b = (b_fn)(base + OFF_B);
    for (int n = 0; n < 16; n++) {
        unsigned char out[16];
        memset(out, 0xCC, sizeof(out));
        int r = 0;
        __try {
            r = b(T2[n], T1[n], out);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            printf("B n=%02d SEH=%08lx\n", n, GetExceptionCode());
            continue;
        }
        printf("B n=%02d ret=%d ", n, r);
        hex("b", out, 16);
    }
    return 0;
}
