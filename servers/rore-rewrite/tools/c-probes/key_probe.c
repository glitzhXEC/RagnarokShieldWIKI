// Call rog_shield patch-70 key derivation (0xF7A50) and HMAC wrapper (0xF2920).
// 32-bit only (the shield DLL is x86).
//
// Build (x86):
//   vcvars32.bat && cl /nologo /O2 /Fe:key_probe.exe key_probe.c
//
// Usage:
//   key_probe.exe key  <dll> <rva-hex>
//   key_probe.exe hmac <dll> <rva-hex> <key-hex> <data-hex>
//
// Signatures (observed):
//   key:  int __fastcall f(void *out32);
//   hmac: int __fastcall f(const void *key, unsigned outlen,
//                          const void *data, unsigned datalen, void *out);
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int(__fastcall *key_fn)(void *out32);
typedef int(__fastcall *hmac_fn)(const void *key, unsigned outlen,
                                 const void *data, unsigned datalen, void *out);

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
    if (argc < 4) {
        printf("usage: %s key <dll> <rva> | hmac <dll> <rva> <key> <data>\n",
               argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    HMODULE m = LoadLibraryA(argv[2]);
    if (!m) {
        printf("load failed %lu\n", GetLastError());
        return 3;
    }
    unsigned rva = (unsigned)strtoul(argv[3], NULL, 16);
    void *fn = (void *)((unsigned char *)m + rva);

    if (strcmp(mode, "key") == 0) {
        unsigned char key[32];
        int r = -1;
        memset(key, 0, sizeof(key));
        __try {
            r = ((key_fn)fn)(key);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            printf("SEH=%08lx\n", GetExceptionCode());
            return 4;
        }
        printf("ret=%d key=", r);
        for (int i = 0; i < 32; i++) printf("%02x", key[i]);
        printf("\n");
        return 0;
    }

    if (strcmp(mode, "hmac") == 0) {
        if (argc < 6) { printf("bad args\n"); return 2; }
        unsigned char key[64], data[4096], out[64];
        int klen = hex2bin(argv[4], key, sizeof(key));
        int dlen = hex2bin(argv[5], data, sizeof(data));
        if (klen != 32 || dlen < 0) { printf("bad hex\n"); return 2; }
        int r = -1;
        memset(out, 0, sizeof(out));
        __try {
            r = ((hmac_fn)fn)(key, 32, data, (unsigned)dlen, out);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            printf("SEH=%08lx\n", GetExceptionCode());
            return 4;
        }
        printf("ret=%d hmac=", r);
        for (int i = 0; i < 32; i++) printf("%02x", out[i]);
        printf("\n");
        return 0;
    }

    printf("unknown mode\n");
    return 2;
}
