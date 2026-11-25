// Read the real machine's HWID/parts from the shield's own builder (offline).
// This does not spoof or change any identifier; it only calls 0x2cc00 and prints
// the resulting globals. No network, no game client.
//
// Build: cl /nologo /O2 /Fe:hwid_probe.exe hwid_probe.c
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef int(__fastcall *hwid_fn)(void *out);

static void dump(const char *tag, const unsigned char *p, int n) {
    printf("%s=", tag);
    for (int i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc < 2) { printf("usage: %s <rog_shield.dll>\n", argv[0]); return 2; }
    HMODULE m = LoadLibraryA(argv[1]);
    if (!m) { printf("load failed %lu\n", GetLastError()); return 3; }
    unsigned char *base = (unsigned char *)m;
    InitializeCriticalSection((LPCRITICAL_SECTION)(base + 0x0a64384));
    unsigned char out[0x400];
    memset(out, 0, sizeof(out));
    hwid_fn f = (hwid_fn)(base + 0x0002cc00);
    int r = -1;
    __try { r = f(out); }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("SEH=%08lx\n", GetExceptionCode());
        return 4;
    }
    printf("ret=%d\n", r);
    printf("fields:\n");
    for (int i = 0; i < 0x100 && out[i]; ) {
        printf("  %s\n", out + i);
        i += (int)strlen((const char *)out + i) + 1;
    }
    dump("out", out, 0x100);
    dump("global_bc1", base + 0x0aa4bc1, 32);
    dump("global_bd2", base + 0x0aa4bd2, 256);
    printf("global_bd2_ascii=");
    for (int i = 0; i < 256 && base[0x0aa4bd2 + i]; i++) putchar(base[0x0aa4bd2 + i]);
    printf("\n");
    return 0;
}
