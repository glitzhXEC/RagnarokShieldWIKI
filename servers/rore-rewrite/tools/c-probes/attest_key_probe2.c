// Call the shield's AttestKey function at a caller-supplied RVA and print it.
// Build (x86): cl /nologo /O2 /Fe:attest_key_probe2.exe attest_key_probe2.c
// Run: attest_key_probe2.exe <dll> <rva-hex>
// Loads the DLL, calls the per-build key builder, prints the 32-byte key and
// exits immediately (the shield's own threads can fault during detach).
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

typedef int(__fastcall *attest_key_fn)(void *out32);

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) {
        printf("usage: %s <dll> <rva-hex>\n", argv[0]);
        return 2;
    }
    unsigned long rva = strtoul(argv[2], NULL, 16);
    HMODULE m = LoadLibraryA(argv[1]);
    if (!m) {
        printf("load failed %lu\n", GetLastError());
        return 3;
    }
    unsigned char out[32] = {0};
    attest_key_fn f = (attest_key_fn)((unsigned char *)m + rva);
    int r = -1;
    __try { r = f(out); }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("SEH=%08lx\n", GetExceptionCode());
        r = -2;
    }
    printf("ret=%d key=", r);
    for (int i = 0; i < 32; i++) printf("%02x", out[i]);
    printf("\n");
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}
