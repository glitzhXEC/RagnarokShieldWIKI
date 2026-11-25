// ReCase // Trace the Rog Shield AEAD call used by seal() with a synthetic
// session slot. No handshake, no network, no game client.
//
// Build (32-bit):
//   cl /nologo /O2 /Fe:aead_trace.exe aead_trace.c
// Run:
//   aead_trace.exe <rog_shield.dll>
//
// The hook replaces the 6-byte instruction at AEAD+0x22 (0x275B2 in the
// 9e480bbd build) with a jump to a naked stub. The stub logs ecx/edx and the
// six stack arguments, executes the displaced instruction, and resumes.

#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef int(__fastcall *seal_fn)(void *sock, void *plain, int len,
                                 void *out, int cap, int *outlen);

static const uint32_t OFF_CRITSECT = 0x0a64384;
static const uint32_t OFF_SLOTS = 0x0a643a0;
static const uint32_t SLOT_STRIDE = 0x80f8;
static const uint32_t OFF_AEAD = 0x00027590;
static const uint32_t OFF_AEAD_HOOK = 0x000275b2;
static const uint32_t OFF_AEAD_RESUME = 0x000275b8;

static unsigned char *g_base;
static void *g_resume;
static unsigned int g_ecx, g_edx, g_a[6];
static int g_calls;

static void dump(const char *tag, const void *p, int n) {
    const unsigned char *b = (const unsigned char *)p;
    printf("%s (%d): ", tag, n);
    for (int i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

static void log_args(void) {
    g_calls++;
    printf("AEAD call #%d\n", g_calls);
    printf("  ecx=%08x edx=%08x\n", g_ecx, g_edx);
    for (int i = 0; i < 6; i++) printf("  arg%d=%08x\n", i + 1, g_a[i]);
    dump("  ad[arg3,9]", (void *)(uintptr_t)g_a[2], 9);
    dump("  key[arg5]", (void *)(uintptr_t)g_a[4], 32);
    dump("  nonce[arg6,24]", (void *)(uintptr_t)g_a[5], 24);
    dump("  out_ct[ecx,8]", (void *)(uintptr_t)g_ecx, 8);
    dump("  out_tag[edx,8]", (void *)(uintptr_t)g_edx, 8);
}

__declspec(naked) static void hook_stub(void) {
    __asm {
        pushad
        mov g_ecx, ecx
        mov g_edx, edx
        mov eax, [ebp + 8]
        mov dword ptr [g_a + 0], eax
        mov eax, [ebp + 0xc]
        mov dword ptr [g_a + 4], eax
        mov eax, [ebp + 0x10]
        mov dword ptr [g_a + 8], eax
        mov eax, [ebp + 0x14]
        mov dword ptr [g_a + 12], eax
        mov eax, [ebp + 0x18]
        mov dword ptr [g_a + 16], eax
        mov eax, [ebp + 0x1c]
        mov dword ptr [g_a + 20], eax
        call log_args
        popad
        // displaced instruction at 0x275B2: mov [ebp-0xc8], edx
        mov [ebp - 0xc8], edx
        mov eax, g_resume
        jmp eax
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("usage: %s <rog_shield.dll> [counter] [plaintext]\n", argv[0]);
        return 2;
    }
    unsigned long long counter = argc > 2 ? _strtoui64(argv[2], NULL, 0) : 0;
    const char *text = argc > 3 ? argv[3] : "RECASE-RECORD-LAYER-PROBE";
    HMODULE mod = LoadLibraryA(argv[1]);
    if (!mod) {
        printf("LoadLibrary failed: %lu\n", GetLastError());
        return 3;
    }
    g_base = (unsigned char *)mod;
    g_resume = g_base + OFF_AEAD_RESUME;
    printf("base=%p aead=%p hook=%p resume=%p stub=%p\n", g_base,
           g_base + OFF_AEAD, g_base + OFF_AEAD_HOOK, g_resume, hook_stub);

    // Install the 6-byte detour.
    DWORD old;
    unsigned char *p = g_base + OFF_AEAD_HOOK;
    VirtualProtect(p, 6, PAGE_EXECUTE_READWRITE, &old);
    p[0] = 0xe9;
    *(int32_t *)(p + 1) = (int32_t)((uintptr_t)hook_stub - ((uintptr_t)p + 5));
    p[5] = 0x90;
    VirtualProtect(p, 6, old, &old);
    FlushInstructionCache(GetCurrentProcess(), p, 6);

    InitializeCriticalSection((CRITICAL_SECTION *)(g_base + OFF_CRITSECT));
    unsigned char *slot = g_base + OFF_SLOTS;
    memset(slot, 0, SLOT_STRIDE);
    void *fake_sock = (void *)(uintptr_t)0x1234;
    *(uint32_t *)(slot + 0x00) = (uint32_t)(uintptr_t)fake_sock;
    *(uint32_t *)(slot + 0x04) = 2;
    for (int i = 0; i < 32; i++) {
        slot[0x88 + i] = (unsigned char)(0x10 + i);
        slot[0xa8 + i] = (unsigned char)(0xa0 + i);
    }
    *(uint32_t *)(slot + 0xc8) = (uint32_t)counter;
    *(uint32_t *)(slot + 0xcc) = (uint32_t)(counter >> 32);
    *(uint32_t *)(slot + 0xd0) = 1;
    *(uint32_t *)(slot + 0xd4) = 0;
    *(uint32_t *)(slot + 0x40d8) = 0;

    unsigned char out[0x4000];
    int outlen = 0;
    seal_fn seal = (seal_fn)(g_base + 0x000293a0);
    int r = seal(fake_sock, (void *)text, (int)strlen(text), out,
                 (int)sizeof(out), &outlen);
    printf("seal ret=%d outlen=%d\n", r, outlen);
    dump("wire", out, outlen);
    return 0;
}
