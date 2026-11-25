// Trace the raw values that 0x2cc00 passes to 0x2b780 (the p= field hasher).
// This reveals the exact guid/vol/smbios/disk/mac raw encodings, offline.
// Build: cl /nologo /O2 /Fe:hwid_trace.exe hwid_trace.c
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef int(__fastcall *hwid_fn)(void *out);

static const uint32_t OFF_HOOK = 0x0002b79e;
static const uint32_t OFF_RESUME = 0x0002b7a4;

static unsigned char *g_base;
static void *g_resume;
static int g_n;
static struct {
    char name[40];
    int len;
    unsigned char raw[128];
} g_ent[16];

static void __fastcall capture(const char *name, const unsigned char *raw, int len, void *out) {
    (void)out;
    if (g_n >= 16) return;
    strncpy(g_ent[g_n].name, name ? name : "?", 39);
    g_ent[g_n].len = len > 128 ? 128 : len;
    if (raw && len > 0) memcpy(g_ent[g_n].raw, raw, g_ent[g_n].len);
    g_n++;
}

__declspec(naked) static void hook_stub(void) {
    __asm {
        pushad
        push [ebp + 0xc]   // out
        push [ebp + 8]     // len
        call capture
        popad
        // displaced: mov edi,[ebp+0xc] ; lea edx,[esi+1]
        mov edi, [ebp + 0xc]
        lea edx, [esi + 1]
        mov eax, g_resume
        jmp eax
    }
}

static void dump(const char *tag, const unsigned char *p, int n) {
    printf("%s len=%d hex=", tag, n);
    for (int i = 0; i < n; i++) printf("%02x", p[i]);
    printf(" ascii=");
    for (int i = 0; i < n; i++) putchar((p[i] >= 32 && p[i] < 127) ? p[i] : '.');
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    HMODULE m = LoadLibraryA(argv[1]);
    if (!m) return 3;
    g_base = (unsigned char *)m;
    g_resume = g_base + OFF_RESUME;

    DWORD old;
    unsigned char *p = g_base + OFF_HOOK;
    VirtualProtect(p, 6, PAGE_EXECUTE_READWRITE, &old);
    p[0] = 0xe9;
    *(int32_t *)(p + 1) = (int32_t)((uintptr_t)hook_stub - ((uintptr_t)p + 5));
    p[5] = 0x90;
    VirtualProtect(p, 6, old, &old);
    FlushInstructionCache(GetCurrentProcess(), p, 6);

    unsigned char out[0x400];
    memset(out, 0, sizeof(out));
    hwid_fn f = (hwid_fn)(g_base + 0x0002cc00);
    int r = -1;
    __try { r = f(out); }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("SEH=%08lx\n", GetExceptionCode());
        return 4;
    }
    printf("ret=%d captured=%d\n", r, g_n);
    for (int i = 0; i < g_n; i++) {
        char tag[64];
        snprintf(tag, sizeof(tag), "%s[%d]", g_ent[i].name, i);
        dump(tag, g_ent[i].raw, g_ent[i].len);
    }
    return 0;
}
