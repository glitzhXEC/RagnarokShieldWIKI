// Call rog_shield!0x8EE90 (the RSMC / MemCheck answer builder) with marker
// arguments, capture the plaintext packet it would send, and print its layout.
//
// Build (x86):
//   cl /nologo /O2 /Fe:rsmc_probe.exe rsmc_probe.c /link /SUBSYSTEM:CONSOLE
// Run:
//   rsmc_probe.exe <rog_shield.dll>
//
// The builder sends through 0x10009200 (the sealed transport send). That call is
// hooked with a naked stub so the plaintext buffer (edx) and length are copied
// before encryption.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static unsigned char g_cap[512];
static int g_cap_len;
static unsigned char g_mac[512];
static int g_mac_len;
static void *g_base;

// my_hmac(ecx=key, [esp+4]=data, [esp+8]=len, [esp+0xc]=out) -> captures input
static int __declspec(naked) my_hmac(void)
{
    __asm {
        pushad
        mov     esi, dword ptr [esp + 32 + 4]
        mov     ecx, dword ptr [esp + 32 + 8]
        mov     g_mac_len, ecx
        lea     edi, g_mac
        cmp     ecx, 512
        jbe     mac_ok
        mov     ecx, 512
    mac_ok:
        rep     movsb
        popad
        mov     eax, 1
        ret
    }
}

// my_send(ecx=session, edx=buf, [esp+4]=len, ...) -> captures and returns len
static int __declspec(naked) my_send(void)
{
    __asm {
        pushad
        mov     esi, edx
        mov     ecx, dword ptr [esp + 32 + 0x14]  // len (5th stack arg)
        mov     g_cap_len, ecx
        lea     edi, g_cap
        cmp     ecx, 512
        jbe     copy_ok
        mov     ecx, 512
    copy_ok:
        rep     movsb
        popad
        mov     eax, dword ptr [esp + 0x14]        // return len
        ret
    }
}

static void hook5(void *target, void *detour)
{
    DWORD old;
    VirtualProtect(target, 8, PAGE_EXECUTE_READWRITE, &old);
    *(unsigned char *)target = 0xE9;
    *(int32_t *)((unsigned char *)target + 1) =
        (int32_t)((unsigned char *)detour - ((unsigned char *)target + 5));
    VirtualProtect(target, 8, old, &old);
    FlushInstructionCache(GetCurrentProcess(), target, 8);
}

typedef int (__fastcall *rsmc_fn)(void *sock, unsigned int edx_seq,
                                  int a0, void *nonce, int a2,
                                  void *a3, int a4, int a5);

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) { printf("usage: %s <dll>\n", argv[0]); return 2; }

    HMODULE h = LoadLibraryA(argv[1]);
    if (!h) { printf("LoadLibrary failed %lu\n", GetLastError()); return 3; }
    g_base = h;
    printf("base=%p\n", g_base);

    InitializeCriticalSection((LPCRITICAL_SECTION)((unsigned char *)g_base + 0xA78190));

    // slot 0: socket, state=2, client pub at +0x48/+0x58, server pub at +0x68/+0x78
    unsigned char *slot = (unsigned char *)g_base + 0xA781A8;
    memset(slot, 0, 0x80F8);
    *(uint32_t *)(slot + 0x00) = 0x1234;
    *(uint32_t *)(slot + 0x04) = 2;
    for (int i = 0; i < 32; i++) {
        slot[0x48 + i] = (unsigned char)(0x10 + i);
        slot[0x58 + i] = (unsigned char)(0x30 + i);
        slot[0x68 + i] = (unsigned char)(0x50 + i);
        slot[0x78 + i] = (unsigned char)(0x70 + i);
    }

    hook5((unsigned char *)g_base + 0x9200, (void *)my_send);
    hook5((unsigned char *)g_base + 0x97820, (void *)my_hmac);

    unsigned char nonce[16];
    for (int i = 0; i < 16; i++) nonce[i] = (unsigned char)(0xA0 + i);

    // MARKERS: each argument gets a recognisable value so the layout is obvious.
    // edx is an address (the module lookup walks it), so point it inside our own
    // image to keep that path valid.
    static int scratch[8] = { 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58 };
    rsmc_fn fn = (rsmc_fn)((unsigned char *)g_base + 0x8EE90);
    int ret = -1;
    __try {
        ret = fn((void *)0x1234, 0x00401000, 0x22, nonce,
                 0x40, (void *)scratch, 0x66666666, 0x7777);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("SEH=%08lx\n", GetExceptionCode());
    }
    printf("ret=%d captured=%d mac_in=%d\n", ret, g_cap_len, g_mac_len);
    printf("MAC INPUT (label+pubs+body):\n");
    for (int i = 0; i < g_mac_len; i++) {
        printf("%02x", g_mac[i]);
        if ((i & 15) == 15) printf("\n");
    }
    if (g_mac_len & 15) printf("\n");
    printf("PACKET:\n");
    for (int i = 0; i < g_cap_len; i++) {
        printf("%02x", g_cap[i]);
        if ((i & 15) == 15) printf("\n");
    }
    if (g_cap_len & 15) printf("\n");
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}
