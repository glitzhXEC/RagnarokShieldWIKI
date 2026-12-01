// ReCase // Full local handshake + attestation proof validation.
//
// Runs the real PacketCrypto_ClientHandshake against a local fake server.
// The shield's setup() is replaced with a deterministic one so the fake server
// knows the client ephemeral private and can derive the same keys.
//
// Build (32-bit):
//   cl /nologo /O2 /Fe:handshake_fake.exe handshake_fake.c /link /SUBSYSTEM:CONSOLE
// Run:
//   handshake_fake.exe <dll> <port>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#pragma comment(lib, "ws2_32.lib")

static unsigned char *g_base;
static unsigned char g_client_priv[32];
static unsigned char g_client_key[32] = {
    0x89,0x32,0xed,0xac,0x18,0x83,0x75,0x55,0x31,0x46,0xa1,0x06,0x90,0xb0,0xf5,0xf4,
    0x01,0x51,0x34,0x1e,0xfd,0x62,0x64,0x7c,0xaf,0xad,0x74,0xf1,0x03,0x5f,0xb0,0x08
};
static unsigned char g_client_pub[32] = {
    0x79,0xa6,0x31,0xee,0xde,0x1b,0xf9,0xc9,0x8f,0x12,0x03,0x2c,0xde,0xad,0xd0,0xe7,
    0xa0,0x79,0x39,0x8f,0xc7,0x86,0xb8,0x8c,0xc8,0x46,0xec,0x89,0xaf,0x85,0xa5,0x1a
};

static int __stdcall my_send(SOCKET s, const char *buf, int len, int flags) {
    return send(s, buf, len, flags);
}
static int __stdcall my_recv(SOCKET s, char *buf, int len, int flags) {
    return recv(s, buf, len, flags);
}

// --- block the shield's startup kill paths (foreign host exe hash etc.) ---
typedef BOOL (WINAPI *TP_t)(HANDLE, UINT);
typedef void (WINAPI *EP_t)(UINT);
static TP_t real_TP;
static EP_t real_EP;
static unsigned char tramp_TP[32];
static unsigned char tramp_EP[32];

static void install_hook5(void *target, void *detour, void *tramp) {
    DWORD old;
    VirtualProtect(tramp, 32, PAGE_EXECUTE_READWRITE, &old);
    memcpy(tramp, target, 5);
    ((unsigned char *)tramp)[5] = 0xE9;
    *(int *)((unsigned char *)tramp + 6) =
        (int)((unsigned char *)target + 5 - ((unsigned char *)tramp + 10));
    VirtualProtect(target, 8, PAGE_EXECUTE_READWRITE, &old);
    ((unsigned char *)target)[0] = 0xE9;
    *(int *)((unsigned char *)target + 1) =
        (int)((unsigned char *)detour - ((unsigned char *)target + 5));
    VirtualProtect(target, 8, old, &old);
    FlushInstructionCache(GetCurrentProcess(), target, 8);
}

static BOOL WINAPI my_TP(HANDLE h, UINT code) {
    printf("TerminateProcess blocked code=%u\n", code);
    return TRUE;
}
static void WINAPI my_EP(UINT code) {
    printf("ExitProcess blocked code=%u\n", code);
}

static void install_kill_hooks(void) {
    HMODULE k = GetModuleHandleA("kernel32.dll");
    real_TP = (TP_t)tramp_TP;
    real_EP = (EP_t)tramp_EP;
    install_hook5((void *)GetProcAddress(k, "TerminateProcess"), (void *)my_TP, tramp_TP);
    install_hook5((void *)GetProcAddress(k, "ExitProcess"), (void *)my_EP, tramp_EP);
}

static int __fastcall fake_setup(void *sock, void *client_key, void *out32) {
    (void)client_key;
    unsigned char *slot = g_base + 0x0a643a0; // slot 0
    memset(slot, 0, 0x80f8);
    *(uint32_t *)(slot + 0x00) = (uint32_t)(uintptr_t)sock;
    *(uint32_t *)(slot + 0x04) = 1;
    memcpy(slot + 0x08, g_client_priv, 32);
    memcpy(slot + 0x28, g_client_key, 32);
    memcpy(slot + 0x48, g_client_pub, 32);
    memcpy(out32, g_client_pub, 32);
    return 1;
}

static int patch_jmp(unsigned char *target, void *dest) {
    DWORD old;
    if (!VirtualProtect(target, 8, PAGE_EXECUTE_READWRITE, &old)) return 0;
    target[0] = 0xe9;
    *(int32_t *)(target + 1) = (int32_t)((uintptr_t)dest - ((uintptr_t)target + 5));
    VirtualProtect(target, 8, old, &old);
    FlushInstructionCache(GetCurrentProcess(), target, 8);
    return 1;
}

static void puthex(unsigned char *dst, const char *hex) {
    for (int i = 0; hex[i] && hex[i + 1]; i += 2) {
        unsigned v = 0;
        sscanf(hex + i, "%2x", &v);
        dst[i / 2] = (unsigned char)v;
    }
}

#ifdef RORE_FORCE_HWID
/* Overwrite the shield's own HWID globals after its builder has run.
   These are the values bound to the test account on first login. */
static void force_hwid_globals(void) {
    static const char *hwid = "653e51661e3d0f0f";
    static const char *id8 = "027d1f98730d8a1d";
    static const char *guid = "478993a1d0";
    static const char *vol = "dee11fc777";
    static const char *smbios = "cbd9c3c8ed";
    static const char *disk = "36c6cd3b08";
    static const char *mac = "99042b410a";
    memcpy(g_base + 0x0aa4bb0, hwid, strlen(hwid) + 1);
    memcpy(g_base + 0x0aa4bc1, id8, strlen(id8) + 1);
    memcpy(g_base + 0x0aa4bd2, guid, strlen(guid) + 1);
    memcpy(g_base + 0x0aa4bdd, vol, strlen(vol) + 1);
    memcpy(g_base + 0x0aa4be8, smbios, strlen(smbios) + 1);
    memcpy(g_base + 0x0aa4bf3, disk, strlen(disk) + 1);
    memcpy(g_base + 0x0aa4bfe, mac, strlen(mac) + 1);
    printf("forced HWID globals: hwid=%s p=%s,%s,%s,%s,%s,%s\n",
           hwid, guid, vol, smbios, disk, mac, id8);
}
#endif

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) {
        printf("usage: %s <dll> <port>\n", argv[0]);
        return 2;
    }
    for (int i = 0; i < 32; i++) g_client_priv[i] = (unsigned char)(0x40 + i);

    install_kill_hooks();

    HMODULE h = LoadLibraryA(argv[1]);
    if (!h) { printf("LoadLibrary failed %lu\n", GetLastError()); return 3; }
    g_base = (unsigned char *)h;
    printf("base=%p\n", g_base);

    InitializeCriticalSection((LPCRITICAL_SECTION)(g_base + 0x0a64384));

    // Avoid the UiThrottle crash in a foreign host.
    DWORD old;
    VirtualProtect(g_base + 0x1a1e0, 1, PAGE_EXECUTE_READWRITE, &old);
    *(g_base + 0x1a1e0) = 0xc3;
    VirtualProtect(g_base + 0x1a1e0, 1, old, &old);

    // Deterministic setup (client ephemeral private is known to the fake server).
    if (!patch_jmp(g_base + 0x28e20, (void *)fake_setup)) {
        printf("setup hook failed\n");
        return 4;
    }

    // Wait for the shield's own hash thread, then seed the live accepted triple.
    for (int i = 0; i < 300; i++) {
        if (*(DWORD *)(g_base + 0x0aa4d8c) && *(DWORD *)(g_base + 0x0aa4d90) &&
            *(DWORD *)(g_base + 0x0aa4d94)) break;
        Sleep(10);
    }
    puthex(g_base + 0x0aa4d28, "c867872634ca3401cefed53531d515d264b8df166e1d6d594e527c62d913d730");
    puthex(g_base + 0x0aa4d48, "498387f5689835f6572d3b65f95812cab4bb34085cc280dae51270e92d6e435c");
    puthex(g_base + 0x0aa4d68, "741f84fbd81a10508cf862afd2ead7aef593e8518d0264f29d7c0134531608a2");
    *(DWORD *)(g_base + 0x0aa4d8c) = 1;
    *(DWORD *)(g_base + 0x0aa4d90) = 1;
    *(DWORD *)(g_base + 0x0aa4d94) = 1;

#ifdef RORE_FORCE_HWID
    force_hwid_globals();
#endif

    // The shield normally installs these in Init().
    *(void **)(g_base + 0x0db640) = (void *)my_send;
    *(void **)(g_base + 0x0db530) = (void *)my_recv;

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)atoi(argv[2]));
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        printf("connect failed %d\n", WSAGetLastError());
        return 5;
    }
    printf("connected\n");

    typedef int(__fastcall *handshake_fn)(void *sock);
    handshake_fn hs = (handshake_fn)(g_base + 0x00089d0);
    int hr = -1;
    __try { hr = hs((void *)(uintptr_t)s); }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        printf("handshake SEH=%08lx\n", GetExceptionCode());
        hr = -1;
    }
    printf("handshake ret=%d\n", hr);
    fflush(stdout);
    if (hr == 1) {
        // The shield's background threads can fault during DLL detach in this
        // foreign host; terminate immediately after the proof is captured.
        real_TP(GetCurrentProcess(), 0);
    }
    closesocket(s);
    WSACleanup();
    return hr == 1 ? 0 : 6;
}
