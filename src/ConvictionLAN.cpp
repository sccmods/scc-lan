// ConvictionLAN - LAN co-op without Ubisoft's servers (Conviction_game.exe 1.04: retail, or the
// Ubisoft Connect 2015 rebuild; addresses below are retail, the Ubisoft Connect ones are in
// UseUbiAddresses; any other exe is left alone).
//
// Only what this PC receives changes; packets sent stay vanilla, so peers on vanilla, another LAN fix
// or this mod still interoperate.
//
//   Config server   push "gconnect.ubi.com" at 0xC1382D/0xC13916 -> "127.0.0.1" (no DNS), and exe IAT
//                   connect: TCP port 3074 -> 127.0.0.1:<ephemeral>, served by a thread started on the
//                   first such connect (the bootstrap copy of the exe never gets one).
//   bind            exe IAT. UDP 46000/9103: SO_RCVBUF. 46000 on INADDR_ANY: bind address override.
//   Broadcast       sendto call 0xE88CB1 (LANMessageManager::broadcastMessage): 255.255.255.255 ->
//                   every adapter's directed broadcast, unless the socket is bound to one address.
//   Receive         recvfrom call 0xE88C1D: per-thread source address, 250 ms duplicate drop.
//                   Call 0xBFC9AC (-> LAN receive 0xBFC553) brackets the handling of one datagram;
//                   call 0xBFB8C6 (-> LANSessionInfo deserialize 0xBF9FE2) rewrites the host address
//                   list (info+0x10 count, +0x14 8-byte {ip, port}) to the datagram's source IP.
//   Crash fixes     0xB4ED7E DSoundSource: [esi+0Ch] = 0 before the device calls.
//                   0xBC42DA: [edi+24h] == 0 -> *[esp+20h] = 0, return 0.
//   AgoraLog        Os::Log 0xC1239A entry hook; level getter 0xC1244F -> 0 (log everything).
// Our call-site hooks call through the exe IAT at call time, so Conviction.Sync's sendto hook still sees
// the traffic. Another LAN fix installed (scc::DoneByOther) -> networking hooks stay off.

#define WIN32_LEAN_AND_MEAN
#define SCC_LOG_LOCK
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "scc.h"

using scc::CheckBytes;
using scc::Log;
using scc::WriteCode;

// Referenced from the naked stubs, so outside the anonymous namespace.
DWORD g_dsCont = 0x00B4ED84;
DWORD g_ncCont = 0x00BC42DF;
void __cdecl NoteNullState();

namespace {

// Retail values; UseUbiAddresses switches them for Ubisoft Connect 2015 (same code shapes and anchors).
DWORD IAT_bind = 0xF29A70, IAT_connect = 0xF29AC0, IAT_recvfrom = 0xF29AD8, IAT_sendto = 0xF29ADC,
      IAT_closesocket = 0xF29AF4, IAT_WSARecvFrom = 0xF29AB4;
DWORD VA_HostPush1 = 0xC1382D, VA_HostPush2 = 0xC13916, VA_HostStr = 0x11780F8;
const char* SIG_HostPush1 = "68 F8 80 17 01 8D 4D E0 E8 ? ? ? ? C7 45 ? ? ? ? ? E8";
const char* SIG_HostPush2 = "68 F8 80 17 01 8B CE E8 ? ? ? ? 68 ? ? ? ? 8B CE E8 ? ? ? ? 8B C6";
DWORD VA_Recv = 0xE88C1D, VA_Bcast = 0xE88CB1;
DWORD VA_RecvCall = 0xBFC9AC, FN_Recv = 0xBFC553;
DWORD VA_DeserCall = 0xBFB8C6, FN_Deser = 0xBF9FE2;
DWORD VA_DSound = 0xB4ED7E, VA_NullState = 0xBC42DA;
DWORD FN_OsLog = 0xC1239A, FN_LogLevel = 0xC1244F;
constexpr u_short kConfigPort = 3074, kLanPort = 46000, kGamePort = 9103;

void UseUbiAddresses() {
    IAT_bind = 0xF29A70, IAT_connect = 0xF29AD0, IAT_recvfrom = 0xF29ABC, IAT_sendto = 0xF29AC0;
    IAT_closesocket = 0xF29AE8, IAT_WSARecvFrom = 0xF29AB4;
    VA_HostPush1 = 0xC13A42, VA_HostPush2 = 0xC13B2B, VA_HostStr = 0x1178248;
    SIG_HostPush1 = "68 48 82 17 01 8D 4D E0 E8 ? ? ? ? C7 45 ? ? ? ? ? E8";
    SIG_HostPush2 = "68 48 82 17 01 8B CE E8 ? ? ? ? 68 ? ? ? ? 8B CE E8 ? ? ? ? 8B C6";
    VA_Recv = 0xE87EDD, VA_Bcast = 0xE87F71;
    VA_RecvCall = 0xBFCC3B, FN_Recv = 0xBFC7E2;
    VA_DeserCall = 0xBFBBF4, FN_Deser = 0xBFA21C;
    VA_DSound = 0xB4F29E, VA_NullState = 0xBC491A;
    FN_OsLog = 0xC1259D, FN_LogLevel = 0xC12652;
    g_dsCont = 0xB4F2A4;
    g_ncCont = 0xBC491F;
}

struct Config {
    bool enabled = true, configServer = true, crashFixes = true, agoraLog = false, log = true;
    char bindIp[64] = "";
    volatile bool allAdapters = true, fixHost = true;
    volatile int recvBufKB = 256;
};
Config g_cfg;
char g_dir[MAX_PATH], g_exeDir[MAX_PATH];
volatile bool g_yield = false;  // a third-party LAN fix is active: pass everything through
bool g_installed = false;

void ReadConfig(bool startup) {
    const char* ini = scc::g_ini;
    if (startup) {
        g_cfg.enabled = GetPrivateProfileIntA("LAN", "Enabled", 1, ini) != 0;
        g_cfg.configServer = GetPrivateProfileIntA("LAN", "ConfigServer", 1, ini) != 0;
        g_cfg.crashFixes = GetPrivateProfileIntA("LAN", "CrashFixes", 1, ini) != 0;
        g_cfg.agoraLog = GetPrivateProfileIntA("LAN", "AgoraLog", 0, ini) != 0;
        g_cfg.log = GetPrivateProfileIntA("LAN", "Log", 1, ini) != 0;
        GetPrivateProfileStringA("LAN", "BindIP", "", g_cfg.bindIp, sizeof(g_cfg.bindIp), ini);
        scc::Trim(g_cfg.bindIp);
        // Start-up only: a buffer set on a bound socket can't be undone, so all sockets get the same.
        int kb = (int)GetPrivateProfileIntA("LAN", "RecvBufferKB", 256, ini);
        g_cfg.recvBufKB = kb < 0 ? 0 : kb > 4096 ? 4096 : kb;
    }
    g_cfg.allAdapters = GetPrivateProfileIntA("LAN", "AllAdapters", 1, ini) != 0;
    g_cfg.fixHost = GetPrivateProfileIntA("LAN", "FixHostAddress", 1, ini) != 0;
}

const char* Ip(DWORD ip, char* b) {  // network order
    in_addr a;
    a.s_addr = ip;
    inet_ntop(AF_INET, &a, b, 16);
    return b;
}

// ---------------------------------------------------------------------------------------------
// Other LAN fixes
// ---------------------------------------------------------------------------------------------
// Runtime check, at most every 2 s: another LAN fix loaded late or took over one of the exe's socket
// imports (scc::LanNetworkTakenNow).
bool Yielding() {
    if (g_yield) return true;
    static DWORD last = 0;
    DWORD now = GetTickCount();
    if (last && now - last < 2000) return false;
    last = now;
    const DWORD kSlots[] = {IAT_recvfrom, IAT_sendto, IAT_connect, IAT_bind, IAT_WSARecvFrom};
    const char* who = scc::LanNetworkTakenNow(kSlots, 5);
    if (!who) return false;
    g_yield = true;
    Log("%s took over the game's sockets: ConvictionLAN steps aside from now on. Remove one of the two LAN fixes.", who);
    return true;
}

// ---------------------------------------------------------------------------------------------
// Adapters
// ---------------------------------------------------------------------------------------------
struct Adapter {
    DWORD ip, bcast;  // network order; bcast 0 = none (/31, /32)
    int vpn;          // 1 ZeroTier, 2 Radmin, 3 Hamachi, 0 other
    char name[48];
};

bool Has(const wchar_t* s, const wchar_t* sub) {
    if (!s) return false;
    wchar_t a[256];
    wcsncpy_s(a, s, _TRUNCATE);
    _wcslwr_s(a);
    return wcsstr(a, sub) != nullptr;
}

// Up, non-loopback IPv4 addresses. Not under the loader lock.
int ListAdapters(Adapter* out, int max) {
    ULONG size = 16 * 1024;
    IP_ADAPTER_ADDRESSES* aa = nullptr;
    ULONG r = ERROR_BUFFER_OVERFLOW;
    for (int tries = 0; tries < 3 && r == ERROR_BUFFER_OVERFLOW; ++tries) {
        free(aa);
        aa = static_cast<IP_ADAPTER_ADDRESSES*>(malloc(size));
        if (!aa) return 0;
        r = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                                 nullptr, aa, &size);
    }
    int n = 0;
    if (r == NO_ERROR) {
        for (IP_ADAPTER_ADDRESSES* a = aa; a && n < max; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            int vpn = Has(a->Description, L"zerotier") || Has(a->FriendlyName, L"zerotier") ? 1
                      : Has(a->Description, L"radmin") || Has(a->FriendlyName, L"radmin")   ? 2
                      : Has(a->Description, L"hamachi") || Has(a->FriendlyName, L"hamachi") ? 3
                                                                                              : 0;
            for (IP_ADAPTER_UNICAST_ADDRESS* u = a->FirstUnicastAddress; u && n < max; u = u->Next) {
                if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
                DWORD ip = reinterpret_cast<sockaddr_in*>(u->Address.lpSockaddr)->sin_addr.s_addr;
                if (!ip || (ip & 0xFF) == 127) continue;
                Adapter& d = out[n++];
                d.ip = ip;
                UINT8 len = u->OnLinkPrefixLength;
                d.bcast = len >= 1 && len <= 30 ? ip | htonl(0xFFFFFFFFu >> len) : 0;
                d.vpn = vpn;
                d.name[0] = 0;
                WideCharToMultiByte(CP_UTF8, 0, a->FriendlyName ? a->FriendlyName : L"", -1, d.name, sizeof(d.name), nullptr,
                                    nullptr);
                d.name[sizeof(d.name) - 1] = 0;
            }
        }
    }
    free(aa);
    return n;
}

bool IsLocal(DWORD ip, const Adapter* a, int n) {
    for (int i = 0; i < n; ++i)
        if (a[i].ip == ip) return true;
    return false;
}

// Broadcast targets, refreshed by the adapter thread at most every 5 s.
SRWLOCK g_bcLock = SRWLOCK_INIT;
DWORD g_bcast[16];
int g_bcastN = 0;
volatile DWORD g_bcastTick = 0;
volatile LONG g_refreshWanted = 0;
HANDLE g_refreshEvent;

void RefreshBroadcasts(bool log) {
    Adapter a[32];
    int n = ListAdapters(a, 32);
    DWORD b[16];
    int m = 0;
    for (int i = 0; i < n; ++i) {
        if (!a[i].bcast) continue;
        bool dup = false;
        for (int k = 0; k < m; ++k) dup |= b[k] == a[i].bcast;
        if (!dup && m < 16) b[m++] = a[i].bcast;
    }
    AcquireSRWLockExclusive(&g_bcLock);
    bool changed = m != g_bcastN || memcmp(b, g_bcast, m * sizeof(DWORD)) != 0;
    memcpy(g_bcast, b, m * sizeof(DWORD));
    g_bcastN = m;
    ReleaseSRWLockExclusive(&g_bcLock);
    g_bcastTick = GetTickCount();
    if (!log && !changed) return;
    for (int i = 0; i < n; ++i) {
        char s1[16], s2[16];
        Log("Adapter %s: %s, broadcast %s%s", a[i].name, Ip(a[i].ip, s1), a[i].bcast ? Ip(a[i].bcast, s2) : "none",
            a[i].vpn == 1 ? " (ZeroTier)" : a[i].vpn == 2 ? " (Radmin)" : a[i].vpn == 3 ? " (Hamachi)" : "");
    }
    if (!n) Log("No network adapter with an IPv4 address is up");
}

DWORD WINAPI AdapterThread(void*) {
    RefreshBroadcasts(true);
    for (;;) {
        WaitForSingleObject(g_refreshEvent, INFINITE);
        RefreshBroadcasts(false);
        InterlockedExchange(&g_refreshWanted, 0);
    }
}

// ---------------------------------------------------------------------------------------------
// Bind address
// ---------------------------------------------------------------------------------------------
bool ParseIp(const char* s, DWORD* ip) {
    in_addr a;
    if (inet_pton(AF_INET, s, &a) != 1) return false;
    *ip = a.s_addr;
    return true;
}

// First hit wins: INI BindIP, SCC_BIND_IP, my_ip.txt, ZeroTier / Radmin / Hamachi adapter. 0 = every adapter.
// A configured address that isn't on an adapter of this PC is skipped (a stale my_ip.txt).
DWORD ChooseBindIp(const char** from) {
    Adapter a[32];
    int n = ListAdapters(a, 32);
    char s[16];
    DWORD ip;
    *from = "every adapter";
    if (!_stricmp(g_cfg.bindIp, "any")) return 0;
    struct Cand { const char* what; char v[64]; } c[3] = {{"BindIP", ""}, {"SCC_BIND_IP", ""}, {"my_ip.txt", ""}};
    strncpy_s(c[0].v, g_cfg.bindIp, _TRUNCATE);
    if (!GetEnvironmentVariableA("SCC_BIND_IP", c[1].v, sizeof(c[1].v))) c[1].v[0] = 0;
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%s\\my_ip.txt", g_exeDir);
    if (FILE* f = fopen(path, "r")) {
        if (!fgets(c[2].v, sizeof(c[2].v), f)) c[2].v[0] = 0;
        fclose(f);
    }
    for (Cand& k : c) {
        scc::Trim(k.v);
        if (!k.v[0]) continue;
        if (!ParseIp(k.v, &ip)) {
            Log("%s=%s is not an IPv4 address; ignored", k.what, k.v);
        } else if (!IsLocal(ip, a, n)) {
            Log("%s=%s is not an address of this PC (adapter down?); ignored", k.what, k.v);
        } else {
            *from = k.what;
            return ip;
        }
    }
    for (int rank = 1; rank <= 3; ++rank)
        for (int i = 0; i < n; ++i)
            if (a[i].vpn == rank) {
                *from = rank == 1 ? "ZeroTier adapter" : rank == 2 ? "Radmin adapter" : "Hamachi adapter";
                Log("Auto: %s %s (%s)", *from, Ip(a[i].ip, s), a[i].name);
                return a[i].ip;
            }
    return 0;
}

// ---------------------------------------------------------------------------------------------
// LAN sockets (port 46000)
// ---------------------------------------------------------------------------------------------
struct LanSock {
    SOCKET s;
    DWORD bound;  // the address we bound it to, 0 = INADDR_ANY
};
SRWLOCK g_sockLock = SRWLOCK_INIT;
LanSock g_socks[16];
int g_sockN = 0;

void TrackSock(SOCKET s, DWORD bound) {
    AcquireSRWLockExclusive(&g_sockLock);
    int i = 0;
    while (i < g_sockN && g_socks[i].s != s) ++i;
    if (i == g_sockN && g_sockN < 16) ++g_sockN;
    if (i < 16) g_socks[i] = {s, bound};
    ReleaseSRWLockExclusive(&g_sockLock);
}

void ForgetSock(SOCKET s) {
    AcquireSRWLockExclusive(&g_sockLock);
    for (int i = 0; i < g_sockN; ++i)
        if (g_socks[i].s == s) g_socks[i] = g_socks[--g_sockN];
    ReleaseSRWLockExclusive(&g_sockLock);
}

// -1 = not a LAN socket, else the address it is bound to.
long long LanBound(SOCKET s) {
    long long r = -1;
    AcquireSRWLockShared(&g_sockLock);
    for (int i = 0; i < g_sockN; ++i)
        if (g_socks[i].s == s) r = g_socks[i].bound;
    ReleaseSRWLockShared(&g_sockLock);
    return r;
}

bool IsUdp(SOCKET s) {
    int type = 0, len = sizeof(type);
    return getsockopt(s, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&type), &len) == 0 && type == SOCK_DGRAM;
}

void SetRecvBuf(SOCKET s, u_short port) {
    int kb = g_cfg.recvBufKB;
    if (kb <= 0) return;
    int want = kb * 1024, have = 0, len = sizeof(have);
    getsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<char*>(&have), &len);
    if (have >= want) return;
    if (setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&want), sizeof(want)) == 0)
        Log("UDP %u: receive buffer %d -> %d KB", port, have / 1024, kb);
    else
        Log("UDP %u: SO_RCVBUF %d KB failed (%d)", port, kb, WSAGetLastError());
}

using BindFn = int(WSAAPI*)(SOCKET, const sockaddr*, int);
using ConnectFn = int(WSAAPI*)(SOCKET, const sockaddr*, int);
using CloseFn = int(WSAAPI*)(SOCKET);
using SendToFn = int(WSAAPI*)(SOCKET, const char*, int, int, const sockaddr*, int);
using RecvFromFn = int(WSAAPI*)(SOCKET, char*, int, int, sockaddr*, int*);
BindFn g_realBind;
ConnectFn g_realConnect;
CloseFn g_realClose;

int WSAAPI Hook_bind(SOCKET s, const sockaddr* name, int len) {
    if (Yielding() || !name || len < (int)sizeof(sockaddr_in) || name->sa_family != AF_INET) return g_realBind(s, name, len);
    const sockaddr_in* in = reinterpret_cast<const sockaddr_in*>(name);
    u_short port = ntohs(in->sin_port);
    if ((port != kLanPort && port != kGamePort) || !IsUdp(s)) return g_realBind(s, name, len);
    SetRecvBuf(s, port);
    if (port != kLanPort) return g_realBind(s, name, len);
    char b[16];
    if (in->sin_addr.s_addr == INADDR_ANY) {
        const char* from;
        DWORD ip = ChooseBindIp(&from);
        if (ip) {
            sockaddr_in a = *in;
            a.sin_addr.s_addr = ip;
            int r = g_realBind(s, reinterpret_cast<const sockaddr*>(&a), sizeof(a));
            int err = WSAGetLastError();
            if (r == 0) {
                TrackSock(s, ip);
                Log("UDP 46000 bound to %s (%s): LAN search on that network only", Ip(ip, b), from);
                WSASetLastError(err);
                return r;
            }
            Log("UDP 46000: bind to %s (%s) failed (%d); every adapter instead", Ip(ip, b), from, err);
        }
    }
    int r = g_realBind(s, name, len);
    int err = WSAGetLastError();
    TrackSock(s, in->sin_addr.s_addr);
    Log("UDP 46000 bound to %s%s", Ip(in->sin_addr.s_addr, b),
        in->sin_addr.s_addr == INADDR_ANY && g_cfg.allAdapters ? ": LAN search on every adapter" : "");
    if (r) Log("UDP 46000: the game's bind failed (%d)", err);
    WSASetLastError(err);
    return r;
}

int WSAAPI Hook_closesocket(SOCKET s) {
    ForgetSock(s);
    return g_realClose(s);
}

// ---------------------------------------------------------------------------------------------
// Matchmaking config server
// ---------------------------------------------------------------------------------------------
const char kLocalHost[] = "127.0.0.1";
const char kBody[] =
    "<RESPONSE xmlns=\"\">"
    "<AuthenticationServer><VALUE>lb-agora.ubisoft.com:3081</VALUE></AuthenticationServer>"
    "<CreateAccount><VALUE>https://secure.ubi.com/login/CreateUser.aspx?lang=%s</VALUE></CreateAccount>"
    "<LobbyServer><VALUE>lb-lsg-prod.ubisoft.com:3105</VALUE></LobbyServer>"
    "<MmpTitleId><VALUE>0xA004</VALUE></MmpTitleId>"
    "<SandboxUrl><VALUE>prudp:/address=lb-rdv-as-prod01.ubisoft.com;port=23931</VALUE></SandboxUrl>"
    "<SandboxUrlWS><VALUE>ne1-z3-as-rdv03.ubisoft.com:23930</VALUE></SandboxUrlWS>"
    "<SerialName><VALUE>SPLINTERCELL5PC</VALUE></SerialName>"
    "<uplay_DownloadServiceUrl><VALUE>https://secure.ubi.com/UplayServices/UplayFacade/DownloadServicesRESTXML.svc/REST/XML/?url=</VALUE></uplay_DownloadServiceUrl>"
    "<uplay_DynContentBaseUrl><VALUE>http://static8.cdn.ubi.com/u/Uplay/</VALUE></uplay_DynContentBaseUrl>"
    "<uplay_DynContentSecureBaseUrl><VALUE>http://static8.cdn.ubi.com/</VALUE></uplay_DynContentSecureBaseUrl>"
    "<uplay_PackageBaseUrl><VALUE>http://static8.cdn.ubi.com/u/Uplay/Packages/1.0.1/</VALUE></uplay_PackageBaseUrl>"
    "<uplay_WebServiceBaseUrl><VALUE>https://secure.ubi.com/UplayServices/UplayFacade/ProfileServicesFacadeRESTXML.svc/REST/</VALUE></uplay_WebServiceBaseUrl>"
    "</RESPONSE>";

enum { SRV_NONE, SRV_STARTING, SRV_READY, SRV_FAILED };
volatile LONG g_srvState = SRV_NONE;
u_short g_srvPort = 0;  // host order
HANDLE g_srvReady;

void Serve(SOCKET c) {
    DWORD ms = 3000;
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ms), sizeof(ms));
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&ms), sizeof(ms));
    char req[4096];
    int got = 0;
    while (got < (int)sizeof(req) - 1) {
        int r = recv(c, req + got, (int)sizeof(req) - 1 - got, 0);
        if (r <= 0) break;
        got += r;
        req[got] = 0;
        if (strstr(req, "\r\n\r\n")) break;
    }
    req[got] = 0;
    if (char* e = strstr(req, "\r\n")) *e = 0;
    if (strncmp(req, "GET ", 4) != 0) {
        Log("Config server: unexpected request \"%.80s\" (%d bytes); not answered", req, got);
        return;
    }
    char head[256];
    int hn = snprintf(head, sizeof(head),
                      "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %u\r\n"
                      "Connection: close\r\n\r\n",
                      (unsigned)(sizeof(kBody) - 1));
    bool ok = send(c, head, hn, 0) == hn && send(c, kBody, (int)sizeof(kBody) - 1, 0) == (int)sizeof(kBody) - 1;
    Log("Config server: %.100s -> %s", req, ok ? "200 OK" : "send failed");
    shutdown(c, SD_SEND);
}

DWORD WINAPI ServerThread(void*) {
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);  // our own reference: the game may WSACleanup before the LAN menu
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int alen = sizeof(a);
    if (l == INVALID_SOCKET || bind(l, reinterpret_cast<sockaddr*>(&a), sizeof(a)) || listen(l, 8) ||
        getsockname(l, reinterpret_cast<sockaddr*>(&a), &alen)) {
        Log("Config server: can't listen on 127.0.0.1 (%d); the LAN menu won't open", WSAGetLastError());
        InterlockedExchange(&g_srvState, SRV_FAILED);
        SetEvent(g_srvReady);
        return 0;
    }
    g_srvPort = ntohs(a.sin_port);
    InterlockedExchange(&g_srvState, SRV_READY);
    SetEvent(g_srvReady);
    Log("Config server: listening on 127.0.0.1:%u", g_srvPort);
    for (int fails = 0;;) {
        SOCKET c = accept(l, nullptr, nullptr);
        if (c == INVALID_SOCKET) {
            if (++fails % 100 == 1) Log("Config server: accept failed (%d)", WSAGetLastError());
            Sleep(100);
            continue;
        }
        fails = 0;
        Serve(c);
        closesocket(c);
    }
}

bool EnsureServer() {
    if (InterlockedCompareExchange(&g_srvState, SRV_STARTING, SRV_NONE) == SRV_NONE) {
        HANDLE t = CreateThread(nullptr, 0, ServerThread, nullptr, 0, nullptr);
        if (t) {
            CloseHandle(t);
        } else {
            InterlockedExchange(&g_srvState, SRV_FAILED);
            SetEvent(g_srvReady);
        }
    }
    WaitForSingleObject(g_srvReady, 5000);
    return g_srvState == SRV_READY;
}

int WSAAPI Hook_connect(SOCKET s, const sockaddr* name, int len) {
    if (!g_cfg.configServer || Yielding() || !name || len < (int)sizeof(sockaddr_in) || name->sa_family != AF_INET ||
        ntohs(reinterpret_cast<const sockaddr_in*>(name)->sin_port) != kConfigPort)
        return g_realConnect(s, name, len);
    char b[16];
    DWORD was = reinterpret_cast<const sockaddr_in*>(name)->sin_addr.s_addr;
    if (!EnsureServer()) {
        Log("connect %s:3074 refused: config server not running", Ip(was, b));
        WSASetLastError(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    sockaddr_in a = *reinterpret_cast<const sockaddr_in*>(name);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(g_srvPort);
    BOOL nd = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nd), sizeof(nd));
    int r = g_realConnect(s, reinterpret_cast<const sockaddr*>(&a), sizeof(a));
    int err = WSAGetLastError();  // the game checks it (WSAEWOULDBLOCK on a non-blocking socket)
    Log("connect %s:3074 -> 127.0.0.1:%u (%s)", Ip(was, b), g_srvPort,
        r == 0 ? "connected" : err == WSAEWOULDBLOCK ? "pending" : "failed");
    WSASetLastError(err);
    return r;
}

// ---------------------------------------------------------------------------------------------
// Broadcast (call site in LANMessageManager::broadcastMessage)
// ---------------------------------------------------------------------------------------------
int WSAAPI Hook_bcast(SOCKET s, const char* buf, int len, int flags, const sockaddr* to, int tolen) {
    SendToFn real = *reinterpret_cast<SendToFn*>(IAT_sendto);
    if (!g_cfg.allAdapters || Yielding() || !to || tolen < (int)sizeof(sockaddr_in) || to->sa_family != AF_INET ||
        reinterpret_cast<const sockaddr_in*>(to)->sin_addr.s_addr != INADDR_BROADCAST || LanBound(s) > 0)
        return real(s, buf, len, flags, to, tolen);
    DWORD now = GetTickCount();
    if (now - g_bcastTick >= 5000 && !InterlockedExchange(&g_refreshWanted, 1)) SetEvent(g_refreshEvent);
    DWORD b[16];
    AcquireSRWLockShared(&g_bcLock);
    int n = g_bcastN;
    memcpy(b, g_bcast, n * sizeof(DWORD));
    ReleaseSRWLockShared(&g_bcLock);
    sockaddr_in a = *reinterpret_cast<const sockaddr_in*>(to);
    int last = SOCKET_ERROR, sent = 0;
    for (int i = 0; i < n; ++i) {
        a.sin_addr.s_addr = b[i];
        int r = real(s, buf, len, flags, reinterpret_cast<const sockaddr*>(&a), sizeof(a));
        if (r != SOCKET_ERROR) {
            last = r;
            ++sent;
        }
    }
    static volatile LONG logged = 0;
    if (sent) {
        if (InterlockedIncrement(&logged) <= 3) Log("LAN broadcast (%d bytes) sent to %d adapter(s)", len, sent);
        WSASetLastError(0);
        return last;
    }
    return real(s, buf, len, flags, to, tolen);
}

// ---------------------------------------------------------------------------------------------
// Receive: source address per thread, duplicate drop, host address rewrite
// ---------------------------------------------------------------------------------------------
thread_local bool t_inRecv = false;  // inside the LAN receive handler (0xBFC553)
thread_local bool t_haveFrom = false;
thread_local DWORD t_from = 0;

struct Seen {
    SOCKET s;
    DWORD ip, tick;
    u_short port;
    int len;
    unsigned long long hash;
};
Seen g_seen[32];
int g_seenNext = 0;
SRWLOCK g_seenLock = SRWLOCK_INIT;

unsigned long long Fnv(const char* p, int n) {
    unsigned long long h = 1469598103934665603ull;
    for (int i = 0; i < n; ++i) h = (h ^ (BYTE)p[i]) * 1099511628211ull;
    return h;
}

// Same socket, source and payload within 250 ms (one message sent to two broadcast addresses).
bool Duplicate(SOCKET s, const sockaddr_in* from, const char* buf, int len) {
    unsigned long long h = Fnv(buf, len);
    DWORD now = GetTickCount();
    bool dup = false;
    AcquireSRWLockExclusive(&g_seenLock);
    for (const Seen& e : g_seen)
        if (e.tick && now - e.tick < 250 && e.s == s && e.ip == from->sin_addr.s_addr && e.port == from->sin_port &&
            e.len == len && e.hash == h)
            dup = true;
    if (!dup) {
        g_seen[g_seenNext] = {s, from->sin_addr.s_addr, now ? now : 1, from->sin_port, len, h};
        g_seenNext = (g_seenNext + 1) % 32;
    }
    ReleaseSRWLockExclusive(&g_seenLock);
    return dup;
}

int WSAAPI Hook_recv(SOCKET s, char* buf, int len, int flags, sockaddr* from, int* fromlen) {
    RecvFromFn real = *reinterpret_cast<RecvFromFn*>(IAT_recvfrom);
    t_haveFrom = false;
    int r = real(s, buf, len, flags, from, fromlen);
    int err = WSAGetLastError();
    if (r <= 0 || !from || !fromlen || *fromlen < (int)sizeof(sockaddr_in) || from->sa_family != AF_INET || Yielding()) {
        WSASetLastError(err);
        return r;
    }
    const sockaddr_in* in = reinterpret_cast<const sockaddr_in*>(from);
    t_from = in->sin_addr.s_addr;
    t_haveFrom = true;
    if (g_cfg.allAdapters && LanBound(s) <= 0 && Duplicate(s, in, buf, r)) {
        memset(buf, 0, r);  // an all-zero message is ignored; the call's result stays the same
        t_haveFrom = false;
    }
    WSASetLastError(err);
    return r;
}

using RecvHandlerFn = void(__thiscall*)(void*);
using DeserFn = bool(__thiscall*)(void*, void*);

void __fastcall Hook_RecvHandler(void* self) {
    t_inRecv = true;
    t_haveFrom = false;
    reinterpret_cast<RecvHandlerFn>(FN_Recv)(self);
    t_inRecv = false;
    t_haveFrom = false;
}

DWORD g_lastHost = 0;
int g_rewrites = 0;

void RewriteHost(BYTE* info, DWORD src) {
    char b1[16], b2[16];
    DWORD n = 0, first = 0, extra = 0;
    __try {
        n = *reinterpret_cast<DWORD*>(info + 0x10);
        BYTE* list = *reinterpret_cast<BYTE**>(info + 0x14);
        if (!n || n > 32 || !list) return;
        first = *reinterpret_cast<DWORD*>(list);
        extra = *reinterpret_cast<DWORD*>(info + 0x1C);
        for (DWORD i = 0; i < n; ++i) *reinterpret_cast<DWORD*>(list + 8 * i) = src;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return;
    }
    if (src != g_lastHost || ++g_rewrites % 200 == 0) {
        g_lastHost = src;
        char b3[16];
        Log("Session reply from %s: %lu host address(es), first %s, extra %s -> all %s", Ip(src, b3), n, Ip(first, b1),
            Ip(extra, b2), b3);
    }
}

bool __fastcall Hook_Deser(BYTE* info, void*, void* stream) {
    bool ok = reinterpret_cast<DeserFn>(FN_Deser)(info, stream);
    if (ok && t_inRecv && t_haveFrom && g_cfg.fixHost && !Yielding()) {
        DWORD src = t_from;
        if (src && src != INADDR_BROADCAST) RewriteHost(info, src);
    }
    return ok;
}

// ---------------------------------------------------------------------------------------------
// Agora log
// ---------------------------------------------------------------------------------------------
using OsLogFn = void(__cdecl*)(void*, int, const char*, const char*, int, void*);
OsLogFn g_osLogTramp;

void __cdecl Hook_OsLog(void* cat, int level, const char* file, const char* func, int line, void* msg) {
    char text[512] = "";
    char fn[128] = "";
    __try {
        if (msg) {
            const BYTE* rep = *reinterpret_cast<BYTE* const*>(static_cast<BYTE*>(msg) + 4);
            int len = rep ? *reinterpret_cast<const int*>(rep + 4) : 0;
            if (len > (int)sizeof(text) - 1) len = (int)sizeof(text) - 1;
            if (len > 0) memcpy(text, rep + 12, len);
            if (len > 0) text[len] = 0;
        }
        if (func) strncpy_s(fn, func, _TRUNCATE);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    for (char* p = text; *p; ++p)
        if (*p == '\r' || *p == '\n') *p = ' ';
    Log("Agora %d %s:%d %s", level, fn, line, text);
    g_osLogTramp(cat, level, file, func, line, msg);
}

// ---------------------------------------------------------------------------------------------
// Patching
// ---------------------------------------------------------------------------------------------
bool PatchIat(DWORD slot, void* hook, void** real) {
    auto p = reinterpret_cast<void**>(slot);
    DWORD old;
    if (!VirtualProtect(p, 4, PAGE_READWRITE, &old)) return false;
    *real = *p;
    *p = hook;
    VirtualProtect(p, 4, old, &old);
    return true;
}

// op E8/E9 rel32 at `at`, padded with NOPs to `len`.
bool PutJump(DWORD at, BYTE op, const void* to, int len) {
    BYTE b[8] = {op, 0, 0, 0, 0, 0x90, 0x90, 0x90};
    DWORD rel = reinterpret_cast<DWORD>(to) - (at + 5);
    memcpy(b + 1, &rel, 4);
    return WriteCode(at, b, len);
}

// Replaces `call [IAT]` (FF 15 slot) at `at`.
bool HookIatCall(DWORD at, DWORD slot, void* fn, const char* what) {
    BYTE want[6] = {0xFF, 0x15};
    memcpy(want + 2, &slot, 4);
    if (memcmp(reinterpret_cast<void*>(at), want, 6) != 0) {
        Log("%s: bytes at %08lX differ; not hooked", what, at);
        return false;
    }
    return PutJump(at, 0xE8, fn, 6);
}

// Replaces `call target` (E8 rel32) at `at`.
bool HookRelCall(DWORD at, DWORD target, void* fn, const char* what) {
    BYTE* p = reinterpret_cast<BYTE*>(at);
    if (p[0] != 0xE8 || at + 5 + *reinterpret_cast<DWORD*>(p + 1) != target) {
        Log("%s: call at %08lX doesn't go to %08lX; not hooked", what, at, target);
        return false;
    }
    return PutJump(at, 0xE8, fn, 5);
}

}  // namespace

// [esi+0Ch] is the capture interface the destructor releases; it stays garbage when the capture
// device can't be created (no microphone).
__declspec(naked) void Stub_DSound() {
    __asm {
        mov dword ptr [esi + 20h], ebx
        mov dword ptr [esi + 1Ch], ebx
        mov dword ptr [esi + 0Ch], 0
        jmp dword ptr [g_dsCont]
    }
}

// mov ecx,[edi+24h]; mov edx,[ecx] with a null check; null -> *[esp+20h] = 0, return 0.
__declspec(naked) void Stub_NullState() {
    __asm {
        mov ecx, dword ptr [edi + 24h]
        test ecx, ecx
        jz null_state
        mov edx, dword ptr [ecx]
        jmp dword ptr [g_ncCont]
    null_state:
        pushad
        call NoteNullState
        popad
        mov eax, dword ptr [esp + 20h]
        mov dword ptr [eax], 0
        xor eax, eax
        pop edi
        add esp, 14h
        ret 0Ch
    }
}

volatile LONG g_nullHits = 0;
void __cdecl NoteNullState() {
    LONG n = InterlockedIncrement(&g_nullHits);
    if (n <= 5 || n % 100 == 0) Log("Null state pointer at 0x%08lX caught (%ld so far)", VA_NullState, n);
}

namespace {

void InstallCrashFixes() {
    if (CheckBytes(VA_DSound - 14, "88 5E 25 89 5E 10 89 18 89 5E 14 88 5E 24 89 5E 20 89 5E 1C E8 ? ? ? ? 3B C3 7C ? 53 8D 4E 0C 51 53 E8 ? ? ? ? 3B C3 7C ?") &&
        PutJump(VA_DSound, 0xE9, reinterpret_cast<void*>(&Stub_DSound), 6))
        Log("Crash fix: DSoundSource capture pointer cleared (0x%08lX)", VA_DSound);
    else
        Log("Crash fix: DSoundSource bytes differ; not applied");
    if (CheckBytes(VA_NullState - 0x34, "8B 47 04 83 F8 02 75 16 8B 44 24 20") && CheckBytes(VA_NullState, "8B 4F 24 8B 11 8B 42 40 53") &&
        PutJump(VA_NullState, 0xE9, reinterpret_cast<void*>(&Stub_NullState), 5))
        Log("Crash fix: null check at 0x%08lX", VA_NullState);
    else
        Log("Crash fix: 0x%08lX bytes differ; not applied", VA_NullState);
}

void InstallAgoraLog() {
    if (!CheckBytes(FN_OsLog, "55 8B EC 51 53 56 57 E8 ? ? ? ? 8B 70 34 83 C0 2C 33 DB") ||
        !CheckBytes(FN_LogLevel, "E8 AB FE FF FF 8B 40 28 C3")) {
        Log("Agora log: bytes differ; off");
        return;
    }
    BYTE* t = static_cast<BYTE*>(VirtualAlloc(nullptr, 16, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!t) return;
    memcpy(t, reinterpret_cast<void*>(FN_OsLog), 5);  // push ebp; mov ebp,esp; push ecx; push ebx
    t[5] = 0xE9;
    DWORD rel = (FN_OsLog + 5) - (reinterpret_cast<DWORD>(t) + 10);
    memcpy(t + 6, &rel, 4);
    g_osLogTramp = reinterpret_cast<OsLogFn>(t);
    static const BYTE kLevel0[] = {0x33, 0xC0, 0xC3};  // xor eax,eax; ret
    if (PutJump(FN_OsLog, 0xE9, reinterpret_cast<void*>(&Hook_OsLog), 5) && WriteCode(FN_LogLevel, kLevel0, 3))
        Log("Agora log: on (every level)");
}

void InstallNetwork() {
    if (g_cfg.configServer) {
        bool a = CheckBytes(VA_HostPush1, SIG_HostPush1) && CheckBytes(VA_HostPush2, SIG_HostPush2) &&
                 !strcmp(reinterpret_cast<const char*>(VA_HostStr), "gconnect.ubi.com");
        DWORD p = reinterpret_cast<DWORD>(kLocalHost);
        if (a && WriteCode(VA_HostPush1 + 1, &p, 4) && WriteCode(VA_HostPush2 + 1, &p, 4))
            Log("Config host: gconnect.ubi.com -> 127.0.0.1 (no DNS lookup)");
        else
            Log("Config host: bytes differ; the game still looks up gconnect.ubi.com");
        void* real;
        if (PatchIat(IAT_connect, reinterpret_cast<void*>(&Hook_connect), &real)) g_realConnect = reinterpret_cast<ConnectFn>(real);
    }
    void* real;
    if (PatchIat(IAT_bind, reinterpret_cast<void*>(&Hook_bind), &real)) g_realBind = reinterpret_cast<BindFn>(real);
    if (PatchIat(IAT_closesocket, reinterpret_cast<void*>(&Hook_closesocket), &real))
        g_realClose = reinterpret_cast<CloseFn>(real);
    bool ok = HookIatCall(VA_Bcast, IAT_sendto, reinterpret_cast<void*>(&Hook_bcast), "LAN broadcast");
    ok &= CheckBytes(VA_Recv - 8, "C7 44 24 24 10 00 00 00 FF 15 ? ? ? ? 8B F8 85 FF 74 05 83 FF FF") &&
          HookIatCall(VA_Recv, IAT_recvfrom, reinterpret_cast<void*>(&Hook_recv), "LAN receive");
    ok &= CheckBytes(FN_Deser, "6A 70 B8 ? ? ? ? E8 ? ? ? ? 8B F1 8B 7D 08 33 DB 43 53") &&
          HookRelCall(VA_RecvCall, FN_Recv, reinterpret_cast<void*>(&Hook_RecvHandler), "LAN receive handler") &&
          HookRelCall(VA_DeserCall, FN_Deser, reinterpret_cast<void*>(&Hook_Deser), "session info");
    Log("Network hooks %s", ok ? "installed" : "partly installed (see above)");
}

}  // namespace

// Re-reads the keys that can change while the game runs (AllAdapters, FixHostAddress).
extern "C" __declspec(dllexport) int __cdecl ConvictionReload() {
    if (!g_installed) return 1;
    ReadConfig(false);
    Log("Settings reloaded: AllAdapters=%d FixHostAddress=%d", (int)g_cfg.allAdapters, (int)g_cfg.fixHost);
    return 1;
}

#ifndef LAN_TEST
BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason != DLL_PROCESS_ATTACH) return TRUE;
    DisableThreadLibraryCalls(module);
    if (!scc::IsGameProcess()) return TRUE;
    InitializeCriticalSection(&scc::g_logLock);
    GetModuleFileNameA(module, g_dir, MAX_PATH);
    if (char* s = strrchr(g_dir, '\\')) *s = 0;
    scc::ExeDir(g_exeDir, MAX_PATH);
    snprintf(scc::g_ini, sizeof(scc::g_ini), "%s\\ConvictionLAN.ini", g_dir);
    ReadConfig(true);
    if (g_cfg.log) scc::g_log = scc::OpenLog(g_dir, "ConvictionLAN");
    Log("ConvictionLAN 1 loaded: Enabled=%d ConfigServer=%d BindIP=%s AllAdapters=%d FixHostAddress=%d RecvBufferKB=%d "
        "CrashFixes=%d AgoraLog=%d",
        g_cfg.enabled, g_cfg.configServer, g_cfg.bindIp[0] ? g_cfg.bindIp : "(auto)", (int)g_cfg.allAdapters,
        (int)g_cfg.fixHost, (int)g_cfg.recvBufKB, g_cfg.crashFixes, g_cfg.agoraLog);
    if (!g_cfg.enabled) return TRUE;

    auto nt = reinterpret_cast<IMAGE_NT_HEADERS*>(reinterpret_cast<BYTE*>(GetModuleHandleA(nullptr)) +
                                                  reinterpret_cast<IMAGE_DOS_HEADER*>(GetModuleHandleA(nullptr))->e_lfanew);
    const int build = reinterpret_cast<DWORD>(GetModuleHandleA(nullptr)) == 0x400000 ? scc::GameBuild() : scc::BUILD_UNKNOWN;
    if (build == scc::BUILD_UNKNOWN) {
        Log("Unknown game build (timestamp %08lX, size %lX); nothing patched", nt->FileHeader.TimeDateStamp,
            nt->OptionalHeader.SizeOfImage);
        return TRUE;
    }
    Log("Game build: %s", scc::BuildName(build));
    if (build == scc::BUILD_UBI2015) UseUbiAddresses();
    HMODULE pin;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                       reinterpret_cast<LPCSTR>(&ConvictionReload), &pin);

    const char* other = scc::DoneByOther(scc::Job::LanNetwork);
    if (other) {
        Log("%s found: its LAN code is used; ConvictionLAN networking off. Remove one of the two LAN fixes.", other);
    } else {
        char why[96];
        if (scc::SystemDetectionReplaced(why, sizeof(why)) == 1)
            Log("systemdetection.dll is not the game's own (%s) but doesn't look like a LAN fix", why);
    }
    g_yield = other != nullptr;

    if (g_cfg.crashFixes) InstallCrashFixes();
    if (!g_yield) {
        g_srvReady = CreateEventA(nullptr, TRUE, FALSE, nullptr);
        g_refreshEvent = CreateEventA(nullptr, FALSE, FALSE, nullptr);
        if (g_cfg.agoraLog) InstallAgoraLog();
        InstallNetwork();
        if (HANDLE t = CreateThread(nullptr, 0, AdapterThread, nullptr, 0, nullptr)) CloseHandle(t);
    }
    g_installed = true;
    return TRUE;
}
#endif  // LAN_TEST
