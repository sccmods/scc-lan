// Out-of-game test of ConvictionLAN's pieces that don't need the game: third-party detection, bind
// address choice, the config server, the connect redirect, duplicate drop and the host address rewrite.
// Runs from its own folder (out\obj\LAN-tests): systemdetection.dll / my_ip.txt are written there.
#define LAN_TEST
#include "../src/ConvictionLAN.cpp"

static int g_pass = 0, g_fail = 0;
static void Check(bool ok, const char* what) {
    printf("  %s %s\n", ok ? "ok  " : "FAIL", what);
    ok ? ++g_pass : ++g_fail;
}

static void WriteText(const char* path, const char* text) {
    FILE* f = fopen(path, "wb");
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

static bool CopyTo(const char* from, const char* to) { return CopyFileA(from, to, FALSE) != 0; }

int main(int argc, char** argv) {
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
    scc::ExeDir(g_exeDir, MAX_PATH);
    strcpy_s(g_dir, g_exeDir);
    InitializeCriticalSection(&scc::g_logLock);
    scc::g_log = stdout;
    char p[MAX_PATH], why[96];

    // systemdetection.dll: missing, a winsock-importing DLL (this test's own ws2_32 user), a plain DLL
    snprintf(p, sizeof(p), "%s\\systemdetection.dll", g_exeDir);
    DeleteFileA(p);
    Check(scc::SystemDetectionReplaced(why, sizeof(why)) == 0, "no systemdetection.dll = original");
    if (argc > 1 && CopyTo(argv[1], p)) {
        int r = scc::SystemDetectionReplaced(why, sizeof(why));
        printf("    %s\n", why);
        Check(r == 2, "DLL importing ws2_32 = network fix");
    }
    char k32[MAX_PATH];
    GetSystemDirectoryA(k32, MAX_PATH);
    strcat_s(k32, "\\version.dll");
    if (CopyTo(k32, p)) {
        int r = scc::SystemDetectionReplaced(why, sizeof(why));
        printf("    %s\n", why);
        Check(r == 1, "other DLL = replaced, not a network fix");
    }
    DeleteFileA(p);

    // Bind address
    Adapter a[32];
    int n = ListAdapters(a, 32);
    Check(n > 0, "at least one adapter");
    const char* from;
    snprintf(p, sizeof(p), "%s\\my_ip.txt", g_exeDir);
    WriteText(p, "203.0.113.77\r\n");
    DWORD ip = ChooseBindIp(&from);
    Check(ip != inet_addr("203.0.113.77"), "my_ip.txt with a foreign address is ignored");
    if (n) {
        char s[32];
        snprintf(s, sizeof(s), "%s \r\n", Ip(a[0].ip, s));
        WriteText(p, s);
        ip = ChooseBindIp(&from);
        Check(ip == a[0].ip && !strcmp(from, "my_ip.txt"), "my_ip.txt with a local address wins over auto");
        strcpy_s(g_cfg.bindIp, "any");
        Check(ChooseBindIp(&from) == 0, "BindIP=any = every adapter");
        g_cfg.bindIp[0] = 0;
    }
    DeleteFileA(p);

    // Config server through the connect hook, on a non-blocking socket like the game's
    g_srvReady = CreateEventA(nullptr, TRUE, FALSE, nullptr);
    g_realConnect = connect;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    sockaddr_in to = {};
    to.sin_family = AF_INET;
    to.sin_port = htons(3074);
    to.sin_addr.s_addr = inet_addr("198.51.100.1");
    int r = Hook_connect(s, reinterpret_cast<sockaddr*>(&to), sizeof(to));
    int err = WSAGetLastError();
    Check(r == 0 || err == WSAEWOULDBLOCK, "connect to x:3074 redirected (WSAEWOULDBLOCK kept)");
    fd_set wr;
    FD_ZERO(&wr);
    FD_SET(s, &wr);
    timeval tv = {3, 0};
    Check(select(0, nullptr, &wr, nullptr, &tv) == 1, "redirected connect completes");
    nb = 0;
    ioctlsocket(s, FIONBIO, &nb);
    const char req[] = "GET /MatchMakingConfig.aspx?action=g_mmc&gid=&locale=&format=xml HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    send(s, req, (int)sizeof(req) - 1, 0);
    static char resp[8192];
    int got = 0;
    for (int q; (q = recv(s, resp + got, (int)sizeof(resp) - 1 - got, 0)) > 0;) got += q;
    resp[got] = 0;
    closesocket(s);
    const char* body = strstr(resp, "\r\n\r\n");
    const char* cl = strstr(resp, "Content-Length: ");
    Check(!strncmp(resp, "HTTP/1.1 200 OK\r\n", 17), "200 OK");
    Check(body && cl && atoi(cl + 16) == (int)strlen(body + 4), "Content-Length matches the body");
    Check(body && !strncmp(body + 4, "<RESPONSE xmlns=\"\"><AuthenticationServer><VALUE>lb-agora", 56) &&
              strstr(body, "<SerialName><VALUE>SPLINTERCELL5PC</VALUE></SerialName>") &&
              !strcmp(body + strlen(body) - 11, "</RESPONSE>"),
          "XML body");

    // Duplicate drop
    sockaddr_in src = {};
    src.sin_family = AF_INET;
    src.sin_addr.s_addr = inet_addr("10.147.17.5");
    src.sin_port = htons(46000);
    const char msg[] = "agora-message";
    Check(!Duplicate(1, &src, msg, 13), "first datagram passes");
    Check(Duplicate(1, &src, msg, 13), "same datagram within 250 ms dropped");
    Check(!Duplicate(2, &src, msg, 13), "other socket passes");
    Sleep(300);
    Check(!Duplicate(1, &src, msg, 13), "same datagram after 250 ms passes (retry)");

    // Host address rewrite: {ip, port} entries, count +0x10, list +0x14
    BYTE info[0x40] = {};
    DWORD list[6] = {inet_addr("192.168.56.1"), 9103, inet_addr("127.0.0.1"), 9103, inet_addr("10.0.0.2"), 9200};
    *reinterpret_cast<DWORD*>(info + 0x10) = 3;
    *reinterpret_cast<DWORD**>(info + 0x14) = list;
    RewriteHost(info, src.sin_addr.s_addr);
    Check(list[0] == src.sin_addr.s_addr && list[2] == src.sin_addr.s_addr && list[4] == src.sin_addr.s_addr,
          "every host address = sender");
    Check(list[1] == 9103 && list[5] == 9200, "ports kept");
    *reinterpret_cast<DWORD*>(info + 0x10) = 1000;
    RewriteHost(info, 0x01020304);
    Check(list[0] == src.sin_addr.s_addr, "absurd count left alone");

    printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
