#include "network_engine.h"

static int wsa_baslat() {
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2,2), &wsa);
}

int tcp_sunucu_baslat(TcpBaglanti *sunucu, int port) {
    wsa_baslat();

    sunucu->socket_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (sunucu->socket_fd == INVALID_SOCKET) {
        printf("[TCP SUNUCU] Soket olusturulamadi: %d\n", WSAGetLastError());
        return -1;
    }

    int opt = 1;
    setsockopt(sunucu->socket_fd, SOL_SOCKET, SO_REUSEADDR,
               (char*)&opt, sizeof(opt));

    struct sockaddr_in addr = {0};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons(port);

    if (bind(sunucu->socket_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        printf("[TCP SUNUCU] Bind hatasi: %d\n", WSAGetLastError());
        closesocket(sunucu->socket_fd);
        return -1;
    }

    if (listen(sunucu->socket_fd, 5) < 0) {
        printf("[TCP SUNUCU] Listen hatasi\n");
        closesocket(sunucu->socket_fd);
        return -1;
    }

    sunucu->port  = port;
    sunucu->bagli = 1;
    printf("[TCP SUNUCU] %d portunda dinleniyor\n", port);
    return 0;
}

int tcp_sunucu_kabul(TcpBaglanti *sunucu, TcpBaglanti *istemci) {
    struct sockaddr_in addr = {0};
    int len = sizeof(addr);

    istemci->socket_fd = accept(sunucu->socket_fd,
                                (struct sockaddr*)&addr, &len);
    if (istemci->socket_fd == INVALID_SOCKET) {
        printf("[TCP SUNUCU] Accept hatasi: %d\n", WSAGetLastError());
        return -1;
    }

    inet_ntop(AF_INET, &addr.sin_addr, istemci->ip, sizeof(istemci->ip));
    istemci->port  = ntohs(addr.sin_port);
    istemci->bagli = 1;
    printf("[TCP SUNUCU] Istemci kabul edildi: %s:%d\n",
           istemci->ip, istemci->port);
    return 0;
}

int tcp_gonder(TcpBaglanti *conn, const char *veri, int uzunluk) {
    int gonderilen = send(conn->socket_fd, veri, uzunluk, 0);
    if (gonderilen < 0)
        printf("[TCP] Gonderim hatasi: %d\n", WSAGetLastError());
    return gonderilen;
}

int tcp_al(TcpBaglanti *conn, char *buf, int buf_boyut) {
    int alinan = recv(conn->socket_fd, buf, buf_boyut - 1, 0);
    if (alinan > 0) buf[alinan] = '\0';
    return alinan;
}

void tcp_kapat(TcpBaglanti *conn) {
    if (conn->socket_fd != INVALID_SOCKET) {
        closesocket(conn->socket_fd);
        conn->socket_fd = INVALID_SOCKET;
        conn->bagli     = 0;
    }
}