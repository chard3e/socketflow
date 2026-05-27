#include "network_engine.h"

int udp_gonderici_baslat(UdpSoket *s, const char *hedef_ip, int port) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2,2), &wsa);

    s->socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (s->socket_fd == INVALID_SOCKET) {
        printf("[UDP] Soket olusturulamadi\n");
        return -1;
    }

    s->hedef.sin_family = AF_INET;
    s->hedef.sin_port   = htons(port);
    inet_pton(AF_INET, hedef_ip, &s->hedef.sin_addr);
    s->port = port;

    printf("[UDP GONDERICI] Hedef: %s:%d\n", hedef_ip, port);
    return 0;
}

int udp_alici_baslat(UdpSoket *s, int port) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2,2), &wsa);

    s->socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (s->socket_fd == INVALID_SOCKET) return -1;

    struct sockaddr_in addr = {0};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons(port);

    if (bind(s->socket_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        printf("[UDP ALICI] Bind hatasi\n");
        return -1;
    }

    s->port = port;
    printf("[UDP ALICI] %d portunda dinleniyor\n", port);
    return 0;
}

int udp_gonder(UdpSoket *s, const char *veri, int uzunluk) {
    return sendto(s->socket_fd, veri, uzunluk, 0,
                  (struct sockaddr*)&s->hedef, sizeof(s->hedef));
}

int udp_al(UdpSoket *s, char *buf, int buf_boyut, char *kaynak_ip) {
    struct sockaddr_in gelen = {0};
    int len = sizeof(gelen);
    int n = recvfrom(s->socket_fd, buf, buf_boyut - 1, 0,
                     (struct sockaddr*)&gelen, &len);
    if (n > 0) {
        buf[n] = '\0';
        if (kaynak_ip)
            inet_ntop(AF_INET, &gelen.sin_addr, kaynak_ip, 64);
    }
    return n;
}

void udp_kapat(UdpSoket *s) {
    closesocket(s->socket_fd);
}