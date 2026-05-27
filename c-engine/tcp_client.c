#include "network_engine.h"

int tcp_istemci_baglan(TcpBaglanti *istemci, const char *ip, int port) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2,2), &wsa);

    istemci->socket_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (istemci->socket_fd == INVALID_SOCKET) {
        printf("[TCP ISTEMCI] Soket olusturulamadi\n");
        return -1;
    }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    inet_pton(AF_INET, ip, &addr.sin_addr);

    if (connect(istemci->socket_fd,
                (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        printf("[TCP ISTEMCI] Baglanti hatasi: %d\n", WSAGetLastError());
        closesocket(istemci->socket_fd);
        return -1;
    }

    strncpy(istemci->ip, ip, sizeof(istemci->ip) - 1);
    istemci->port  = port;
    istemci->bagli = 1;
    printf("[TCP ISTEMCI] %s:%d adresine baglandi\n", ip, port);
    return 0;
}