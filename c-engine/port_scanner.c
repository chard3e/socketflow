#include "network_engine.h"

TaramaSonucu port_tara(const char *hedef_ip, int baslangic,
                        int bitis, int timeout_ms) {
    TaramaSonucu sonuc = {0};

    WSADATA wsa;
    WSAStartup(MAKEWORD(2,2), &wsa);

    int idx = 0;
    for (int port = baslangic; port <= bitis && idx < 1024; port++) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
        if (s == INVALID_SOCKET) continue;

        u_long mod = 1;
        ioctlsocket(s, FIONBIO, &mod);

        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET;
        addr.sin_port   = htons(port);
        inet_pton(AF_INET, hedef_ip, &addr.sin_addr);

        connect(s, (struct sockaddr*)&addr, sizeof(addr));

        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(s, &wfds);

        struct timeval tv;
        tv.tv_sec  = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;

        int acik = 0;
        if (select(0, NULL, &wfds, NULL, &tv) > 0) {
            int hata = 0, hlen = sizeof(hata);
            getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&hata, &hlen);
            acik = (hata == 0) ? 1 : 0;
        }
        closesocket(s);

        sonuc.portlar[idx].port = port;
        sonuc.portlar[idx].acik = acik;
        strncpy(sonuc.portlar[idx].servis,
                port_servis_adi(port),
                sizeof(sonuc.portlar[idx].servis) - 1);
        if (acik) sonuc.acik_sayisi++;
        idx++;
    }

    sonuc.toplam = idx;
    return sonuc;
}