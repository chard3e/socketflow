#include "network_engine.h"

HttpCevap http_get(const char *host, int port, const char *yol) {
    HttpCevap cevap = {0};

    WSADATA wsa;
    WSAStartup(MAKEWORD(2,2), &wsa);

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%d", port);

    if (getaddrinfo(host, port_str, &hints, &res) != 0) {
        snprintf(cevap.hata, sizeof(cevap.hata), "Host cozumlenemedi: %s", host);
        return cevap;
    }

    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(s, res->ai_addr, (int)res->ai_addrlen) < 0) {
        snprintf(cevap.hata, sizeof(cevap.hata), "Baglanti kurulamadi");
        closesocket(s);
        freeaddrinfo(res);
        return cevap;
    }
    freeaddrinfo(res);

    // Timeout ayarla
    DWORD to = 5000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&to, sizeof(to));

    // HTTP GET isteği gönder
    char istek[1024];
    snprintf(istek, sizeof(istek),
        "GET %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "User-Agent: SocketFlow/1.0\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n",
        yol, host);
    send(s, istek, (int)strlen(istek), 0);

    // Cevap al
    char buf[16384] = {0};
    int toplam = 0, alinan;
    while ((alinan = recv(s, buf + toplam,
                          sizeof(buf) - toplam - 1, 0)) > 0)
        toplam += alinan;
    buf[toplam] = '\0';
    closesocket(s);


    QueryPerformanceCounter(&t1);
    cevap.sure_ms = (long)((t1.QuadPart - t0.QuadPart)
                           * 1000 / freq.QuadPart);

    // Status line parse
    char *satir_sonu = strstr(buf, "\r\n");
    if (satir_sonu) {
        char sl[128] = {0};
        strncpy(sl, buf, satir_sonu - buf < 127 ? satir_sonu - buf : 127);
        sscanf(sl, "HTTP/%*s %d %63[^\r\n]",
               &cevap.durum_kodu, cevap.durum_mesaj);
    }

    // Header / gövde ayır
    char *govde_bas = strstr(buf, "\r\n\r\n");
    if (govde_bas) {
        int h_len = (int)(govde_bas - buf);
        strncpy(cevap.headerlar, buf,
                h_len < 4095 ? h_len : 4095);
        strncpy(cevap.govde, govde_bas + 4,
                sizeof(cevap.govde) - 1);
    }

    cevap.basarili = (cevap.durum_kodu > 0) ? 1 : 0;
    return cevap;
}