#include "network_engine.h"

const char *port_servis_adi(int port) {
    switch(port) {
        case 21:   return "FTP";
        case 22:   return "SSH";
        case 23:   return "Telnet";
        case 25:   return "SMTP";
        case 53:   return "DNS";
        case 80:   return "HTTP";
        case 110:  return "POP3";
        case 143:  return "IMAP";
        case 443:  return "HTTPS";
        case 3306: return "MySQL";
        case 3389: return "RDP";
        case 5432: return "PostgreSQL";
        case 8080: return "HTTP-Alt";
        case 8443: return "HTTPS-Alt";
        default:   return "Bilinmiyor";
    }
}

void bytes_hex_cevir(const unsigned char *veri, int uzunluk,
                     char *cikti, int maks) {
    int pos = 0;
    for (int i = 0; i < uzunluk && pos + 3 < maks; i++)
        pos += snprintf(cikti + pos, maks - pos, "%02X ", veri[i]);
    if (pos > 0) cikti[pos - 1] = '\0';
}

PingSonuC icmp_ping(const char *hedef, int deneme_sayisi) {
    PingSonuC sonuc = {0};
    strncpy(sonuc.hedef_ip, hedef, sizeof(sonuc.hedef_ip) - 1);

    WSADATA wsa;
    WSAStartup(MAKEWORD(2,2), &wsa);

    // Hostname → IP çözümleme
    struct sockaddr_in sa = {0};
    if (inet_pton(AF_INET, hedef, &sa.sin_addr) != 1) {
        struct addrinfo *res = NULL;
        if (getaddrinfo(hedef, NULL, NULL, &res) != 0) {
            snprintf(sonuc.hata, sizeof(sonuc.hata),
                     "Host cozumlenemedi: %s", hedef);
            return sonuc;
        }
        struct sockaddr_in *addr = (struct sockaddr_in*)res->ai_addr;
        inet_ntop(AF_INET, &addr->sin_addr,
                  sonuc.cozumlenen_ip, sizeof(sonuc.cozumlenen_ip));
        inet_pton(AF_INET, sonuc.cozumlenen_ip, &sa.sin_addr);
        freeaddrinfo(res);
    } else {
        strncpy(sonuc.cozumlenen_ip, hedef,
                sizeof(sonuc.cozumlenen_ip) - 1);
    }

    HANDLE hIcmp = IcmpCreateFile();
    if (hIcmp == INVALID_HANDLE_VALUE) {
        snprintf(sonuc.hata, sizeof(sonuc.hata),
                 "ICMP handle acilamadi (Yonetici yetkisi gerekiyor)");
        return sonuc;
    }

    char veri[] = "SocketFlow-Ping-Paketi!!";
    DWORD veri_boyut = (DWORD)strlen(veri);
    DWORD cevap_boyut = sizeof(ICMP_ECHO_REPLY) + veri_boyut + 8;
    LPVOID cevap_buf  = malloc(cevap_boyut);

    long toplam_sure = 0;
    int  basarili    = 0;

    for (int i = 0; i < deneme_sayisi; i++) {
        DWORD ret = IcmpSendEcho(
            hIcmp,
            sa.sin_addr.S_un.S_addr,
            veri, (WORD)veri_boyut,
            NULL, cevap_buf, cevap_boyut, 2000);

        if (ret > 0) {
            ICMP_ECHO_REPLY *cevap = (ICMP_ECHO_REPLY*)cevap_buf;
            if (cevap->Status == IP_SUCCESS) {
                toplam_sure += cevap->RoundTripTime;
                basarili++;
            }
        }
        if (i < deneme_sayisi - 1) Sleep(300);
    }

    free(cevap_buf);
    IcmpCloseHandle(hIcmp);

    if (basarili > 0) {
        sonuc.basarili = 1;
        sonuc.sure_ms  = toplam_sure / basarili;
    } else {
        snprintf(sonuc.hata, sizeof(sonuc.hata), "Host'a ulasilamadi");
    }

    return sonuc;
}