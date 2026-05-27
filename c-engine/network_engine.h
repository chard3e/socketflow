#ifndef NETWORK_ENGINE_H
#define NETWORK_ENGINE_H

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ── TCP ───────────────────────────────────────────────────────────────────
#define BUFFER_SIZE 4096
#define DEFAULT_PORT 8080

typedef struct {
    SOCKET socket_fd;
    char   ip[64];
    int    port;
    int    bagli;
} TcpBaglanti;

int  tcp_sunucu_baslat(TcpBaglanti *sunucu, int port);
int  tcp_sunucu_kabul(TcpBaglanti *sunucu, TcpBaglanti *istemci);
int  tcp_istemci_baglan(TcpBaglanti *istemci, const char *ip, int port);
int  tcp_gonder(TcpBaglanti *conn, const char *veri, int uzunluk);
int  tcp_al(TcpBaglanti *conn, char *buf, int buf_boyut);
void tcp_kapat(TcpBaglanti *conn);

// ── UDP ───────────────────────────────────────────────────────────────────
#define UDP_BUFFER_SIZE 4096

typedef struct {
    SOCKET socket_fd;
    struct sockaddr_in hedef;
    int port;
} UdpSoket;

int  udp_gonderici_baslat(UdpSoket *s, const char *hedef_ip, int port);
int  udp_alici_baslat(UdpSoket *s, int port);
int  udp_gonder(UdpSoket *s, const char *veri, int uzunluk);
int  udp_al(UdpSoket *s, char *buf, int buf_boyut, char *kaynak_ip);
void udp_kapat(UdpSoket *s);

// ── PING ──────────────────────────────────────────────────────────────────
typedef struct {
    int  basarili;
    long sure_ms;
    char hedef_ip[64];
    char cozumlenen_ip[64];
    char hata[256];
} PingSonuC;

PingSonuC icmp_ping(const char *hedef, int deneme_sayisi);

// ── PORT TARAYICI ─────────────────────────────────────────────────────────
typedef struct {
    int  port;
    int  acik;
    char servis[32];
} PortSonuC;

typedef struct {
    PortSonuC portlar[1024];
    int toplam;
    int acik_sayisi;
} TaramaSonucu;

TaramaSonucu port_tara(const char *hedef_ip, int baslangic, int bitis, int timeout_ms);

// ── HTTP ──────────────────────────────────────────────────────────────────
typedef struct {
    int  durum_kodu;
    char durum_mesaj[64];
    char headerlar[4096];
    char govde[8192];
    long sure_ms;
    int  basarili;
    char hata[256];
} HttpCevap;

HttpCevap http_get(const char *host, int port, const char *yol);

// ── PCAP ──────────────────────────────────────────────────────────────────
typedef struct {
    char kaynak_ip[64];
    char hedef_ip[64];
    int  kaynak_port;
    int  hedef_port;
    char protokol[16];
    int  boyut;
    char hex[4096];
    char zaman[32];
} YakalinanPaket;

typedef void (*PaketCallback)(YakalinanPaket *paket, void *kullanici_veri);

int  pcap_arayuzleri_listele(char arayuzler[][256], int max);
void pcap_yakala_baslat(const char *arayuz, const char *filtre,
                         PaketCallback cb, void *kullanici_veri, int *devam_flag);
void pcap_yakala_durdur(void);

// ── YARDIMCI ─────────────────────────────────────────────────────────────
void        bytes_hex_cevir(const unsigned char *veri, int uzunluk,
                             char *cikti, int maks);
const char *port_servis_adi(int port);

#endif