#include "network_engine.h"
#include "npcap-sdk/Include/pcap.h"

typedef struct {
    unsigned char  ihl_ver;
    unsigned char  tos;
    unsigned short toplam_uzunluk;
    unsigned short id;
    unsigned short flags_offset;
    unsigned char  ttl;
    unsigned char  protokol;
    unsigned short checksum;
    unsigned char  kaynak[4];
    unsigned char  hedef[4];
} IpHeader;

typedef struct {
    unsigned short kaynak_port;
    unsigned short hedef_port;
    unsigned int   seq;
    unsigned int   ack;
    unsigned char  veri_offset;
    unsigned char  flags;
    unsigned short pencere;
    unsigned short checksum;
    unsigned short urgent;
} TcpHeader;

typedef struct {
    unsigned short kaynak_port;
    unsigned short hedef_port;
    unsigned short uzunluk;
    unsigned short checksum;
} UdpHeader;

// Global durdurma bayrağı
static volatile int pcap_devam = 0;
static pcap_t *aktif_handle = NULL;

void pcap_yakala_durdur(void) {
    pcap_devam = 0;
    if (aktif_handle) {
        pcap_breakloop(aktif_handle);
    }
}

static void paket_isle(u_char *kullanici, const struct pcap_pkthdr *baslik,
                        const u_char *veri) {
    if (!kullanici || !pcap_devam) return;

    struct { PaketCallback cb; void *kveri; } *ctx =
        (void*)kullanici;

    YakalinanPaket paket = {0};
    paket.boyut = baslik->len;

    time_t t = baslik->ts.tv_sec;
    struct tm *tm_info = localtime(&t);
    strftime(paket.zaman, sizeof(paket.zaman), "%H:%M:%S", tm_info);

    if (baslik->caplen < 14) return;
    const u_char *ip_bas = veri + 14;
    int kalan = baslik->caplen - 14;
    if (kalan < (int)sizeof(IpHeader)) return;

    IpHeader *ip = (IpHeader*)ip_bas;

    snprintf(paket.kaynak_ip, sizeof(paket.kaynak_ip), "%d.%d.%d.%d",
             ip->kaynak[0], ip->kaynak[1], ip->kaynak[2], ip->kaynak[3]);
    snprintf(paket.hedef_ip, sizeof(paket.hedef_ip), "%d.%d.%d.%d",
             ip->hedef[0], ip->hedef[1], ip->hedef[2], ip->hedef[3]);

    int ip_uzunluk = (ip->ihl_ver & 0x0F) * 4;
    const u_char *transport = ip_bas + ip_uzunluk;

    switch(ip->protokol) {
        case 6:
            strncpy(paket.protokol, "TCP", sizeof(paket.protokol)-1);
            if (kalan >= ip_uzunluk + (int)sizeof(TcpHeader)) {
                TcpHeader *tcp = (TcpHeader*)transport;
                paket.kaynak_port = ntohs(tcp->kaynak_port);
                paket.hedef_port  = ntohs(tcp->hedef_port);
            }
            break;
        case 17:
            strncpy(paket.protokol, "UDP", sizeof(paket.protokol)-1);
            if (kalan >= ip_uzunluk + (int)sizeof(UdpHeader)) {
                UdpHeader *udp = (UdpHeader*)transport;
                paket.kaynak_port = ntohs(udp->kaynak_port);
                paket.hedef_port  = ntohs(udp->hedef_port);
            }
            break;
        case 1:
            strncpy(paket.protokol, "ICMP", sizeof(paket.protokol)-1);
            break;
        default:
            snprintf(paket.protokol, sizeof(paket.protokol), "IP(%d)", ip->protokol);
    }

    int hex_uzunluk = baslik->caplen < 48 ? baslik->caplen : 48;
    bytes_hex_cevir(veri, hex_uzunluk, paket.hex, sizeof(paket.hex));

    ctx->cb(&paket, ctx->kveri);
}

int pcap_arayuzleri_listele(char arayuzler[][256], int max) {
    char hata[PCAP_ERRBUF_SIZE];
    pcap_if_t *liste;
    if (pcap_findalldevs(&liste, hata) == -1) return 0;
    int sayac = 0;
    for (pcap_if_t *d = liste; d && sayac < max; d = d->next)
        strncpy(arayuzler[sayac++], d->name, 255);
    pcap_freealldevs(liste);
    return sayac;
}

void pcap_yakala_baslat(const char *arayuz, const char *filtre,
                         PaketCallback cb, void *kullanici_veri,
                         int *devam_flag) {
    char hata[PCAP_ERRBUF_SIZE];

    aktif_handle = pcap_open_live(arayuz, 65536, 1, 100, hata);
    if (!aktif_handle) {
        printf("[PCAP] Arayuz acilamadi: %s\n", hata);
        return;
    }

    if (filtre && strlen(filtre) > 0) {
        struct bpf_program fp;
        if (pcap_compile(aktif_handle, &fp, filtre, 0, PCAP_NETMASK_UNKNOWN) == 0) {
            pcap_setfilter(aktif_handle, &fp);
            pcap_freecode(&fp);
        } else {
            printf("[PCAP] Filtre hatasi: %s\n", pcap_geterr(aktif_handle));
        }
    }

    struct { PaketCallback cb; void *kveri; } ctx = { cb, kullanici_veri };
    pcap_devam = 1;

    while (pcap_devam) {
        int ret = pcap_dispatch(aktif_handle, 10, paket_isle, (u_char*)&ctx);
        if (ret == -2) break; // pcap_breakloop çağrıldı
        if (ret < 0) break;
    }

    pcap_close(aktif_handle);
    aktif_handle = NULL;
    pcap_devam = 0;
}