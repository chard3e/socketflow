#include "network_engine.h"

int pcap_arayuzleri_listele(char arayuzler[][256], int max) {
    (void)arayuzler;
    (void)max;
    return 0;
}

void pcap_yakala_baslat(const char *arayuz, const char *filtre,
                         PaketCallback cb, void *kullanici_veri,
                         int *devam_flag) {
    (void)arayuz;
    (void)filtre;
    (void)cb;
    (void)kullanici_veri;
    if (devam_flag) *devam_flag = 0;
}

void pcap_yakala_durdur(void) {}
