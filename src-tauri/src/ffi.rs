use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_long};

// ── TCP ───────────────────────────────────────────────────────────────────
#[repr(C)]
pub struct TcpBaglanti {
    pub fd: usize,
    pub ip: [c_char; 64],
    pub port: c_int,
    pub bagli: c_int,
}

extern "C" {
    pub fn tcp_sunucu_baslat(sunucu: *mut TcpBaglanti, port: c_int) -> c_int;
    pub fn tcp_sunucu_kabul(sunucu: *mut TcpBaglanti,
                             istemci: *mut TcpBaglanti) -> c_int;
    pub fn tcp_istemci_baglan(istemci: *mut TcpBaglanti,
                               ip: *const c_char, port: c_int) -> c_int;
    pub fn tcp_gonder(conn: *mut TcpBaglanti,
                      veri: *const c_char, uzunluk: c_int) -> c_int;
    pub fn tcp_al(conn: *mut TcpBaglanti,
                  buf: *mut c_char, buf_boyut: c_int) -> c_int;
    pub fn tcp_kapat(conn: *mut TcpBaglanti);
}

// ── UDP ───────────────────────────────────────────────────────────────────
#[repr(C)]
pub struct UdpSoket {
    pub fd: usize,
    pub hedef: [u8; 16],
    pub port: c_int,
}

extern "C" {
    pub fn udp_gonderici_baslat(s: *mut UdpSoket,
                                 hedef_ip: *const c_char,
                                 port: c_int) -> c_int;
    pub fn udp_gonder(s: *mut UdpSoket,
                      veri: *const c_char, uzunluk: c_int) -> c_int;
    pub fn udp_alici_baslat(s: *mut UdpSoket, port: c_int) -> c_int;
    pub fn udp_al(s: *mut UdpSoket,
                  buf: *mut c_char,
                  buf_boyut: c_int,
                  kaynak_ip: *mut c_char) -> c_int;
    pub fn udp_kapat(s: *mut UdpSoket);
}

// ── PING ──────────────────────────────────────────────────────────────────
#[repr(C)]
pub struct PingSonuC {
    pub basarili: c_int,
    pub sure_ms: c_long,
    pub hedef_ip: [c_char; 64],
    pub cozumlenen_ip: [c_char; 64],
    pub hata: [c_char; 256],
}

extern "C" {
    pub fn icmp_ping(hedef: *const c_char, deneme_sayisi: c_int) -> PingSonuC;
}

// ── PORT TARAYICI ─────────────────────────────────────────────────────────
#[repr(C)]
pub struct PortSonuC {
    pub port: c_int,
    pub acik: c_int,
    pub servis: [c_char; 32],
}

#[repr(C)]
pub struct TaramaSonucu {
    pub portlar: [PortSonuC; 1024],
    pub toplam: c_int,
    pub acik_sayisi: c_int,
}

extern "C" {
    pub fn port_tara(hedef_ip: *const c_char,
                     baslangic: c_int, bitis: c_int,
                     timeout_ms: c_int) -> TaramaSonucu;
}

// ── HTTP ──────────────────────────────────────────────────────────────────
#[repr(C)]
pub struct HttpCevap {
    pub durum_kodu: c_int,
    pub durum_mesaj: [c_char; 64],
    pub headerlar: [c_char; 4096],
    pub govde: [c_char; 8192],
    pub sure_ms: c_long,
    pub basarili: c_int,
    pub hata: [c_char; 256],
}

extern "C" {
    pub fn http_get(host: *const c_char,
                    port: c_int,
                    yol: *const c_char) -> HttpCevap;
}

// ── PCAP ──────────────────────────────────────────────────────────────────
#[repr(C)]
pub struct YakalinanPaket {
    pub kaynak_ip: [c_char; 64],
    pub hedef_ip: [c_char; 64],
    pub kaynak_port: c_int,
    pub hedef_port: c_int,
    pub protokol: [c_char; 16],
    pub boyut: c_int,
    pub hex: [c_char; 4096],
    pub zaman: [c_char; 32],
}

pub type PaketCallback = extern "C" fn(*mut YakalinanPaket, *mut std::ffi::c_void);

extern "C" {
    pub fn pcap_arayuzleri_listele(arayuzler: *mut [c_char; 256],
                                    max: c_int) -> c_int;
    pub fn pcap_yakala_baslat(arayuz: *const c_char,
                               filtre: *const c_char,
                               cb: PaketCallback,
                               kullanici_veri: *mut std::ffi::c_void,
                               devam_flag: *mut c_int);
    pub fn pcap_yakala_durdur();
}

// ── YARDIMCI ─────────────────────────────────────────────────────────────
pub fn c_str_to_string(arr: &[c_char]) -> String {
    unsafe {
        CStr::from_ptr(arr.as_ptr())
            .to_string_lossy()
            .into_owned()
    }
}

pub fn str_to_cstring(s: &str) -> CString {
    CString::new(s).unwrap_or_default()
}