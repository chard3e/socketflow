# SocketFlow - Network Testing Studio

SocketFlow, TCP/UDP soket haberleşmesini, temel ağ tanı araçlarını ve canlı paket izlemeyi tek bir masaüstü arayüzünde toplayan bir ağ test uygulamasıdır. Proje; React tabanlı arayüz, Tauri/Rust backend katmanı ve C ile yazılmış düşük seviyeli network engine bileşenlerinden oluşur.

## Proje Amacı

Bu proje, soket programlama konularını görsel ve etkileşimli bir şekilde göstermek için geliştirilmiştir. Kullanıcı arayüzünden TCP server/client, UDP listener/sender, ping, DNS sorgusu, HTTP GET, port tarama ve paket yakalama işlemleri yapılabilir. Ağ seviyesindeki asıl işlemler C tarafındaki network engine tarafından gerçekleştirilir.

## Temel Özellikler

- TCP server başlatma, TCP client ile bağlantı kurma ve mesaj gönderme
- UDP listener başlatma ve UDP datagram gönderme
- ASCII ve HEX payload görüntüleme
- ICMP ping testi
- DNS Analyzer ile manuel DNS sorgusu
- HTTP GET isteği gönderme
- Local Port Checker ile TCP port aralığı tarama
- Npcap destekli Monitor Mode ile canlı TCP/UDP/ICMP paket izleme
- Lab, Tools ve Monitor loglarını ayrı ayrı görüntüleme
- Packet Inspector ile seçilen logun protokol, kaynak, hedef, boyut, ASCII, HEX ve raw detaylarını inceleme
- Logları TXT, CSV ve JSON olarak dışa aktarma

## Mimari

Proje üç ana katmandan oluşur:

```text
React UI
  -> Tauri invoke / event
Rust Backend
  -> FFI
C Network Engine
  -> Winsock / ICMP API / Npcap
```

### React UI

Arayüz tarafı `ui/` klasöründedir. Kullanıcıdan IP, port, mesaj, filtre ve hedef bilgileri alınır. Tauri `invoke` çağrılarıyla backend komutları tetiklenir. Backend'den gelen eventler log tablosuna ve Packet Inspector'a yansıtılır.

Önemli dosya:

```text
ui/src/App.tsx
ui/src/App.css
```

### Rust / Tauri Backend

Rust katmanı, React arayüzü ile C network engine arasında köprü görevi görür. Frontend'den gelen Tauri komutlarını karşılar, uzun süren işlemler için thread yönetir, C fonksiyonlarını FFI ile çağırır ve sonuçları frontend'e event olarak gönderir.

Önemli dosyalar:

```text
src-tauri/src/lib.rs
src-tauri/src/ffi.rs
src-tauri/build.rs
```

### C Network Engine

Asıl ağ işlemleri C tarafında yapılır. TCP/UDP socket işlemleri Winsock ile, ping Windows ICMP API ile, paket yakalama ise Npcap/libpcap uyumlu API ile gerçekleştirilir.

Önemli dosyalar:

```text
c-engine/tcp_server.c
c-engine/tcp_client.c
c-engine/udp_socket.c
c-engine/icmp_ping.c
c-engine/http_client.c
c-engine/port_scanner.c
c-engine/pcap_capture.c
c-engine/network_engine.h
```

## Modüller

### Lab Mode

Lab Mode, localhost üzerinde TCP ve UDP haberleşmesini test etmek için kullanılır.

TCP tarafında:

- TCP server belirli bir portta dinlemeye başlar.
- TCP client hedef IP/porta bağlanır.
- Message Composer üzerinden mesaj gönderilir.
- Gelen/giden mesajlar ASCII ve HEX olarak loglanır.

UDP tarafında:

- UDP listener belirli bir portu dinler.
- UDP sender hedef IP/porta datagram gönderir.
- UDP bağlantısız çalıştığı için her mesaj bağımsız bir datagramdır.

İlgili C dosyaları:

```text
c-engine/tcp_server.c
c-engine/tcp_client.c
c-engine/udp_socket.c
```

### Tools

Tools sayfası temel ağ tanı araçlarını içerir.

- Ping: ICMP Echo Request/Reply ile hedefe erişimi ve ortalama süreyi ölçer.
- DNS Analyzer: 8.8.8.8:53 adresine UDP DNS sorgusu gönderir.
- HTTP GET: Port 80 üzerinden manuel HTTP GET isteği gönderir.
- Local Port Checker: Belirli TCP port aralığını non-blocking connect ile tarar.

İlgili C dosyaları:

```text
c-engine/icmp_ping.c
c-engine/http_client.c
c-engine/port_scanner.c
```

Not: DNS Analyzer sorgusu Rust tarafında manuel UDP DNS paketi hazırlanarak yapılır.

### Monitor Mode

Monitor Mode, Npcap ile canlı paket yakalamak için kullanılır.

Kullanım akışı:

1. Capture interface listelenir.
2. Loopback veya fiziksel adaptör seçilir.
3. BPF filtre girilir.
4. Capture başlatılır.
5. Yakalanan paketler Monitor Logs ve Packet Inspector'da gösterilir.

Örnek BPF filtreleri:

```text
tcp
udp
icmp
tcp port 5000
udp port 6000
udp port 53
tcp port 80
tcp port 443 or udp port 443
```

İlgili C dosyası:

```text
c-engine/pcap_capture.c
```

Npcap SDK bulunmadığında derleme akışını bozmamak için `pcap_stub.c` fallback dosyası kullanılır.

## Demo Önerileri

### TCP Localhost Demo

1. Monitor Mode'da `Loopback Adapter` seçilir.
2. Filtre olarak `tcp port 5000` yazılır.
3. Capture başlatılır.
4. Lab Mode'da TCP Server başlatılır.
5. TCP Client ile `127.0.0.1:5000` adresine bağlanılır.
6. Message Composer ile mesaj gönderilir.
7. Monitor Logs'ta TCP paketleri gösterilir.

### UDP Localhost Demo

1. Monitor Mode'da `Loopback Adapter` seçilir.
2. Filtre olarak `udp port 6000` yazılır.
3. Capture başlatılır.
4. Lab Mode'da UDP Listener başlatılır.
5. UDP Sender ile `127.0.0.1:6000` adresine mesaj gönderilir.
6. Monitor Logs'ta UDP paketleri gösterilir.

### İnternet Trafiği Demo

Wi-Fi adaptörü seçilerek aşağıdaki testler yapılabilir:

```text
Ping        -> filtre: icmp
DNS         -> filtre: udp port 53
HTTP GET    -> filtre: tcp port 80
HTTPS/Google-> filtre: tcp port 443 or udp port 443
```

## Kurulum

Gereksinimler:

- Node.js
- npm veya pnpm
- Rust toolchain
- Tauri gereksinimleri
- Windows için C/C++ build araçları
- Monitor Mode için Npcap ve Npcap SDK

Bağımlılıkları yüklemek için:

```powershell
npm install
npm --prefix ui install
```

Eğer pnpm kullanılıyorsa:

```powershell
pnpm install
pnpm --dir ui install
```

## Çalıştırma

Sadece frontend geliştirme sunucusunu çalıştırmak için:

```powershell
npm.cmd --prefix ui run dev
```

Frontend build almak için:

```powershell
npm.cmd --prefix ui run build
```

Tauri geliştirme modunda çalıştırmak için:

```powershell
npm run tauri:dev
```

Not: Kök `package.json` dosyasında bazı scriptler pnpm kullanır. Sistemde pnpm yoksa frontend komutları `npm.cmd --prefix ui ...` biçiminde çalıştırılabilir.

## Build Kontrolü

Frontend:

```powershell
npm.cmd --prefix ui run build
```

Rust/Tauri:

```powershell
cd src-tauri
cargo check
```

Eğer `cargo build` sırasında `app.exe` silinemedi hatası alınırsa uygulama açık kalmış olabilir. Açık uygulama kapatıldıktan sonra build tekrar denenmelidir.

## Klasör Yapısı

```text
.
├── c-engine/              # C network engine
├── src-tauri/             # Tauri/Rust backend
├── ui/                    # React/Vite frontend
├── package.json           # Kök proje scriptleri
└── README.md
```

## Önemli Teknik Notlar

- TCP ve UDP işlemleri Tauri tarafından değil, C engine tarafından yapılır.
- Rust katmanı frontend ile C engine arasında güvenli köprü görevi görür.
- FFI, Rust'tan C fonksiyonlarını çağırmak için kullanılır.
- Loglar kalıcı veritabanında tutulmaz; uygulama çalışırken React state içinde saklanır.
- Loglar TXT, CSV veya JSON olarak dışa aktarılabilir.
- Monitor Mode'un gerçek paket yakalama özelliği Npcap'e bağlıdır.

## Grup

Bu proje BLM2006 Soket Programlama dersi kapsamında Grup 19 tarafından geliştirilmiştir.
