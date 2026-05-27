
mod ffi;

use std::ffi::{c_int, c_void};
use std::net::{TcpStream, UdpSocket};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{Emitter, State};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

struct AppState {
    istatistik: Mutex<Istatistik>,
    tcp_soket: Mutex<Option<usize>>,
    tcp_server_active: Arc<AtomicBool>,
    tcp_server_port: Mutex<Option<u16>>,
    udp_listener_active: Arc<AtomicBool>,
    udp_listener_port: Mutex<Option<u16>>,
    pcap_active: Arc<AtomicBool>,
}

#[derive(Default, Clone, serde::Serialize)]
struct Istatistik {
    gonderilen_paket: u32,
    alinan_paket: u32,
    gonderilen_byte: u64,
    alinan_byte: u64,
}



#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct MonitorInterfaceInfo {
    raw_name: String,
    display_name: String,
    kind: String,
    label: String,
}

fn bytes_to_hex(data: &[u8]) -> String {
    data.iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

fn bytes_to_ascii(data: &[u8]) -> String {
    data.iter()
        .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
        .collect()
}

fn emit_text(app: &tauri::AppHandle, event: &str, msg: impl Into<String>) {
    let _ = app.emit(event, msg.into());
}

fn open_verify_window(title: &str, script: String) -> Result<(), String> {
    #[cfg(windows)]
    {
        const CREATE_NEW_CONSOLE: u32 = 0x00000010;

        let result = Command::new("powershell.exe")
            .args([
                "-NoProfile",      
                "-NoExit",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &format!(
                    "$host.UI.RawUI.WindowTitle = '{}'; {}",
                    title.replace('\'', ""),
                    script
                ),
            ])
            .creation_flags(CREATE_NEW_CONSOLE)
            .spawn();

        match result {
            Ok(_) => Ok(()),
            Err(e) => Err(format!("Doğrulama penceresi açılamadı: {}", e)),
        }
    }

    #[cfg(not(windows))]
    {
        Err("Bu özellik şu an sadece Windows için hazırlandı".to_string())
    }
}



fn simple_interface_label(raw: &str, index: usize) -> MonitorInterfaceInfo {
    if raw.contains("NPF_Loopback") {
        return MonitorInterfaceInfo {
            raw_name: raw.to_string(),
            display_name: "Loopback Adapter".to_string(),
            kind: "Loopback".to_string(),
            label: "Loopback Adapter — 127.0.0.1".to_string(),
        };
    }

    let display_name = format!("Adapter {}", index + 1);
    MonitorInterfaceInfo {
        raw_name: raw.to_string(),
        display_name: display_name.clone(),
        kind: "Npcap".to_string(),
        label: format!("{} — {}", display_name, raw),
    }
}

fn pcap_interface_names() -> Vec<String> {
    let mut arayuzler = [[0i8; 256]; 64];
    let n = unsafe { ffi::pcap_arayuzleri_listele(arayuzler.as_mut_ptr(), arayuzler.len() as c_int) };
    if n <= 0 {
        return Vec::new();
    }

    arayuzler
        .iter()
        .take(n as usize)
        .map(|item| ffi::c_str_to_string(item))
        .filter(|s| !s.trim().is_empty())
        .collect()
}

// ── VERIFY / EXTERNAL TESTS ───────────────────────────────────────────────
//
// Passive Verify:
//   netstat ile portu gözlemler, bağlantı açmaz.
// External Client Test:
//   PowerShell client/sender olur. Mesajı PowerShell'den elle girersin,
//   NetLab TCP Server / UDP Listener tarafında loga düşer.
// External Listener:
//   PowerShell server/listener olur. NetLab TCP Client / UDP Sender ona mesaj yollar,
//   PowerShell gelen payload'ı gösterir.

#[tauri::command]
fn open_passive_verify_cmd(kind: String, port: u16) -> String {
    let normalized = kind.to_lowercase();

    if normalized.contains("udp") {
        let script = format!(
            r#"$port = {};
while ($true) {{
    Clear-Host
    Write-Host 'NetLab UDP Passive Verify' -ForegroundColor Cyan
    Write-Host ('Port: ' + $port)
    Write-Host ''
    Write-Host 'UDP bound sockets:' -ForegroundColor Yellow
    netstat -ano -p udp | Select-String (':' + $port)
    Write-Host ''
    Write-Host 'Passive mode: this window does NOT send UDP packets.'
    Start-Sleep -Seconds 2
}}"#,
            port
        );

        return match open_verify_window(&format!("NetLab UDP Passive Verify {}", port), script) {
            Ok(_) => format!("[VERIFY ✓] UDP pasif doğrulama penceresi açıldı: {}", port),
            Err(e) => format!("[VERIFY ✗] {}", e),
        };
    }

    let script = format!(
        r#"$port = {};
while ($true) {{
    Clear-Host
    Write-Host 'NetLab TCP Passive Verify' -ForegroundColor Cyan
    Write-Host ('Port: ' + $port)
    Write-Host ''
    Write-Host 'TCP listening/connection rows:' -ForegroundColor Yellow
    netstat -ano -p tcp | Select-String (':' + $port)
    Write-Host ''
    Write-Host 'Passive mode: this window does NOT connect to the server.'
    Start-Sleep -Seconds 2
}}"#,
        port
    );

    match open_verify_window(&format!("NetLab TCP Passive Verify {}", port), script) {
        Ok(_) => format!("[VERIFY ✓] TCP pasif doğrulama penceresi açıldı: {}", port),
        Err(e) => format!("[VERIFY ✗] {}", e),
    }
}

#[tauri::command]
fn open_external_client_test_cmd(kind: String, port: u16) -> String {
    let normalized = kind.to_lowercase();

    if normalized.contains("udp") {
        let script = format!(
            r#"$hostName = '127.0.0.1';
$port = {};
Write-Host 'SocketFlow UDP External Sender Test' -ForegroundColor Cyan
Write-Host ('Target: ' + $hostName + ':' + $port)
Write-Host ''
Write-Host 'Bu pencere UDP sender gibi davranır.'
Write-Host 'Mesajı buraya yazarsın; SocketFlow UDP Listener logunda görünür.'
Write-Host ''
while ($true) {{
    $payload = Read-Host 'UDP payload yaz (çıkmak için empty bırak)'
    if ([string]::IsNullOrWhiteSpace($payload)) {{ break }}
    $udp = New-Object System.Net.Sockets.UdpClient
    try {{
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
        [void]$udp.Send($bytes, $bytes.Length, $hostName, $port)
        Write-Host ('Sent bytes: ' + $bytes.Length) -ForegroundColor Green
        Write-Host ('Payload: ' + $payload)
        Write-Host ''
    }} catch {{
        Write-Host ('ERROR: ' + $_.Exception.Message) -ForegroundColor Red
    }} finally {{
        $udp.Close()
    }}
}}
Write-Host 'External UDP Sender kapatıldı.'
"#,
            port
        );

        return match open_verify_window(&format!("SocketFlow UDP External Sender {}", port), script) {
            Ok(_) => format!("[VERIFY ✓] UDP external sender penceresi açıldı: {}", port),
            Err(e) => format!("[VERIFY ✗] {}", e),
        };
    }

    // TCP External Client 
let script = format!(
    r##"if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {{
    Start-Process powershell.exe "-NoExit -ExecutionPolicy Bypass -Command $MyInvocation.MyCommand.Definition" -Verb RunAs
    exit
}}
$hostName = '127.0.0.1';
$port = {};
Write-Host 'SocketFlow TCP External Client Test' -ForegroundColor Cyan
Write-Host "Target: $hostName : $port"

$client = New-Object System.Net.Sockets.TcpClient
try {{
    $client.Connect($hostName, $port)
    Write-Host 'Bağlantı kuruldu!' -ForegroundColor Green
    $stream = $client.GetStream()

    while ($true) {{
        $payload = Read-Host 'Göndermek istediğin mesaj (çıkmak için boş bırak)'
        if ([string]::IsNullOrWhiteSpace($payload)) {{ break }}

        $bytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        Write-Host "Gönderildi -> $payload" -ForegroundColor Green
    }}
}} catch {{
    Write-Host ("Hata: " + $_.Exception.Message) -ForegroundColor Red
}} finally {{
    if ($client) {{ $client.Close() }}
}}
Read-Host 'Kapatmak için ENTER'"##, 
    port
);

    match open_verify_window(&format!("SocketFlow TCP External Client {}", port), script) {
        Ok(_) => format!("[VERIFY ✓] TCP external client penceresi açıldı: {}", port),
        Err(e) => format!("[VERIFY ✗] {}", e),
    }
}

#[tauri::command]
fn open_external_listener_cmd(kind: String, port: u16) -> String {
    let normalized = kind.to_lowercase();

    if normalized.contains("udp") {
        let script = format!(
            r#"$port = {};
$udp = New-Object System.Net.Sockets.UdpClient($port)
Write-Host 'NetLab External UDP Listener' -ForegroundColor Cyan
Write-Host ('Listening on 127.0.0.1:' + $port)
Write-Host 'NetLab UDP Sender ile bu porta mesaj gönder.'
Write-Host 'CTRL+C veya pencereyi kapat ile durdur.'
Write-Host ''
try {{
    while ($true) {{
        $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $bytes = $udp.Receive([ref]$remote)
        $text = [System.Text.Encoding]::UTF8.GetString($bytes)
        $hex = ($bytes | ForEach-Object {{ $_.ToString('X2') }}) -join ' '
        Write-Host ('[' + (Get-Date -Format 'HH:mm:ss.fff') + '] From ' + $remote.ToString()) -ForegroundColor Green
        Write-Host ('Bytes: ' + $bytes.Length)
        Write-Host ('ASCII: ' + $text)
        Write-Host ('HEX:   ' + $hex)
        Write-Host ''
    }}
}} finally {{
    $udp.Close()
}}
"#,
            port
        );

        return match open_verify_window(&format!("NetLab External UDP Listener {}", port), script) {
            Ok(_) => format!("[VERIFY ✓] External UDP Listener açıldı: {}", port),
            Err(e) => format!("[VERIFY ✗] {}", e),
        };
    }

    let script = format!(
        r#"$port = {};
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Parse('127.0.0.1'), $port)
$listener.Start()
Write-Host 'NetLab External TCP Server' -ForegroundColor Cyan
Write-Host ('Listening on 127.0.0.1:' + $port)
Write-Host 'NetLab TCP Client ile bu porta bağlan ve Send yap.'
Write-Host 'CTRL+C veya pencereyi kapat ile durdur.'
Write-Host ''
try {{
    while ($true) {{
        $client = $listener.AcceptTcpClient()
        Write-Host ('Client connected: ' + $client.Client.RemoteEndPoint.ToString()) -ForegroundColor Green
        $stream = $client.GetStream()
        $buffer = New-Object byte[] 4096

        while ($client.Connected) {{
            if ($stream.DataAvailable) {{
                $count = $stream.Read($buffer, 0, $buffer.Length)
                if ($count -le 0) {{ break }}
                $slice = $buffer[0..($count-1)]
                $text = [System.Text.Encoding]::UTF8.GetString($slice)
                $hex = ($slice | ForEach-Object {{ $_.ToString('X2') }}) -join ' '

                Write-Host ('[' + (Get-Date -Format 'HH:mm:ss.fff') + '] Received') -ForegroundColor Green
                Write-Host ('Bytes: ' + $count)
                Write-Host ('ASCII: ' + $text)
                Write-Host ('HEX:   ' + $hex)

                $reply = '[External PowerShell TCP Server] Mesaj alindi!'
                $replyBytes = [System.Text.Encoding]::UTF8.GetBytes($reply)
                $stream.Write($replyBytes, 0, $replyBytes.Length)
                $stream.Flush()
                Write-Host ('Reply sent: ' + $reply)
                Write-Host ''
            }}
            Start-Sleep -Milliseconds 50
        }}

        $client.Close()
        Write-Host 'Client disconnected.'
        Write-Host ''
    }}
}} finally {{
    $listener.Stop()
}}
"#,
        port
    );

    match open_verify_window(&format!("NetLab External TCP Server {}", port), script) {
        Ok(_) => format!("[VERIFY ✓] External TCP Server açıldı: {}", port),
        Err(e) => format!("[VERIFY ✗] {}", e),
    }
}


#[tauri::command]
fn open_verification_cmd(kind: String, port: u16) -> String {
    open_passive_verify_cmd(kind, port)
}

// ── TCP ───────────────────────────────────────────────────────────────────
#[tauri::command]
fn tcp_baglan(ip: String, port: u16, state: State<AppState>, app: tauri::AppHandle) -> String {
    let ip_c = ffi::str_to_cstring(&ip);
    let mut conn: ffi::TcpBaglanti = unsafe { std::mem::zeroed() };

    let ret = unsafe { ffi::tcp_istemci_baglan(&mut conn, ip_c.as_ptr(), port as c_int) };
    if ret < 0 {
        return format!("[TCP ✗] Bağlantı hatası: {}:{}", ip, port);
    }

    *state.tcp_soket.lock().unwrap() = Some(conn.fd);

    std::thread::spawn(move || {
        let mut buf = vec![0i8; 4096];
        loop {
            let n = unsafe { ffi::tcp_al(&mut conn, buf.as_mut_ptr(), buf.len() as c_int) };
            if n <= 0 {
                emit_text(&app, "tcp-mesaj", "[TCP] Bağlantı kapandı");
                break;
            }
            let bytes: Vec<u8> = buf[..n as usize].iter().map(|&c| c as u8).collect();
            emit_text(&app, "tcp-mesaj", format!("[TCP ↓] {} byte\n[ASCII] {}\n[HEX] {}", n, bytes_to_ascii(&bytes), bytes_to_hex(&bytes)));
        }
    });

    format!("[TCP ✓] {}:{} adresine bağlandı — C engine aktif", ip, port)
}

#[tauri::command]
fn tcp_sunucu_baslat(port: u16, state: State<AppState>, app: tauri::AppHandle) -> String {
    if state.tcp_server_active.load(Ordering::SeqCst) {
        return "[SUNUCU] TCP server zaten çalışıyor".to_string();
    }

    state.tcp_server_active.store(true, Ordering::SeqCst);
    *state.tcp_server_port.lock().unwrap() = Some(port);
    let active = Arc::clone(&state.tcp_server_active);

    std::thread::spawn(move || {
        let mut sunucu: ffi::TcpBaglanti = unsafe { std::mem::zeroed() };
        let ret = unsafe { ffi::tcp_sunucu_baslat(&mut sunucu, port as c_int) };
        if ret < 0 {
            active.store(false, Ordering::SeqCst);
            emit_text(&app, "sunucu-mesaj", "[SUNUCU ✗] Başlatılamadı");
            return;
        }

        emit_text(&app, "sunucu-mesaj", format!("[SUNUCU ✓] {} portunda C engine dinliyor", port));

        let mut accept_error_count = 0u32;

        while active.load(Ordering::SeqCst) {
            let mut istemci: ffi::TcpBaglanti = unsafe { std::mem::zeroed() };
            let accept_ret = unsafe { ffi::tcp_sunucu_kabul(&mut sunucu, &mut istemci) };
            if accept_ret < 0 {
                if !active.load(Ordering::SeqCst) {
                    break;
                }

                accept_error_count += 1;
                if accept_error_count >= 5 {
                    active.store(false, Ordering::SeqCst);
                    emit_text(&app, "sunucu-mesaj", "[SUNUCU ✗] Accept üst üste hata verdi. Server durduruldu.");
                    break;
                }

                std::thread::sleep(Duration::from_millis(50));
                continue;
            }

            accept_error_count = 0;

            if !active.load(Ordering::SeqCst) {
                unsafe { ffi::tcp_kapat(&mut istemci); }
                break;
            }

            let app2 = app.clone();
            std::thread::spawn(move || {
                let mut buf = vec![0i8; 4096];
                loop {
                    let n = unsafe { ffi::tcp_al(&mut istemci, buf.as_mut_ptr(), buf.len() as c_int) };
                    if n <= 0 { break; }
                    let bytes: Vec<u8> = buf[..n as usize].iter().map(|&c| c as u8).collect();
                    emit_text(&app2, "sunucu-mesaj", format!("[SUNUCU ↓] {} byte\n[ASCII] {}\n[HEX] {}", n, bytes_to_ascii(&bytes), bytes_to_hex(&bytes)));

                    let cevap = ffi::str_to_cstring("[NetLab C] Mesaj alindi!");
                    unsafe { ffi::tcp_gonder(&mut istemci, cevap.as_ptr(), cevap.to_bytes().len() as c_int); }
                }
                unsafe { ffi::tcp_kapat(&mut istemci); }
            });
        }

        unsafe { ffi::tcp_kapat(&mut sunucu); }
        emit_text(&app, "sunucu-mesaj", "[SUNUCU] TCP server durdu");
    });

    format!("[SUNUCU] {} portu için C engine başlatılıyor...", port)
}

#[tauri::command]
fn tcp_sunucu_durdur(state: State<AppState>) -> String {
    state.tcp_server_active.store(false, Ordering::SeqCst);
    if let Some(port) = *state.tcp_server_port.lock().unwrap() {
        let _ = TcpStream::connect(("127.0.0.1", port));
    }
    "[SUNUCU] Durdurma sinyali gönderildi".to_string()
}

#[tauri::command]
fn tcp_gonder_cmd(mesaj: String, state: State<AppState>) -> String {
    let data = mesaj.as_bytes();
    let veri = ffi::str_to_cstring(&mesaj);

    let soket_guard = state.tcp_soket.lock().unwrap();
    if let Some(fd) = *soket_guard {
        let mut conn: ffi::TcpBaglanti = unsafe { std::mem::zeroed() };
        conn.fd = fd;
        conn.bagli = 1;
        let n = unsafe { ffi::tcp_gonder(&mut conn, veri.as_ptr(), data.len() as c_int) };
        if n < 0 {
            return "[TCP ✗] Gönderim hatası — bağlantı yok".to_string();
        }
        let mut ist = state.istatistik.lock().unwrap();
        ist.gonderilen_paket += 1;
        ist.gonderilen_byte += n as u64;
        format!("[TCP ↑] {} byte gönderildi\n[ASCII] {}\n[HEX] {}", n, bytes_to_ascii(data), bytes_to_hex(data))
    } else {
        "[TCP ✗] Önce bağlantı kur!".to_string()
    }
}

#[tauri::command]
fn baglanti_kes(state: State<AppState>) -> String {
    let mut guard = state.tcp_soket.lock().unwrap();
    if let Some(fd) = *guard {
        let mut conn: ffi::TcpBaglanti = unsafe { std::mem::zeroed() };
        conn.fd = fd;
        conn.bagli = 1;
        unsafe { ffi::tcp_kapat(&mut conn); }
        *guard = None;
        "[BILGI] TCP bağlantısı kesildi".to_string()
    } else {
        "[BILGI] Aktif TCP bağlantısı yok".to_string()
    }
}

// ── UDP ───────────────────────────────────────────────────────────────────
#[tauri::command]
fn udp_gonder(ip: String, port: u16, mesaj: String, state: State<AppState>) -> String {
    let ip_c = ffi::str_to_cstring(&ip);
    let veri = ffi::str_to_cstring(&mesaj);
    let mut s: ffi::UdpSoket = unsafe { std::mem::zeroed() };

    let ret = unsafe { ffi::udp_gonderici_baslat(&mut s, ip_c.as_ptr(), port as c_int) };
    if ret < 0 { return "[UDP ✗] Soket başlatılamadı".to_string(); }

    let n = unsafe { ffi::udp_gonder(&mut s, veri.as_ptr(), veri.to_bytes().len() as c_int) };
    unsafe { ffi::udp_kapat(&mut s); }

    if n < 0 { return "[UDP ✗] Gönderim hatası".to_string(); }

    let data = mesaj.as_bytes();
    let mut ist = state.istatistik.lock().unwrap();
    ist.gonderilen_paket += 1;
    ist.gonderilen_byte += n as u64;

    format!("[UDP ↑] {}:{} → {} byte\n[ASCII] {}\n[HEX] {}", ip, port, n, bytes_to_ascii(data), bytes_to_hex(data))
}

#[tauri::command]
fn udp_listener_baslat(bind_ip: String, port: u16, state: State<AppState>, app: tauri::AppHandle) -> String {
    if state.udp_listener_active.load(Ordering::SeqCst) {
        return "[UDP] Listener zaten çalışıyor".to_string();
    }

    state.udp_listener_active.store(true, Ordering::SeqCst);
    *state.udp_listener_port.lock().unwrap() = Some(port);

    let active = Arc::clone(&state.udp_listener_active);
    let bind_ip_thread = bind_ip.clone();

    std::thread::spawn(move || {
        let mut s: ffi::UdpSoket = unsafe { std::mem::zeroed() };
        let ret = unsafe { ffi::udp_alici_baslat(&mut s, port as c_int) };
        if ret < 0 {
            active.store(false, Ordering::SeqCst);
            emit_text(&app, "udp-mesaj", format!("[UDP ✗] Listener başlatılamadı: {}:{}", bind_ip_thread, port));
            return;
        }

        emit_text(&app, "udp-mesaj", format!("[UDP ✓] {}:{} üzerinde dinleniyor", bind_ip_thread, port));

        let mut buf = vec![0i8; 4096];
        let mut kaynak_ip = vec![0i8; 64];

        while active.load(Ordering::SeqCst) {
            let n = unsafe { ffi::udp_al(&mut s, buf.as_mut_ptr(), buf.len() as c_int, kaynak_ip.as_mut_ptr()) };

            if n <= 0 {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }

            let bytes: Vec<u8> = buf[..n as usize].iter().map(|&c| c as u8).collect();
            let ascii = bytes_to_ascii(&bytes);

            if ascii == "__netlab_stop__" {
                continue;
            }

            let kaynak = ffi::c_str_to_string(&kaynak_ip);

            emit_text(&app, "udp-mesaj", format!(
                "[UDP ↓] {} byte alındı\n[FROM] {}\n[ASCII] {}\n[HEX] {}",
                n,
                kaynak,
                ascii,
                bytes_to_hex(&bytes)
            ));
        }

        unsafe { ffi::udp_kapat(&mut s); }
        emit_text(&app, "udp-mesaj", "[UDP] Listener durdu");
    });

    format!("[UDP] Listener başlatılıyor: {}:{}", bind_ip, port)
}

#[tauri::command]
fn udp_listener_durdur(state: State<AppState>) -> String {
    state.udp_listener_active.store(false, Ordering::SeqCst);
    if let Some(port) = *state.udp_listener_port.lock().unwrap() {
        if let Ok(sock) = UdpSocket::bind("127.0.0.1:0") {
            let _ = sock.send_to(b"__netlab_stop__", ("127.0.0.1", port));
        }
    }
    "[UDP] Listener durdurma sinyali gönderildi".to_string()
}


// ── PCAP / MONITOR MODE ──────────────────────────────────────────────────
extern "C" fn pcap_event_callback(paket: *mut ffi::YakalinanPaket, kullanici_veri: *mut c_void) {
    if paket.is_null() || kullanici_veri.is_null() {
        return;
    }

    unsafe {
        let app = &*(kullanici_veri as *const tauri::AppHandle);
        let p = &*paket;

        let proto = ffi::c_str_to_string(&p.protokol);
        let src_ip = ffi::c_str_to_string(&p.kaynak_ip);
        let dst_ip = ffi::c_str_to_string(&p.hedef_ip);
        let hex = ffi::c_str_to_string(&p.hex);
        let time = ffi::c_str_to_string(&p.zaman);

        let src = if p.kaynak_port > 0 { format!("{}:{}", src_ip, p.kaynak_port) } else { src_ip };
        let dst = if p.hedef_port > 0 { format!("{}:{}", dst_ip, p.hedef_port) } else { dst_ip };

        let msg = format!(
            "[PCAP]\n[TIME] {}\n[PROTO] {}\n[SRC] {}\n[DST] {}\n[SIZE] {} byte\n[HEX] {}",
            time,
            proto,
            src,
            dst,
            p.boyut,
            hex
        );

        let _ = app.emit("pcap-paket", msg);
    }
}

#[tauri::command]
fn pcap_arayuz_listele() -> Vec<String> {
    pcap_interface_names()
}

#[tauri::command]
fn pcap_arayuz_listele_detayli() -> Vec<MonitorInterfaceInfo> {
    pcap_interface_names()
        .into_iter()
        .enumerate()
        .map(|(idx, raw)| simple_interface_label(&raw, idx))
        .collect()
}

#[tauri::command]
fn pcap_baslat(arayuz: String, filtre: String, state: State<AppState>, app: tauri::AppHandle) -> String {
    if state.pcap_active.load(Ordering::SeqCst) {
        return "[PCAP] Capture zaten çalışıyor".to_string();
    }

    if arayuz.trim().is_empty() {
        return "[PCAP ✗] Interface seçilmedi".to_string();
    }

    state.pcap_active.store(true, Ordering::SeqCst);
    let active = Arc::clone(&state.pcap_active);

    // Rust ownership: thread içine taşınacak değerler ve return mesajı için
    // kullanılacak değerler ayrı clone'lanır.
    let arayuz_for_thread = arayuz.clone();
    let filtre_for_thread = filtre.clone();
    let arayuz_for_return = arayuz.clone();
    let filtre_for_return = filtre.clone();

    std::thread::spawn(move || {
        let arayuz_c = ffi::str_to_cstring(&arayuz_for_thread);
        let filtre_c = ffi::str_to_cstring(&filtre_for_thread);
        let app_box = Box::new(app.clone());
        let app_ptr = Box::into_raw(app_box);
        let mut devam_flag: c_int = 1;

        let _ = app.emit("pcap-paket", format!(
            "[PCAP]\n[TIME] --\n[PROTO] SYSTEM\n[SRC] UI\n[DST] {}\n[SIZE] 0 byte\n[HEX] Capture started. Filter: {}",
            arayuz_for_thread,
            if filtre_for_thread.trim().is_empty() { "<none>" } else { filtre_for_thread.as_str() }
        ));

        unsafe {
            ffi::pcap_yakala_baslat(
                arayuz_c.as_ptr(),
                filtre_c.as_ptr(),
                pcap_event_callback,
                app_ptr as *mut c_void,
                &mut devam_flag as *mut c_int,
            );
            drop(Box::from_raw(app_ptr));
        }

        active.store(false, Ordering::SeqCst);
        let _ = app.emit("pcap-paket", "[PCAP]\n[TIME] --\n[PROTO] SYSTEM\n[SRC] Engine\n[DST] UI\n[SIZE] 0 byte\n[HEX] Capture stopped.");
    });

    format!(
        "[PCAP] Capture başlatılıyor: {} | filtre: {}",
        arayuz_for_return,
        if filtre_for_return.trim().is_empty() { "<none>" } else { filtre_for_return.as_str() }
    )
}

#[tauri::command]
fn pcap_durdur(state: State<AppState>) -> String {
    state.pcap_active.store(false, Ordering::SeqCst);
    unsafe { ffi::pcap_yakala_durdur(); }
    "[PCAP] Capture durdurma sinyali gönderildi".to_string()
}

// ── PING ──────────────────────────────────────────────────────────────────
#[tauri::command]
async fn ping_at(hedef: String) -> String {
    let hedef_c = ffi::str_to_cstring(&hedef);
    let sonuc = tokio::task::spawn_blocking(move || unsafe { ffi::icmp_ping(hedef_c.as_ptr(), 4) }).await.unwrap();
    if sonuc.basarili == 1 {
        let ip = ffi::c_str_to_string(&sonuc.cozumlenen_ip);
        format!("[PING ✓] {} → {}\n[PING] Ortalama süre: {} ms", hedef, ip, sonuc.sure_ms)
    } else {
        let hata = ffi::c_str_to_string(&sonuc.hata);
        format!("[PING ✗] {} — {}", hedef, hata)
    }
}

// ── PORT ──────────────────────────────────────────────────────────────────
#[tauri::command]
async fn port_tara_cmd(hedef_ip: String, baslangic: i32, bitis: i32) -> String {
    let ip_c = ffi::str_to_cstring(&hedef_ip);
    let sonuc = tokio::task::spawn_blocking(move || unsafe { ffi::port_tara(ip_c.as_ptr(), baslangic, bitis, 100) }).await.unwrap();

    let mut rapor = format!("[TARAMA] {} — port {}-{}\n[TARAMA] {} port tarandı, {} açık\n", hedef_ip, baslangic, bitis, sonuc.toplam, sonuc.acik_sayisi);
    for i in 0..sonuc.toplam as usize {
        let p = &sonuc.portlar[i];
        if p.acik == 1 {
            let servis = ffi::c_str_to_string(&p.servis);
            rapor += &format!("[PORT ✓] {} — {}\n", p.port, servis);
        }
    }
    if sonuc.acik_sayisi == 0 { rapor += "[TARAMA] Açık port bulunamadı"; }
    rapor
}

// ── HTTP ──────────────────────────────────────────────────────────────────
#[tauri::command]
async fn http_get_cmd(host: String, yol: String) -> String {
    let host_c = ffi::str_to_cstring(&host);
    let yol_c = ffi::str_to_cstring(&yol);
    let cevap = tokio::task::spawn_blocking(move || unsafe { ffi::http_get(host_c.as_ptr(), 80, yol_c.as_ptr()) }).await.unwrap();
    if cevap.basarili == 0 {
        return format!("[HTTP ✗] {}", ffi::c_str_to_string(&cevap.hata));
    }
    let headerlar = ffi::c_str_to_string(&cevap.headerlar);
    let govde = ffi::c_str_to_string(&cevap.govde);
    let govde_kisalt = if govde.len() > 500 { format!("{}...\n({} byte toplam)", &govde[..500], govde.len()) } else { govde };
    format!("[HTTP ✓] {} {} — {} ms\n[HEADERS]\n{}\n[BODY]\n{}", cevap.durum_kodu, ffi::c_str_to_string(&cevap.durum_mesaj), cevap.sure_ms, headerlar, govde_kisalt)
}

// ── DNS ───────────────────────────────────────────────────────────────────
#[tauri::command]
fn dns_sorgula(domain: String) -> String {
    if domain.is_empty() { return "[DNS ✗] Domain boş olamaz".to_string(); }

    use std::net::UdpSocket;
    let istek_id: u16 = 0x1234;
    let mut paket = Vec::new();
    paket.extend_from_slice(&istek_id.to_be_bytes());
    paket.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for bolum in domain.split('.') {
        paket.push(bolum.len() as u8);
        paket.extend_from_slice(bolum.as_bytes());
    }
    paket.push(0x00);
    paket.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

    let hex_paket = bytes_to_hex(&paket);
    let mut sonuc = format!("[DNS] {} için sorgu\n[DNS] Sunucu: 8.8.8.8:53\n[HEX] {}\n", domain, hex_paket);

    match UdpSocket::bind("0.0.0.0:0") {
        Ok(socket) => {
            socket.set_read_timeout(Some(Duration::from_secs(5))).ok();
            if socket.send_to(&paket, "8.8.8.8:53").is_ok() {
                let mut buf = [0u8; 512];
                if let Ok((n, _)) = socket.recv_from(&mut buf) {
                    sonuc += &format!("[DNS] Cevap: {} byte\n", n);
                    sonuc += &format!("[HEX CEVAP] {}\n", bytes_to_hex(&buf[..n]));
                    if n > 12 {
                        let cevap_sayisi = u16::from_be_bytes([buf[6], buf[7]]);
                        sonuc += &format!("[DNS] Cevap sayısı: {}\n", cevap_sayisi);
                    }
                }
            }
        }
        Err(e) => sonuc += &format!("[DNS ✗] {}\n", e),
    }
    sonuc
}

#[tauri::command]
fn istatistik_al(state: State<AppState>) -> Istatistik {
    state.istatistik.lock().unwrap().clone()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState {
            istatistik: Mutex::new(Istatistik::default()),
            tcp_soket: Mutex::new(None),
            tcp_server_active: Arc::new(AtomicBool::new(false)),
            tcp_server_port: Mutex::new(None),
            udp_listener_active: Arc::new(AtomicBool::new(false)),
            udp_listener_port: Mutex::new(None),
            pcap_active: Arc::new(AtomicBool::new(false)),
        })
        .invoke_handler(tauri::generate_handler![
            tcp_baglan,
            tcp_sunucu_baslat,
            tcp_sunucu_durdur,
            tcp_gonder_cmd,
            baglanti_kes,
            udp_gonder,
            udp_listener_baslat,
            udp_listener_durdur,
            pcap_arayuz_listele,
            pcap_arayuz_listele_detayli,
            pcap_baslat,
            pcap_durdur,
            ping_at,
            port_tara_cmd,
            http_get_cmd,
            dns_sorgula,
            istatistik_al,
            open_verification_cmd,
            open_passive_verify_cmd,
            open_external_client_test_cmd,
            open_external_listener_cmd,
        ])
        .run(tauri::generate_context!())
        .expect("Tauri başlatılamadı");
}
