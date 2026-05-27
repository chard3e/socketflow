use std::path::Path;

fn main() {
    tauri_build::build();

    let mut build = cc::Build::new();

    build
        .file("../c-engine/tcp_server.c")
        .file("../c-engine/tcp_client.c")
        .file("../c-engine/udp_socket.c")
        .file("../c-engine/icmp_ping.c")
        .file("../c-engine/http_client.c")
        .file("../c-engine/port_scanner.c")
        .file("../c-engine/pcap_stub.c")
        .include("../c-engine")
        .warnings(false);

    let pcap_header = Path::new("../c-engine/npcap-sdk/Include/pcap.h");
    let pcap_lib_dir = Path::new("../c-engine/npcap-sdk/Lib/x64");

    if pcap_header.exists() && pcap_lib_dir.exists() {
        build
            .file("../c-engine/pcap_capture.c")
            .include("../c-engine/npcap-sdk/Include");
        println!("cargo:rustc-link-search=native=../c-engine/npcap-sdk/Lib/x64");
        println!("cargo:rustc-link-lib=wpcap");
        println!("cargo:rustc-link-lib=Packet");
        println!("cargo:warning=Npcap SDK bulundu: Monitor Mode aktif derleniyor.");
    } else {
        build.file("../c-engine/pcap_stub.c");
        println!("cargo:warning=Npcap SDK bulunamadı. Monitor Mode stub ile derlenecek. Tam aktif için c-engine/npcap-sdk klasörünü ekle.");
    }

    build.compile("network");

    println!("cargo:rustc-link-lib=Ws2_32");
    println!("cargo:rustc-link-lib=Iphlpapi");
}
