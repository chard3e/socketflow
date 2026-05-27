cmake_minimum_required(VERSION 3.16)
project(network_engine C)

set(CMAKE_C_STANDARD 11)

# Npcap SDK yolu
set(NPCAP_SDK_DIR "${CMAKE_SOURCE_DIR}/npcap-sdk")

include_directories(
    ${CMAKE_SOURCE_DIR}
    ${NPCAP_SDK_DIR}/Include
)

link_directories(
    ${NPCAP_SDK_DIR}/Lib/x64
)

add_library(network_engine STATIC
    tcp_server.c
    tcp_client.c
    udp_socket.c
    icmp_ping.c
    port_scanner.c
    http_client.c
    pcap_capture.c
)

target_link_libraries(network_engine
    ws2_32
    iphlpapi
    wpcap
    Packet
)