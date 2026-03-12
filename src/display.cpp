// ============================================================
// display.cpp
//
// Color-coded, columnar terminal output for captured packets.
//
// Output format per packet:
//   HH:MM:SS.uuuuuu  PROTO  SRC_IP:PORT  →  DST_IP:PORT  FLAGS  (N B)
//
// Protocol color coding:
//   TCP   → green     UDP   → blue
//   ICMP  → yellow    ARP   → magenta    OTHER → white
// ============================================================

#include "display.h"

#include <iostream>
#include <iomanip>   // setw, left
#include <ctime>     // localtime, strftime
#include <cstdio>    // snprintf
#include <string>

const char* protocolColor(Protocol proto) {
    switch (proto) {
        case Protocol::TCP:   return Color::GREEN;
        case Protocol::UDP:   return Color::BLUE;
        case Protocol::ICMP:  return Color::YELLOW;
        case Protocol::ARP:   return Color::MAGENTA;
        default:              return Color::WHITE;
    }
}

std::string formatTimestamp(const struct timeval& tv) {
    // Convert seconds to broken-down local time
    const time_t t = tv.tv_sec;
    const struct tm* lt = localtime(&t);  // localtime is not thread-safe but fine here

    char hms[16];
    strftime(hms, sizeof(hms), "%H:%M:%S", lt);

    char full[32];
    // Append 6-digit microseconds; tv_usec is at most 999999
    snprintf(full, sizeof(full), "%s.%06ld", hms, static_cast<long>(tv.tv_usec));
    return std::string(full);
}

void printBanner() {
    std::cout
        << Color::CYAN << Color::BOLD
        << "╔══════════════════════════════════════════════════════╗\n"
        << "║        Network Packet Sniffer  ·  libpcap / C++17   ║\n"
        << "║    Captures Ethernet, IPv4, TCP, UDP, ICMP, ARP     ║\n"
        << "╚══════════════════════════════════════════════════════╝\n"
        << Color::RESET << "\n";
}

void printTableHeader() {
    std::cout
        << Color::BOLD << Color::DIM
        << std::left
        << std::setw(18) << "TIMESTAMP"
        << std::setw(8)  << "PROTO"
        << std::setw(24) << "SOURCE"
        << "    "
        << std::setw(24) << "DESTINATION"
        << std::setw(20) << "FLAGS/INFO"
        << "SIZE"
        << Color::RESET << "\n"
        << Color::DIM
        << std::string(104, '-')
        << Color::RESET << "\n";
}

void displayPacket(const ParsedPacket& pkt) {
    const char* col = protocolColor(pkt.protocol);
    const std::string ts = formatTimestamp(pkt.timestamp);

    // Build "IP:port" strings; ICMP and ARP have no port numbers
    std::string src = pkt.src_ip;
    std::string dst = pkt.dst_ip;
    if (pkt.src_port != 0 || pkt.dst_port != 0) {
        src += ":" + std::to_string(pkt.src_port);
        dst += ":" + std::to_string(pkt.dst_port);
    }

    // Build flags/info column
    std::string info;
    switch (pkt.protocol) {
        case Protocol::TCP:
            info = pkt.tcp_flags_str;
            break;
        case Protocol::ICMP:
            info = pkt.icmp_desc;
            break;
        case Protocol::ARP:
            info = (pkt.arp_opcode == 1) ? "Who has?" : "Is at";
            break;
        default:
            break;
    }

    // Truncate long strings so columns stay aligned
    auto truncate = [](const std::string& s, size_t max) -> std::string {
        return (s.size() > max) ? s.substr(0, max - 1) + "…" : s;
    };

    std::cout
        << Color::DIM  << std::left << std::setw(18) << ts             << Color::RESET
        << col         << Color::BOLD << std::setw(8) << pkt.protocol_str << Color::RESET
        << std::setw(24) << truncate(src, 24)
        << Color::CYAN << " →  " << Color::RESET
        << std::setw(24) << truncate(dst, 24)
        << col         << std::setw(20) << truncate(info, 20)          << Color::RESET
        << Color::DIM  << "(" << pkt.packet_size << " B)"              << Color::RESET
        << "\n";
}
