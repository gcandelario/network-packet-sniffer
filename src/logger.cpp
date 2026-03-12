// ============================================================
// logger.cpp
//
// File output for captured packet data.
//
// .csv output columns:
//   timestamp, protocol, src_ip, src_port, dst_ip, dst_port,
//   flags, icmp_type, icmp_code, size_bytes, ttl
//
// .txt output mirrors the terminal display without ANSI codes.
// ============================================================

#include "logger.h"
#include "display.h"   // formatTimestamp

#include <algorithm>   // transform
#include <iomanip>     // setw, left
#include <iostream>

Logger::Logger(const std::string& filename) : filename_(filename) {
    if (!filename_.empty()) {
        // Detect format from lowercase extension
        std::string lower = filename_;
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

        if (lower.size() >= 4 && lower.compare(lower.size() - 4, 4, ".csv") == 0) {
            format_ = Format::CSV;
        } else {
            format_ = Format::TXT;
        }
    }
}

Logger::~Logger() { close(); }

bool Logger::open() {
    if (filename_.empty()) return false;

    // Append mode so multiple runs accumulate into the same file
    file_.open(filename_, std::ios::out | std::ios::app);
    if (!file_.is_open()) return false;

    if (format_ == Format::CSV) {
        writeCsvHeader();
    } else {
        file_ << "# Network Packet Sniffer — capture log\n"
              << "# TIMESTAMP           PROTO   SOURCE                    "
                 "DESTINATION              FLAGS               SIZE\n\n";
    }
    return true;
}

void Logger::close() {
    if (file_.is_open()) file_.close();
}

void Logger::log(const ParsedPacket& pkt) {
    if (!file_.is_open()) return;
    if (format_ == Format::CSV) {
        writeCsvRecord(pkt);
    } else {
        writeTxtRecord(pkt);
    }
}

// ============================================================
// CSV helpers
// ============================================================

void Logger::writeCsvHeader() {
    file_ << "timestamp,protocol,src_ip,src_port,dst_ip,dst_port,"
             "flags,icmp_type,icmp_code,size_bytes,ttl\n";
}

void Logger::writeCsvRecord(const ParsedPacket& pkt) {
    std::string flags;
    if (pkt.protocol == Protocol::TCP)  flags = pkt.tcp_flags_str;
    if (pkt.protocol == Protocol::ICMP) flags = pkt.icmp_desc;
    if (pkt.protocol == Protocol::ARP)  flags = (pkt.arp_opcode == 1) ? "Request" : "Reply";

    file_ << formatTimestamp(pkt.timestamp) << ","
          << pkt.protocol_str              << ","
          << pkt.src_ip                    << ","
          << pkt.src_port                  << ","
          << pkt.dst_ip                    << ","
          << pkt.dst_port                  << ","
          << "\"" << flags                << "\","
          << static_cast<int>(pkt.icmp_type) << ","
          << static_cast<int>(pkt.icmp_code) << ","
          << pkt.packet_size               << ","
          << static_cast<int>(pkt.ttl)     << "\n";
}

// ============================================================
// TXT helpers
// ============================================================

void Logger::writeTxtRecord(const ParsedPacket& pkt) {
    std::string src = pkt.src_ip;
    std::string dst = pkt.dst_ip;
    if (pkt.src_port != 0 || pkt.dst_port != 0) {
        src += ":" + std::to_string(pkt.src_port);
        dst += ":" + std::to_string(pkt.dst_port);
    }

    std::string flags;
    if (pkt.protocol == Protocol::TCP)  flags = pkt.tcp_flags_str;
    if (pkt.protocol == Protocol::ICMP) flags = pkt.icmp_desc;
    if (pkt.protocol == Protocol::ARP)  flags = (pkt.arp_opcode == 1) ? "[Request]" : "[Reply]";

    file_ << std::left
          << std::setw(22) << formatTimestamp(pkt.timestamp)
          << std::setw(8)  << pkt.protocol_str
          << std::setw(26) << src
          << std::setw(26) << dst
          << std::setw(20) << flags
          << "(" << pkt.packet_size << " B)\n";
}
