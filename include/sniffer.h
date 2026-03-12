// ============================================================
// sniffer.h
//
// Manages the libpcap capture lifecycle:
//   1. Open a live capture handle on a network interface
//   2. Compile and apply a BPF (Berkeley Packet Filter) program
//   3. Run the packet capture loop
//   4. Dispatch each raw packet to the parser, display, and logger
//
// BPF overview:
//   BPF expressions (e.g. "tcp port 80", "udp", "host 8.8.8.8")
//   are compiled into a small bytecode program by pcap_compile().
//   The kernel runs this bytecode in-kernel to filter packets
//   BEFORE they are copied to userspace — very efficient.
// ============================================================
#pragma once

#include <string>
#include <pcap.h>
#include "logger.h"

// Command-line options passed into the Sniffer
struct CaptureOptions {
    std::string interface;      // e.g. "eth0", "en0"
    int         count    = 0;   // Packets to capture; 0 = unlimited
    std::string filter;         // BPF filter expression; empty = capture all
    std::string output_file;    // Log file path; empty = no file logging
};

class Sniffer {
public:
    explicit Sniffer(const CaptureOptions& opts);
    ~Sniffer();

    Sniffer(const Sniffer&) = delete;
    Sniffer& operator=(const Sniffer&) = delete;

    // Open the capture handle, apply the BPF filter, then block in
    // pcap_loop() until the packet limit is reached or stop() is called.
    // Returns true on clean exit, false on any libpcap error.
    bool start();

    // Break out of the pcap_loop() — safe to call from a signal handler
    // because pcap_breakloop() is documented as async-signal-safe.
    void stop();

    int packetsCaptured() const { return packets_captured_; }

private:
    // Static callback required by pcap_loop().
    // user_data is reinterpret_cast<u_char*>(this).
    static void packetCallback(u_char* user_data,
                               const struct pcap_pkthdr* header,
                               const u_char* packet);

    void processPacket(const struct pcap_pkthdr* header, const u_char* packet);

    CaptureOptions opts_;
    pcap_t*        handle_           = nullptr;
    int            packets_captured_ = 0;
    Logger         logger_;
};
