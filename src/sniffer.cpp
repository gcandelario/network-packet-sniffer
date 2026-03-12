// ============================================================
// sniffer.cpp
//
// libpcap capture lifecycle implementation.
//
// libpcap key concepts:
//
//  pcap_open_live()  — opens a live capture on a named interface
//                      in promiscuous mode (captures all frames,
//                      not just those addressed to our MAC).
//
//  pcap_compile()    — compiles a BPF filter expression string
//                      into an efficient in-kernel bytecode program.
//
//  pcap_setfilter()  — installs the compiled filter so the kernel
//                      discards non-matching packets before copying
//                      them to userspace (very efficient).
//
//  pcap_loop()       — blocks and calls our callback for each
//                      captured packet; exits when count is reached
//                      or pcap_breakloop() is called.
//
//  pcap_breakloop()  — signals pcap_loop() to stop; documented as
//                      safe to call from a signal handler.
// ============================================================

#include "sniffer.h"
#include "packet_parser.h"
#include "display.h"

#include <iostream>
#include <cstring>

// How many bytes to capture from each packet.
// 65535 ensures we always capture the full payload on any real network.
static constexpr int SNAP_LEN = 65535;

// 1 = enable promiscuous mode.
// Without it, the NIC hardware-filters frames to only deliver
// those addressed to our own MAC, the broadcast address, or
// multicast groups we've joined.
static constexpr int PROMISC = 1;

// Packet delivery timeout in milliseconds.
// libpcap may buffer multiple packets; this limits how long it
// waits before delivering a partially-filled buffer to us.
static constexpr int TIMEOUT_MS = 1000;

// ============================================================

Sniffer::Sniffer(const CaptureOptions& opts)
    : opts_(opts), logger_(opts.output_file) {}

Sniffer::~Sniffer() {
    if (handle_ != nullptr) {
        pcap_close(handle_);
        handle_ = nullptr;
    }
}

bool Sniffer::start() {
    char errbuf[PCAP_ERRBUF_SIZE];
    errbuf[0] = '\0';

    // -------------------------------------------------------
    // Open the live capture handle
    // -------------------------------------------------------
    handle_ = pcap_open_live(opts_.interface.c_str(),
                             SNAP_LEN, PROMISC, TIMEOUT_MS, errbuf);
    if (handle_ == nullptr) {
        std::cerr << Color::RED << "[!] Cannot open '" << opts_.interface
                  << "': " << errbuf << Color::RESET << "\n";
        if (std::string(errbuf).find("Permission denied") != std::string::npos ||
            std::string(errbuf).find("Operation not permitted") != std::string::npos) {
            std::cerr << "    Hint: Run with sudo.\n";
        }
        return false;
    }

    // pcap_open_live may still succeed but store a non-fatal warning
    if (errbuf[0] != '\0') {
        std::cerr << Color::YELLOW << "[!] Warning: " << errbuf
                  << Color::RESET << "\n";
    }

    // -------------------------------------------------------
    // Verify link-layer type
    // -------------------------------------------------------
    // This sniffer only handles Ethernet (DLT_EN10MB).
    // Other link types (loopback DLT_NULL, Wi-Fi radiotap, PPP, etc.)
    // have different header layouts and are not supported here.
    const int link_type = pcap_datalink(handle_);
    if (link_type != DLT_EN10MB) {
        std::cerr << Color::RED
                  << "[!] Unsupported link type: "
                  << pcap_datalink_val_to_name(link_type)
                  << " (only Ethernet / DLT_EN10MB is supported)"
                  << Color::RESET << "\n";
        return false;
    }

    // -------------------------------------------------------
    // Compile and apply BPF filter
    // -------------------------------------------------------
    if (!opts_.filter.empty()) {
        struct bpf_program fp;

        // pcap_compile translates the human-readable expression into
        // bytecode. The third arg (1) enables optimisation.
        // PCAP_NETMASK_UNKNOWN is used when we don't need direction-
        // dependent filtering (e.g. "broadcast").
        if (pcap_compile(handle_, &fp, opts_.filter.c_str(),
                         1, PCAP_NETMASK_UNKNOWN) == -1) {
            std::cerr << Color::RED
                      << "[!] BPF compile error: " << pcap_geterr(handle_)
                      << Color::RESET << "\n";
            return false;
        }
        if (pcap_setfilter(handle_, &fp) == -1) {
            std::cerr << Color::RED
                      << "[!] Failed to set BPF filter: " << pcap_geterr(handle_)
                      << Color::RESET << "\n";
            pcap_freecode(&fp);
            return false;
        }
        pcap_freecode(&fp);
        std::cout << Color::CYAN << "[*] BPF filter: \""
                  << opts_.filter << "\"" << Color::RESET << "\n";
    }

    // -------------------------------------------------------
    // Open log file (if requested)
    // -------------------------------------------------------
    if (!opts_.output_file.empty()) {
        if (!logger_.open()) {
            std::cerr << Color::RED
                      << "[!] Cannot open output file: " << opts_.output_file
                      << Color::RESET << "\n";
            return false;
        }
        std::cout << Color::CYAN << "[*] Logging to: "
                  << opts_.output_file << Color::RESET << "\n";
    }

    // -------------------------------------------------------
    // Print capture start information
    // -------------------------------------------------------
    std::cout << Color::CYAN << "[*] Interface: " << opts_.interface << Color::RESET << "\n";
    if (opts_.count > 0) {
        std::cout << Color::CYAN << "[*] Packet limit: " << opts_.count
                  << Color::RESET << "\n";
    }
    std::cout << Color::CYAN << "[*] Press Ctrl+C to stop." << Color::RESET << "\n\n";

    printTableHeader();

    // -------------------------------------------------------
    // Enter the capture loop
    // -------------------------------------------------------
    // pcap_loop(handle, count, callback, user_data)
    //   count = 0 means loop indefinitely (until pcap_breakloop).
    //   user_data is an opaque u_char* we can use to pass context;
    //   we pass `this` so the static callback can reach our members.
    const int ret = pcap_loop(handle_,
                              opts_.count,
                              &Sniffer::packetCallback,
                              reinterpret_cast<u_char*>(this));

    if (ret == -1) {
        std::cerr << Color::RED
                  << "[!] pcap_loop error: " << pcap_geterr(handle_)
                  << Color::RESET << "\n";
        return false;
    }
    // ret == 0  → count reached normally
    // ret == -2 → pcap_breakloop() was called (Ctrl+C / stop())

    std::cout << "\n" << Color::CYAN
              << "[*] Capture complete. "
              << packets_captured_ << " packet(s) captured."
              << Color::RESET << "\n";

    if (!opts_.output_file.empty()) {
        std::cout << Color::CYAN << "[*] Saved to: "
                  << opts_.output_file << Color::RESET << "\n";
    }

    return true;
}

void Sniffer::stop() {
    if (handle_ != nullptr) {
        pcap_breakloop(handle_);
    }
}

// ============================================================
// Static pcap callback — invoked by libpcap for each packet
// ============================================================
void Sniffer::packetCallback(u_char* user_data,
                              const struct pcap_pkthdr* header,
                              const u_char* packet) {
    // Cast user_data back to the Sniffer that registered this callback
    Sniffer* self = reinterpret_cast<Sniffer*>(user_data);
    self->processPacket(header, packet);
}

void Sniffer::processPacket(const struct pcap_pkthdr* header,
                             const u_char* packet) {
    ++packets_captured_;

    // Parse the raw bytes into a structured, host-order representation
    const ParsedPacket pkt = parsePacket(header,
                                         reinterpret_cast<const uint8_t*>(packet));
    if (!pkt.parse_success) {
        return;  // Silently skip malformed or unsupported frames
    }

    displayPacket(pkt);

    if (logger_.isOpen()) {
        logger_.log(pkt);
    }
}
