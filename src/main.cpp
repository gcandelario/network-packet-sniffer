// ============================================================
// main.cpp
//
// Entry point for the Network Packet Sniffer.
// Responsibilities:
//   1. Parse command-line arguments
//   2. Verify root / CAP_NET_RAW privileges
//   3. Auto-detect the default interface if none is given
//   4. Install a SIGINT handler for graceful Ctrl+C shutdown
//   5. Hand off to Sniffer::start()
// ============================================================

#include <iostream>
#include <string>
#include <stdexcept>   // stoi exceptions
#include <csignal>     // signal(), SIGINT
#include <unistd.h>    // getuid()
#include <pcap.h>      // pcap_findalldevs, PCAP_IF_LOOPBACK

#include "sniffer.h"
#include "display.h"

// ============================================================
// Global sniffer pointer for SIGINT handler
// ============================================================
// Note: accessing a non-trivial object from a signal handler is
// technically undefined behaviour per POSIX (only async-signal-safe
// functions are guaranteed). In practice this works reliably on
// Linux/macOS because pcap_breakloop() does nothing more than set
// a flag, and the write to stdout completes before any race occurs.
static Sniffer* g_sniffer = nullptr;

void signalHandler(int /*signum*/) {
    // Print on its own line so it does not collide with packet output
    const char msg[] = "\n\033[33m[!] Interrupt received — stopping capture...\033[0m\n";
    // Use write() here because it is async-signal-safe
    // NOLINTNEXTLINE(cert-err33-c)
    (void)write(STDOUT_FILENO, msg, sizeof(msg) - 1);

    if (g_sniffer != nullptr) {
        g_sniffer->stop();  // calls pcap_breakloop() internally
    }
}

// ============================================================
// Usage / help text
// ============================================================
static void printUsage(const char* prog) {
    std::cout
        << "\nUsage: sudo " << prog << " [options]\n\n"
        << "Options:\n"
        << "  -i <interface>   Network interface (e.g. eth0, en0, wlan0)\n"
        << "  -c <count>       Stop after capturing <count> packets\n"
        << "  -f <filter>      BPF filter expression\n"
        << "                     Examples: \"tcp\"  \"udp port 53\"  \"host 8.8.8.8\"\n"
        << "  -o <file>        Log output to file (.csv or .txt)\n"
        << "  --help           Show this message\n\n"
        << "Examples:\n"
        << "  sudo " << prog << " -i eth0\n"
        << "  sudo " << prog << " -i en0  -c 100  -f \"tcp port 443\"\n"
        << "  sudo " << prog << " -i eth0 -f \"udp port 53\" -o dns.csv\n"
        << "  sudo " << prog << " -i wlan0 -c 500 -o capture.txt\n\n";
}

// ============================================================
// Main
// ============================================================
int main(int argc, char* argv[]) {

    CaptureOptions opts;

    // ----------------------------------------------------------
    // Argument parsing
    // ----------------------------------------------------------
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];

        if (arg == "--help" || arg == "-h") {
            printUsage(argv[0]);
            return 0;

        } else if (arg == "-i") {
            if (i + 1 >= argc) { std::cerr << "Error: -i requires an interface name\n"; return 1; }
            opts.interface = argv[++i];

        } else if (arg == "-c") {
            if (i + 1 >= argc) { std::cerr << "Error: -c requires a count\n"; return 1; }
            try {
                opts.count = std::stoi(argv[++i]);
                if (opts.count <= 0) throw std::invalid_argument("must be positive");
            } catch (const std::exception& e) {
                std::cerr << "Error: -c " << e.what() << "\n";
                return 1;
            }

        } else if (arg == "-f") {
            if (i + 1 >= argc) { std::cerr << "Error: -f requires a BPF filter string\n"; return 1; }
            opts.filter = argv[++i];

        } else if (arg == "-o") {
            if (i + 1 >= argc) { std::cerr << "Error: -o requires a filename\n"; return 1; }
            opts.output_file = argv[++i];

        } else {
            std::cerr << "Unknown option: " << arg << "\n";
            printUsage(argv[0]);
            return 1;
        }
    }

    // ----------------------------------------------------------
    // Root privilege check
    // ----------------------------------------------------------
    // Raw socket capture requires root or the CAP_NET_RAW capability.
    // Without it, pcap_open_live() will fail with "Permission denied".
    if (getuid() != 0) {
        std::cerr << Color::RED
                  << "[!] Root privileges required for packet capture.\n"
                  << Color::RESET
                  << "    Run as: sudo " << argv[0] << " [options]\n";
        return 1;
    }

    // ----------------------------------------------------------
    // Interface auto-detection
    // ----------------------------------------------------------
    if (opts.interface.empty()) {
        char errbuf[PCAP_ERRBUF_SIZE];
        pcap_if_t* devs = nullptr;

        if (pcap_findalldevs(&devs, errbuf) == 0 && devs != nullptr) {
            // Prefer the first non-loopback device
            for (const pcap_if_t* d = devs; d != nullptr; d = d->next) {
                if (!(d->flags & PCAP_IF_LOOPBACK)) {
                    opts.interface = d->name;
                    break;
                }
            }
            // Fallback to the first device (may be loopback) if nothing else found
            if (opts.interface.empty()) {
                opts.interface = devs->name;
            }
            pcap_freealldevs(devs);
        }

        if (opts.interface.empty()) {
            std::cerr << "[!] Could not detect a network interface.\n"
                      << "    Specify one with: -i <interface>\n";
            return 1;
        }

        std::cout << Color::CYAN << "[*] Auto-selected interface: "
                  << opts.interface << Color::RESET << "\n";
    }

    // ----------------------------------------------------------
    // Banner
    // ----------------------------------------------------------
    printBanner();

    // ----------------------------------------------------------
    // Signal handler
    // ----------------------------------------------------------
    Sniffer sniffer(opts);
    g_sniffer = &sniffer;
    std::signal(SIGINT, signalHandler);

    // ----------------------------------------------------------
    // Start capture
    // ----------------------------------------------------------
    return sniffer.start() ? 0 : 1;
}
