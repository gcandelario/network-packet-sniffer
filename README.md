# Network Packet Sniffer

A command-line network packet sniffer written in C++17 using libpcap. Captures live traffic on a network interface, parses Ethernet/IPv4/TCP/UDP/ICMP/ARP headers from raw bytes, and displays each packet in a color-coded columnar format. Optionally logs to `.csv` or `.txt` files.

Built as a cybersecurity learning and portfolio project to demonstrate low-level network programming, protocol parsing, and the libpcap API.

---

## Features

- Live packet capture via libpcap in promiscuous mode
- Full manual header parsing (no high-level abstraction libraries):
  - Ethernet II (MAC addresses, EtherType)
  - IPv4 (source/destination IP, TTL, protocol)
  - TCP (ports, sequence/ack numbers, SYN/ACK/FIN/RST/PSH/URG flags)
  - UDP (ports)
  - ICMP (type/code with human-readable descriptions)
  - ARP (request/reply, sender/target IP+MAC)
- BPF filter support (e.g. `"tcp port 80"`, `"udp port 53"`, `"host 8.8.8.8"`)
- Color-coded terminal output — TCP=green, UDP=blue, ICMP=yellow, ARP=magenta
- Optional packet-count limit (`-c`)
- Optional output logging to `.csv` (spreadsheet-ready) or `.txt`
- Graceful Ctrl+C shutdown with capture summary
- Auto-detects default interface when `-i` is omitted

---

## Prerequisites

| Dependency | Linux | macOS |
|---|---|---|
| libpcap | `sudo apt install libpcap-dev` | `brew install libpcap` (or use the system version — already present) |
| g++ / clang++ | `sudo apt install build-essential` | Xcode Command Line Tools |
| CMake ≥ 3.14 | `sudo apt install cmake` | `brew install cmake` |

---

## Build

### CMake (recommended)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

The binary is `build/packet_sniffer`.

### Make (alternative)

```bash
make              # optimised build → ./packet_sniffer
make debug        # debug build with -g
make clean
```

---

## Usage

```
sudo ./packet_sniffer [options]

Options:
  -i <interface>   Network interface (e.g. eth0, en0, wlan0)
  -c <count>       Stop after capturing <count> packets
  -f <filter>      BPF filter expression
  -o <file>        Log output to file (.csv or .txt)
  --help           Show help
```

### Examples

```bash
# Capture everything on eth0
sudo ./packet_sniffer -i eth0

# Capture 100 TCP packets only
sudo ./packet_sniffer -i eth0 -c 100 -f "tcp"

# Monitor DNS queries (UDP port 53)
sudo ./packet_sniffer -i eth0 -f "udp port 53"

# Capture HTTPS traffic and save to CSV
sudo ./packet_sniffer -i eth0 -f "tcp port 443" -o https.csv

# Watch all traffic to/from a specific host
sudo ./packet_sniffer -i eth0 -f "host 8.8.8.8" -c 50

# macOS — use en0 (Wi-Fi) or en1
sudo ./packet_sniffer -i en0 -f "tcp"
```

### Finding your interface name

```bash
# Linux
ip link show
# or
ifconfig -a

# macOS
ifconfig
networksetup -listallhardwareports
```

---

## Output

```
TIMESTAMP          PROTO   SOURCE                    DESTINATION              FLAGS/INFO          SIZE
--------------------------------------------------------------------------------------------------------
09:14:32.841203    TCP     192.168.1.10:52341        142.250.80.46:443        [SYN]               (74 B)
09:14:32.844007    UDP     8.8.8.8:53                192.168.1.10:44521       ---                 (144 B)
09:14:33.012345    ICMP    192.168.1.10              8.8.8.8                  Echo Request        (98 B)
09:14:33.102000    ARP     192.168.1.1               192.168.1.10             Who has?            (42 B)
```

See `example_output.txt` for a full sample session.

---

## How It Works

### Packet Sniffing and libpcap

`libpcap` is a portable C library that provides a uniform API for capturing network traffic. On Linux it uses raw sockets (`AF_PACKET`) or a kernel-level mechanism. On macOS it uses the BPF (Berkeley Packet Filter) device.

When you call `pcap_open_live()` with `promisc=1`, the NIC is put into **promiscuous mode** — it forwards all frames it sees on the wire to the OS, regardless of destination MAC address. This is how Wireshark and tcpdump work under the hood.

### BPF Filters

A BPF filter expression like `"tcp port 80"` is compiled by `pcap_compile()` into a small bytecode program. The kernel runs this program **before** copying the packet to userspace, so non-matching packets are dropped at the kernel boundary — this is extremely efficient even at high traffic rates.

### Packet Parsing

libpcap delivers a raw byte array starting at the beginning of the **Ethernet frame**. We parse it by:

1. Casting the first 14 bytes to `EthernetHeader` to get the EtherType
2. If EtherType is `0x0800` (IPv4), casting the next 20+ bytes to `IPv4Header`
3. Using `IPv4Header.protocol` to dispatch to TCP (6), UDP (17), or ICMP (1)
4. If EtherType is `0x0806` (ARP), casting to `ARPHeader`

All header structs use `__attribute__((packed))` to prevent the compiler from inserting alignment padding. Multi-byte fields are in **network byte order** (big-endian), so we call `ntohs()` / `ntohl()` before arithmetic.

### Header Structure Layout

```
[ Ethernet 14B ][ IP 20B+ ][ TCP/UDP/ICMP 8-20B+ ][ Application data ]

Ethernet:  dst_mac(6) src_mac(6) ethertype(2)
IPv4:      ver/IHL(1) DSCP(1) len(2) id(2) flags(2) ttl(1) proto(1) cksum(2) src(4) dst(4)
TCP:       sport(2) dport(2) seq(4) ack(4) offset(1) flags(1) win(2) cksum(2) urg(2)
UDP:       sport(2) dport(2) len(2) cksum(2)
ICMP:      type(1) code(1) cksum(2) rest(4)
ARP:       hw_type(2) proto(2) hw_sz(1) pr_sz(1) op(2) src_mac(6) src_ip(4) dst_mac(6) dst_ip(4)
```

---

## Root / sudo Requirement

Capturing raw packets requires either:
- Running as root (`sudo`)
- The `CAP_NET_RAW` Linux capability (`sudo setcap cap_net_raw+ep ./packet_sniffer`)

This is enforced by the OS, not by this program. The sniffer checks `getuid()` at startup and exits with a clear message if not elevated.

---

## Platform Notes

| Platform | Status |
|---|---|
| Linux | Fully supported |
| macOS | Fully supported (`en0` = Wi-Fi, `en1` = Ethernet on most Macs) |
| Windows | Not supported. Use WinPcap or Npcap and replace `<pcap.h>` with `<pcap/pcap.h>`; `__attribute__((packed))` becomes `#pragma pack`. |

---

## Project Structure

```
network-packet-sniffer/
├── src/
│   ├── main.cpp           Entry point, argument parsing, signal handling
│   ├── sniffer.cpp        libpcap lifecycle (open, filter, loop, callback)
│   ├── packet_parser.cpp  Ethernet/IP/TCP/UDP/ICMP/ARP header parsing
│   ├── display.cpp        ANSI color terminal output
│   └── logger.cpp         CSV / TXT file logging
├── include/
│   ├── sniffer.h
│   ├── packet_parser.h    Header structs + ParsedPacket type
│   ├── display.h
│   └── logger.h
├── CMakeLists.txt
├── Makefile
├── example_output.txt
└── README.md
```
