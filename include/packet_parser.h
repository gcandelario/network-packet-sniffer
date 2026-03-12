// ============================================================
// packet_parser.h
//
// Raw network header structs (Ethernet, IPv4, TCP, UDP, ICMP,
// ARP) and the ParsedPacket result type.
//
// All header structs use __attribute__((packed)) so that the
// compiler does NOT insert alignment padding between fields.
// This allows them to be safely overlaid on raw pcap bytes.
//
// Multi-byte fields are in NETWORK byte order (big-endian).
// Always call ntohs() / ntohl() before arithmetic.
// ============================================================
#pragma once

#include <pcap.h>       // pcap_pkthdr
#include <cstdint>      // uint8_t, uint16_t, uint32_t
#include <string>       // std::string
#include <sys/time.h>   // struct timeval

// ============================================================
// Protocol classification
// ============================================================
enum class Protocol { TCP, UDP, ICMP, ARP, OTHER };

// ============================================================
// TCP control flag bit masks  (RFC 793, header byte 13)
//
//  Bit 7   Bit 6   Bit 5   Bit 4   Bit 3   Bit 2   Bit 1   Bit 0
//  CWR     ECE     URG     ACK     PSH     RST     SYN     FIN
// ============================================================
namespace TCPFlags {
    constexpr uint8_t FIN = 0x01;   // Finish  — sender has no more data
    constexpr uint8_t SYN = 0x02;   // Synchronize — open a connection
    constexpr uint8_t RST = 0x04;   // Reset   — abort connection immediately
    constexpr uint8_t PSH = 0x08;   // Push    — deliver data to app right away
    constexpr uint8_t ACK = 0x10;   // Acknowledge — ack_num field is valid
    constexpr uint8_t URG = 0x20;   // Urgent  — urgent_ptr field is valid
}

// ============================================================
// EtherType field values  (IEEE 802.3 / IANA)
//   Byte 12-13 of the Ethernet frame; identifies L3 payload.
// ============================================================
namespace EtherType {
    constexpr uint16_t IPV4 = 0x0800;
    constexpr uint16_t ARP  = 0x0806;
    constexpr uint16_t IPV6 = 0x86DD;
}

// ============================================================
// IP protocol numbers  (IANA, carried in IPv4 header byte 9)
// ============================================================
namespace IPProto {
    constexpr uint8_t ICMP = 1;
    constexpr uint8_t TCP  = 6;
    constexpr uint8_t UDP  = 17;
}

// ============================================================
// Raw on-wire header structures
// ============================================================

// Ethernet II header — 14 bytes (IEEE 802.3)
//
//  Octets  0-5:  Destination MAC
//  Octets  6-11: Source MAC
//  Octets 12-13: EtherType
struct EthernetHeader {
    uint8_t  dst_mac[6];    // Destination hardware address
    uint8_t  src_mac[6];    // Source hardware address
    uint16_t ethertype;     // Payload protocol identifier
} __attribute__((packed));

// IPv4 header — minimum 20 bytes (RFC 791)
//
//  Byte 0:       Version (4 bits) | IHL in 32-bit words (4 bits)
//  Bytes 2-3:    Total datagram length (header + data)
//  Byte 8:       Time To Live — decremented at each router hop;
//                packet is discarded when TTL reaches 0
//  Byte 9:       Protocol of the encapsulated L4 payload
//  Bytes 12-15:  Source IPv4 address
//  Bytes 16-19:  Destination IPv4 address
struct IPv4Header {
    uint8_t  version_ihl;    // [7:4]=version(4), [3:0]=IHL (header len in 32-bit words)
    uint8_t  dscp_ecn;       // Differentiated services (QoS) + congestion notification
    uint16_t total_length;   // Entire datagram size in bytes
    uint16_t identification; // Used to reassemble fragmented datagrams
    uint16_t flags_fragment; // [15:13]=DF/MF flags, [12:0]=fragment offset
    uint8_t  ttl;            // Hop limit
    uint8_t  protocol;       // L4 protocol (1=ICMP, 6=TCP, 17=UDP)
    uint16_t checksum;       // Header-only checksum (not validated here)
    uint32_t src_ip;         // Source address
    uint32_t dst_ip;         // Destination address
    // Variable options (0–40 bytes) follow when IHL > 5
} __attribute__((packed));

// TCP header — minimum 20 bytes (RFC 793)
//
//  Connection setup:   SYN →  SYN+ACK →  ACK   (three-way handshake)
//  Connection teardown: FIN → FIN+ACK → ACK
//  Abrupt close:        RST (no further exchange)
struct TCPHeader {
    uint16_t src_port;    // Sending application's port
    uint16_t dst_port;    // Receiving application's port
    uint32_t seq_num;     // Sequence number of the first data byte in this segment
    uint32_t ack_num;     // Next byte the sender expects from the peer (when ACK set)
    uint8_t  data_offset; // [7:4]=header length in 32-bit words, [3:0]=reserved
    uint8_t  flags;       // URG|ACK|PSH|RST|SYN|FIN control bits
    uint16_t window_size; // Receive buffer space available (flow control)
    uint16_t checksum;    // Covers header + data + IPv4 pseudo-header
    uint16_t urgent_ptr;  // Byte offset to last urgent byte (valid only if URG set)
    // Variable options follow when data_offset > 5
} __attribute__((packed));

// UDP header — always exactly 8 bytes (RFC 768)
//
//  Connectionless; no handshake, no retransmission.
//  Used for DNS, DHCP, streaming, gaming, VoIP, etc.
struct UDPHeader {
    uint16_t src_port;  // Source port
    uint16_t dst_port;  // Destination port
    uint16_t length;    // Header + data length in bytes (minimum 8)
    uint16_t checksum;  // Optional; zero means not computed
} __attribute__((packed));

// ICMP header — minimum 8 bytes (RFC 792)
//
//  Used for diagnostics and error reporting (ping, traceroute,
//  "host unreachable", "TTL exceeded", etc.).
//
//  Common types:
//    0  = Echo Reply       (ping response)
//    3  = Destination Unreachable  (code specifies reason)
//    8  = Echo Request     (ping)
//   11  = Time Exceeded    (TTL hit zero — used by traceroute)
struct ICMPHeader {
    uint8_t  type;      // Message type
    uint8_t  code;      // Sub-type (context depends on type)
    uint16_t checksum;  // Checksum over entire ICMP message
    uint32_t rest;      // Type-specific: identifier+seq for Echo; unused for others
} __attribute__((packed));

// ARP header for IPv4-over-Ethernet — 28 bytes (RFC 826)
//
//  ARP resolves an IPv4 address to a MAC address:
//    Request:  "Who has IP x.x.x.x? Tell MAC aa:bb:cc:dd:ee:ff"
//    Reply:    "IP x.x.x.x is at MAC 11:22:33:44:55:66"
struct ARPHeader {
    uint16_t hw_type;       // Hardware type: 1 = Ethernet
    uint16_t proto_type;    // Protocol type: 0x0800 = IPv4
    uint8_t  hw_size;       // Hardware address length: 6 bytes for MAC
    uint8_t  proto_size;    // Protocol address length: 4 bytes for IPv4
    uint16_t opcode;        // 1 = ARP Request, 2 = ARP Reply
    uint8_t  sender_mac[6]; // Sender's MAC address
    uint32_t sender_ip;     // Sender's IPv4 address
    uint8_t  target_mac[6]; // Target MAC (all zeros in Request)
    uint32_t target_ip;     // Target IPv4 address
} __attribute__((packed));

// ============================================================
// ParsedPacket
//   Structured, host-order representation of a captured frame.
//   Produced by parsePacket(); consumed by display and logger.
// ============================================================
struct ParsedPacket {
    // Capture metadata
    struct timeval timestamp    = {};     // Capture time (seconds + microseconds)
    uint32_t       packet_size  = 0;      // Wire length in bytes
    bool           parse_success = false; // False → malformed or unsupported frame

    // Ethernet layer
    std::string    src_mac;
    std::string    dst_mac;
    uint16_t       ethertype    = 0;

    // Network layer
    Protocol       protocol     = Protocol::OTHER;
    std::string    protocol_str;           // "TCP", "UDP", "ICMP", "ARP", "0x86DD"…
    std::string    src_ip;
    std::string    dst_ip;
    uint8_t        ttl          = 0;

    // Transport layer (TCP / UDP)
    uint16_t       src_port     = 0;
    uint16_t       dst_port     = 0;

    // TCP-specific
    uint8_t        tcp_flags    = 0;
    std::string    tcp_flags_str;          // e.g. "[SYN ACK]"

    // ICMP-specific
    uint8_t        icmp_type    = 0;
    uint8_t        icmp_code    = 0;
    std::string    icmp_desc;              // e.g. "Echo Request", "Port Unreachable"

    // ARP-specific
    uint16_t       arp_opcode   = 0;
    std::string    arp_sender_mac;
};

// ============================================================
// Public API
// ============================================================

// Parse a raw libpcap-captured packet into a ParsedPacket.
// Returns with parse_success == false on truncated/unsupported input.
ParsedPacket parsePacket(const struct pcap_pkthdr* header, const uint8_t* data);

// Convert a network-byte-order IPv4 address to "x.x.x.x"
std::string ipToString(uint32_t ip_net);

// Format a 6-byte MAC as "xx:xx:xx:xx:xx:xx"
std::string macToString(const uint8_t* mac);

// Build TCP flag string such as "[SYN ACK]" or "---"
std::string tcpFlagsToString(uint8_t flags);

// Return a human-readable description for an ICMP type/code pair
std::string icmpTypeDesc(uint8_t type, uint8_t code);
