// ============================================================
// packet_parser.cpp
//
// Parses raw libpcap bytes into a ParsedPacket by walking
// down the protocol stack:
//
//   Ethernet frame
//     └── IPv4 datagram   (EtherType 0x0800)
//     │     ├── TCP segment
//     │     ├── UDP datagram
//     │     └── ICMP message
//     └── ARP message     (EtherType 0x0806)
//
// Bounds checks are performed at every layer to guard against
// truncated captures (snaplen shorter than the actual packet).
// ============================================================

#include "packet_parser.h"

#include <netinet/in.h>  // ntohs(), ntohl()
#include <cstdio>        // snprintf
#include <cstring>       // memcpy
#include <sstream>       // ostringstream (unused but kept for future use)

// Ethernet II header is always exactly 14 bytes
static constexpr size_t ETHERNET_HEADER_LEN = 14;

// ============================================================
// Helper implementations
// ============================================================

std::string ipToString(uint32_t ip_net) {
    // ip_net is stored in network byte order.
    // memcpy avoids strict-aliasing issues with type-punning.
    uint8_t b[4];
    std::memcpy(b, &ip_net, sizeof(b));
    // b[0] is the most-significant byte (first octet in dotted notation)
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%d.%d.%d.%d", b[0], b[1], b[2], b[3]);
    return std::string(buf);
}

std::string macToString(const uint8_t* mac) {
    char buf[18];
    std::snprintf(buf, sizeof(buf),
                  "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return std::string(buf);
}

std::string tcpFlagsToString(uint8_t flags) {
    if (flags == 0) return "---";
    std::string s = "[";
    if (flags & TCPFlags::SYN) s += "SYN ";
    if (flags & TCPFlags::ACK) s += "ACK ";
    if (flags & TCPFlags::FIN) s += "FIN ";
    if (flags & TCPFlags::RST) s += "RST ";
    if (flags & TCPFlags::PSH) s += "PSH ";
    if (flags & TCPFlags::URG) s += "URG ";
    if (s.back() == ' ') s.pop_back();  // trim trailing space
    s += "]";
    return s;
}

std::string icmpTypeDesc(uint8_t type, uint8_t code) {
    // Source: RFC 792 and IANA ICMP Parameters registry
    switch (type) {
        case 0:  return "Echo Reply";
        case 3:
            // Type 3 — Destination Unreachable; code identifies the reason
            switch (code) {
                case 0:  return "Net Unreachable";
                case 1:  return "Host Unreachable";
                case 2:  return "Protocol Unreachable";
                case 3:  return "Port Unreachable";
                case 4:  return "Frag Needed (DF set)";
                case 5:  return "Source Route Failed";
                default: return "Destination Unreachable";
            }
        case 4:  return "Source Quench";       // Deprecated (RFC 6633)
        case 5:  return "Redirect";
        case 8:  return "Echo Request";
        case 9:  return "Router Advertisement";
        case 10: return "Router Solicitation";
        case 11:
            // Type 11 — Time Exceeded; used by traceroute
            return (code == 0) ? "TTL Exceeded in Transit"
                               : "Fragment Reassembly Time Exceeded";
        case 12: return "Parameter Problem";
        case 13: return "Timestamp Request";
        case 14: return "Timestamp Reply";
        case 15: return "Information Request";  // Obsolete
        case 16: return "Information Reply";    // Obsolete
        default: return "ICMP Type " + std::to_string(type);
    }
}

// ============================================================
// parsePacket — main entry point
// ============================================================
ParsedPacket parsePacket(const struct pcap_pkthdr* header, const uint8_t* data) {
    ParsedPacket pkt;
    pkt.timestamp   = header->ts;
    pkt.packet_size = header->len;  // Original wire length (may exceed caplen)

    // caplen is how many bytes were actually captured.
    // It can be less than len when snaplen truncates the packet.
    const uint32_t caplen = header->caplen;

    // -------------------------------------------------------
    // Layer 2: Ethernet
    // -------------------------------------------------------
    if (caplen < ETHERNET_HEADER_LEN) {
        return pkt;  // Frame too short to hold an Ethernet header
    }

    const auto* eth = reinterpret_cast<const EthernetHeader*>(data);
    pkt.src_mac  = macToString(eth->src_mac);
    pkt.dst_mac  = macToString(eth->dst_mac);
    pkt.ethertype = ntohs(eth->ethertype);

    const uint8_t* l3_data = data + ETHERNET_HEADER_LEN;
    uint32_t       l3_len  = caplen - ETHERNET_HEADER_LEN;

    // -------------------------------------------------------
    // Layer 3: IPv4 or ARP
    // -------------------------------------------------------
    if (pkt.ethertype == EtherType::IPV4) {

        if (l3_len < sizeof(IPv4Header)) return pkt;
        const auto* ip = reinterpret_cast<const IPv4Header*>(l3_data);

        // Extract the 4-bit IP version and 4-bit header length (IHL).
        // IHL is in units of 32-bit (4-byte) words.
        const uint8_t ip_version = (ip->version_ihl >> 4) & 0x0F;
        const uint8_t ihl_bytes  = static_cast<uint8_t>((ip->version_ihl & 0x0F) * 4u);

        if (ip_version != 4 || ihl_bytes < 20) return pkt;  // Malformed
        if (l3_len < static_cast<uint32_t>(ihl_bytes))  return pkt;  // Truncated

        pkt.src_ip = ipToString(ip->src_ip);
        pkt.dst_ip = ipToString(ip->dst_ip);
        pkt.ttl    = ip->ttl;

        const uint8_t* l4_data = l3_data + ihl_bytes;
        uint32_t       l4_len  = l3_len  - ihl_bytes;

        // ---------------------------------------------------
        // Layer 4: TCP / UDP / ICMP
        // ---------------------------------------------------
        switch (ip->protocol) {

            case IPProto::TCP: {
                pkt.protocol     = Protocol::TCP;
                pkt.protocol_str = "TCP";
                if (l4_len < sizeof(TCPHeader)) break;

                const auto* tcp  = reinterpret_cast<const TCPHeader*>(l4_data);
                pkt.src_port     = ntohs(tcp->src_port);
                pkt.dst_port     = ntohs(tcp->dst_port);
                pkt.tcp_flags    = tcp->flags;
                pkt.tcp_flags_str = tcpFlagsToString(tcp->flags);
                break;
            }

            case IPProto::UDP: {
                pkt.protocol     = Protocol::UDP;
                pkt.protocol_str = "UDP";
                if (l4_len < sizeof(UDPHeader)) break;

                const auto* udp = reinterpret_cast<const UDPHeader*>(l4_data);
                pkt.src_port    = ntohs(udp->src_port);
                pkt.dst_port    = ntohs(udp->dst_port);
                break;
            }

            case IPProto::ICMP: {
                pkt.protocol     = Protocol::ICMP;
                pkt.protocol_str = "ICMP";
                if (l4_len < sizeof(ICMPHeader)) break;

                const auto* icmp = reinterpret_cast<const ICMPHeader*>(l4_data);
                pkt.icmp_type    = icmp->type;
                pkt.icmp_code    = icmp->code;
                pkt.icmp_desc    = icmpTypeDesc(icmp->type, icmp->code);
                break;
            }

            default: {
                // Other encapsulated protocol (e.g. OSPF=89, GRE=47)
                pkt.protocol     = Protocol::OTHER;
                pkt.protocol_str = "IP/" + std::to_string(ip->protocol);
                break;
            }
        }

    } else if (pkt.ethertype == EtherType::ARP) {

        if (l3_len < sizeof(ARPHeader)) return pkt;
        const auto* arp = reinterpret_cast<const ARPHeader*>(l3_data);

        pkt.protocol       = Protocol::ARP;
        pkt.protocol_str   = "ARP";
        pkt.arp_opcode     = ntohs(arp->opcode);
        pkt.arp_sender_mac = macToString(arp->sender_mac);

        // Use ARP sender/target as src/dst for display purposes
        pkt.src_ip = ipToString(arp->sender_ip);
        pkt.dst_ip = ipToString(arp->target_ip);

    } else {
        // Unknown EtherType (IPv6, VLAN 802.1Q, etc.)
        pkt.protocol     = Protocol::OTHER;
        char buf[7];
        std::snprintf(buf, sizeof(buf), "0x%04X", pkt.ethertype);
        pkt.protocol_str = std::string(buf);
    }

    pkt.parse_success = true;
    return pkt;
}
