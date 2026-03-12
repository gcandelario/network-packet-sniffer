// ============================================================
// display.h
//
// Terminal output: color-coded, columnar packet display.
// Uses ANSI escape codes — works on any POSIX terminal.
// ============================================================
#pragma once

#include <string>
#include "packet_parser.h"

// ============================================================
// ANSI escape code constants
//
// Format: ESC [ <code> m
//   \033 = octal 33 = ESC character
//   0    = reset all attributes
//   1    = bold
//   2    = dim (faint)
//   3x   = foreground color (30=black, 31=red … 37=white)
// ============================================================
namespace Color {
    constexpr const char* RESET   = "\033[0m";
    constexpr const char* RED     = "\033[31m";
    constexpr const char* GREEN   = "\033[32m";
    constexpr const char* YELLOW  = "\033[33m";
    constexpr const char* BLUE    = "\033[34m";
    constexpr const char* MAGENTA = "\033[35m";
    constexpr const char* CYAN    = "\033[36m";
    constexpr const char* WHITE   = "\033[37m";
    constexpr const char* BOLD    = "\033[1m";
    constexpr const char* DIM     = "\033[2m";
}

// Print the program banner
void printBanner();

// Print the column header row and a divider line
void printTableHeader();

// Print one parsed packet in the columnar format:
//   [TIMESTAMP]  PROTO  SRC:PORT  →  DST:PORT  FLAGS  (N bytes)
void displayPacket(const ParsedPacket& pkt);

// Return the ANSI color string for a given protocol
//   TCP  → green   UDP  → blue
//   ICMP → yellow  ARP  → magenta   OTHER → white
const char* protocolColor(Protocol proto);

// Format a struct timeval as "HH:MM:SS.uuuuuu"
std::string formatTimestamp(const struct timeval& tv);
