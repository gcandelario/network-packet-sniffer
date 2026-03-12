cmake_minimum_required(VERSION 3.14)
project(NetworkPacketSniffer VERSION 1.0.0 LANGUAGES CXX)

# ---------------------------------------------------------------
# C++ standard
# ---------------------------------------------------------------
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ---------------------------------------------------------------
# Find libpcap
# Try pkg-config first (common on Linux), then fall back to a
# manual library/header search (common on macOS with Homebrew).
# ---------------------------------------------------------------
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(PCAP libpcap QUIET)
endif()

if(NOT PCAP_FOUND)
    find_library(PCAP_LIBRARIES
        NAMES pcap
        PATHS /usr/lib /usr/local/lib /opt/homebrew/lib
        REQUIRED
    )
    find_path(PCAP_INCLUDE_DIRS
        NAMES pcap.h
        PATHS /usr/include /usr/local/include /opt/homebrew/include
    )
    if(PCAP_LIBRARIES)
        set(PCAP_FOUND TRUE)
    endif()
endif()

if(NOT PCAP_FOUND OR NOT PCAP_LIBRARIES)
    message(FATAL_ERROR
        "libpcap not found.\n"
        "  Linux:  sudo apt install libpcap-dev\n"
        "  macOS:  brew install libpcap"
    )
endif()

# ---------------------------------------------------------------
# Sources
# ---------------------------------------------------------------
set(SOURCES
    src/main.cpp
    src/sniffer.cpp
    src/packet_parser.cpp
    src/display.cpp
    src/logger.cpp
)

add_executable(packet_sniffer ${SOURCES})

target_include_directories(packet_sniffer
    PRIVATE
        include
        ${PCAP_INCLUDE_DIRS}
)

target_link_libraries(packet_sniffer
    PRIVATE
        ${PCAP_LIBRARIES}
)

target_compile_options(packet_sniffer
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        $<$<CONFIG:Release>:-O2>
        $<$<CONFIG:Debug>:-g -O0>
)

# ---------------------------------------------------------------
# Install target (optional)
# ---------------------------------------------------------------
install(TARGETS packet_sniffer RUNTIME DESTINATION bin)
