# ============================================================
# Makefile — Network Packet Sniffer
# Usage:
#   make           Build with optimisations
#   make debug     Build with debug symbols
#   make clean     Remove build artifacts
#   make run       Build and run (requires sudo)
# ============================================================

CXX      := g++
CXXFLAGS := -std=c++17 -Wall -Wextra -Wpedantic -O2
DBGFLAGS := -std=c++17 -Wall -Wextra -Wpedantic -g -O0
LDFLAGS  := -lpcap

TARGET   := packet_sniffer
SRCDIR   := src
INCDIR   := include
BUILDDIR := build

SRCS := $(wildcard $(SRCDIR)/*.cpp)
OBJS := $(patsubst $(SRCDIR)/%.cpp, $(BUILDDIR)/%.o, $(SRCS))

# ---------------------------------------------------------------
# Default target: optimised release build
# ---------------------------------------------------------------
.PHONY: all
all: $(BUILDDIR) $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(OBJS) -o $@ $(LDFLAGS)
	@echo "Built: $(TARGET)"

$(BUILDDIR)/%.o: $(SRCDIR)/%.cpp
	$(CXX) $(CXXFLAGS) -I$(INCDIR) -c $< -o $@

# ---------------------------------------------------------------
# Debug build
# ---------------------------------------------------------------
.PHONY: debug
debug: CXXFLAGS := $(DBGFLAGS)
debug: clean $(BUILDDIR) $(TARGET)

# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------
$(BUILDDIR):
	mkdir -p $(BUILDDIR)

.PHONY: run
run: all
	sudo ./$(TARGET) $(ARGS)

.PHONY: clean
clean:
	rm -rf $(BUILDDIR) $(TARGET)

# Show which interface libpcap would pick by default
.PHONY: list-interfaces
list-interfaces:
	@python3 -c "import subprocess; subprocess.run(['sudo', 'tcpdump', '--list-interfaces'])" 2>/dev/null || \
	echo "Run: ip link show  (Linux) or  ifconfig (macOS)"
