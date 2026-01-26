# Simple Makefile for DSCP marking eBPF programs (IPv4 + IPv6) + kredator agent

BPF_CLANG  ?= clang
BPF_CFLAGS ?= -O2 -g -Wall -target bpf \
	-D__TARGET_ARCH_x86 -D__BPF_TRACING__ \
	-I/usr/include

GO        ?= go
GOFLAGS   ?=
BIN       ?= kredator
IFACE     ?= eth0

IPv4_SRC := src/dscp_ipv4.bpf.c
IPv6_SRC := src/dscp_ipv6.bpf.c
KREDATOR_SRC := src/kredator.bpf.c

IPv4_OBJ := dscp_ipv4.bpf.o
IPv6_OBJ := dscp_ipv6.bpf.o
KREDATOR_OBJ := kredator.bpf.o

# Go entry file (single-file main)
KREDATOR_GO := cmd/kredator.go

.PHONY: all bpf ipv4 ipv6 kredator agent run clean

# Build everything: BPF objects + Go binary
all: bpf agent

# Build all BPF objects
bpf: ipv4 ipv6 kredator

ipv4: $(IPv4_OBJ)
ipv6: $(IPv6_OBJ)
kredator: $(KREDATOR_OBJ)

$(IPv4_OBJ): $(IPv4_SRC)
	$(BPF_CLANG) $(BPF_CFLAGS) -c $< -o $@

$(IPv6_OBJ): $(IPv6_SRC)
	$(BPF_CLANG) $(BPF_CFLAGS) -c $< -o $@

$(KREDATOR_OBJ): $(KREDATOR_SRC)
	$(BPF_CLANG) $(BPF_CFLAGS) -c $< -o $@

# Build the Go agent binary. It expects ./kredator.bpf.o by default,
# so we keep the output name "kredator.bpf.o" consistent with the Go defaults.
agent: $(BIN)

$(BIN): $(KREDATOR_GO)
	CGO_CFLAGS="-I/usr/include" CGO_LDFLAGS="-lbpf -lelf -lz" $(GO) build $(GOFLAGS) -o $(BIN) ./cmd/kredator.go

# Convenience target to compile + run with sudo:
#   make run IFACE=eth0
run: all
	sudo ./$(BIN) -attach -iface $(IFACE)

clean:
	rm -f $(IPv4_OBJ) $(IPv6_OBJ) $(KREDATOR_OBJ) $(BIN)

