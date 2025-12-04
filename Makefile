# Simple Makefile for DSCP marking eBPF programs (IPv4 + IPv6)

BPF_CLANG  ?= clang
BPF_CFLAGS ?= -O2 -g -Wall -target bpf \
	-D__TARGET_ARCH_x86 -D__BPF_TRACING__ \
	-I/usr/include

IPv4_SRC := src/dscp_ipv4.bpf.c
IPv6_SRC := src/dscp_ipv6.bpf.c

IPv4_OBJ := dscp_ipv4.bpf.o
IPv6_OBJ := dscp_ipv6.bpf.o

.PHONY: all ipv4 ipv6 clean

all: ipv4 ipv6

ipv4: $(IPv4_OBJ)

ipv6: $(IPv6_OBJ)

$(IPv4_OBJ): $(IPv4_SRC)
	$(BPF_CLANG) $(BPF_CFLAGS) -c $< -o $@

$(IPv6_OBJ): $(IPv6_SRC)
	$(BPF_CLANG) $(BPF_CFLAGS) -c $< -o $@

clean:
	rm -f $(IPv4_OBJ) $(IPv6_OBJ)

