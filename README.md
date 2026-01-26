# DSCP marking with eBPF 

This repo contains small eBPF `tc` programs that rewrite the **DS field** (DSCP + ECN)
on both ingress and egress:

- `src/dscp_ipv6.bpf.c` – IPv6 Traffic Class (8 bits)
- `src/dscp_ipv4.bpf.c` – IPv4 TOS / DS field (8 bits)

In the examples, the programs set DSCP to **AF11**, which has a **decimal value of 10**.

With ECN = 0, the resulting DS field byte is:

- `DSCP = 10` → `10 << 2 = 40` → `0x28`

You will see that as:

- IPv6: `class 0x28` in `tcpdump -vv ip6` output.
- IPv4: `tos 0x28` (or DSCP 10 / AF11) in `tcpdump -vv ip` output.

---

## 1. Prerequisites

You need:

- Linux kernel with eBPF + `tc` support
- `clang` with BPF target
- `iproute2` (for `tc`, `ip`)
- `tcpdump`
- Root privileges

On Debian/Ubuntu-like:

```bash
sudo apt-get install -y clang llvm iproute2 tcpdump
```

## 2. Build the eBPF programs
```
# Build both IPv4 and IPv6 objects
make

# Or build only IPv6
make ipv6

# Or only IPv4
make ipv4

```

## 3. Set up veth pair and namespaces

We’ll use two namespaces (ns1, ns2) connected by a veth pair (veth1 ↔ veth2)
and test both IPv6 and IPv4.

```

# Clean up old stuff
sudo tc qdisc del dev veth1 clsact 2>/dev/null || true
sudo tc qdisc del dev veth2 clsact 2>/dev/null || true
sudo ip link del veth1 2>/dev/null || true

# Create namespaces
sudo ip netns add ns1
sudo ip netns add ns2

# Create veth pair
sudo ip link add veth1 type veth peer name veth2

# Move each end into its namespace
sudo ip link set veth1 netns ns1
sudo ip link set veth2 netns ns2

```

configure ipv6 
```
# In ns1
sudo ip netns exec ns1 ip -6 addr add fc00::1/64 dev veth1
sudo ip netns exec ns1 ip link set veth1 up
sudo ip netns exec ns1 ip link set lo up

# In ns2
sudo ip netns exec ns2 ip -6 addr add fc00::2/64 dev veth2
sudo ip netns exec ns2 ip link set veth2 up
sudo ip netns exec ns2 ip link set lo up

```


configure ipv4 
```
# In ns1
sudo ip netns exec ns1 ip addr add 10.0.0.1/24 dev veth1

# In ns2
sudo ip netns exec ns2 ip addr add 10.0.0.2/24 dev veth2

# Ensure interfaces are still up
sudo ip netns exec ns1 ip link set veth1 up
sudo ip netns exec ns2 ip link set veth2 up

```


## 4. Load eBPF programs

```
sudo ip netns exec ns1 bash

```
ipv6
```
sudo make ipv6

sudo ip netns exec ns1 tc qdisc add dev veth1 clsact 2>/dev/null || true

sudo ip netns exec ns1 tc filter replace dev veth1 ingress prio 1 handle 1 \
    bpf da obj dscp_ipv6.bpf.o sec "tc/ingress"

sudo ip netns exec ns1 tc filter replace dev veth1 egress prio 1 handle 1 \
    bpf da obj dscp_ipv6.bpf.o sec "tc/egress"

sudo ip netns exec ns1 tc filter show dev veth1 ingress
sudo ip netns exec ns1 tc filter show dev veth1 egress
```

## 5. Test

terminal 1
```
sudo ip netns exec ns2 tcpdump -i veth2 -vv 'icmp6 and (src fc00::1 or src fc00::2)'
```

terminal 2
```
sudo ip netns exec ns1 ping -6 -I fc00::1 fc00::2 -i 0.2
```

and you see in ternimal 1
```
root@snc2-l54-5-s2:~/dscp# sudo ./scripts/tcpdump_ipv6_ns.sh
[*] Running tcpdump in namespace ns2 on veth2 (ICMPv6 only)...
    Filter: icmp6 and (src fc00::1 or src fc00::2)

tcpdump: listening on veth2, link-type EN10MB (Ethernet), snapshot length 262144 bytes
04:03:23.355587 IP6 (class 0x28, hlim 255, next-header ICMPv6 (58) payload length: 32) fc00::1 > ff02::1:ff00:2: [icmp6 sum ok] ICMP6, neighbor solicitation, length 32, who has fc00::2
	  source link-address option (1), length 8 (1): 12:e8:c3:f1:c1:aa
	    0x0000:  12e8 c3f1 c1aa
04:03:23.355605 IP6 (hlim 255, next-header ICMPv6 (58) payload length: 32) fc00::2 > fc00::1: [icmp6 sum ok] ICMP6, neighbor advertisement, length 32, tgt is fc00::2, Flags [solicited, override]
	  destination link-address option (2), length 8 (1): 92:96:5c:4b:f1:62
	    0x0000:  9296 5c4b f162
04:03:23.355611 IP6 (class 0x28, flowlabel 0x7295e, hlim 64, next-header ICMPv6 (58) payload length: 64) fc00::1 > fc00::2: [icmp6 sum ok] ICMP6, echo request, id 5902, seq 1
04:03:23.355618 IP6 (class 0x28, flowlabel 0x06c51, hlim 64, next-header ICMPv6 (58) payload length: 64) fc00::2 > fc00::1: [icmp6 sum ok] ICMP6, echo reply, id 5902, seq 1
04:03:23.558792 IP6 (class 0x28, flowlabel 0x7295e, hlim 64, next-header ICMPv6 (58) payload length: 64) fc00::1 > fc00::2: [icmp6 sum ok] ICMP6, echo request, id 5902, seq 2
04:03:23.558799 IP6 (class 0x28, flowlabel 0x06c51, hlim 64, next-header ICMPv6 (58) payload length: 64) fc00::2 > fc00::1: [icmp6 sum ok] ICMP6, echo reply, id 5902, seq 2
04:03:23.762799 IP6 (class 0x28, flowlabel 0x7295e, hlim 64, next-header ICMPv6 (58) payload length: 64) fc00::1 > fc00::2: [icmp6 sum ok] ICMP6, echo request, id 5902, seq 3
04:03:23.762808 IP6 (class 0x28, flowlabel 0x06c51, hlim 64, next-header ICMPv6 (58) payload length: 64) fc00::2 > fc00::1: [icmp6 sum ok] ICMP6, echo reply, id 5902, seq 3
04:03:23.966877 IP6 (class 0x28, flowlabel 0x7295e, hlim 64, next-header ICMPv6 (58) payload length: 64) fc00::1 > fc00::2: [icmp6 sum ok] ICMP6, echo request, id 5902, seq 4
04:03:23.966884 IP6 (class 0x28, flowlabel 0x06c51, hlim 64, next-header ICMPv6 (58) payload length: 64) fc00::2 > fc00::1: [icmp6 sum ok] ICMP6, echo reply, id 5902, seq 4

```

# Kredator

```
make

make run IFACE=enp94s0f0

```

delete hooks
```
sudo tc filter del dev enp94s0f0 ingress prio 1 handle 1 bpf 2>/dev/null; \
sudo tc filter del dev enp94s0f0 egress  prio 1 handle 1 bpf 2>/dev/null; \
sudo tc qdisc del dev enp94s0f0 clsact 2>/dev/null || true

```


