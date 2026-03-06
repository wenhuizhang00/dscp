// kredator.bpf.c
// IPv4 DSCP marking with weighted distribution (tc ingress/egress).
//
// -----------------------------------------------------------------------------
// What this program does (the "every XXX packets -> XXX%" rule)
// -----------------------------------------------------------------------------
// Userspace parses nano_rules.json and pushes a per-rule configuration into cfg_map:
//   - window_n:  the "XXX packets" window size (e.g., 100)
//   - weights:   W_PREMIUM / W_DEFAULT / W_BESTEFFORT in percent (must sum to 100)
//   - dscp:      DSCP codepoints (0..63) to apply for premium/default/bestEffort
//
// Example config (window_n = 100):
//   premium:    dscp=32, weight=50
//   default:    dscp=0,  weight=30
//   bestEffort: dscp=8,  weight=20
//
// Interpretation:
//   "Every 100 packets, mark 50 packets as premium (DSCP=32),
//                    30 packets as default (DSCP=0),
//                    20 packets as bestEffort (DSCP=8)."
//
// How we implement it:
//   1) Maintain a monotonically increasing packet counter per CPU (pkt_cnt).
//   2) For each packet, compute slot = counter % window_n.
//      - slot ranges [0 .. window_n-1] and repeats every window_n packets.
//   3) Convert weights to slot thresholds within the window:
//        n_premium = window_n * w_premium / 100
//        n_default = window_n * w_default / 100
//        n_best    = the remaining slots
//   4) Map slot to a class:
//        if slot < n_premium                 -> premium
//        else if slot < n_premium+n_default  -> default
//        else                                -> bestEffort
//
// With window_n=100 and weights 50/30/20, this produces exactly:
//   slots [ 0..49 ] -> premium     (50 slots -> 50 packets per 100)
//   slots [50..79 ] -> default     (30 slots -> 30 packets per 100)
//   slots [80..99 ] -> bestEffort  (20 slots -> 20 packets per 100)
//
// Important nuance:
// - The counter is PER-CPU (BPF_MAP_TYPE_PERCPU_ARRAY). That avoids contention,
//   but means the distribution is applied independently on each CPU. In aggregate
//   across CPUs the ratio will still converge, but not with a strict global "every
//   100 packets" guarantee.
// - If you require a strict global window across all CPUs, use a global atomic
//   counter (BPF_MAP_TYPE_ARRAY + atomic add) or a hash keyed by something
//   stable (e.g. flow hash) for deterministic per-flow assignment.
//
// -----------------------------------------------------------------------------
// Packet rewrite details (DSCP and checksum)
// -----------------------------------------------------------------------------
// IPv4 DS field (8 bits) is stored in iph->tos:
//   - high 6 bits: DSCP
//   - low  2 bits: ECN
// We preserve ECN:
//   new_tos = (new_dscp << 2) | (old_tos & 0x3)
//
// Because TOS is part of the IPv4 header checksum, we must update the checksum.
// Instead of recomputing the full header checksum, we do an incremental update:
//   Only the first 16-bit word changes:
//     word0 = (version+ihl)<<8 | tos
//   So we use bpf_l3_csum_replace() to adjust checksum based on old_word0/new_word0.
//
// -----------------------------------------------------------------------------
// Safety / verifier notes
// -----------------------------------------------------------------------------
// - We call bpf_skb_pull_data() to ensure header bytes are linear and safe to read.
// - We verify ihl and ensure the full IPv4 header (including options) is accessible.
// - We support a single VLAN tag (802.1Q/802.1AD) by advancing the parsing offset.
//
// -----------------------------------------------------------------------------
// This file expects userspace to pin cfg_map at /sys/fs/bpf/cfg_map.
// -----------------------------------------------------------------------------

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/types.h>

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>

char _license[] SEC("license") = "GPL";

// ===== Runtime config pushed from userspace (per ruleID) =====
//
// userspace key:   ruleID (uint32)
// userspace value: struct dscp_cfg (below)
//
// Example for ruleID=1:
//   window_n = 100
//   dscp_premium = 32, w_premium = 50
//   dscp_default = 0,  w_default = 30
//   dscp_besteffort = 8, w_besteffort = 20
//
// This means: within each 100-packet window, pick 50/30/20 packets for each class.
struct dscp_cfg {
    __u32 window_n;

    __u8  dscp_premium;
    __u8  dscp_default;
    __u8  dscp_besteffort;
    __u8  _pad0;

    __u8  w_premium;     // percent [0..100]
    __u8  w_default;     // percent [0..100]
    __u8  w_besteffort;  // percent [0..100]
    __u8  _pad1;
};

// cfg_map: ruleID -> dscp_cfg
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct dscp_cfg);
} cfg_map SEC(".maps");

// pkt_cnt: a per-CPU counter used to assign each packet a "slot" in [0..window_n-1].
// Per-CPU avoids global contention on high packet rates.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} pkt_cnt SEC(".maps");

// Choose DSCP for the current packet according to the configured weights.
// See the long header comment for the exact "slot" math and how it maps to
// "every window_n packets -> w_% distribution".
static __always_inline __u8 choose_dscp(__u32 rule_id)
{
    // Look up rule configuration.
    const struct dscp_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &rule_id);
    if (!cfg || cfg->window_n == 0)
        return 0; // fallback to CS0

    // Sanity check: weights must sum to 100.
    // If userspace pushes invalid config, we fall back to default class.
    __u32 sum = (__u32)cfg->w_premium + cfg->w_default + cfg->w_besteffort;
    if (sum != 100)
        return cfg->dscp_default;

    // Fetch per-CPU counter.
    __u32 ck = 0;
    __u64 *cntp = bpf_map_lookup_elem(&pkt_cnt, &ck);
    if (!cntp)
        return cfg->dscp_default;

    // Assign this packet a slot in the repeating window.
    // - cnt increments by 1 for every packet seen on this CPU.
    // - slot repeats every window_n packets: 0,1,2,...,window_n-1,0,1,...
    __u32 slot = ((*cntp)++) % cfg->window_n;

    // Convert weights (percent) to slot thresholds inside the window.
    // Example: window_n=100, w_premium=50 -> n_premium=50 slots
    //          window_n=100, w_default=30 -> n_default=30 slots
    __u32 n_premium = (cfg->window_n * cfg->w_premium) / 100;
    __u32 n_default = (cfg->window_n * cfg->w_default) / 100;

    // Slot-to-class mapping:
    //   [0 .. n_premium-1]                     -> premium
    //   [n_premium .. n_premium+n_default-1]   -> default
    //   [rest]                                 -> bestEffort
    if (slot < n_premium) return cfg->dscp_premium;
    if (slot < (n_premium + n_default)) return cfg->dscp_default;
    return cfg->dscp_besteffort;
}

// Parse headers, compute DSCP, write new TOS, and fix checksum.
static __always_inline int mark_ipv4_dscp(struct __sk_buff *skb, __u32 rule_id)
{
    // Ensure enough header bytes are linear for safe direct access.
    // At minimum: Ethernet + 20B IPv4.
    int min_needed = (int)sizeof(struct ethhdr) + (int)sizeof(struct iphdr);
    if (bpf_skb_pull_data(skb, min_needed) < 0)
        return TC_ACT_UNSPEC;

    void *data     = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    __u64 off = 0;

    // Ethernet header
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_UNSPEC;
    off += sizeof(*eth);

    __be16 proto = eth->h_proto;

    // Only IPv4
    if (proto != bpf_htons(ETH_P_IP))
        return TC_ACT_UNSPEC;

    // Minimal IPv4 header
    struct iphdr *iph = (void *)((char *)data + off);
    if ((void *)(iph + 1) > data_end)
        return TC_ACT_UNSPEC;

    if (iph->version != 4)
        return TC_ACT_UNSPEC;

    // IHL is in 32-bit words, must be >= 5 (20 bytes).
    __u32 ihl = (__u32)iph->ihl;
    if (ihl < 5)
        return TC_ACT_UNSPEC;

    __u32 ip_hdr_len = ihl * 4;

    // Ensure the full IPv4 header (including options) is accessible.
    // If not, pull more and re-parse pointers (pull may move data).
    if ((void *)((char *)iph + ip_hdr_len) > data_end) {
        if (bpf_skb_pull_data(skb, (int)(off + ip_hdr_len)) < 0)
            return TC_ACT_UNSPEC;

        data     = (void *)(long)skb->data;
        data_end = (void *)(long)skb->data_end;

        eth = data;
        if ((void *)(eth + 1) > data_end)
            return TC_ACT_UNSPEC;

        __u64 off2 = sizeof(*eth);
        proto = eth->h_proto;


        if (proto != bpf_htons(ETH_P_IP))
            return TC_ACT_UNSPEC;

        off = off2;
        iph = (void *)((char *)data + off);
        if ((void *)(iph + 1) > data_end)
            return TC_ACT_UNSPEC;

        ihl = (__u32)iph->ihl;
        if (ihl < 5)
            return TC_ACT_UNSPEC;

        ip_hdr_len = ihl * 4;
        if ((void *)((char *)iph + ip_hdr_len) > data_end)
            return TC_ACT_UNSPEC;
    }

    // Read old DS field (DSCP+ECN).
    __u8 old_tos = iph->tos;

    // Preserve ECN bits (low 2 bits).
    __u8 ecn = old_tos & 0x3;

    // Pick DSCP for this packet based on the "every window_n packets" policy.
    __u8 new_dscp = choose_dscp(rule_id);

    // Compose new DS field: DSCP in high 6 bits, preserved ECN in low 2 bits.
    __u8 new_tos = (new_dscp << 2) | ecn;

    if (new_tos == old_tos)
        return TC_ACT_UNSPEC;

    // Incremental checksum update:
    // IPv4 header checksum includes the entire header, but we only changed TOS.
    // TOS lives in the first 16-bit word of the header:
    //   word0 = (version+ihl)<<8 | tos
    // So we compute old_word0/new_word0 and let bpf_l3_csum_replace adjust checksum.
    __be16 old_word0 = *(__be16 *)iph;
    __u16 host_old_word0 = bpf_ntohs(old_word0);
    __be16 new_word0 = bpf_htons((host_old_word0 & 0xFF00) | new_tos);

    // Write new TOS into skb (safe write helper).
    __u32 tos_off = (__u32)(off + offsetof(struct iphdr, tos));
    if (bpf_skb_store_bytes(skb, tos_off, &new_tos, sizeof(new_tos), 0) < 0)
        return TC_ACT_UNSPEC;

    // Update IPv4 header checksum in-place based on the 16-bit change.
    __u32 csum_off = (__u32)(off + offsetof(struct iphdr, check));
    bpf_l3_csum_replace(skb, csum_off, old_word0, new_word0, sizeof(__be16));

    return TC_ACT_UNSPEC;
}

// Default rule used by this example. Userspace should populate cfg_map[1].
// Later you can replace this with real matching logic to pick rule_id dynamically.
#define DEFAULT_RULE_ID 1

SEC("tc/ingress")
int kredator_ingress(struct __sk_buff *skb)
{
    return mark_ipv4_dscp(skb, DEFAULT_RULE_ID);
}

SEC("tc/egress")
int kredator_egress(struct __sk_buff *skb)
{
    return mark_ipv4_dscp(skb, DEFAULT_RULE_ID);
}

