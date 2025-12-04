// dscp_ipv6.bpf.c - IPv6 DSCP marking (AF11 example) for tc ingress/egress

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>

char _license[] SEC("license") = "GPL";

static __always_inline int mark_ipv6_dscp(struct __sk_buff *skb)
{
    void *data     = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    if (eth->h_proto != __constant_htons(ETH_P_IPV6))
        return TC_ACT_OK;

    struct ipv6hdr *ip6h = (void *)(eth + 1);
    if ((void *)(ip6h + 1) > data_end)
        return TC_ACT_OK;

    // First 32 bits: Version (4), Traffic Class (8), Flow Label (20)
    __be32 *vtc_flow_p = (__be32 *)ip6h;
    __be32 vtc_flow_be = *vtc_flow_p;

    __u32 vtc_flow = __builtin_bswap32(vtc_flow_be);

    __u8 tclass     = (vtc_flow >> 20) & 0xff;   // 8-bit Traffic Class (DSCP + ECN)
    __u8 old_tclass = tclass;

    __u8 ecn = tclass & 0x3;                     // lower 2 bits (ECN)

    /*
     * DSCP / IP Precedence Conversion Table (decimal DSCP values)
     *
     *  DSCP Name         DSCP (Dec)               IP Precedence (Description)
     *  ---------------------------------------------------------------------------
     *  CS0               0                        0: Best Effort
     *  LE                1                        n/a
     *
     *  CS1, AF11-13      8,10,12,14               1: Priority
     *  CS2, AF21-23      16,18,20,22              2: Immediate
     *  CS3, AF31-33      24,26,28,30              3: Flash - voice signaling
     *  CS4, AF41-43      32,34,36,38              4: Flash Override
     *  CS5, EF           40,46                    5: Critical - voice RTP (EF=46)
     *  CS6               48                       6: Internetwork Control
     *  CS7               56                       7: Network Control
     *
     *  Examples:
     *    - AF11 = 10
     *    - AF12 = 12
     *    - AF13 = 14
     *    - EF   = 46
     */

    // Use AF11 (DSCP decimal 10, class selector CS1-based "Assured Forwarding")
    __u8 new_dscp = 10;                          // AF11
    __u8 new_tc   = (new_dscp << 2) | ecn;       // DSCP (6 bits) + ECN (2 bits)

    if (new_tc == old_tclass)
        return TC_ACT_OK;

    // Clear old Traffic Class bits (8 bits starting at bit 20)
    vtc_flow &= ~((__u32)0xff << 20);
    // Set new Traffic Class
    vtc_flow |= (((__u32)new_tc & 0xff) << 20);

    vtc_flow_be = __builtin_bswap32(vtc_flow);
    *vtc_flow_p = vtc_flow_be;

    return TC_ACT_OK;
}

SEC("tc/ingress")
int ipv6_dscp_ingress(struct __sk_buff *skb)
{
    return mark_ipv6_dscp(skb);
}

SEC("tc/egress")
int ipv6_dscp_egress(struct __sk_buff *skb)
{
    return mark_ipv6_dscp(skb);
}

