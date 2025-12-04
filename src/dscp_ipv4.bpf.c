// dscp_ipv4.bpf.c - IPv4 DSCP marking (AF11 example) for tc ingress/egress

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>

char _license[] SEC("license") = "GPL";

static __always_inline int mark_ipv4_dscp(struct __sk_buff *skb)
{
    void *data     = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return TC_ACT_OK;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return TC_ACT_OK;

    /*
     * IPv4 DS field (8 bits) = DSCP (6 bits) + ECN (2 bits)
     * stored in iph->tos:
     *
     *   7   6   5   4   3   2   1   0
     *  +---------------+-----------+
     *  |     DSCP      |   ECN     |
     *  +---------------+-----------+
     *
     * DSCP / IP Precedence reference (decimal DSCP values):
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

    __u8 old_dsfield = iph->tos;        // DSCP (6) + ECN (2)
    __u8 ecn         = old_dsfield & 0x3;

    // Use AF11 (DSCP decimal 10)
    __u8 new_dscp    = 10;              // AF11
    __u8 new_dsfield = (new_dscp << 2) | ecn;

    if (new_dsfield == old_dsfield)
        return TC_ACT_OK;

    iph->tos = new_dsfield;

    /*
     * Recompute IPv4 header checksum because tos (DS field) changed.
     * Checksum is over the entire header in 16-bit words, with the
     * checksum field itself zeroed.
     */

    __u16 *ip_words = (__u16 *)iph;
    __u32 csum = 0;
    int ihl = iph->ihl;                 // header length in 32-bit words
    int i;

    // Max IPv4 header length is 60 bytes = 30 x 16-bit words.
    // Loop is bounded (i < 30) -> verifier-friendly.
    for (i = 0; i < 30; i++) {
        // ihl is in 32-bit words; ihl * 2 gives # of 16-bit words.
        if (i >= ihl * 2)
            break;

        // Skip the checksum field itself (offset 5 in 16-bit words)
        if (i == 5)
            continue;

        if ((void *)(ip_words + i + 1) > data_end)
            break;

        csum += (__u32)ip_words[i];
    }

    // Fold 32-bit sum to 16 bits and complement
    while (csum >> 16)
        csum = (csum & 0xffff) + (csum >> 16);

    iph->check = ~((__u16)csum);

    return TC_ACT_OK;
}

SEC("tc/ingress")
int ipv4_dscp_ingress(struct __sk_buff *skb)
{
    return mark_ipv4_dscp(skb);
}

SEC("tc/egress")
int ipv4_dscp_egress(struct __sk_buff *skb)
{
    return mark_ipv4_dscp(skb);
}

