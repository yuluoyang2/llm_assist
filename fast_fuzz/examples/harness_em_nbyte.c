/*
 * harness_em_nbyte.c — Parameterized fast-fuzz harness for `em_nbyte_match`
 * converted directly from the pure-LLM best_poc.c (zero ground-truth knowledge).
 */
#include "la_fuzz_input.h"
#include "net_nl.h"

#include <arpa/inet.h>
#include <linux/if.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <linux/tc_ematch/tc_em_nbyte.h>
#include <sys/socket.h>

#ifndef TC_H_CLSACT
#define TC_H_CLSACT TC_H_INGRESS
#endif
#ifndef TC_H_MIN_INGRESS
#define TC_H_MIN_INGRESS 0xFFF2U
#endif
#ifndef TC_H_MIN_EGRESS
#define TC_H_MIN_EGRESS 0xFFF3U
#endif

struct ematch_tree_hdr_local {
    uint16_t nmatches;
    uint16_t progid;
};

struct ematch_hdr_local {
    uint16_t matchid;
    uint16_t kind;
    uint16_t flags;
    uint16_t pad;
};

static int g_ifindex = -1;
static int g_nlfd = -1;
static int g_udp_fd = -1;
static int g_pkt_dgram_fd = -1;
static int g_pkt_raw_fd = -1;

static int add_clsact(int nlfd, int ifindex) {
    struct la_nl_buf b;
    struct tcmsg *t;
    la_nl_msg_init(&b, RTM_NEWQDISC,
                   NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, 100);
    t = (struct tcmsg *)la_nl_put_extra(&b, sizeof(*t));
    t->tcm_family = AF_UNSPEC;
    t->tcm_ifindex = ifindex;
    t->tcm_handle = 0;
    t->tcm_parent = TC_H_CLSACT;
    la_nla_put_str(&b, TCA_KIND, "clsact");
    return la_nl_send_ack(nlfd, b.data, b.len);
}

static int flush_filters_hook(int nlfd, int ifindex, uint32_t hook) {
    struct la_nl_buf b;
    struct tcmsg *t;
    la_nl_msg_init(&b, RTM_DELTFILTER, NLM_F_REQUEST | NLM_F_ACK, 102);
    t = (struct tcmsg *)la_nl_put_extra(&b, sizeof(*t));
    t->tcm_family = AF_UNSPEC;
    t->tcm_ifindex = ifindex;
    t->tcm_parent = TC_H_MAKE(TC_H_CLSACT, hook);
    t->tcm_info = 0;
    t->tcm_handle = 0;
    return la_nl_send_ack(nlfd, b.data, b.len);
}

static int add_basic_filter(int nlfd, int ifindex, uint32_t hook,
                            uint16_t layer, uint16_t off, uint16_t len,
                            uint16_t em_flags, const unsigned char *pattern) {
    struct la_nl_buf b;
    struct tcmsg *t;
    size_t opts, ematches, list;
    unsigned char payload[300];
    struct ematch_hdr_local eh;
    struct tcf_em_nbyte nb;

    if (sizeof(eh) + sizeof(nb) + len > sizeof(payload))
        len = (uint16_t)(sizeof(payload) - sizeof(eh) - sizeof(nb));

    la_nl_msg_init(&b, RTM_NEWTFILTER,
                   NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, 101);
    t = (struct tcmsg *)la_nl_put_extra(&b, sizeof(*t));
    t->tcm_family = AF_UNSPEC;
    t->tcm_ifindex = ifindex;
    t->tcm_handle = 0x1;
    t->tcm_parent = TC_H_MAKE(TC_H_CLSACT, hook);
    t->tcm_info = TC_H_MAKE(1 << 16, htons(ETH_P_ALL));

    la_nla_put_str(&b, TCA_KIND, "basic");
    opts = la_nla_nest_start(&b, TCA_OPTIONS);
    ematches = la_nla_nest_start(&b, TCA_BASIC_EMATCHES);
    {
        struct ematch_tree_hdr_local th;
        th.nmatches = 1;
        th.progid = 0;
        la_nla_put(&b, TCA_EMATCH_TREE_HDR, &th, sizeof(th));
    }
    list = la_nla_nest_start(&b, TCA_EMATCH_TREE_LIST);

    memset(&eh, 0, sizeof(eh));
    eh.matchid = 0;
    eh.kind = TCF_EM_NBYTE;
    eh.flags = em_flags;
    memset(&nb, 0, sizeof(nb));
    nb.off = off;
    nb.len = len;
    nb.layer = layer;
    memset(payload, 0, sizeof(payload));
    memcpy(payload, &eh, sizeof(eh));
    memcpy(payload + sizeof(eh), &nb, sizeof(nb));
    if (len > 0 && pattern)
        memcpy(payload + sizeof(eh) + sizeof(nb), pattern, len);

    la_nla_put(&b, 1, payload, sizeof(eh) + sizeof(nb) + len);
    la_nla_nest_end(&b, list);
    la_nla_nest_end(&b, ematches);
    la_nla_nest_end(&b, opts);
    return la_nl_send_ack(nlfd, b.data, b.len);
}

int la_setup_env(void) {
    la_if_up("lo");
    g_ifindex = la_if_index("lo");
    if (g_ifindex <= 0)
        return -1;
    g_nlfd = la_nl_open(NETLINK_ROUTE);
    if (g_nlfd < 0)
        return -1;
    add_clsact(g_nlfd, g_ifindex);
    flush_filters_hook(g_nlfd, g_ifindex, TC_H_MIN_EGRESS);
    flush_filters_hook(g_nlfd, g_ifindex, TC_H_MIN_INGRESS);

    g_udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    g_pkt_dgram_fd = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ALL));
    g_pkt_raw_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    return 0;
}

/* Op 0: Configure / update nbyte ematch filter with mutated layer, off, len, flags, pattern */
static void op_config_filter(la_in_t *in) {
    uint32_t hooks[2] = { TC_H_MIN_EGRESS, TC_H_MIN_INGRESS };
    uint32_t hook = la_pick_u32(in, hooks, 2);
    uint16_t layer = (uint16_t)(la_u8(in) & 0x03); /* 0=LINK, 1=NET, 2=TRANS, 3=invalid */
    uint16_t off = la_u16(in);
    uint16_t em_flags = (uint16_t)(la_u8(in) & 0x0f);
    unsigned char pat[128];
    size_t plen = la_bytes(in, pat, sizeof(pat));
    uint16_t len = (uint16_t)plen;
    if (la_bool(in))
        len = la_u16(in) & 0x7f; /* allow len mismatch / 0..127 */

    add_basic_filter(g_nlfd, g_ifindex, hook, layer, off, len, em_flags, pat);
}

/* Op 1: Send mutated packet (UDP / AF_PACKET DGRAM / AF_PACKET RAW) through lo */
static void op_send_packet(la_in_t *in) {
    uint8_t mode = la_u8(in) % 3;
    uint32_t protos[5] = { ETH_P_IP, ETH_P_IPV6, ETH_P_ARP, ETH_P_8021Q, 0x0000 };
    uint16_t proto = (uint16_t)la_pick_u32(in, protos, 5);
    if (la_bool(in))
        proto = la_u16(in);

    unsigned char frame[256];
    size_t flen = la_bytes(in, frame, sizeof(frame));

    if (mode == 0 && g_udp_fd >= 0) {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_port = htons(9999);
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sendto(g_udp_fd, frame, flen, MSG_DONTWAIT, (struct sockaddr *)&sin, sizeof(sin));
    } else {
        int fd = (mode == 1) ? g_pkt_dgram_fd : g_pkt_raw_fd;
        if (fd >= 0) {
            struct sockaddr_ll sll;
            memset(&sll, 0, sizeof(sll));
            sll.sll_family = AF_PACKET;
            sll.sll_protocol = htons(proto);
            sll.sll_ifindex = g_ifindex;
            sll.sll_halen = ETH_ALEN;
            sendto(fd, frame, flen, MSG_DONTWAIT, (struct sockaddr *)&sll, sizeof(sll));
        }
    }
}

/* Op 2: Flush filters (lifecycle teardown / concurrent deletion) */
static void op_flush_filter(la_in_t *in) {
    uint32_t hooks[2] = { TC_H_MIN_EGRESS, TC_H_MIN_INGRESS };
    flush_filters_hook(g_nlfd, g_ifindex, la_pick_u32(in, hooks, 2));
}

static const la_op_fn_t OPS[] = {
    op_config_filter,
    op_send_packet,
    op_flush_filter,
};

void la_fuzz_one(const uint8_t *buf, size_t len) {
    la_in_t in = la_in_init(buf, len);
    la_run_ops(&in, OPS, sizeof(OPS) / sizeof(OPS[0]));
}

/*
 * Initial reachable seed matching LLM best_poc.c:
 *   hdr=0x02 (seq, 2 steps) -> op0 (egress, layer=2, off=0, pat={0x45}) -> op1 (UDP sendto)
 */
const uint8_t LA_SEED_INIT[] = {
    0x02,       /* seq mode, 2 steps */
    0x00, 0x01, /* op_config_filter, op_send_packet */
    /* op_config_filter: hook=0(egress), layer=2(TRANS), off=0x0000, em_flags=0, plen=1, pat=0x45, mismatch=0 */
    0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x45, 0x00,
    /* op_send_packet: mode=0(UDP), proto=0(ETH_P_IP), custom_proto=0, flen=16, payload */
    0x00, 0x00, 0x00, 0x10,
    0x45, 0x00, 0x00, 0x10, 0x41, 0x42, 0x43, 0x44,
    0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c,
};
const size_t LA_SEED_INIT_LEN = sizeof(LA_SEED_INIT);
