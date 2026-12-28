/*
 * net_nl.h — Layer 2 derived primitive for net/netlink, net/sched, net/netfilter,
 * net/xfrm, net/wireless, net/devlink, net/ethtool, and net/core families.
 * Inherits net_base.h.
 */
#ifndef LLM_ASSIST_NET_NL_H
#define LLM_ASSIST_NET_NL_H

#include "net_base.h"
#include <linux/genetlink.h>
#include <linux/netlink.h>

struct la_nl_buf {
    uint8_t data[16384] __attribute__((aligned(4)));
    size_t  len;
};

static inline int la_nl_open(int proto) {
    int fd = socket(AF_NETLINK, SOCK_RAW, proto);
    if (fd < 0)
        return -1;
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static inline struct nlmsghdr *la_nl_msg_init(struct la_nl_buf *b, uint16_t type,
                                              uint16_t flags, uint32_t seq) {
    memset(b, 0, sizeof(*b));
    struct nlmsghdr *nlh = (struct nlmsghdr *)b->data;
    nlh->nlmsg_len = NLMSG_LENGTH(0);
    nlh->nlmsg_type = type;
    nlh->nlmsg_flags = flags;
    nlh->nlmsg_seq = seq;
    b->len = nlh->nlmsg_len;
    return nlh;
}

static inline void *la_nl_put_extra(struct la_nl_buf *b, size_t sz) {
    struct nlmsghdr *nlh = (struct nlmsghdr *)b->data;
    void *p = b->data + b->len;
    size_t aligned = NLMSG_ALIGN(sz);
    memset(p, 0, aligned);
    b->len += aligned;
    nlh->nlmsg_len = (uint32_t)b->len;
    return p;
}

static inline void la_nla_put(struct la_nl_buf *b, uint16_t type, const void *val, size_t len) {
    struct nlmsghdr *nlh = (struct nlmsghdr *)b->data;
    struct nlattr *nla = (struct nlattr *)(b->data + b->len);
    nla->nla_type = type;
    nla->nla_len = (uint16_t)(NLA_HDRLEN + len);
    if (len > 0 && val)
        memcpy((uint8_t *)nla + NLA_HDRLEN, val, len);
    b->len += NLA_ALIGN(nla->nla_len);
    nlh->nlmsg_len = (uint32_t)b->len;
}

static inline void la_nla_put_u8(struct la_nl_buf *b, uint16_t type, uint8_t v)   { la_nla_put(b, type, &v, 1); }
static inline void la_nla_put_u16(struct la_nl_buf *b, uint16_t type, uint16_t v) { la_nla_put(b, type, &v, 2); }
static inline void la_nla_put_u32(struct la_nl_buf *b, uint16_t type, uint32_t v) { la_nla_put(b, type, &v, 4); }
static inline void la_nla_put_str(struct la_nl_buf *b, uint16_t type, const char *s) {
    la_nla_put(b, type, s, strlen(s) + 1);
}

static inline size_t la_nla_nest_start(struct la_nl_buf *b, uint16_t type) {
    size_t off = b->len;
    la_nla_put(b, type | NLA_F_NESTED, NULL, 0);
    return off;
}

static inline void la_nla_nest_end(struct la_nl_buf *b, size_t off) {
    struct nlattr *nla = (struct nlattr *)(b->data + off);
    nla->nla_len = (uint16_t)(b->len - off);
}

/* Send netlink message and read kernel ACK/NLMSG_ERROR (0 on success, negative errno on error). */
static inline int la_nl_send_ack(int fd, const void *msg, size_t len) {
    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    if (sendto(fd, msg, len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0)
        return -errno;
    uint8_t rbuf[4096] __attribute__((aligned(4)));
    ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);
    if (n < (ssize_t)sizeof(struct nlmsghdr))
        return (n < 0) ? -errno : -EIO;
    struct nlmsghdr *nlh = (struct nlmsghdr *)rbuf;
    if (nlh->nlmsg_type == NLMSG_ERROR && n >= (ssize_t)(sizeof(*nlh) + sizeof(struct nlmsgerr))) {
        struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(nlh);
        return err->error;
    }
    return 0;
}

/* Resolve a Generic Netlink family ID by name (e.g. "nl80211"), or -1 on error. */
static inline int la_genl_resolve_family(const char *name) {
    int fd = la_nl_open(NETLINK_GENERIC);
    if (fd < 0)
        return -1;
    struct la_nl_buf b;
    la_nl_msg_init(&b, GENL_ID_CTRL, NLM_F_REQUEST, 1);
    struct genlmsghdr *gh = (struct genlmsghdr *)la_nl_put_extra(&b, sizeof(*gh));
    gh->cmd = CTRL_CMD_GETFAMILY;
    gh->version = 1;
    la_nla_put_str(&b, CTRL_ATTR_FAMILY_NAME, name);

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    if (sendto(fd, b.data, b.len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        close(fd);
        return -1;
    }
    uint8_t rbuf[4096] __attribute__((aligned(4)));
    ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);
    close(fd);
    if (n < (ssize_t)(NLMSG_HDRLEN + GENL_HDRLEN))
        return -1;
    struct nlmsghdr *nlh = (struct nlmsghdr *)rbuf;
    if (nlh->nlmsg_type == NLMSG_ERROR)
        return -1;
    size_t off = NLMSG_HDRLEN + GENL_HDRLEN;
    while (off + NLA_HDRLEN <= (size_t)n) {
        struct nlattr *a = (struct nlattr *)(rbuf + off);
        if (a->nla_len < NLA_HDRLEN || off + a->nla_len > (size_t)n)
            break;
        if ((a->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID && a->nla_len >= NLA_HDRLEN + 2) {
            uint16_t fid = 0;
            memcpy(&fid, (uint8_t *)a + NLA_HDRLEN, 2);
            return (int)fid;
        }
        off += NLA_ALIGN(a->nla_len);
    }
    return -1;
}

#endif /* LLM_ASSIST_NET_NL_H */
