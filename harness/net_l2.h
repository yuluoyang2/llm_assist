/*
 * net_l2.h — Layer 2 derived primitive for specialized L2/amateur-radio/non-IP socket families
 * (net/ax25, net/netrom, net/rose, net/phonet, net/can, net/ieee802154, net/x25).
 * Inherits net_base.h.
 */
#ifndef LLM_ASSIST_NET_L2_H
#define LLM_ASSIST_NET_L2_H

#include "net_base.h"
#include <termios.h>

#ifndef AF_AX25
#define AF_AX25   3
#endif
#ifndef AF_NETROM
#define AF_NETROM 6
#endif
#ifndef AF_ROSE
#define AF_ROSE   11
#endif
#ifndef AF_CAN
#define AF_CAN    29
#endif
#ifndef AF_PHONET
#define AF_PHONET 35
#endif
#ifndef AF_IEEE802154
#define AF_IEEE802154 36
#endif
#ifndef N_AX25
#define N_AX25    5
#endif

/* Create a PTY pair and attach the slave to N_AX25 (mkiss) line discipline to spawn ax0. */
static inline int la_ax25_mkiss_open(int *out_master_fd, int *out_slave_fd) {
    int mfd = posix_openpt(O_RDWR | O_NOCTTY);
    if (mfd < 0)
        return -1;
    if (grantpt(mfd) < 0 || unlockpt(mfd) < 0) {
        close(mfd);
        return -1;
    }
    char sname[128];
    if (ptsname_r(mfd, sname, sizeof(sname)) != 0) {
        close(mfd);
        return -1;
    }
    int sfd = open(sname, O_RDWR | O_NOCTTY);
    if (sfd < 0) {
        close(mfd);
        return -1;
    }
    int ldisc = N_AX25;
    if (ioctl(sfd, TIOCSETD, &ldisc) < 0) {
        int saved = errno;
        close(sfd);
        close(mfd);
        errno = saved;
        return -1;
    }
    if (out_master_fd)
        *out_master_fd = mfd;
    if (out_slave_fd)
        *out_slave_fd = sfd;
    return 0;
}

#endif /* LLM_ASSIST_NET_L2_H */
