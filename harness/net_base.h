/*
 * net_base.h — Layer 1 base primitive for net/, drivers/net/, and crypto families.
 * Provides common network interface setup (if_up, IPv4 address, ifindex, tun/tap).
 */
#ifndef LLM_ASSIST_NET_BASE_H
#define LLM_ASSIST_NET_BASE_H

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static inline int la_if_index(const char *ifname) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    int rc = ioctl(fd, SIOCGIFINDEX, &ifr);
    int saved = errno;
    close(fd);
    errno = saved;
    return (rc < 0) ? -1 : ifr.ifr_ifindex;
}

static inline int la_if_set_flags(const char *ifname, short add_flags, short del_flags) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    int rc = ioctl(fd, SIOCGIFFLAGS, &ifr);
    if (rc == 0) {
        ifr.ifr_flags = (short)((ifr.ifr_flags | add_flags) & ~del_flags);
        rc = ioctl(fd, SIOCSIFFLAGS, &ifr);
    }
    int saved = errno;
    close(fd);
    errno = saved;
    return rc;
}

static inline int la_if_up(const char *ifname) {
    return la_if_set_flags(ifname, IFF_UP | IFF_RUNNING, 0);
}

static inline int la_if_set_ipv4(const char *ifname, const char *ip_str, const char *mask_str) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
    sin->sin_family = AF_INET;
    if (inet_pton(AF_INET, ip_str, &sin->sin_addr) != 1) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    int rc = ioctl(fd, SIOCSIFADDR, &ifr);
    if (rc == 0 && mask_str) {
        memset(&ifr.ifr_netmask, 0, sizeof(ifr.ifr_netmask));
        struct sockaddr_in *sm = (struct sockaddr_in *)&ifr.ifr_netmask;
        sm->sin_family = AF_INET;
        if (inet_pton(AF_INET, mask_str, &sm->sin_addr) == 1)
            rc = ioctl(fd, SIOCSIFNETMASK, &ifr);
    }
    int saved = errno;
    close(fd);
    errno = saved;
    if (rc == 0)
        la_if_up(ifname);
    return rc;
}

static inline int la_tun_open(const char *name, int is_tap, char *out_name, size_t out_sz) {
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0)
        return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = (short)((is_tap ? IFF_TAP : IFF_TUN) | IFF_NO_PI);
    if (name && name[0])
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (out_name && out_sz > 0)
        snprintf(out_name, out_sz, "%s", ifr.ifr_name);
    return fd;
}

#endif /* LLM_ASSIST_NET_BASE_H */
