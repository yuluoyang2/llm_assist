/*
 * net_bt.h — Layer 2 derived primitive for net/bluetooth family.
 * Inherits net_base.h. Provides /dev/vhci virtual Bluetooth controller bring-up
 * (auto-responding to standard HCI init commands) and MGMT/HCI control socket helpers.
 */
#ifndef LLM_ASSIST_NET_BT_H
#define LLM_ASSIST_NET_BT_H

#include "net_base.h"
#include <poll.h>
#include <pthread.h>

#ifndef AF_BLUETOOTH
#define AF_BLUETOOTH 31
#endif
#ifndef BTPROTO_HCI
#define BTPROTO_HCI 1
#endif
#ifndef HCI_DEV_NONE
#define HCI_DEV_NONE 0xffff
#endif
#ifndef HCI_CHANNEL_CONTROL
#define HCI_CHANNEL_CONTROL 3
#endif
#ifndef HCI_VENDOR_PKT
#define HCI_VENDOR_PKT  0xff
#define HCI_COMMAND_PKT 0x01
#define HCI_ACLDATA_PKT 0x02
#define HCI_SCODATA_PKT 0x03
#define HCI_EVENT_PKT   0x04
#define HCI_ISODATA_PKT 0x05
#endif

struct la_sockaddr_hci {
    sa_family_t hci_family;
    uint16_t    hci_dev;
    uint16_t    hci_channel;
};

struct la_mgmt_hdr {
    uint16_t opcode;
    uint16_t index;
    uint16_t len;
} __attribute__((packed));

struct la_bt_vhci;
typedef int (*la_bt_hci_cb_t)(struct la_bt_vhci *v, uint16_t opcode, const uint8_t *params, uint8_t plen);

struct la_bt_vhci {
    int fd;
    pthread_t tid;
    volatile int stop;
    volatile int hci_idx;
    volatile int init_cmds_seen;
    la_bt_hci_cb_t cmd_cb;
    void *user_ctx;
};

static inline int la_bt_vhci_send_cmd_complete(int fd, uint16_t opcode, const uint8_t *payload, uint8_t plen) {
    uint8_t pkt[264];
    pkt[0] = HCI_EVENT_PKT;
    pkt[1] = 0x0e; /* HCI_EV_CMD_COMPLETE */
    pkt[2] = (uint8_t)(3 + plen);
    pkt[3] = 1; /* ncmd */
    pkt[4] = (uint8_t)(opcode & 0xff);
    pkt[5] = (uint8_t)((opcode >> 8) & 0xff);
    if (plen > 0 && payload)
        memcpy(pkt + 6, payload, plen);
    return (write(fd, pkt, (size_t)(6 + plen)) > 0) ? 0 : -1;
}

static inline void *la_bt_vhci_loop(void *arg) {
    struct la_bt_vhci *v = (struct la_bt_vhci *)arg;
    uint8_t buf[512];
    while (!v->stop) {
        struct pollfd pfd = { .fd = v->fd, .events = POLLIN };
        int pr = poll(&pfd, 1, 50);
        if (pr <= 0)
            continue;
        ssize_t n = read(v->fd, buf, sizeof(buf));
        if (n <= 0)
            break;
        if (buf[0] == HCI_VENDOR_PKT && n >= 4) {
            v->hci_idx = (int)(buf[2] | (buf[3] << 8));
            continue;
        }
        if (buf[0] != HCI_COMMAND_PKT || n < 4)
            continue;
        uint16_t opcode = (uint16_t)(buf[1] | (buf[2] << 8));
        uint8_t plen = buf[3];
        v->init_cmds_seen++;
        if (v->cmd_cb && v->cmd_cb(v, opcode, buf + 4, plen) > 0)
            continue;

        /* Standard Linux 6.18 BR/EDR + LE controller init replies so kernel brings hciX UP cleanly */
        if (opcode == 0x0c03) { /* HCI Reset */
            uint8_t ok = 0x00;
            la_bt_vhci_send_cmd_complete(v->fd, opcode, &ok, 1);
        } else if (opcode == 0x1001) { /* Read Local Version (BT 5.2 = 0x0b) */
            uint8_t r[9] = { 0x00, 0x0b, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x00 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x1002) { /* Read Local Supported Commands (clean minimal BR/EDR + LE set) */
            uint8_t r[65];
            memset(r, 0x00, sizeof(r));
            r[0] = 0x00; /* status */
            /* Basic HCI/BR-EDR/LE commands without advertising unemulated optional/vendor commands */
            r[1 + 5]  = 0xc0; /* Set Event Mask, Reset */
            r[1 + 14] = 0xf8; /* Read Local Version/Commands/Features/ExtFeatures/BufferSize */
            r[1 + 15] = 0x02; /* Read BD_ADDR */
            r[1 + 25] = 0xf7; /* LE Set Event Mask, LE Read Buffer Size, LE Read Features, etc. */
            r[1 + 26] = 0xff; /* LE Adv/Scan/Conn */
            r[1 + 27] = 0xff;
            r[1 + 28] = 0x7f;
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x1003) { /* Read Local Supported Features (BR/EDR + LE + Ext Features) */
            uint8_t r[9] = { 0x00, 0xff, 0xff, 0x8f, 0xfe, 0xdb, 0xff, 0x5b, 0x87 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x1004) { /* Read Local Extended Features (11 bytes) */
            uint8_t page = (plen >= 1) ? buf[4] : 0;
            uint8_t r[11];
            memset(r, 0x00, sizeof(r));
            r[0] = 0x00; /* status */
            r[1] = page; /* page */
            r[2] = 0x01; /* max_page */
            if (page == 0) {
                uint8_t f0[8] = { 0xff, 0xff, 0x8f, 0xfe, 0xdb, 0xff, 0x5b, 0x87 };
                memcpy(r + 3, f0, 8);
            } else if (page == 1) {
                r[3] = 0x03; /* SSP + LE Host Support */
            }
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x1005) { /* Read Buffer Size (8 bytes) */
            uint8_t r[8] = { 0x00, 0xfb, 0x03, 0x40, 0x08, 0x00, 0x08, 0x00 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x1009) { /* Read BD_ADDR (7 bytes) */
            uint8_t r[7] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0xaa };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x0c14) { /* Read Local Name (249 bytes) */
            uint8_t r[249];
            memset(r, 0x00, sizeof(r));
            memcpy(r + 1, "la-vhci", 7);
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x0c23) { /* Read Class of Device (4 bytes) */
            uint8_t r[4] = { 0x00, 0x00, 0x00, 0x00 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x0c25) { /* Read Voice Setting (3 bytes) */
            uint8_t r[3] = { 0x00, 0x60, 0x00 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x0c19 || opcode == 0x0c42 || opcode == 0x0c44 ||
                   opcode == 0x0c46 || opcode == 0x0c55 || opcode == 0x0c58 ||
                   opcode == 0x0c63 || opcode == 0x0c79 || opcode == 0x0c38) {
            /* 2-byte status + u8 replies (Scan Enable, Page/Inq Scan Type, Inq Mode/TX Power, etc.) */
            uint8_t r[2] = { 0x00, (opcode == 0x0c38) ? 0x01 : 0x00 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x0c39) { /* Read Current IAC LAP (5 bytes) */
            uint8_t r[5] = { 0x00, 0x01, 0x33, 0x8b, 0x9e };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x0c51) { /* Read Extended Inquiry Response (242 bytes) */
            uint8_t r[242];
            memset(r, 0x00, sizeof(r));
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x0c66) { /* Read Data Block Size (7 bytes) */
            uint8_t r[7] = { 0x00, 0xfb, 0x03, 0xfb, 0x03, 0x08, 0x00 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x0c6c) { /* Read LE Host Supported (3 bytes) */
            uint8_t r[3] = { 0x00, 0x01, 0x01 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x0c0d || opcode == 0x0c1b || opcode == 0x0c1d) {
            /* 5-byte replies (Read Page/Inquiry Scan Activity) */
            uint8_t r[5] = { 0x00, 0x00, 0x08, 0x12, 0x00 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x0c0f || opcode == 0x0c2d) { /* Read Page Timeout / TX Power (3-4 bytes) */
            uint8_t r[4] = { 0x00, 0x00, 0x20, 0x00 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, (opcode == 0x0c0f) ? 3 : 4);
        } else if (opcode == 0x2002) { /* LE Read Buffer Size (4 bytes) */
            uint8_t r[4] = { 0x00, 0xfb, 0x00, 0x08 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x2003) { /* LE Read Local Supported Features (9 bytes) */
            uint8_t r[9] = { 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x2007 || opcode == 0x200f || opcode == 0x203a || opcode == 0x203c) {
            /* LE 2-byte replies (Adv TX Power, Filter Accept List Size, Resolving List Size, Adv Sets) */
            uint8_t r[2] = { 0x00, (opcode == 0x2007) ? 0x00 : 0x08 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x201c) { /* LE Read Supported States (9 bytes) */
            uint8_t r[9] = { 0x00, 0xff, 0xff, 0xff, 0xff, 0x3f, 0x00, 0x00, 0x00 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x2023) { /* LE Read Suggested Default Data Length (5 bytes) */
            uint8_t r[5] = { 0x00, 0xfb, 0x00, 0x48, 0x08 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x202f) { /* LE Read Maximum Data Length (9 bytes) */
            uint8_t r[9] = { 0x00, 0xfb, 0x00, 0x48, 0x08, 0xfb, 0x00, 0x48, 0x08 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x203b) { /* LE Read Maximum Advertising Data Length (3 bytes) */
            uint8_t r[3] = { 0x00, 0xfb, 0x00 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else if (opcode == 0x2060) { /* LE Read Buffer Size v2 (7 bytes) */
            uint8_t r[7] = { 0x00, 0xfb, 0x00, 0x08, 0xfb, 0x00, 0x08 };
            la_bt_vhci_send_cmd_complete(v->fd, opcode, r, sizeof(r));
        } else {
            uint8_t ok = 0x00;
            la_bt_vhci_send_cmd_complete(v->fd, opcode, &ok, 1);
        }
    }
    return NULL;
}

static inline int la_bt_vhci_open(struct la_bt_vhci *v, la_bt_hci_cb_t cmd_cb, void *user_ctx, int wait_ms) {
    memset(v, 0, sizeof(*v));
    v->fd = open("/dev/vhci", O_RDWR);
    if (v->fd < 0)
        return -1;
    v->hci_idx = -1;
    v->cmd_cb = cmd_cb;
    v->user_ctx = user_ctx;
    uint8_t init_pkt[2] = { HCI_VENDOR_PKT, 0x00 /* HCI_PRIMARY */ };
    if (write(v->fd, init_pkt, sizeof(init_pkt)) != (ssize_t)sizeof(init_pkt)) {
        close(v->fd);
        v->fd = -1;
        return -1;
    }
    if (pthread_create(&v->tid, NULL, la_bt_vhci_loop, v) != 0) {
        close(v->fd);
        v->fd = -1;
        return -1;
    }
    for (int w = 0; w < wait_ms; w += 20) {
        if (v->hci_idx >= 0 && v->init_cmds_seen >= 3)
            break;
        usleep(20000);
    }
    /* Cancel HCI_AUTO_OFF and ensure HCI_UP stays enabled across fuzzing when wait_ms > 0 */
    if (wait_ms > 0 && v->hci_idx >= 0) {
        int hs = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
        if (hs >= 0) {
            unsigned long req_up = _IOW('H', 201, int); /* HCIDEVUP */
            for (int w = 0; w < wait_ms; w += 50) {
                int r = ioctl(hs, req_up, (unsigned long)v->hci_idx);
                if (r == 0 || errno == EALREADY)
                    break;
                usleep(50000);
            }
            close(hs);
        }
    }
    return 0;
}

static inline void la_bt_vhci_close(struct la_bt_vhci *v) {
    if (!v || v->fd < 0)
        return;
    v->stop = 1;
    pthread_join(v->tid, NULL);
    close(v->fd);
    v->fd = -1;
}

/* Open a Bluetooth MGMT control socket (HCI_CHANNEL_CONTROL). */
static inline int la_bt_mgmt_open(void) {
    int fd = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
    if (fd < 0)
        return -1;
    struct la_sockaddr_hci addr;
    memset(&addr, 0, sizeof(addr));
    addr.hci_family = AF_BLUETOOTH;
    addr.hci_dev = HCI_DEV_NONE;
    addr.hci_channel = HCI_CHANNEL_CONTROL;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static inline ssize_t la_bt_mgmt_send(int fd, uint16_t opcode, uint16_t index, const void *param, uint16_t len) {
    uint8_t buf[sizeof(struct la_mgmt_hdr) + 512];
    if (len > 512)
        len = 512;
    struct la_mgmt_hdr *h = (struct la_mgmt_hdr *)buf;
    h->opcode = opcode;
    h->index = index;
    h->len = len;
    if (len > 0 && param)
        memcpy(buf + sizeof(*h), param, len);
    return write(fd, buf, sizeof(*h) + len);
}

#endif /* LLM_ASSIST_NET_BT_H */
