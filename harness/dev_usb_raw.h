/*
 * dev_usb_raw.h — Layer 2 derived primitive for USB host-side driver families
 * (drivers/usb, drivers/hid, drivers/media, drivers/input, drivers/nfc, drivers/most).
 * Inherits dev_base.h. Provides /dev/raw-gadget + dummy_udc enumeration & EP I/O.
 */
#ifndef LLM_ASSIST_DEV_USB_RAW_H
#define LLM_ASSIST_DEV_USB_RAW_H

#include "dev_base.h"
#include <pthread.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <linux/types.h>
#include <linux/usb/ch9.h>

#ifndef UDC_NAME_LENGTH_MAX
#define UDC_NAME_LENGTH_MAX 128
struct usb_raw_init {
    __u8 driver_name[UDC_NAME_LENGTH_MAX];
    __u8 device_name[UDC_NAME_LENGTH_MAX];
    __u8 speed;
};
enum usb_raw_event_type {
    USB_RAW_EVENT_INVALID = 0,
    USB_RAW_EVENT_CONNECT = 1,
    USB_RAW_EVENT_CONTROL = 2,
};
struct usb_raw_event {
    __u32 type;
    __u32 length;
    __u8  data[];
};
struct usb_raw_ep_io {
    __u16 ep;
    __u16 flags;
    __u32 length;
    __u8  data[];
};
#define USB_RAW_EPS_NUM_MAX 30
#define USB_RAW_EP_NAME_MAX 16
#define USB_RAW_EP_ADDR_ANY 0xff
struct usb_raw_ep_caps {
    __u32 type_control : 1;
    __u32 type_iso     : 1;
    __u32 type_bulk    : 1;
    __u32 type_int     : 1;
    __u32 dir_in       : 1;
    __u32 dir_out      : 1;
};
struct usb_raw_ep_limits {
    __u16 maxpacket_limit;
    __u16 max_streams;
    __u32 reserved;
};
struct usb_raw_ep_info {
    __u8                     name[USB_RAW_EP_NAME_MAX];
    __u32                    addr;
    struct usb_raw_ep_caps   caps;
    struct usb_raw_ep_limits limits;
};
struct usb_raw_eps_info {
    struct usb_raw_ep_info eps[USB_RAW_EPS_NUM_MAX];
};
#define USB_RAW_IOCTL_INIT          _IOW('U', 0, struct usb_raw_init)
#define USB_RAW_IOCTL_RUN           _IO('U', 1)
#define USB_RAW_IOCTL_EVENT_FETCH   _IOR('U', 2, struct usb_raw_event)
#define USB_RAW_IOCTL_EP0_WRITE     _IOW('U', 3, struct usb_raw_ep_io)
#define USB_RAW_IOCTL_EP0_READ      _IOWR('U', 4, struct usb_raw_ep_io)
#define USB_RAW_IOCTL_EP_ENABLE     _IOW('U', 5, struct usb_endpoint_descriptor)
#define USB_RAW_IOCTL_EP_DISABLE    _IOW('U', 6, __u32)
#define USB_RAW_IOCTL_EP_WRITE      _IOW('U', 7, struct usb_raw_ep_io)
#define USB_RAW_IOCTL_EP_READ       _IOWR('U', 8, struct usb_raw_ep_io)
#define USB_RAW_IOCTL_CONFIGURE     _IO('U', 9)
#define USB_RAW_IOCTL_VBUS_DRAW     _IOW('U', 10, __u32)
#define USB_RAW_IOCTL_EPS_INFO      _IOR('U', 11, struct usb_raw_eps_info)
#define USB_RAW_IOCTL_EP0_STALL     _IO('U', 12)
#endif

#ifndef USB_DT_HID
#define USB_DT_HID    0x21
#define USB_DT_REPORT 0x22
#endif

struct la_usb_hid_desc {
    uint8_t  bLength;
    uint8_t  bDescriptorType;
    uint16_t bcdHID;
    uint8_t  bCountryCode;
    uint8_t  bNumDescriptors;
    uint8_t  bReportDescType;
    uint16_t wReportDescLength;
} __attribute__((packed));

#define LA_USB_MAX_EPS 8

struct la_usb_gadget;

typedef int (*la_usb_ctrl_cb_t)(struct la_usb_gadget *g,
                                const struct usb_ctrlrequest *ctrl,
                                uint8_t *resp_buf,
                                uint32_t *resp_len);

struct la_usb_cfg {
    uint16_t vid;
    uint16_t pid;
    uint16_t bcd_device;
    uint8_t  dev_class;
    uint8_t  dev_subclass;
    uint8_t  dev_protocol;
    uint8_t  iface_class;
    uint8_t  iface_subclass;
    uint8_t  iface_protocol;
    uint8_t  speed;
    int      udc_idx;
    int      num_eps;
    struct usb_endpoint_descriptor eps[LA_USB_MAX_EPS];
    const uint8_t *hid_rdesc;
    uint16_t       hid_rdesc_len;
    la_usb_ctrl_cb_t ctrl_cb;
    void            *user_ctx;
};

struct la_usb_gadget {
    int fd;
    pthread_t ep0_tid;
    volatile int stop;
    volatile int configured;
    int ep_handles[LA_USB_MAX_EPS];
    struct la_usb_cfg cfg;
    uint8_t config_blob[512];
    uint16_t config_blob_len;
    struct usb_device_descriptor dev_desc;
};

static inline int la_usb_ep0_write(int fd, const void *data, uint32_t len) {
    uint8_t buf[sizeof(struct usb_raw_ep_io) + 1024];
    if (len > 1024)
        len = 1024;
    struct usb_raw_ep_io *io = (struct usb_raw_ep_io *)buf;
    io->ep = 0;
    io->flags = 0;
    io->length = len;
    if (len > 0 && data)
        memcpy(io->data, data, len);
    return (int)ioctl(fd, USB_RAW_IOCTL_EP0_WRITE, io);
}

static inline int la_usb_ep0_read(int fd, void *out, uint32_t len) {
    uint8_t buf[sizeof(struct usb_raw_ep_io) + 1024];
    if (len > 1024)
        len = 1024;
    struct usb_raw_ep_io *io = (struct usb_raw_ep_io *)buf;
    io->ep = 0;
    io->flags = 0;
    io->length = len;
    int r = (int)ioctl(fd, USB_RAW_IOCTL_EP0_READ, io);
    if (r > 0 && out)
        memcpy(out, io->data, (size_t)r);
    return r;
}

static inline int la_usb_ep_write(struct la_usb_gadget *g, int ep_idx, const void *data, uint32_t len) {
    if (!g || g->fd < 0 || ep_idx < 0 || ep_idx >= g->cfg.num_eps || g->ep_handles[ep_idx] < 0)
        return -1;
    uint8_t buf[sizeof(struct usb_raw_ep_io) + 1024];
    if (len > 1024)
        len = 1024;
    struct usb_raw_ep_io *io = (struct usb_raw_ep_io *)buf;
    io->ep = (uint16_t)g->ep_handles[ep_idx];
    io->flags = 0;
    io->length = len;
    if (len > 0 && data)
        memcpy(io->data, data, len);
    return (int)ioctl(g->fd, USB_RAW_IOCTL_EP_WRITE, io);
}

static inline int la_usb_ep_read(struct la_usb_gadget *g, int ep_idx, void *out, uint32_t len) {
    if (!g || g->fd < 0 || ep_idx < 0 || ep_idx >= g->cfg.num_eps || g->ep_handles[ep_idx] < 0)
        return -1;
    uint8_t buf[sizeof(struct usb_raw_ep_io) + 1024];
    if (len > 1024)
        len = 1024;
    struct usb_raw_ep_io *io = (struct usb_raw_ep_io *)buf;
    io->ep = (uint16_t)g->ep_handles[ep_idx];
    io->flags = 0;
    io->length = len;
    int r = (int)ioctl(g->fd, USB_RAW_IOCTL_EP_READ, io);
    if (r > 0 && out)
        memcpy(out, io->data, (size_t)r);
    return r;
}

static inline void *la_usb_ep0_loop(void *arg) {
    struct la_usb_gadget *g = (struct la_usb_gadget *)arg;
    uint8_t evbuf[sizeof(struct usb_raw_event) + sizeof(struct usb_ctrlrequest) + 64];
    struct usb_raw_event *ev = (struct usb_raw_event *)evbuf;

    while (!g->stop) {
        memset(evbuf, 0, sizeof(evbuf));
        ev->type = 0;
        ev->length = sizeof(struct usb_ctrlrequest);
        if (ioctl(g->fd, USB_RAW_IOCTL_EVENT_FETCH, ev) < 0)
            break;
        if (ev->type == USB_RAW_EVENT_CONNECT) {
            struct usb_raw_eps_info info;
            memset(&info, 0, sizeof(info));
            int neps = (int)ioctl(g->fd, USB_RAW_IOCTL_EPS_INFO, &info);
            if (neps > 0) {
                int used[USB_RAW_EPS_NUM_MAX];
                memset(used, 0, sizeof(used));
                for (int i = 0; i < g->cfg.num_eps; i++) {
                    struct usb_endpoint_descriptor *ed = &g->cfg.eps[i];
                    int want_in = (ed->bEndpointAddress & USB_DIR_IN) != 0;
                    int xfer = ed->bmAttributes & USB_ENDPOINT_XFERTYPE_MASK;
                    for (int j = 0; j < neps && j < USB_RAW_EPS_NUM_MAX; j++) {
                        if (used[j])
                            continue;
                        if (want_in && !info.eps[j].caps.dir_in)
                            continue;
                        if (!want_in && !info.eps[j].caps.dir_out)
                            continue;
                        if (xfer == USB_ENDPOINT_XFER_BULK && !info.eps[j].caps.type_bulk)
                            continue;
                        if (xfer == USB_ENDPOINT_XFER_INT && !info.eps[j].caps.type_int)
                            continue;
                        if (xfer == USB_ENDPOINT_XFER_ISOC && !info.eps[j].caps.type_iso)
                            continue;
                        if (info.eps[j].addr != USB_RAW_EP_ADDR_ANY)
                            ed->bEndpointAddress = (uint8_t)((want_in ? USB_DIR_IN : USB_DIR_OUT) | (info.eps[j].addr & 0x0f));
                        used[j] = 1;
                        break;
                    }
                }
                size_t off = sizeof(struct usb_config_descriptor) + sizeof(struct usb_interface_descriptor);
                if (g->cfg.hid_rdesc && g->cfg.hid_rdesc_len > 0)
                    off += sizeof(struct la_usb_hid_desc);
                for (int i = 0; i < g->cfg.num_eps; i++) {
                    memcpy(g->config_blob + off, &g->cfg.eps[i], USB_DT_ENDPOINT_SIZE);
                    off += USB_DT_ENDPOINT_SIZE;
                }
            }
            continue;
        }
        if (ev->type != USB_RAW_EVENT_CONTROL)
            continue;

        struct usb_ctrlrequest ctrl;
        memcpy(&ctrl, ev->data, sizeof(ctrl));
        uint8_t req_type = ctrl.bRequestType & USB_TYPE_MASK;
        int is_in = (ctrl.bRequestType & USB_DIR_IN) != 0;
        uint32_t wlen = ctrl.wLength;

        if (g->cfg.ctrl_cb) {
            uint8_t rbuf[512];
            uint32_t rlen = wlen < sizeof(rbuf) ? wlen : (uint32_t)sizeof(rbuf);
            memset(rbuf, 0, sizeof(rbuf));
            if (!is_in && wlen > 0) {
                int got = la_usb_ep0_read(g->fd, rbuf, rlen);
                if (got >= 0)
                    rlen = (uint32_t)got;
            }
            int handled = g->cfg.ctrl_cb(g, &ctrl, rbuf, &rlen);
            if (handled > 0) {
                if (is_in)
                    la_usb_ep0_write(g->fd, rbuf, rlen < wlen ? rlen : wlen);
                else if (wlen == 0)
                    la_usb_ep0_read(g->fd, rbuf, 0);
                continue;
            } else if (handled < 0) {
                ioctl(g->fd, USB_RAW_IOCTL_EP0_STALL, 0);
                continue;
            }
            if (!is_in && wlen > 0)
                continue;
        }

        if (req_type == USB_TYPE_STANDARD) {
            if (ctrl.bRequest == USB_REQ_GET_DESCRIPTOR) {
                uint8_t dt = (uint8_t)(ctrl.wValue >> 8);
                if (dt == USB_DT_DEVICE) {
                    uint32_t n = sizeof(g->dev_desc);
                    la_usb_ep0_write(g->fd, &g->dev_desc, n < wlen ? n : wlen);
                } else if (dt == USB_DT_CONFIG) {
                    uint32_t n = g->config_blob_len;
                    la_usb_ep0_write(g->fd, g->config_blob, n < wlen ? n : wlen);
                } else if (dt == USB_DT_STRING) {
                    static const uint8_t str0[] = {4, USB_DT_STRING, 0x09, 0x04};
                    static const uint8_t str1[] = {10, USB_DT_STRING, 't', 0, 'e', 0, 's', 0, 't', 0};
                    const uint8_t *s = ((ctrl.wValue & 0xff) == 0) ? str0 : str1;
                    uint32_t n = s[0];
                    la_usb_ep0_write(g->fd, s, n < wlen ? n : wlen);
                } else if (dt == USB_DT_REPORT && g->cfg.hid_rdesc && g->cfg.hid_rdesc_len > 0) {
                    uint32_t n = g->cfg.hid_rdesc_len;
                    la_usb_ep0_write(g->fd, g->cfg.hid_rdesc, n < wlen ? n : wlen);
                } else {
                    ioctl(g->fd, USB_RAW_IOCTL_EP0_STALL, 0);
                }
            } else if (ctrl.bRequest == USB_REQ_SET_CONFIGURATION) {
                for (int i = 0; i < g->cfg.num_eps; i++) {
                    g->ep_handles[i] = (int)ioctl(g->fd, USB_RAW_IOCTL_EP_ENABLE, &g->cfg.eps[i]);
                }
                ioctl(g->fd, USB_RAW_IOCTL_VBUS_DRAW, (unsigned long)100);
                ioctl(g->fd, USB_RAW_IOCTL_CONFIGURE, 0);
                la_usb_ep0_read(g->fd, NULL, 0);
                g->configured = 1;
            } else if (ctrl.bRequest == USB_REQ_SET_INTERFACE) {
                la_usb_ep0_read(g->fd, NULL, 0);
            } else if (is_in) {
                uint8_t zero[64];
                memset(zero, 0, sizeof(zero));
                la_usb_ep0_write(g->fd, zero, wlen < sizeof(zero) ? wlen : (uint32_t)sizeof(zero));
            } else {
                uint8_t tmp[64];
                la_usb_ep0_read(g->fd, tmp, wlen < sizeof(tmp) ? wlen : (uint32_t)sizeof(tmp));
            }
        } else {
            uint8_t z[256];
            memset(z, 0, sizeof(z));
            if (is_in)
                la_usb_ep0_write(g->fd, z, wlen < sizeof(z) ? wlen : (uint32_t)sizeof(z));
            else
                la_usb_ep0_read(g->fd, z, wlen < sizeof(z) ? wlen : (uint32_t)sizeof(z));
        }
    }
    return NULL;
}

static inline int la_usb_connect(struct la_usb_gadget *g, const struct la_usb_cfg *cfg, int timeout_ms) {
    memset(g, 0, sizeof(*g));
    g->fd = -1;
    g->cfg = *cfg;
    if (g->cfg.num_eps > LA_USB_MAX_EPS)
        g->cfg.num_eps = LA_USB_MAX_EPS;
    for (int i = 0; i < LA_USB_MAX_EPS; i++)
        g->ep_handles[i] = -1;

    g->dev_desc.bLength = USB_DT_DEVICE_SIZE;
    g->dev_desc.bDescriptorType = USB_DT_DEVICE;
    g->dev_desc.bcdUSB = 0x0200;
    g->dev_desc.bDeviceClass = cfg->dev_class;
    g->dev_desc.bDeviceSubClass = cfg->dev_subclass;
    g->dev_desc.bDeviceProtocol = cfg->dev_protocol;
    g->dev_desc.bMaxPacketSize0 = 64;
    g->dev_desc.idVendor = cfg->vid;
    g->dev_desc.idProduct = cfg->pid;
    g->dev_desc.bcdDevice = cfg->bcd_device ? cfg->bcd_device : 0x0100;
    g->dev_desc.iManufacturer = 1;
    g->dev_desc.iProduct = 1;
    g->dev_desc.iSerialNumber = 1;
    g->dev_desc.bNumConfigurations = 1;

    size_t off = 0;
    struct usb_config_descriptor cd;
    memset(&cd, 0, sizeof(cd));
    cd.bLength = USB_DT_CONFIG_SIZE;
    cd.bDescriptorType = USB_DT_CONFIG;
    cd.bNumInterfaces = 1;
    cd.bConfigurationValue = 1;
    cd.bmAttributes = 0x80;
    cd.bMaxPower = 50;
    off += sizeof(cd);

    struct usb_interface_descriptor id;
    memset(&id, 0, sizeof(id));
    id.bLength = USB_DT_INTERFACE_SIZE;
    id.bDescriptorType = USB_DT_INTERFACE;
    id.bInterfaceNumber = 0;
    id.bAlternateSetting = 0;
    id.bNumEndpoints = (uint8_t)g->cfg.num_eps;
    id.bInterfaceClass = cfg->iface_class;
    id.bInterfaceSubClass = cfg->iface_subclass;
    id.bInterfaceProtocol = cfg->iface_protocol;
    memcpy(g->config_blob + off, &id, sizeof(id));
    off += sizeof(id);

    if (cfg->hid_rdesc && cfg->hid_rdesc_len > 0) {
        struct la_usb_hid_desc hd;
        hd.bLength = sizeof(hd);
        hd.bDescriptorType = USB_DT_HID;
        hd.bcdHID = 0x0111;
        hd.bCountryCode = 0;
        hd.bNumDescriptors = 1;
        hd.bReportDescType = USB_DT_REPORT;
        hd.wReportDescLength = cfg->hid_rdesc_len;
        memcpy(g->config_blob + off, &hd, sizeof(hd));
        off += sizeof(hd);
    }

    for (int i = 0; i < g->cfg.num_eps; i++) {
        if (g->cfg.eps[i].bLength == 0)
            g->cfg.eps[i].bLength = USB_DT_ENDPOINT_SIZE;
        if (g->cfg.eps[i].bDescriptorType == 0)
            g->cfg.eps[i].bDescriptorType = USB_DT_ENDPOINT;
        memcpy(g->config_blob + off, &g->cfg.eps[i], USB_DT_ENDPOINT_SIZE);
        off += USB_DT_ENDPOINT_SIZE;
    }
    cd.wTotalLength = (uint16_t)off;
    memcpy(g->config_blob, &cd, sizeof(cd));
    g->config_blob_len = (uint16_t)off;

    g->fd = open("/dev/raw-gadget", O_RDWR);
    if (g->fd < 0)
        return -1;

    struct usb_raw_init init;
    memset(&init, 0, sizeof(init));
    snprintf((char *)init.driver_name, sizeof(init.driver_name), "dummy_udc");
    snprintf((char *)init.device_name, sizeof(init.device_name), "dummy_udc.%d", cfg->udc_idx);
    init.speed = cfg->speed ? cfg->speed : USB_SPEED_HIGH;
    if (ioctl(g->fd, USB_RAW_IOCTL_INIT, &init) < 0 || ioctl(g->fd, USB_RAW_IOCTL_RUN, 0) < 0) {
        close(g->fd);
        g->fd = -1;
        return -1;
    }

    if (pthread_create(&g->ep0_tid, NULL, la_usb_ep0_loop, g) != 0) {
        close(g->fd);
        g->fd = -1;
        return -1;
    }

    for (int waited = 0; waited < timeout_ms; waited += 20) {
        if (g->configured)
            break;
        usleep(20000);
    }
    return 0;
}

static inline void la_usb_disconnect(struct la_usb_gadget *g) {
    if (!g || g->fd < 0)
        return;
    g->stop = 1;
    close(g->fd);
    g->fd = -1;
    pthread_join(g->ep0_tid, NULL);
}

#endif /* LLM_ASSIST_DEV_USB_RAW_H */
