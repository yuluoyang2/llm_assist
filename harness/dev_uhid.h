/*
 * dev_uhid.h — Layer 2 derived primitive for drivers/hid family (/dev/uhid).
 * Inherits dev_base.h.
 */
#ifndef LLM_ASSIST_DEV_UHID_H
#define LLM_ASSIST_DEV_UHID_H

#include "dev_base.h"
#include <linux/uhid.h>

#ifndef BUS_USB
#define BUS_USB 0x03
#endif

static const uint8_t la_uhid_default_rdesc[] = {
    0x05, 0x01,       /* Usage Page (Generic Desktop) */
    0x09, 0x02,       /* Usage (Mouse) */
    0xa1, 0x01,       /* Collection (Application) */
    0x09, 0x01,       /*   Usage (Pointer) */
    0xa1, 0x00,       /*   Collection (Physical) */
    0x05, 0x09,       /*     Usage Page (Button) */
    0x19, 0x01,       /*     Usage Minimum (1) */
    0x29, 0x03,       /*     Usage Maximum (3) */
    0x15, 0x00,       /*     Logical Minimum (0) */
    0x25, 0x01,       /*     Logical Maximum (1) */
    0x95, 0x03,       /*     Report Count (3) */
    0x75, 0x01,       /*     Report Size (1) */
    0x81, 0x02,       /*     Input (Data,Var,Abs) */
    0x95, 0x01,       /*     Report Count (1) */
    0x75, 0x05,       /*     Report Size (5) */
    0x81, 0x01,       /*     Input (Const) */
    0xc0,             /*   End Collection */
    0xc0              /* End Collection */
};

static inline int la_uhid_create(uint16_t bus, uint32_t vendor, uint32_t product,
                                 const uint8_t *rdesc, size_t rdesc_len,
                                 const char *name) {
    int fd = open("/dev/uhid", O_RDWR | O_NONBLOCK);
    if (fd < 0)
        return -1;
    if (!rdesc || rdesc_len == 0) {
        rdesc = la_uhid_default_rdesc;
        rdesc_len = sizeof(la_uhid_default_rdesc);
    }
    if (rdesc_len > HID_MAX_DESCRIPTOR_SIZE)
        rdesc_len = HID_MAX_DESCRIPTOR_SIZE;

    struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_CREATE2;
    snprintf((char *)ev.u.create2.name, sizeof(ev.u.create2.name), "%s", name ? name : "la-uhid");
    ev.u.create2.rd_size = (uint16_t)rdesc_len;
    ev.u.create2.bus = bus;
    ev.u.create2.vendor = vendor;
    ev.u.create2.product = product;
    memcpy(ev.u.create2.rd_data, rdesc, rdesc_len);

    if (write(fd, &ev, sizeof(ev)) != (ssize_t)sizeof(ev)) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static inline int la_uhid_send_input(int fd, const uint8_t *data, size_t len) {
    if (fd < 0 || !data || len == 0)
        return -1;
    if (len > UHID_DATA_MAX)
        len = UHID_DATA_MAX;
    struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_INPUT2;
    ev.u.input2.size = (uint16_t)len;
    memcpy(ev.u.input2.data, data, len);
    return (write(fd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev)) ? 0 : -1;
}

static inline void la_uhid_destroy(int fd) {
    if (fd < 0)
        return;
    struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_DESTROY;
    if (write(fd, &ev, sizeof(ev)) < 0) {
        /* best effort */
    }
    close(fd);
}

#endif /* LLM_ASSIST_DEV_UHID_H */
