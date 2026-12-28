/*
 * dev_base.h — Layer 1 base primitive for drivers/, block/, and sound/ families.
 * Covers sysfs/configfs file I/O, directory creation, driver bind/unbind, PCI new_id,
 * and common device open helpers.
 */
#ifndef LLM_ASSIST_DEV_BASE_H
#define LLM_ASSIST_DEV_BASE_H

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static inline ssize_t la_write_file(const char *path, const void *buf, size_t len) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, buf, len);
    int saved = errno;
    close(fd);
    errno = saved;
    return n;
}

static inline ssize_t la_write_str(const char *path, const char *s) {
    if (!s)
        return -1;
    return la_write_file(path, s, strlen(s));
}

static inline ssize_t la_read_file(const char *path, void *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, cap);
    int saved = errno;
    close(fd);
    errno = saved;
    return n;
}

static inline int la_mkdir_p(const char *path, mode_t mode) {
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp))
        return -1;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) < 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) < 0 && errno != EEXIST)
        return -1;
    return 0;
}

static inline int la_mount_configfs(void) {
    struct stat st;
    if (stat("/sys/kernel/config/usb_gadget", &st) == 0)
        return 0;
    mkdir("/sys/kernel/config", 0755);
    if (mount("none", "/sys/kernel/config", "configfs", 0, NULL) < 0 && errno != EBUSY)
        return -1;
    return 0;
}

static inline int la_driver_bind(const char *bus, const char *driver, const char *dev_id) {
    char p[256];
    snprintf(p, sizeof(p), "/sys/bus/%s/drivers/%s/bind", bus, driver);
    return (la_write_str(p, dev_id) >= 0) ? 0 : -1;
}

static inline int la_driver_unbind(const char *bus, const char *driver, const char *dev_id) {
    char p[256];
    snprintf(p, sizeof(p), "/sys/bus/%s/drivers/%s/unbind", bus, driver);
    return (la_write_str(p, dev_id) >= 0) ? 0 : -1;
}

static inline int la_pci_new_id(const char *driver, uint16_t vendor, uint16_t device) {
    char p[256], val[64];
    snprintf(p, sizeof(p), "/sys/bus/pci/drivers/%s/new_id", driver);
    snprintf(val, sizeof(val), "%04x %04x\n", vendor, device);
    return (la_write_str(p, val) >= 0) ? 0 : -1;
}

static inline int la_pci_driver_override(const char *bdf, const char *driver) {
    char p[256];
    snprintf(p, sizeof(p), "/sys/bus/pci/devices/%s/driver_override", bdf);
    return (la_write_str(p, driver) >= 0) ? 0 : -1;
}

#endif /* LLM_ASSIST_DEV_BASE_H */
