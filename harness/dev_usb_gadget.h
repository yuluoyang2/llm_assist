/*
 * dev_usb_gadget.h — Layer 2 derived primitive for drivers/usb/gadget (configfs USB Gadget).
 * Inherits dev_base.h. Simplifies mounting configfs, creating gadget + config + function dirs,
 * symlinking function into config, and binding/unbinding to dummy_udc.0.
 */
#ifndef LLM_ASSIST_DEV_USB_GADGET_H
#define LLM_ASSIST_DEV_USB_GADGET_H

#include "dev_base.h"
#include <dirent.h>

struct la_cfgfs_gadget {
    char root[192];
    char cfg_dir[256];
    char func_dir[256];
    char link_path[320];
};

/* Discover an available UDC under /sys/class/udc.
 * When prefer_iso is non-zero, prefer usbip-vudc (which supports ISO endpoints for UVC/UAC)
 * before falling back to dummy_udc or any other available UDC. */
static inline int la_gadget_find_udc(char *out, size_t out_cap, int prefer_iso) {
    if (!out || out_cap < 16)
        return -1;
    out[0] = '\0';
    DIR *d = opendir("/sys/class/udc");
    if (!d) {
        snprintf(out, out_cap, "dummy_udc.0");
        return 0;
    }
    char fallback[128] = {0};
    char dummy_cand[128] = {0};
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        if (prefer_iso && strncmp(de->d_name, "usbip-vudc", 10) == 0) {
            snprintf(out, out_cap, "%.*s", (int)(out_cap - 1), de->d_name);
            closedir(d);
            return 0;
        }
        if (strncmp(de->d_name, "dummy_udc", 9) == 0 && !dummy_cand[0])
            snprintf(dummy_cand, sizeof(dummy_cand), "%.*s", (int)(sizeof(dummy_cand) - 1), de->d_name);
        if (!fallback[0])
            snprintf(fallback, sizeof(fallback), "%.*s", (int)(sizeof(fallback) - 1), de->d_name);
    }
    closedir(d);
    if (!prefer_iso && dummy_cand[0]) {
        snprintf(out, out_cap, "%.*s", (int)(out_cap - 1), dummy_cand);
        return 0;
    }
    if (fallback[0]) {
        snprintf(out, out_cap, "%.*s", (int)(out_cap - 1), fallback);
        return 0;
    }
    if (dummy_cand[0]) {
        snprintf(out, out_cap, "%.*s", (int)(out_cap - 1), dummy_cand);
        return 0;
    }
    return -1;
}

static inline int la_gadget_create(struct la_cfgfs_gadget *cg, const char *name,
                                   uint16_t vid, uint16_t pid, const char *func_name) {
    memset(cg, 0, sizeof(*cg));
    if (la_mount_configfs() < 0)
        return -1;
    snprintf(cg->root, sizeof(cg->root), "/sys/kernel/config/usb_gadget/%s", name ? name : "g1");
    snprintf(cg->cfg_dir, sizeof(cg->cfg_dir), "%s/configs/c.1", cg->root);
    snprintf(cg->func_dir, sizeof(cg->func_dir), "%s/functions/%s", cg->root, func_name);
    snprintf(cg->link_path, sizeof(cg->link_path), "%s/%s", cg->cfg_dir, func_name);

    if (la_mkdir_p(cg->root, 0755) < 0)
        return -1;
    char p[320], val[32];
    snprintf(p, sizeof(p), "%s/idVendor", cg->root);
    snprintf(val, sizeof(val), "0x%04x\n", vid ? vid : 0x1d6b);
    la_write_str(p, val);
    snprintf(p, sizeof(p), "%s/idProduct", cg->root);
    snprintf(val, sizeof(val), "0x%04x\n", pid ? pid : 0x0104);
    la_write_str(p, val);

    snprintf(p, sizeof(p), "%s/strings/0x409", cg->root);
    la_mkdir_p(p, 0755);
    snprintf(p, sizeof(p), "%s/strings/0x409/product", cg->root);
    la_write_str(p, "la-gadget\n");

    if (la_mkdir_p(cg->cfg_dir, 0755) < 0)
        return -1;
    if (la_mkdir_p(cg->func_dir, 0755) < 0)
        return -1;
    return 0;
}

static inline int la_gadget_link_and_bind(struct la_cfgfs_gadget *cg, const char *udc_name) {
    if (symlink(cg->func_dir, cg->link_path) < 0 && errno != EEXIST)
        return -1;
    char p[320];
    snprintf(p, sizeof(p), "%s/UDC", cg->root);
    return (la_write_str(p, udc_name ? udc_name : "dummy_udc.0\n") >= 0) ? 0 : -1;
}

static inline int la_gadget_unbind(struct la_cfgfs_gadget *cg) {
    char p[320];
    snprintf(p, sizeof(p), "%s/UDC", cg->root);
    return (la_write_str(p, "\n") >= 0) ? 0 : -1;
}

static inline void la_gadget_cleanup(struct la_cfgfs_gadget *cg) {
    la_gadget_unbind(cg);
    unlink(cg->link_path);
    rmdir(cg->func_dir);
    rmdir(cg->cfg_dir);
    char p[320];
    snprintf(p, sizeof(p), "%s/strings/0x409", cg->root);
    rmdir(p);
    rmdir(cg->root);
}

#endif /* LLM_ASSIST_DEV_USB_GADGET_H */
