/*
 * dev_v4l2.h — Layer 2 derived helper for drivers/media (V4L2 virtual devices like vivid/vim2m).
 * Inherits dev_base.h. Provides device discovery, format setup, and standard MMAP streaming lifecycle.
 */
#ifndef LLM_ASSIST_DEV_V4L2_H
#define LLM_ASSIST_DEV_V4L2_H

#include "dev_base.h"
#include <linux/videodev2.h>
#include <sys/ioctl.h>
#include <sys/mman.h>

#define LA_V4L2_MAX_BUFS 4

struct la_v4l2_stream {
    int fd;
    uint32_t buf_type;
    uint32_t count;
    void *maps[LA_V4L2_MAX_BUFS];
    size_t lengths[LA_V4L2_MAX_BUFS];
};

static inline int la_v4l2_open_by_cap(const char *driver_substr, uint32_t req_cap) {
    char path[32];
    for (int i = 0; i < 16; i++) {
        snprintf(path, sizeof(path), "/dev/video%d", i);
        int fd = open(path, O_RDWR | O_NONBLOCK);
        if (fd < 0)
            continue;
        struct v4l2_capability cap;
        memset(&cap, 0, sizeof(cap));
        if (ioctl(fd, VIDIOC_QUERYCAP, &cap) == 0) {
            uint32_t caps = (cap.capabilities & V4L2_CAP_DEVICE_CAPS) ? cap.device_caps : cap.capabilities;
            int drv_ok = (!driver_substr || !driver_substr[0] ||
                          strstr((const char *)cap.driver, driver_substr) != NULL);
            int cap_ok = (req_cap == 0) || ((caps & req_cap) == req_cap);
            if (drv_ok && cap_ok)
                return fd;
        }
        close(fd);
    }
    return -1;
}

static inline int la_v4l2_set_fmt(int fd, uint32_t buf_type, uint32_t width,
                                  uint32_t height, uint32_t pixfmt, uint32_t field) {
    struct v4l2_format fmt;
    memset(&fmt, 0, sizeof(fmt));
    fmt.type = buf_type;
    if (buf_type == V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE ||
        buf_type == V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE) {
        fmt.fmt.pix_mp.width = width;
        fmt.fmt.pix_mp.height = height;
        fmt.fmt.pix_mp.pixelformat = pixfmt;
        fmt.fmt.pix_mp.field = field;
    } else {
        fmt.fmt.pix.width = width;
        fmt.fmt.pix.height = height;
        fmt.fmt.pix.pixelformat = pixfmt;
        fmt.fmt.pix.field = field;
    }
    return ioctl(fd, VIDIOC_S_FMT, &fmt);
}

static inline int la_v4l2_stream_start(struct la_v4l2_stream *st, int fd,
                                       uint32_t buf_type, uint32_t count) {
    memset(st, 0, sizeof(*st));
    st->fd = fd;
    st->buf_type = buf_type;
    if (count == 0 || count > LA_V4L2_MAX_BUFS)
        count = 2;

    struct v4l2_requestbuffers req;
    memset(&req, 0, sizeof(req));
    req.count = count;
    req.type = buf_type;
    req.memory = V4L2_MEMORY_MMAP;
    if (ioctl(fd, VIDIOC_REQBUFS, &req) < 0)
        return -1;
    if (req.count > LA_V4L2_MAX_BUFS)
        req.count = LA_V4L2_MAX_BUFS;
    st->count = req.count;

    int is_mplane = (buf_type == V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE ||
                     buf_type == V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE);
    for (uint32_t i = 0; i < st->count; i++) {
        struct v4l2_buffer buf;
        struct v4l2_plane planes[VIDEO_MAX_PLANES];
        memset(&buf, 0, sizeof(buf));
        memset(planes, 0, sizeof(planes));
        buf.type = buf_type;
        buf.memory = V4L2_MEMORY_MMAP;
        buf.index = i;
        if (is_mplane) {
            buf.m.planes = planes;
            buf.length = VIDEO_MAX_PLANES;
        }
        if (ioctl(fd, VIDIOC_QUERYBUF, &buf) < 0)
            continue;
        if (!is_mplane && buf.length > 0) {
            void *p = mmap(NULL, buf.length, PROT_READ | PROT_WRITE, MAP_SHARED, fd, buf.m.offset);
            if (p != MAP_FAILED) {
                st->maps[i] = p;
                st->lengths[i] = buf.length;
            }
        } else if (is_mplane && buf.length > 0 && planes[0].length > 0) {
            void *p = mmap(NULL, planes[0].length, PROT_READ | PROT_WRITE, MAP_SHARED, fd, planes[0].m.mem_offset);
            if (p != MAP_FAILED) {
                st->maps[i] = p;
                st->lengths[i] = planes[0].length;
            }
        }
        (void)ioctl(fd, VIDIOC_QBUF, &buf);
    }

    uint32_t t = buf_type;
    return ioctl(fd, VIDIOC_STREAMON, &t);
}

static inline void la_v4l2_stream_stop(struct la_v4l2_stream *st) {
    if (!st || st->fd < 0)
        return;
    uint32_t t = st->buf_type;
    (void)ioctl(st->fd, VIDIOC_STREAMOFF, &t);
    for (uint32_t i = 0; i < st->count && i < LA_V4L2_MAX_BUFS; i++) {
        if (st->maps[i] && st->lengths[i] > 0) {
            munmap(st->maps[i], st->lengths[i]);
            st->maps[i] = NULL;
            st->lengths[i] = 0;
        }
    }
    struct v4l2_requestbuffers req;
    memset(&req, 0, sizeof(req));
    req.count = 0;
    req.type = st->buf_type;
    req.memory = V4L2_MEMORY_MMAP;
    (void)ioctl(st->fd, VIDIOC_REQBUFS, &req);
}

#endif /* LLM_ASSIST_DEV_V4L2_H */
