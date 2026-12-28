/*
 * kern_iouring.h — Layer 2 derived helper for io_uring/ UAPI ring lifecycle.
 * Inherits kern_base.h. Wraps io_uring_setup, SQ/CQ ring mmap, SQE submission, and cleanup.
 */
#ifndef LLM_ASSIST_KERN_IOURING_H
#define LLM_ASSIST_KERN_IOURING_H

#include "kern_base.h"
#include <linux/io_uring.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif
#ifndef __NR_io_uring_enter
#define __NR_io_uring_enter 426
#endif
#ifndef __NR_io_uring_register
#define __NR_io_uring_register 427
#endif

struct la_uring {
    int ring_fd;
    void *sq_ring;
    size_t sq_ring_sz;
    void *cq_ring;
    size_t cq_ring_sz;
    struct io_uring_sqe *sqes;
    size_t sqes_sz;
    uint32_t *sq_head;
    uint32_t *sq_tail;
    uint32_t *sq_mask;
    uint32_t *sq_array;
    uint32_t *cq_head;
    uint32_t *cq_tail;
    uint32_t *cq_mask;
    struct io_uring_cqe *cqes;
    uint32_t sq_entries;
    uint32_t cq_entries;
};

static inline int la_uring_setup(struct la_uring *r, uint32_t entries, uint32_t flags) {
    memset(r, 0, sizeof(*r));
    r->ring_fd = -1;
    struct io_uring_params p;
    memset(&p, 0, sizeof(p));
    p.flags = flags;
    int fd = (int)syscall(__NR_io_uring_setup, entries ? entries : 8, &p);
    if (fd < 0)
        return -1;
    r->ring_fd = fd;
    r->sq_entries = p.sq_entries;
    r->cq_entries = p.cq_entries;

    size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    size_t cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    if (p.features & IORING_FEAT_SINGLE_MMAP) {
        if (cq_sz > sq_sz)
            sq_sz = cq_sz;
        cq_sz = sq_sz;
    }

    r->sq_ring = mmap(NULL, sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                      fd, IORING_OFF_SQ_RING);
    if (r->sq_ring == MAP_FAILED) {
        r->sq_ring = NULL;
        close(fd);
        r->ring_fd = -1;
        return -1;
    }
    r->sq_ring_sz = sq_sz;

    if (p.features & IORING_FEAT_SINGLE_MMAP) {
        r->cq_ring = r->sq_ring;
        r->cq_ring_sz = 0;
    } else {
        r->cq_ring = mmap(NULL, cq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                          fd, IORING_OFF_CQ_RING);
        if (r->cq_ring == MAP_FAILED) {
            munmap(r->sq_ring, r->sq_ring_sz);
            r->sq_ring = NULL;
            r->cq_ring = NULL;
            close(fd);
            r->ring_fd = -1;
            return -1;
        }
        r->cq_ring_sz = cq_sz;
    }

    r->sqes_sz = p.sq_entries * sizeof(struct io_uring_sqe);
    r->sqes = (struct io_uring_sqe *)mmap(NULL, r->sqes_sz, PROT_READ | PROT_WRITE,
                                          MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
    if (r->sqes == MAP_FAILED) {
        r->sqes = NULL;
        if (r->cq_ring && r->cq_ring_sz)
            munmap(r->cq_ring, r->cq_ring_sz);
        munmap(r->sq_ring, r->sq_ring_sz);
        close(fd);
        r->ring_fd = -1;
        return -1;
    }

    uint8_t *sqb = (uint8_t *)r->sq_ring;
    uint8_t *cqb = (uint8_t *)r->cq_ring;
    r->sq_head = (uint32_t *)(sqb + p.sq_off.head);
    r->sq_tail = (uint32_t *)(sqb + p.sq_off.tail);
    r->sq_mask = (uint32_t *)(sqb + p.sq_off.ring_mask);
    r->sq_array = (uint32_t *)(sqb + p.sq_off.array);
    r->cq_head = (uint32_t *)(cqb + p.cq_off.head);
    r->cq_tail = (uint32_t *)(cqb + p.cq_off.tail);
    r->cq_mask = (uint32_t *)(cqb + p.cq_off.ring_mask);
    r->cqes = (struct io_uring_cqe *)(cqb + p.cq_off.cqes);
    return 0;
}

static inline struct io_uring_sqe *la_uring_get_sqe(struct la_uring *r) {
    if (!r || r->ring_fd < 0 || !r->sqes)
        return NULL;
    uint32_t tail = *r->sq_tail;
    uint32_t idx = tail & (*r->sq_mask);
    struct io_uring_sqe *sqe = &r->sqes[idx];
    memset(sqe, 0, sizeof(*sqe));
    r->sq_array[idx] = idx;
    __atomic_store_n(r->sq_tail, tail + 1, __ATOMIC_RELEASE);
    return sqe;
}

static inline int la_uring_enter(struct la_uring *r, uint32_t to_submit,
                                 uint32_t min_complete, uint32_t flags) {
    if (!r || r->ring_fd < 0)
        return -1;
    return (int)syscall(__NR_io_uring_enter, r->ring_fd, to_submit, min_complete, flags, NULL, 0);
}

static inline int la_uring_register(struct la_uring *r, unsigned int opcode,
                                    const void *arg, unsigned int nr_args) {
    if (!r || r->ring_fd < 0)
        return -1;
    return (int)syscall(__NR_io_uring_register, r->ring_fd, opcode, arg, nr_args);
}

static inline void la_uring_close(struct la_uring *r) {
    if (!r)
        return;
    if (r->sqes && r->sqes_sz)
        munmap(r->sqes, r->sqes_sz);
    if (r->cq_ring && r->cq_ring_sz)
        munmap(r->cq_ring, r->cq_ring_sz);
    if (r->sq_ring && r->sq_ring_sz)
        munmap(r->sq_ring, r->sq_ring_sz);
    if (r->ring_fd >= 0)
        close(r->ring_fd);
    memset(r, 0, sizeof(*r));
    r->ring_fd = -1;
}

#endif /* LLM_ASSIST_KERN_IOURING_H */
