/*
 * kern_base.h — Layer 1 base primitive for kernel/, io_uring, mm/, ipc, and security/ families.
 * Provides common namespace, memfd, sysctl/procfs/debugfs, and perf_event helpers.
 */
#ifndef LLM_ASSIST_KERN_BASE_H
#define LLM_ASSIST_KERN_BASE_H

#include <errno.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static inline ssize_t la_write_proc(const char *path, const char *val) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, val, strlen(val));
    int saved = errno;
    close(fd);
    errno = saved;
    return n;
}

static inline int la_memfd_create(const char *name, unsigned int flags) {
#ifdef __NR_memfd_create
    return (int)syscall(__NR_memfd_create, name ? name : "la_memfd", flags);
#else
    (void)name;
    (void)flags;
    errno = ENOSYS;
    return -1;
#endif
}

static inline int la_perf_event_open(struct perf_event_attr *attr, pid_t pid,
                                     int cpu, int group_fd, unsigned long flags) {
#ifdef __NR_perf_event_open
    return (int)syscall(__NR_perf_event_open, attr, pid, cpu, group_fd, flags);
#else
    (void)attr; (void)pid; (void)cpu; (void)group_fd; (void)flags;
    errno = ENOSYS;
    return -1;
#endif
}

/* Open a lightweight software CPU-clock perf_event on current task (useful for BPF_PROG_TYPE_PERF_EVENT). */
static inline int la_perf_open_sw_clock(uint64_t sample_period) {
    struct perf_event_attr pe;
    memset(&pe, 0, sizeof(pe));
    pe.type = PERF_TYPE_SOFTWARE;
    pe.size = sizeof(pe);
    pe.config = PERF_COUNT_SW_CPU_CLOCK;
    pe.sample_period = sample_period ? sample_period : 10000;
    pe.sample_type = PERF_SAMPLE_CALLCHAIN;
    return la_perf_event_open(&pe, 0, -1, -1, 0);
}

#endif /* LLM_ASSIST_KERN_BASE_H */
