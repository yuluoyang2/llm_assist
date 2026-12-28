/*
 * kcov_harness.h — Fixed KCOV (main-thread task KCOV + separate USB remote KCOV thread)
 * + timeout + errno harness for llm_assist.
 *
 * Usage in poc.c:
 *   #include "kcov_harness.h"
 *   void run_poc(void) { ... }
 */
#ifndef LLM_ASSIST_KCOV_HARNESS_H
#define LLM_ASSIST_KCOV_HARNESS_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

struct la_kcov_remote_arg {
    uint32_t trace_mode;
    uint32_t area_size;
    uint32_t num_handles;
    uint32_t pad;
    uint64_t common_handle;
    uint64_t handles[0];
};

struct la_kcov_remote_arg_2 {
    uint32_t trace_mode;
    uint32_t area_size;
    uint32_t num_handles;
    uint32_t pad;
    uint64_t common_handle;
    uint64_t handles[2];
};

#define KCOV_INIT_TRACE      _IOR('c', 1, unsigned long)
#define KCOV_ENABLE          _IO('c', 100)
#define KCOV_DISABLE         _IO('c', 101)
#define KCOV_REMOTE_ENABLE   _IOW('c', 102, struct la_kcov_remote_arg)
#define KCOV_TRACE_PC        0
#define KCOV_SUBSYSTEM_COMMON (0x00ULL << 56)
#define KCOV_SUBSYSTEM_USB    (0x01ULL << 56)

#define KCOV_COVER_SIZE        (256UL << 10)
#define KCOV_REMOTE_COVER_SIZE (64UL << 10)

#define LOG(fmt, ...) \
    do { fprintf(stdout, "[POC] " fmt "\n", ##__VA_ARGS__); fflush(stdout); } while (0)

#define CHK(expr) ({ \
    long _r = (long)(expr); \
    if (_r < 0) { \
        fprintf(stdout, "[CHK] %s = %ld (errno=%d: %s)\n", #expr, _r, errno, strerror(errno)); \
        fflush(stdout); \
    } else { \
        fprintf(stdout, "[CHK] %s = %ld\n", #expr, _r); \
        fflush(stdout); \
    } \
    _r; \
})

static int g_kcov_fd __attribute__((unused)) = -1;
static unsigned long *g_kcov_cover __attribute__((unused)) = NULL;
static int g_kcov_remote_fd __attribute__((unused)) = -1;
static unsigned long *g_kcov_remote_cover __attribute__((unused)) = NULL;
static volatile sig_atomic_t g_kcov_dumped __attribute__((unused)) = 0;

static pthread_t g_kcov_usb_tid __attribute__((unused));
static int g_kcov_usb_started __attribute__((unused)) = 0;
static pthread_mutex_t g_kcov_usb_mu __attribute__((unused)) = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_kcov_usb_cv __attribute__((unused)) = PTHREAD_COND_INITIALIZER;
static int g_kcov_usb_ready __attribute__((unused)) = 0;
static int g_kcov_usb_stop __attribute__((unused)) = 0;
static pthread_mutex_t g_kcov_file_mu __attribute__((unused)) = PTHREAD_MUTEX_INITIALIZER;

static inline void kcov_write_hex_fd(int fd, unsigned long pc) {
    static const char hex[] = "0123456789abcdef";
    char buf[24];
    int pos = 0;
    buf[pos++] = '0';
    buf[pos++] = 'x';
    int started = 0;
    for (int shift = (int)(sizeof(unsigned long) * 8 - 4); shift >= 0; shift -= 4) {
        unsigned int d = (unsigned int)((pc >> shift) & 0xfUL);
        if (d || started || shift == 0) {
            buf[pos++] = hex[d];
            started = 1;
        }
    }
    buf[pos++] = '\n';
    ssize_t r = write(fd, buf, (size_t)pos);
    (void)r;
}

static inline void kcov_dump_buf_fd(int fd, unsigned long *buf, unsigned long max_n) {
    if (!buf || fd < 0)
        return;
    unsigned long n = __atomic_load_n(&buf[0], __ATOMIC_RELAXED);
    if (n >= max_n)
        n = max_n - 1;
    for (unsigned long i = 1; i <= n; i++) {
        unsigned long pc = buf[i];
        if (pc)
            kcov_write_hex_fd(fd, pc);
    }
}

static inline void kcov_dump_file(const char *path) {
    if (__atomic_exchange_n(&g_kcov_dumped, 1, __ATOMIC_SEQ_CST))
        return;
    if (g_kcov_fd >= 0)
        ioctl(g_kcov_fd, KCOV_DISABLE, 0);

    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0)
        return;
    kcov_dump_buf_fd(fd, g_kcov_cover, KCOV_COVER_SIZE);
    kcov_dump_buf_fd(fd, g_kcov_remote_cover, KCOV_REMOTE_COVER_SIZE);
    close(fd);
}

static inline void kcov_signal_handler(int sig) {
    kcov_dump_file("/tmp/kcov.pcs");
    const char msg[] = "[HARNESS] caught signal\n";
    ssize_t r = write(2, msg, sizeof(msg) - 1);
    (void)r;
    _exit(128 + sig);
}

/*
 * Dedicated helper thread holding KCOV_REMOTE_ENABLE for USB bus handles.
 * Linux KCOV forbids enabling both KCOV_ENABLE and KCOV_REMOTE_ENABLE on the
 * same task (returns -EBUSY), so running USB remote capture on its own thread
 * keeps main-thread KCOV_ENABLE 100% functional while still capturing USB PCs.
 */
static inline void *kcov_usb_remote_thread(void *arg) {
    (void)arg;
    int enabled = 0;
    if (g_kcov_remote_fd >= 0 && g_kcov_remote_cover != NULL) {
        struct la_kcov_remote_arg_2 rarg;
        memset(&rarg, 0, sizeof(rarg));
        rarg.trace_mode = KCOV_TRACE_PC;
        rarg.area_size = KCOV_REMOTE_COVER_SIZE;
        rarg.num_handles = 2;
        rarg.common_handle = 0;
        rarg.handles[0] = KCOV_SUBSYSTEM_USB | 0ULL;
        rarg.handles[1] = KCOV_SUBSYSTEM_USB | 1ULL;
        if (ioctl(g_kcov_remote_fd, KCOV_REMOTE_ENABLE, &rarg) == 0) {
            enabled = 1;
        }
    }

    pthread_mutex_lock(&g_kcov_usb_mu);
    g_kcov_usb_ready = 1;
    pthread_cond_signal(&g_kcov_usb_cv);
    while (!g_kcov_usb_stop) {
        pthread_cond_wait(&g_kcov_usb_cv, &g_kcov_usb_mu);
    }
    pthread_mutex_unlock(&g_kcov_usb_mu);

    if (enabled && g_kcov_remote_fd >= 0) {
        ioctl(g_kcov_remote_fd, KCOV_DISABLE, 0);
    }
    return NULL;
}

static inline void kcov_setup(void) {
    struct stat st;
    if (stat("/sys/kernel/debug/kcov", &st) != 0)
        mount("none", "/sys/kernel/debug", "debugfs", 0, NULL);

    /* 1. Standard per-task KCOV on main thread (captures all synchronous syscalls) */
    g_kcov_fd = open("/sys/kernel/debug/kcov", O_RDWR);
    if (g_kcov_fd >= 0) {
        if (ioctl(g_kcov_fd, KCOV_INIT_TRACE, KCOV_COVER_SIZE) == 0) {
            void *m = mmap(NULL, KCOV_COVER_SIZE * sizeof(unsigned long),
                           PROT_READ | PROT_WRITE, MAP_SHARED, g_kcov_fd, 0);
            if (m != MAP_FAILED) {
                g_kcov_cover = (unsigned long *)m;
                __atomic_store_n(&g_kcov_cover[0], 0, __ATOMIC_RELAXED);
            }
        }
        if (!g_kcov_cover) {
            close(g_kcov_fd);
            g_kcov_fd = -1;
        }
    }

    /* 2. USB remote KCOV buffer (enabled on separate helper thread to avoid EBUSY) */
    g_kcov_remote_fd = open("/sys/kernel/debug/kcov", O_RDWR);
    if (g_kcov_remote_fd >= 0) {
        if (ioctl(g_kcov_remote_fd, KCOV_INIT_TRACE, KCOV_REMOTE_COVER_SIZE) == 0) {
            void *m = mmap(NULL, KCOV_REMOTE_COVER_SIZE * sizeof(unsigned long),
                           PROT_READ | PROT_WRITE, MAP_SHARED, g_kcov_remote_fd, 0);
            if (m != MAP_FAILED) {
                g_kcov_remote_cover = (unsigned long *)m;
                __atomic_store_n(&g_kcov_remote_cover[0], 0, __ATOMIC_RELAXED);
            }
        }
        if (!g_kcov_remote_cover) {
            close(g_kcov_remote_fd);
            g_kcov_remote_fd = -1;
        }
    }
}

static inline int kcov_thread_enable(unsigned long **out_buf) {
    int fd = open("/sys/kernel/debug/kcov", O_RDWR);
    if (fd < 0) {
        fprintf(stderr, "[kcov] thread open failed: %s\n", strerror(errno));
        return -1;
    }
    if (ioctl(fd, KCOV_INIT_TRACE, 65536UL) != 0) {
        fprintf(stderr, "[kcov] thread KCOV_INIT_TRACE failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    unsigned long *buf = (unsigned long *)mmap(
        NULL, 65536UL * sizeof(unsigned long),
        PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (buf == MAP_FAILED) {
        fprintf(stderr, "[kcov] thread mmap failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    __atomic_store_n(&buf[0], 0, __ATOMIC_RELAXED);
    if (ioctl(fd, KCOV_ENABLE, KCOV_TRACE_PC) != 0) {
        fprintf(stderr, "[kcov] thread KCOV_ENABLE failed: %s\n", strerror(errno));
        munmap(buf, 65536UL * sizeof(unsigned long));
        close(fd);
        return -1;
    }
    *out_buf = buf;
    return fd;
}

static inline void kcov_thread_disable(int fd, unsigned long *buf) {
    if (fd < 0 || !buf)
        return;
    ioctl(fd, KCOV_DISABLE, 0);
    unsigned long n = __atomic_load_n(&buf[0], __ATOMIC_RELAXED);
    if (n >= 65536UL)
        n = 65535UL;
#ifdef LA_KCOV_THREAD_COLLECT
    LA_KCOV_THREAD_COLLECT(buf, n);
#else
    pthread_mutex_lock(&g_kcov_file_mu);
    FILE *fp = fopen("/tmp/kcov.pcs", "a");
    if (fp) {
        for (unsigned long i = 1; i <= n; i++) {
            if (buf[i])
                fprintf(fp, "0x%lx\n", buf[i]);
        }
        fclose(fp);
    }
    pthread_mutex_unlock(&g_kcov_file_mu);
#endif
    munmap(buf, 65536UL * sizeof(unsigned long));
    close(fd);
}

#ifndef LA_NO_KCOV_MAIN
extern void run_poc(void);

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    int timeout_sec = 12;
    const char *env_t = getenv("POC_TIMEOUT_SEC");
    if (env_t && atoi(env_t) > 0)
        timeout_sec = atoi(env_t);

    int repeat = 1;
    const char *env_r = getenv("POC_REPEAT");
    if (env_r && atoi(env_r) > 0)
        repeat = atoi(env_r);

    signal(SIGALRM, kcov_signal_handler);
    signal(SIGSEGV, kcov_signal_handler);
    signal(SIGBUS, kcov_signal_handler);
    signal(SIGPIPE, SIG_IGN);
    alarm((unsigned int)timeout_sec);

    unlink("/tmp/kcov.pcs");
    kcov_setup();

    if (g_kcov_remote_fd >= 0 && g_kcov_remote_cover != NULL) {
        if (pthread_create(&g_kcov_usb_tid, NULL, kcov_usb_remote_thread, NULL) == 0) {
            g_kcov_usb_started = 1;
            pthread_mutex_lock(&g_kcov_usb_mu);
            while (!g_kcov_usb_ready)
                pthread_cond_wait(&g_kcov_usb_cv, &g_kcov_usb_mu);
            pthread_mutex_unlock(&g_kcov_usb_mu);
        }
    }
    if (g_kcov_fd >= 0 && g_kcov_cover != NULL) {
        if (ioctl(g_kcov_fd, KCOV_ENABLE, KCOV_TRACE_PC) != 0) {
            fprintf(stderr, "[HARNESS] warn: KCOV_ENABLE failed (errno=%d)\n", errno);
        }
    }

    errno = 0;
    for (int i = 0; i < repeat; i++) {
        run_poc();
    }

    if (g_kcov_usb_started) {
        pthread_mutex_lock(&g_kcov_usb_mu);
        g_kcov_usb_stop = 1;
        pthread_cond_signal(&g_kcov_usb_cv);
        pthread_mutex_unlock(&g_kcov_usb_mu);
        pthread_join(g_kcov_usb_tid, NULL);
        g_kcov_usb_started = 0;
    }

    kcov_dump_file("/tmp/kcov.pcs");
    if (g_kcov_cover)
        munmap(g_kcov_cover, KCOV_COVER_SIZE * sizeof(unsigned long));
    if (g_kcov_fd >= 0)
        close(g_kcov_fd);
    if (g_kcov_remote_cover)
        munmap(g_kcov_remote_cover, KCOV_REMOTE_COVER_SIZE * sizeof(unsigned long));
    if (g_kcov_remote_fd >= 0)
        close(g_kcov_remote_fd);
    return 0;
}
#endif /* LA_NO_KCOV_MAIN */

#endif /* LLM_ASSIST_KCOV_HARNESS_H */
