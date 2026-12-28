/*
 * fast_mutator.c — Zero-Syzkaller Target-Scoped KCOV Structured Fast-Track Mutator.
 *
 * Architecture:
 *   1. Auto-Captured Field Schema: LA_* macros in la_fuzz_input.h automatically report
 *      each op's field layout (name, type, offset, size, range, enum table) on first run.
 *   2. Per-Op Structured Programs (struct prog_seed) framed with "LAP1" wire magic:
 *      each op owns an isolated byte slice; supports SEQ, RACE, and PREP_RACE modes.
 *   3. Dual-Layer Mutation: Op-sequence layer (add/del/swap/replace/mode-switch/step-splice)
 *      + Typed field layer (in-place by type/range/enum/dict; length resize ONLY inside BYTES).
 *   4. Field-Level Sensitivity Ablation (pt1 == 0 -> ROUTING, new cov -> SEMANTIC) with
 *      strict time budget cap (<= 15% of budget_sec).
 *   5. Isolation & Reliability: parent waitpid(WNOHANG)+SIGKILL watchdog, optional
 *      la_cleanup_iter() hook, and optional --netns (unshare(CLONE_NEWNET) + lo UP).
 *   6. Same-Source Semantic Reports: [OP_STATS], Top-2 [TOP_SEED] scripts (race-faithful),
 *      and [STAGNATION_DIAG] (routing/constant fields, dead ops, winning op pairs).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef KCOV_INIT_TRACE
#define KCOV_INIT_TRACE _IOR('c', 1, unsigned long)
#define KCOV_ENABLE     _IO('c', 100)
#define KCOV_DISABLE    _IO('c', 101)
#define KCOV_TRACE_PC   0
#endif

#ifndef KCOV_REMOTE_ENABLE
struct kcov_remote_arg {
    uint32_t trace_mode;
    uint32_t area_size;
    uint32_t num_handles;
    uint32_t pad;
    uint64_t common_handle;
    uint64_t handles[0];
};
#define KCOV_REMOTE_ENABLE _IOW('c', 102, struct kcov_remote_arg)
#endif

/* Constants mirrored from la_fuzz_input.h */
#define LA_FT_U8    1
#define LA_FT_BOOL  2
#define LA_FT_U16   3
#define LA_FT_U32   4
#define LA_FT_U64   5
#define LA_FT_RANGE 6
#define LA_FT_PICK  7
#define LA_FT_BYTES 8

#define LA_MODE_SEQ       0
#define LA_MODE_RACE      1
#define LA_MODE_PREP_RACE 2

#define LA_WIRE_MAGIC0 0x4c
#define LA_WIRE_MAGIC1 0x41
#define LA_WIRE_MAGIC2 0x50
#define LA_WIRE_MAGIC3 0x31

#define CHILD_KCOV_SLOTS        65536UL
#define KCOV_REMOTE_COVER_SIZE  65536UL
#define MAX_RANGES              64
#define MAX_RUN_PCS             8192
#define MAX_SMOKE_RAW_PCS       16384
#define MAX_GLOBAL_PCS          32768
#define MAX_CORPUS              256
#define MAX_INPUT_LEN           4096
#define EDGE_MAP_BITS           4096
#define EDGE_MAP_BYTES          (EDGE_MAP_BITS / 8)
#define MAX_DICT_VALS           256
#define MAX_OPS                 16
#define MAX_OP_STEPS            6
#define MAX_OP_DATA             512
#define MAX_FIELDS_PER_OP       24
#define MAX_CAP_FIELDS          128
#define MAX_ABLATION_SEEDS      6
#define MAX_ABLATION_PROBES     24

#define ROLE_UNKNOWN  0
#define ROLE_FREE     1
#define ROLE_ROUTING  2
#define ROLE_SEMANTIC 3

/* Harness symbols implemented by poc.c / harness_fuzz.c */
extern int la_setup_env(void) __attribute__((weak));
extern void la_cleanup_iter(void) __attribute__((weak));
extern void la_fuzz_one(const uint8_t *buf, size_t len);
extern const uint8_t LA_SEED_INIT[];
extern const size_t LA_SEED_INIT_LEN;

struct la_hint_plan {
    uint8_t enabled;
    uint8_t mode;
    uint8_t n_steps;
    uint8_t steps[6];
    uint8_t race_a;
    uint8_t race_b;
    uint8_t rounds;
};

/* Weak default overridden whenever poc.c declares LA_HINT_SEQ / RACE / PREP_RACE */
__attribute__((weak)) const struct la_hint_plan LA_HINT_PLAN = { 0 };

/* Exported to la_fuzz_input.h */
int g_la_capture_schema = 0;

struct addr_range {
    uint64_t lo;
    uint64_t hi;
    uint8_t tier;
    char name[96];
};

struct cap_field_rec {
    uint8_t op_id;
    uint8_t ftype;
    uint16_t rel_off;
    uint16_t size;
    uint8_t ntable;
    uint8_t pad;
    uint64_t lo;
    uint64_t hi;
    uint32_t table[32];
    char name[32];
};

struct init_step_rec {
    uint8_t op_id;
    uint8_t role; /* 0=seq, 1=race_a, 2=race_b */
    uint16_t pad;
    uint32_t start_off;
    uint32_t end_off;
};

struct run_shm {
    uint64_t run_pcs[MAX_RUN_PCS];
    uint8_t run_tiers[MAX_RUN_PCS];
    uint32_t run_n;
    uint64_t raw_total;
    uint8_t run_t1_edges[EDGE_MAP_BYTES];
    uint8_t run_t2_edges[EDGE_MAP_BYTES];
    uint32_t run_op_mask;
    uint8_t run_was_race;
    uint8_t run_mode;
    uint8_t run_n_ops;
    uint8_t used_run_ops;
    uint32_t init_n_steps;
    uint8_t init_rounds;
    uint8_t init_jitter_a;
    uint8_t init_jitter_b;
    uint8_t init_pad;
    struct init_step_rec init_steps[8];
    uint32_t cap_n_fields;
    struct cap_field_rec cap_fields[MAX_CAP_FIELDS];
    uint8_t capture_raw_pcs;
    uint32_t smoke_raw_n;
    uint64_t smoke_raw_pcs[MAX_SMOKE_RAW_PCS];
};

struct op_step {
    uint8_t op_id;
    uint16_t len;
    uint8_t data[MAX_OP_DATA];
};

struct prog_seed {
    uint8_t mode;    /* LA_MODE_SEQ, LA_MODE_RACE, LA_MODE_PREP_RACE */
    uint8_t n_steps; /* SEQ: 1..6; RACE: 0; PREP_RACE: 1..2 */
    uint16_t fail_nth; /* 0=off, 1..48=/proc/self/fail-nth fault injection */
    struct op_step steps[MAX_OP_STEPS];
    uint8_t rounds;
    uint8_t jitter_a;
    uint8_t jitter_b;
    struct op_step race_a;
    struct op_step race_b;
};

struct field_schema {
    char name[32];
    uint8_t ftype;
    uint16_t rel_off;
    uint16_t size;
    uint8_t ntable;
    uint8_t role; /* ROLE_UNKNOWN / FREE / ROUTING / SEMANTIC */
    uint64_t lo;
    uint64_t hi;
    uint32_t table[32];
};

struct op_schema {
    int n_fields;
    uint16_t min_len;
    int seen_template;
    struct op_step tmpl;
    struct field_schema fields[MAX_FIELDS_PER_OP];
};

struct corpus_item {
    struct prog_seed prog;
    int is_tier1;
    int run_t1_uniq;
    int run_t2_uniq;
    uint32_t seq_id;
};

static struct addr_range g_ranges[MAX_RANGES];
static int g_num_ranges = 0;
static struct run_shm *g_shm = NULL;

static uint64_t g_global_pcs[MAX_GLOBAL_PCS];
static uint32_t g_global_n = 0;
static uint32_t g_t1_pc_count = 0;
static uint32_t g_t2_pc_count = 0; /* Tier-2: downstream 1-hop callees */
static uint32_t g_t3_pc_count = 0; /* Tier-3: upstream callers + ladder (pre-target only) */
static uint8_t g_global_t1_edges[EDGE_MAP_BYTES];
static uint8_t g_global_t2_edges[EDGE_MAP_BYTES];

static struct corpus_item g_corpus[MAX_CORPUS];
static int g_corpus_n = 0;
static struct op_schema g_op_schemas[MAX_OPS];
static int g_used_run_ops = 0;
static int g_n_ops = 1;

static int g_ablation_seeds = 0;
static double g_ablation_time_used = 0.0;
static uint64_t g_timeout_kills = 0;

/* Attribution stats */
static uint32_t g_op_exec_seen[MAX_OPS];
static uint32_t g_op_t1_corpus[MAX_OPS];
static uint32_t g_op_t2_corpus[MAX_OPS];
static uint32_t g_seq_pair_gain[MAX_OPS][MAX_OPS];
static uint32_t g_race_pair_gain[MAX_OPS][MAX_OPS];
static uint32_t g_seq_corpus = 0;
static uint32_t g_race_corpus = 0;
static uint32_t g_prep_race_corpus = 0;
static int g_max_op_seen = -1;

/* Built-in + target-specific integer dictionary */
static const uint64_t BASE_DICT_VALS[] = {
    0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128,
    255, 256, 512, 1024, 4096, 0x7fff, 0x8000, 0xffff,
    0x7fffffffULL, 0x80000000ULL, 0xffffffffULL, 0xffffffffffffffffULL
};
static uint64_t g_dict_vals[MAX_DICT_VALS];
static size_t g_dict_n = 0;

/* USB remote KCOV helper inside child */
static int g_kcov_remote_fd = -1;
static unsigned long *g_kcov_remote_cover = NULL;
static pthread_t g_kcov_usb_tid;
static int g_kcov_usb_started = 0;
static int g_kcov_usb_ready = 0;
static int g_kcov_usb_stop = 0;
static pthread_mutex_t g_kcov_usb_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_kcov_usb_cv = PTHREAD_COND_INITIALIZER;

static uint64_t g_rng_state = 0x9e3779b97f4a7c15ULL;
static int g_enable_fault_inject = 1;
static int g_race_focus = 0;
static int g_has_hint_plan = 0;
static int g_hint_pct = 50;
static struct prog_seed g_hint_prog;
static uint64_t g_hint_execs = 0;
static uint64_t g_race_execs = 0;
static uint64_t g_fault_execs = 0;
static uint64_t g_fault_gains = 0;

static uint64_t xorshift64(void) {
    uint64_t x = g_rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng_state = x;
    return x;
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static uint8_t classify_pc(uint64_t pc) {
    for (int i = 0; i < g_num_ranges; i++) {
        if (pc >= g_ranges[i].lo && pc < g_ranges[i].hi)
            return g_ranges[i].tier;
    }
    return 0;
}

/* ---- Exported hooks called by la_fuzz_input.h inside child ---- */

void la_fast_note_op(int op_idx, int is_race) {
    if (!g_shm || op_idx < 0 || op_idx >= MAX_OPS)
        return;
    __atomic_fetch_or(&g_shm->run_op_mask, (1U << op_idx), __ATOMIC_RELAXED);
    if (is_race)
        __atomic_store_n(&g_shm->run_was_race, 1, __ATOMIC_RELAXED);
}

void la_fast_note_run_ops(int n_ops, uint8_t mode) {
    if (!g_shm)
        return;
    if (n_ops < 1)
        n_ops = 1;
    if (n_ops > MAX_OPS)
        n_ops = MAX_OPS;
    g_shm->used_run_ops = 1;
    g_shm->run_n_ops = (uint8_t)n_ops;
    g_shm->run_mode = mode;
}

void la_fast_note_init_step(int step_pos, int op_id, size_t start_off, size_t end_off,
                            int role, uint8_t rounds, uint8_t jitter_a, uint8_t jitter_b) {
    if (!g_shm || step_pos < 0 || step_pos >= 8 || op_id < 0 || op_id >= MAX_OPS)
        return;
    uint32_t idx = __atomic_fetch_add(&g_shm->init_n_steps, 1, __ATOMIC_RELAXED);
    if (idx < 8) {
        g_shm->init_steps[idx].op_id = (uint8_t)op_id;
        g_shm->init_steps[idx].role = (uint8_t)role;
        g_shm->init_steps[idx].start_off = (uint32_t)start_off;
        g_shm->init_steps[idx].end_off = (uint32_t)end_off;
    }
    if (role > 0) {
        g_shm->init_rounds = rounds;
        g_shm->init_jitter_a = jitter_a;
        g_shm->init_jitter_b = jitter_b;
    }
}

void la_fast_note_field(int op_id, const char *name, uint8_t ftype,
                        uint16_t rel_off, uint16_t size,
                        uint64_t lo, uint64_t hi,
                        const uint32_t *table, uint8_t ntable) {
    if (!g_shm || !name || op_id < 0 || op_id >= MAX_OPS)
        return;
    uint32_t idx = __atomic_fetch_add(&g_shm->cap_n_fields, 1, __ATOMIC_RELAXED);
    if (idx >= MAX_CAP_FIELDS)
        return;
    struct cap_field_rec *r = &g_shm->cap_fields[idx];
    r->op_id = (uint8_t)op_id;
    r->ftype = ftype;
    r->rel_off = rel_off;
    r->size = size;
    r->lo = lo;
    r->hi = hi;
    r->ntable = (ntable > 32) ? 32 : ntable;
    if (table && r->ntable > 0)
        memcpy(r->table, table, (size_t)r->ntable * sizeof(uint32_t));
    snprintf(r->name, sizeof(r->name), "%s", name);
}

void la_fast_kcov_collect_buf(const unsigned long *buf, unsigned long n) {
    if (!g_shm || !buf || n == 0)
        return;
    __atomic_fetch_add(&g_shm->raw_total, (uint64_t)n, __ATOMIC_RELAXED);
    uint64_t prev = 0;
    for (unsigned long i = 1; i <= n; i++) {
        uint64_t pc = (uint64_t)buf[i];
        if (!pc)
            continue;
        if (g_shm->capture_raw_pcs) {
            uint32_t ridx = __atomic_fetch_add(&g_shm->smoke_raw_n, 1, __ATOMIC_RELAXED);
            if (ridx < MAX_SMOKE_RAW_PCS)
                g_shm->smoke_raw_pcs[ridx] = pc;
        }
        uint8_t tier = classify_pc(pc);
        if (tier > 0) {
            uint32_t idx = __atomic_fetch_add(&g_shm->run_n, 1, __ATOMIC_RELAXED);
            if (idx < MAX_RUN_PCS) {
                g_shm->run_pcs[idx] = pc;
                g_shm->run_tiers[idx] = tier;
            }
            uint32_t h = (uint32_t)(((prev >> 1) ^ pc) & (EDGE_MAP_BITS - 1));
            uint8_t mask = (uint8_t)(1U << (h & 7));
            if (tier == 1)
                __atomic_fetch_or(&g_shm->run_t1_edges[h >> 3], mask, __ATOMIC_RELAXED);
            else if (tier == 2)
                __atomic_fetch_or(&g_shm->run_t2_edges[h >> 3], mask, __ATOMIC_RELAXED);
        }
        prev = pc;
    }
}

/* ---- Load ranges & dictionary ---- */

static int load_ranges(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "[FAST_FUZZ] failed to open ranges file %s: %s\n", path, strerror(errno));
        return -1;
    }
    char line[256];
    while (fgets(line, sizeof(line), fp) && g_num_ranges < MAX_RANGES) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r')
            continue;
        unsigned int tier = 0;
        unsigned long long lo = 0, hi = 0;
        char name[96] = {0};
        if (sscanf(line, "%u %llx %llx %95s", &tier, &lo, &hi, name) >= 3) {
            if (hi > lo && (tier >= 1 && tier <= 3)) {
                g_ranges[g_num_ranges].tier = (uint8_t)tier;
                g_ranges[g_num_ranges].lo = (uint64_t)lo;
                g_ranges[g_num_ranges].hi = (uint64_t)hi;
                snprintf(g_ranges[g_num_ranges].name, sizeof(g_ranges[g_num_ranges].name), "%s", name);
                g_num_ranges++;
            }
        }
    }
    fclose(fp);
    return g_num_ranges;
}

static int load_dict(const char *path) {
    g_dict_n = 0;
    size_t base_n = sizeof(BASE_DICT_VALS) / sizeof(BASE_DICT_VALS[0]);
    for (size_t i = 0; i < base_n && g_dict_n < MAX_DICT_VALS; i++)
        g_dict_vals[g_dict_n++] = BASE_DICT_VALS[i];
    if (!path || !path[0])
        return 0;
    FILE *fp = fopen(path, "r");
    if (!fp)
        return 0;
    char line[128];
    int added = 0;
    while (fgets(line, sizeof(line), fp) && g_dict_n < MAX_DICT_VALS) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r')
            continue;
        char *end = NULL;
        unsigned long long v = strtoull(line, &end, 0);
        if (end == line)
            continue;
        int dup = 0;
        for (size_t i = 0; i < g_dict_n; i++) {
            if (g_dict_vals[i] == (uint64_t)v) {
                dup = 1;
                break;
            }
        }
        if (!dup) {
            g_dict_vals[g_dict_n++] = (uint64_t)v;
            added++;
        }
    }
    fclose(fp);
    return added;
}

/* ---- Child environment helpers ---- */

static void ensure_debugfs(void) {
    struct stat st;
    if (stat("/sys/kernel/debug/kcov", &st) != 0)
        mount("none", "/sys/kernel/debug", "debugfs", 0, NULL);
}

static void write_str_file(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd >= 0) {
        ssize_t r = write(fd, s, strlen(s));
        (void)r;
        close(fd);
    }
}

static void init_fault_injection(void) {
    /* Allow /proc/self/fail-nth to fail GFP_KERNEL (__GFP_DIRECT_RECLAIM) allocations
     * while keeping probability=0 so only tasks setting fail-nth are affected. */
    write_str_file("/sys/kernel/debug/failslab/ignore-gfp-wait", "N\n");
    write_str_file("/sys/kernel/debug/fail_page_alloc/ignore-gfp-wait", "N\n");
}

static void set_self_fail_nth(int n) {
    char buf[32];
    int len = snprintf(buf, sizeof(buf), "%d\n", n > 0 ? n : 0);
    if (len <= 0)
        return;
    int fd = open("/proc/self/fail-nth", O_WRONLY);
    if (fd >= 0) {
        ssize_t r = write(fd, buf, (size_t)len);
        (void)r;
        close(fd);
    }
}

static void enter_isolated_netns(void) {
    if (unshare(CLONE_NEWNET) != 0)
        return;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s >= 0) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "lo");
        if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
            ifr.ifr_flags |= (short)(IFF_UP | IFF_RUNNING);
            (void)ioctl(s, SIOCSIFFLAGS, &ifr);
        }
        close(s);
    }
}

static void *kcov_usb_remote_thread(void *arg) {
    (void)arg;
    struct {
        struct kcov_remote_arg arg;
        uint64_t handles[4];
    } req;
    memset(&req, 0, sizeof(req));
    req.arg.trace_mode = KCOV_TRACE_PC;
    req.arg.area_size = KCOV_REMOTE_COVER_SIZE;
    req.arg.num_handles = 4;
    req.arg.common_handle = 0;
    for (int i = 0; i < 4; i++)
        req.handles[i] = (0x01ULL << 56) | (uint64_t)i; /* KCOV_SUBSYSTEM_USB | busnum */

    int enabled = (ioctl(g_kcov_remote_fd, KCOV_REMOTE_ENABLE, &req) == 0);
    pthread_mutex_lock(&g_kcov_usb_mu);
    g_kcov_usb_ready = 1;
    pthread_cond_signal(&g_kcov_usb_cv);
    while (!g_kcov_usb_stop)
        pthread_cond_wait(&g_kcov_usb_cv, &g_kcov_usb_mu);
    pthread_mutex_unlock(&g_kcov_usb_mu);
    if (enabled)
        ioctl(g_kcov_remote_fd, KCOV_DISABLE, 0);
    return NULL;
}

/* ---- Coverage tracking ---- */

static void count_run_unique_pcs(int *out_t1, int *out_t2) {
    uint32_t n = g_shm->run_n;
    if (n > MAX_RUN_PCS)
        n = MAX_RUN_PCS;
    uint64_t seen1[256], seen2[256];
    int n1 = 0, n2 = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint64_t pc = g_shm->run_pcs[i];
        uint8_t t = g_shm->run_tiers[i];
        if (t == 1) {
            int dup = 0;
            for (int j = 0; j < n1; j++) {
                if (seen1[j] == pc) { dup = 1; break; }
            }
            if (!dup && n1 < 256) seen1[n1++] = pc;
        } else if (t == 2) {
            int dup = 0;
            for (int j = 0; j < n2; j++) {
                if (seen2[j] == pc) { dup = 1; break; }
            }
            if (!dup && n2 < 256) seen2[n2++] = pc;
        }
    }
    if (out_t1) *out_t1 = n1;
    if (out_t2) *out_t2 = n2;
}

static int has_global_pc(uint64_t pc) {
    for (uint32_t i = 0; i < g_global_n; i++) {
        if (g_global_pcs[i] == pc)
            return 1;
    }
    return 0;
}

static int check_run_new_coverage(int *out_new_t1, int *out_new_t2) {
    /* Read-only check: does NOT mutate g_global_pcs, global edge maps, or g_op_exec_seen. */
    int new_t1 = 0, new_t2 = 0, new_t3 = 0;
    uint32_t n = g_shm->run_n;
    if (n > MAX_RUN_PCS)
        n = MAX_RUN_PCS;
    for (uint32_t i = 0; i < n; i++) {
        uint64_t pc = g_shm->run_pcs[i];
        uint8_t t = g_shm->run_tiers[i];
        if (!has_global_pc(pc)) {
            if (t == 1) new_t1++;
            else if (t == 2) new_t2++;
            else if (t == 3) new_t3++;
        }
    }
    for (size_t i = 0; i < EDGE_MAP_BYTES; i++) {
        if (g_shm->run_t1_edges[i] & ~g_global_t1_edges[i])
            new_t1++;
        if (g_shm->run_t2_edges[i] & ~g_global_t2_edges[i])
            new_t2++;
    }
    if (out_new_t1) *out_new_t1 = new_t1;
    if (out_new_t2) *out_new_t2 = new_t2;
    if (g_t1_pc_count > 0)
        return (new_t1 > 0 || new_t2 > 0);
    return (new_t1 > 0 || new_t2 > 0 || new_t3 > 0);
}

static int add_global_pc(uint64_t pc, uint8_t tier) {
    for (uint32_t i = 0; i < g_global_n; i++) {
        if (g_global_pcs[i] == pc)
            return 0;
    }
    if (g_global_n >= MAX_GLOBAL_PCS)
        return 0;
    g_global_pcs[g_global_n++] = pc;
    if (tier == 1)
        g_t1_pc_count++;
    else if (tier == 2)
        g_t2_pc_count++;
    else if (tier == 3)
        g_t3_pc_count++;
    return 1;
}

static int merge_run_coverage(int *out_new_t1, int *out_new_t2) {
    int new_t1 = 0, new_t2 = 0, new_t3 = 0;
    uint32_t n = g_shm->run_n;
    if (n > MAX_RUN_PCS)
        n = MAX_RUN_PCS;
    for (uint32_t i = 0; i < n; i++) {
        uint8_t t = g_shm->run_tiers[i];
        if (add_global_pc(g_shm->run_pcs[i], t)) {
            if (t == 1) new_t1++;
            else if (t == 2) new_t2++;
            else if (t == 3) new_t3++;
        }
    }
    for (size_t i = 0; i < EDGE_MAP_BYTES; i++) {
        uint8_t diff1 = (uint8_t)(g_shm->run_t1_edges[i] & ~g_global_t1_edges[i]);
        if (diff1) {
            g_global_t1_edges[i] |= diff1;
            new_t1++;
        }
        uint8_t diff2 = (uint8_t)(g_shm->run_t2_edges[i] & ~g_global_t2_edges[i]);
        if (diff2) {
            g_global_t2_edges[i] |= diff2;
            new_t2++;
        }
    }

    uint32_t om = g_shm->run_op_mask;
    for (int b = 0; b < MAX_OPS; b++) {
        if (om & (1U << b)) {
            g_op_exec_seen[b]++;
            if (b > g_max_op_seen)
                g_max_op_seen = b;
        }
    }

    if (out_new_t1) *out_new_t1 = new_t1;
    if (out_new_t2) *out_new_t2 = new_t2;
    /* Once target is reached (g_t1_pc_count > 0), ignore Tier-3 upstream caller noise! */
    if (g_t1_pc_count > 0)
        return (new_t1 > 0 || new_t2 > 0);
    return (new_t1 > 0 || new_t2 > 0 || new_t3 > 0);
}

static void save_pcs_file(const char *path) {
    if (!path || !path[0])
        return;
    FILE *fp = fopen(path, "w");
    if (!fp)
        return;
    for (uint32_t i = 0; i < g_global_n; i++)
        fprintf(fp, "0x%llx\n", (unsigned long long)g_global_pcs[i]);
    fclose(fp);
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va < vb) ? -1 : (va > vb ? 1 : 0);
}

static void save_smoke_raw_pcs_file(const char *path) {
    if (!path || !path[0] || !g_shm)
        return;
    uint32_t n = g_shm->smoke_raw_n;
    if (n > MAX_SMOKE_RAW_PCS)
        n = MAX_SMOKE_RAW_PCS;
    FILE *fp = fopen(path, "w");
    if (!fp)
        return;
    if (n > 0) {
        uint64_t *tmp = (uint64_t *)malloc((size_t)n * sizeof(uint64_t));
        if (tmp) {
            memcpy(tmp, g_shm->smoke_raw_pcs, (size_t)n * sizeof(uint64_t));
            qsort(tmp, n, sizeof(uint64_t), cmp_u64);
            uint64_t prev = 0;
            for (uint32_t i = 0; i < n; i++) {
                if (tmp[i] && tmp[i] != prev) {
                    fprintf(fp, "0x%llx\n", (unsigned long long)tmp[i]);
                    prev = tmp[i];
                }
            }
            free(tmp);
        }
    }
    fclose(fp);
}

/* ---- Auto-Captured Schema & Structured Program Wire Framing ---- */

static void ingest_captured_schema(void) {
    if (g_shm->used_run_ops) {
        g_used_run_ops = 1;
        if (g_shm->run_n_ops > 0 && g_shm->run_n_ops <= MAX_OPS)
            g_n_ops = g_shm->run_n_ops;
    }
    uint32_t n = g_shm->cap_n_fields;
    if (n > MAX_CAP_FIELDS)
        n = MAX_CAP_FIELDS;
    for (uint32_t i = 0; i < n; i++) {
        struct cap_field_rec *c = &g_shm->cap_fields[i];
        if (c->op_id >= MAX_OPS)
            continue;
        struct op_schema *os = &g_op_schemas[c->op_id];
        if (c->op_id > g_max_op_seen)
            g_max_op_seen = (int)c->op_id;
        uint16_t end_off = (uint16_t)(c->rel_off + c->size);
        if (end_off > MAX_OP_DATA)
            end_off = MAX_OP_DATA;
        if (end_off > os->min_len)
            os->min_len = end_off;

        int found = -1;
        for (int j = 0; j < os->n_fields; j++) {
            if (os->fields[j].rel_off == c->rel_off &&
                strcmp(os->fields[j].name, c->name) == 0) {
                found = j;
                break;
            }
        }
        if (found >= 0) {
            /* Update dynamic size (e.g. BYTES) without losing role */
            os->fields[found].size = c->size;
            continue;
        }
        if (os->n_fields >= MAX_FIELDS_PER_OP)
            continue;
        struct field_schema *fs = &os->fields[os->n_fields++];
        memset(fs, 0, sizeof(*fs));
        snprintf(fs->name, sizeof(fs->name), "%s", c->name);
        fs->ftype = c->ftype;
        fs->rel_off = c->rel_off;
        fs->size = c->size;
        fs->lo = c->lo;
        fs->hi = c->hi;
        fs->ntable = c->ntable;
        fs->role = ROLE_UNKNOWN;
        if (c->ntable > 0)
            memcpy(fs->table, c->table, (size_t)c->ntable * sizeof(uint32_t));
    }
}

static void record_op_template(const struct op_step *st) {
    if (!st || st->op_id >= MAX_OPS)
        return;
    struct op_schema *os = &g_op_schemas[st->op_id];
    if (!os->seen_template || st->len > os->tmpl.len) {
        os->tmpl = *st;
        os->seen_template = 1;
    }
}

static void init_step_from_template(struct op_step *dst, uint8_t op_id) {
    memset(dst, 0, sizeof(*dst));
    dst->op_id = op_id;
    struct op_schema *os = &g_op_schemas[op_id];
    if (os->seen_template) {
        *dst = os->tmpl;
    } else {
        dst->len = os->min_len > 0 ? os->min_len : 16;
        if (dst->len > MAX_OP_DATA)
            dst->len = MAX_OP_DATA;
    }
}

static void lift_init_seed(const uint8_t *raw, size_t raw_len, struct prog_seed *out) {
    memset(out, 0, sizeof(*out));
    if (!g_used_run_ops || g_shm->init_n_steps == 0) {
        out->mode = LA_MODE_SEQ;
        out->n_steps = 1;
        out->steps[0].op_id = 0;
        size_t take = raw_len > MAX_OP_DATA ? MAX_OP_DATA : raw_len;
        if (take > 0)
            memcpy(out->steps[0].data, raw, take);
        uint16_t min_l = g_op_schemas[0].min_len;
        if (min_l > take && min_l <= MAX_OP_DATA)
            take = min_l;
        if (take == 0)
            take = 8;
        out->steps[0].len = (uint16_t)take;
        record_op_template(&out->steps[0]);
        return;
    }

    uint32_t n = g_shm->init_n_steps;
    if (n > 8) n = 8;
    out->mode = g_shm->run_mode;
    out->rounds = g_shm->init_rounds ? g_shm->init_rounds : 2;
    out->jitter_a = g_shm->init_jitter_a;
    out->jitter_b = g_shm->init_jitter_b;

    for (uint32_t i = 0; i < n; i++) {
        struct init_step_rec *sr = &g_shm->init_steps[i];
        struct op_step st;
        memset(&st, 0, sizeof(st));
        st.op_id = sr->op_id;
        size_t s0 = sr->start_off <= raw_len ? sr->start_off : raw_len;
        size_t s1 = sr->end_off <= raw_len ? sr->end_off : raw_len;
        size_t take = (s1 > s0) ? (s1 - s0) : 0;
        if (take > MAX_OP_DATA)
            take = MAX_OP_DATA;
        if (take > 0)
            memcpy(st.data, raw + s0, take);
        /* Auto-heal short hand-written LA_SEED_INIT so every captured field has mutable bytes */
        uint16_t min_l = g_op_schemas[st.op_id].min_len;
        if (min_l > take && min_l <= MAX_OP_DATA)
            take = min_l;
        if (take == 0)
            take = 4;
        st.len = (uint16_t)take;
        record_op_template(&st);

        if (sr->role == 0 && out->n_steps < MAX_OP_STEPS) {
            out->steps[out->n_steps++] = st;
        } else if (sr->role == 1) {
            out->race_a = st;
        } else if (sr->role == 2) {
            out->race_b = st;
        }
    }
    if (out->mode == LA_MODE_SEQ && out->n_steps == 0) {
        out->n_steps = 1;
        init_step_from_template(&out->steps[0], 0);
    }
}

static size_t append_framed_step(uint8_t *out, size_t off, size_t max_len, const struct op_step *st) {
    if (off + 3 > max_len)
        return off;
    uint16_t slen = st->len;
    if (off + 3 + slen > max_len)
        slen = (uint16_t)(max_len - off - 3);
    out[off++] = st->op_id;
    out[off++] = (uint8_t)(slen & 0xff);
    out[off++] = (uint8_t)((slen >> 8) & 0xff);
    if (slen > 0) {
        memcpy(out + off, st->data, slen);
        off += slen;
    }
    return off;
}

static size_t serialize_prog(const struct prog_seed *p, uint8_t *out, size_t max_len) {
    if (!g_used_run_ops) {
        size_t take = p->steps[0].len;
        if (take > max_len)
            take = max_len;
        if (take > 0)
            memcpy(out, p->steps[0].data, take);
        return take;
    }
    if (max_len < 6)
        return 0;
    size_t off = 0;
    out[off++] = LA_WIRE_MAGIC0;
    out[off++] = LA_WIRE_MAGIC1;
    out[off++] = LA_WIRE_MAGIC2;
    out[off++] = LA_WIRE_MAGIC3;
    out[off++] = p->mode;
    uint8_t n_seq = (p->mode == LA_MODE_RACE) ? 0 : p->n_steps;
    if (n_seq > MAX_OP_STEPS)
        n_seq = MAX_OP_STEPS;
    out[off++] = n_seq;
    for (uint8_t i = 0; i < n_seq; i++)
        off = append_framed_step(out, off, max_len, &p->steps[i]);
    if (p->mode == LA_MODE_RACE || p->mode == LA_MODE_PREP_RACE) {
        if (off + 3 <= max_len) {
            out[off++] = p->rounds > 0 ? (uint8_t)((p->rounds - 1) & 0x0f) : 0;
            out[off++] = p->jitter_a & 0x7f;
            out[off++] = p->jitter_b & 0x7f;
            off = append_framed_step(out, off, max_len, &p->race_a);
            off = append_framed_step(out, off, max_len, &p->race_b);
        }
    }
    return off;
}

static void record_prog_attribution(const struct prog_seed *p, int new_t1, int new_t2) {
    if (p->mode == LA_MODE_SEQ)
        g_seq_corpus++;
    else if (p->mode == LA_MODE_RACE)
        g_race_corpus++;
    else
        g_prep_race_corpus++;

    uint32_t om = g_shm->run_op_mask;
    for (int b = 0; b < MAX_OPS; b++) {
        if (om & (1U << b)) {
            if (new_t1 > 0) g_op_t1_corpus[b]++;
            if (new_t2 > 0) g_op_t2_corpus[b]++;
            if (b > g_max_op_seen) g_max_op_seen = b;
        }
    }
    if (new_t1 > 0 || new_t2 > 0) {
        uint32_t weight = (uint32_t)(new_t1 > 0 ? new_t1 : 1);
        for (uint8_t i = 0; i + 1 < p->n_steps && i + 1 < MAX_OP_STEPS; i++) {
            uint8_t a = p->steps[i].op_id;
            uint8_t b = p->steps[i + 1].op_id;
            if (a < MAX_OPS && b < MAX_OPS)
                g_seq_pair_gain[a][b] += weight;
        }
        if (p->mode == LA_MODE_RACE || p->mode == LA_MODE_PREP_RACE) {
            uint8_t a = p->race_a.op_id;
            uint8_t b = p->race_b.op_id;
            if (a < MAX_OPS && b < MAX_OPS)
                g_race_pair_gain[a][b] += weight;
        }
    }
}

static int add_corpus_prog(const struct prog_seed *p, int is_tier1,
                           int run_t1_uniq, int run_t2_uniq,
                           const uint8_t *wire, size_t wire_len,
                           const char *corpus_dir) {
    if (g_corpus_n >= MAX_CORPUS)
        return -1;
    int idx = g_corpus_n++;
    g_corpus[idx].prog = *p;
    g_corpus[idx].is_tier1 = is_tier1;
    g_corpus[idx].run_t1_uniq = run_t1_uniq;
    g_corpus[idx].run_t2_uniq = run_t2_uniq;
    g_corpus[idx].seq_id = (uint32_t)idx;

    for (uint8_t i = 0; i < p->n_steps && i < MAX_OP_STEPS; i++)
        record_op_template(&p->steps[i]);
    if (p->mode == LA_MODE_RACE || p->mode == LA_MODE_PREP_RACE) {
        record_op_template(&p->race_a);
        record_op_template(&p->race_b);
    }

    if (corpus_dir && corpus_dir[0] && wire && wire_len > 0) {
        char path[512];
        snprintf(path, sizeof(path), "%s/id_%04d_t%d.bin", corpus_dir, idx, is_tier1 ? 1 : 2);
        FILE *fp = fopen(path, "wb");
        if (fp) {
            fwrite(wire, 1, wire_len, fp);
            fclose(fp);
        }
    }
    return idx;
}

static void emit_input_hex(uint64_t exec_id, const uint8_t *buf, size_t len, uint16_t fail_nth) {
    static const char hex[] = "0123456789abcdef";
    static char line[MAX_INPUT_LEN * 2 + 80];
    int off = snprintf(line, sizeof(line), "INPUT %llu ", (unsigned long long)exec_id);
    size_t cap = len > MAX_INPUT_LEN ? MAX_INPUT_LEN : len;
    for (size_t i = 0; i < cap; i++) {
        line[off++] = hex[buf[i] >> 4];
        line[off++] = hex[buf[i] & 0x0f];
    }
    if (fail_nth > 0)
        off += snprintf(line + off, sizeof(line) - (size_t)off, " FN=%u", (unsigned)fail_nth);
    line[off++] = '\n';
    fwrite(line, 1, (size_t)off, stdout);
    fflush(stdout);
}

static void emit_probe_hex(const uint8_t *buf, size_t len) {
    static const char hex[] = "0123456789abcdef";
    static char line[MAX_INPUT_LEN * 2 + 32];
    int off = snprintf(line, sizeof(line), "PROBE ");
    size_t cap = len > MAX_INPUT_LEN ? MAX_INPUT_LEN : len;
    for (size_t i = 0; i < cap; i++) {
        line[off++] = hex[buf[i] >> 4];
        line[off++] = hex[buf[i] & 0x0f];
    }
    line[off++] = '\n';
    fwrite(line, 1, (size_t)off, stdout);
    fflush(stdout);
}

/* ---- Forked execution with parent WNOHANG+SIGKILL watchdog ---- */

static void child_alarm_handler(int sig) {
    (void)sig;
    _exit(124);
}

static int run_one_forked(const uint8_t *buf, size_t len, int child_timeout_sec,
                          int setup_in_child, int enable_usb_remote,
                          int enable_netns, int capture_schema, int fail_nth) {
    memset(g_shm, 0, sizeof(*g_shm));
    int eff_timeout = child_timeout_sec > 0 ? child_timeout_sec : 2;

    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        (void)setpgid(0, 0);
        signal(SIGALRM, child_alarm_handler);
        signal(SIGPIPE, SIG_IGN);
        alarm((unsigned int)eff_timeout);

        g_la_capture_schema = capture_schema;
        if (enable_netns)
            enter_isolated_netns();

        if ((setup_in_child || enable_netns) && la_setup_env) {
            if (la_setup_env() != 0)
                _exit(2);
        }

        if (enable_usb_remote) {
            g_kcov_remote_fd = open("/sys/kernel/debug/kcov", O_RDWR);
            if (g_kcov_remote_fd >= 0) {
                if (ioctl(g_kcov_remote_fd, KCOV_INIT_TRACE, KCOV_REMOTE_COVER_SIZE) == 0) {
                    void *rm = mmap(NULL, KCOV_REMOTE_COVER_SIZE * sizeof(unsigned long),
                                    PROT_READ | PROT_WRITE, MAP_SHARED, g_kcov_remote_fd, 0);
                    if (rm != MAP_FAILED) {
                        g_kcov_remote_cover = (unsigned long *)rm;
                        __atomic_store_n(&g_kcov_remote_cover[0], 0, __ATOMIC_RELAXED);
                        if (pthread_create(&g_kcov_usb_tid, NULL, kcov_usb_remote_thread, NULL) == 0) {
                            g_kcov_usb_started = 1;
                            pthread_mutex_lock(&g_kcov_usb_mu);
                            while (!g_kcov_usb_ready)
                                pthread_cond_wait(&g_kcov_usb_cv, &g_kcov_usb_mu);
                            pthread_mutex_unlock(&g_kcov_usb_mu);
                        }
                    }
                }
            }
        }

        int kfd = open("/sys/kernel/debug/kcov", O_RDWR);
        unsigned long *kbuf = NULL;
        if (kfd >= 0) {
            if (ioctl(kfd, KCOV_INIT_TRACE, CHILD_KCOV_SLOTS) == 0) {
                void *m = mmap(NULL, CHILD_KCOV_SLOTS * sizeof(unsigned long),
                               PROT_READ | PROT_WRITE, MAP_SHARED, kfd, 0);
                if (m != MAP_FAILED) {
                    kbuf = (unsigned long *)m;
                    __atomic_store_n(&kbuf[0], 0, __ATOMIC_RELAXED);
                    if (ioctl(kfd, KCOV_ENABLE, KCOV_TRACE_PC) != 0) {
                        munmap(kbuf, CHILD_KCOV_SLOTS * sizeof(unsigned long));
                        kbuf = NULL;
                    }
                }
            }
        }

        errno = 0;
        if (fail_nth > 0)
            set_self_fail_nth(fail_nth);
        la_fuzz_one(buf, len);
        if (fail_nth > 0)
            set_self_fail_nth(0);

        if (kbuf) {
            ioctl(kfd, KCOV_DISABLE, 0);
            unsigned long n = __atomic_load_n(&kbuf[0], __ATOMIC_RELAXED);
            if (n >= CHILD_KCOV_SLOTS)
                n = CHILD_KCOV_SLOTS - 1;
            la_fast_kcov_collect_buf(kbuf, n);
            munmap(kbuf, CHILD_KCOV_SLOTS * sizeof(unsigned long));
        }
        if (kfd >= 0)
            close(kfd);

        if (g_kcov_usb_started) {
            pthread_mutex_lock(&g_kcov_usb_mu);
            g_kcov_usb_stop = 1;
            pthread_cond_signal(&g_kcov_usb_cv);
            pthread_mutex_unlock(&g_kcov_usb_mu);
            pthread_join(g_kcov_usb_tid, NULL);
            if (g_kcov_remote_cover) {
                unsigned long rn = __atomic_load_n(&g_kcov_remote_cover[0], __ATOMIC_RELAXED);
                if (rn >= KCOV_REMOTE_COVER_SIZE)
                    rn = KCOV_REMOTE_COVER_SIZE - 1;
                la_fast_kcov_collect_buf(g_kcov_remote_cover, rn);
            }
        }
        if (la_cleanup_iter)
            la_cleanup_iter();
        _exit(0);
    }

    /* Parent watchdog: non-blocking waitpid with adaptive sleep + SIGKILL on hang */
    int status = 0;
    double t0 = now_sec();
    double hard_deadline = t0 + (double)eff_timeout + 0.35;
    int polls = 0;
    for (;;) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid)
            return status;
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (now_sec() >= hard_deadline) {
            g_timeout_kills++;
            (void)kill(-pid, SIGKILL);
            (void)kill(pid, SIGKILL);
            double reap_end = now_sec() + 0.5;
            while (now_sec() < reap_end) {
                if (waitpid(pid, &status, WNOHANG) == pid)
                    break;
                usleep(5000);
            }
            return -2;
        }
        if (polls < 20)
            usleep(100);
        else if (polls < 100)
            usleep(1000);
        else
            usleep(5000);
        polls++;
    }
}

/* ---- Typed field helpers ---- */

static uint64_t read_u_le(const uint8_t *buf, size_t len, uint16_t off, uint16_t width) {
    uint64_t v = 0;
    for (uint16_t i = 0; i < width; i++) {
        uint8_t b = (off + i < len) ? buf[off + i] : 0;
        v |= ((uint64_t)b) << (i * 8);
    }
    return v;
}

static void write_u_le(uint8_t *buf, size_t len, uint16_t off, uint16_t width, uint64_t v) {
    for (uint16_t i = 0; i < width; i++) {
        if (off + i < len)
            buf[off + i] = (uint8_t)((v >> (i * 8)) & 0xff);
    }
}

static void ensure_step_len(struct op_step *st, uint16_t need) {
    if (need > MAX_OP_DATA)
        need = MAX_OP_DATA;
    if (st->len < need) {
        memset(st->data + st->len, 0, (size_t)(need - st->len));
        st->len = need;
    }
}

static uint16_t compute_field_offset(const struct op_step *st, const struct op_schema *os, int target_fi) {
    if (!st || !os || target_fi < 0 || target_fi >= os->n_fields)
        return 0;
    size_t off = os->fields[0].rel_off;
    for (int j = 0; j < target_fi; j++) {
        const struct field_schema *fj = &os->fields[j];
        size_t cur_sz;
        if (fj->ftype == LA_FT_BYTES) {
            size_t want = (off < st->len) ? (size_t)st->data[off] : 0;
            size_t max_l = (fj->hi > 0 && fj->hi <= 255) ? (size_t)fj->hi : 255;
            if (want > max_l)
                want = max_l;
            size_t avail = (st->len > off + 1) ? (st->len - off - 1) : 0;
            if (want > avail)
                want = avail;
            cur_sz = 1 + want;
        } else {
            cur_sz = (fj->size > 0) ? (size_t)fj->size : 1;
        }
        size_t gap = 0;
        size_t orig_end = (size_t)fj->rel_off + (size_t)fj->size;
        if (os->fields[j + 1].rel_off > orig_end)
            gap = (size_t)os->fields[j + 1].rel_off - orig_end;
        off += cur_sz + gap;
        if (off >= MAX_OP_DATA)
            return MAX_OP_DATA;
    }
    return (uint16_t)off;
}

static void mutate_single_field(struct op_step *st, const struct op_schema *os, int fi, int deterministic_alt) {
    if (!st || !os || fi < 0 || fi >= os->n_fields)
        return;
    const struct field_schema *f = &os->fields[fi];
    uint16_t off = compute_field_offset(st, os, fi);
    uint16_t sz = f->size > 0 ? f->size : 1;
    if (off >= MAX_OP_DATA)
        return;

    switch (f->ftype) {
    case LA_FT_BOOL:
        ensure_step_len(st, (uint16_t)(off + 1));
        st->data[off] ^= 1;
        break;
    case LA_FT_PICK: {
        ensure_step_len(st, (uint16_t)(off + 1));
        uint8_t nt = f->ntable > 0 ? f->ntable : 1;
        if (deterministic_alt) {
            st->data[off] = (uint8_t)((st->data[off] + 1) % nt);
        } else if ((xorshift64() % 10) == 0) {
            st->data[off] = (uint8_t)(xorshift64() & 0xff);
        } else {
            st->data[off] = (uint8_t)(xorshift64() % nt);
        }
        break;
    }
    case LA_FT_RANGE: {
        ensure_step_len(st, (uint16_t)(off + 4));
        uint64_t lo = f->lo;
        uint64_t hi = f->hi;
        uint64_t span = (hi >= lo) ? (hi - lo + 1ULL) : 1ULL;
        uint32_t cur_raw = (uint32_t)read_u_le(st->data, st->len, off, 4);
        uint64_t cur_val = lo + (cur_raw % span);
        uint64_t target_raw = cur_raw;
        if (deterministic_alt) {
            uint64_t alt = (cur_val == lo) ? hi : lo;
            target_raw = alt - lo;
        } else {
            int strat = (int)(xorshift64() % 4);
            if (strat < 2) {
                uint64_t bvals[5] = { lo, (lo < hi ? lo + 1 : lo), lo + (hi - lo) / 2,
                                      (hi > lo ? hi - 1 : hi), hi };
                target_raw = bvals[xorshift64() % 5] - lo;
            } else if (strat == 2) {
                target_raw = g_dict_vals[xorshift64() % g_dict_n];
            } else {
                int delta = (int)(xorshift64() % 16) + 1;
                if (xorshift64() & 1) delta = -delta;
                target_raw = (uint32_t)((int64_t)cur_raw + delta);
            }
        }
        write_u_le(st->data, st->len, off, 4, target_raw);
        break;
    }
    case LA_FT_U8:
    case LA_FT_U16:
    case LA_FT_U32:
    case LA_FT_U64: {
        uint16_t w = (f->ftype == LA_FT_U8) ? 1 :
                     (f->ftype == LA_FT_U16) ? 2 :
                     (f->ftype == LA_FT_U32) ? 4 : 8;
        ensure_step_len(st, (uint16_t)(off + w));
        uint64_t cur = read_u_le(st->data, st->len, off, w);
        uint64_t nv = cur;
        if (deterministic_alt) {
            nv = (cur != 0) ? 0ULL : ((w == 1) ? 0x5aULL : 0x5a5aULL);
        } else {
            int strat = (int)(xorshift64() % 4);
            if (strat == 0) {
                nv = cur ^ (1ULL << (xorshift64() % (uint64_t)(w * 8)));
            } else if (strat == 1) {
                int delta = (int)(xorshift64() % 16) + 1;
                if (xorshift64() & 1) delta = -delta;
                nv = (uint64_t)((int64_t)cur + delta);
            } else if (strat == 2) {
                nv = g_dict_vals[xorshift64() % g_dict_n];
            } else {
                nv = xorshift64();
            }
        }
        write_u_le(st->data, st->len, off, w, nv);
        break;
    }
    case LA_FT_BYTES: {
        ensure_step_len(st, (uint16_t)(off + 1));
        size_t old_want = st->data[off];
        size_t avail = (st->len > (size_t)(off + 1)) ? (st->len - off - 1) : 0;
        if (old_want > avail)
            old_want = avail;
        if (deterministic_alt) {
            if (old_want > 0) {
                size_t flip = old_want < 4 ? old_want : 4;
                for (size_t k = 0; k < flip; k++)
                    st->data[off + 1 + k] ^= 0xa5;
            } else if (st->len + 4 <= MAX_OP_DATA) {
                memmove(st->data + off + 5, st->data + off + 1, st->len - off - 1);
                st->data[off] = 4;
                memset(st->data + off + 1, 0x41, 4);
                st->len += 4;
            }
        } else if (old_want > 0 && (xorshift64() % 10) < 6) {
            /* In-place mutation inside BYTES payload */
            size_t pos = off + 1 + (size_t)(xorshift64() % old_want);
            int op = (int)(xorshift64() % 3);
            if (op == 0)
                st->data[pos] ^= (uint8_t)(1U << (xorshift64() & 7));
            else if (op == 1)
                st->data[pos] = (uint8_t)(xorshift64() & 0xff);
            else {
                uint64_t iv = g_dict_vals[xorshift64() % g_dict_n];
                st->data[pos] = (uint8_t)(iv & 0xff);
            }
        } else {
            /* Resize ONLY this BYTES field cleanly, preserving suffix alignment */
            size_t max_b = (size_t)(f->hi > 0 && f->hi <= 255 ? f->hi : 255);
            size_t new_want = (size_t)(xorshift64() % (max_b + 1));
            size_t tail_off = off + 1 + old_want;
            size_t tail_len = (st->len > tail_off) ? (st->len - tail_off) : 0;
            if (off + 1 + new_want + tail_len > MAX_OP_DATA) {
                if (off + 1 + tail_len >= MAX_OP_DATA)
                    break;
                new_want = MAX_OP_DATA - off - 1 - tail_len;
            }
            if (new_want != old_want) {
                memmove(st->data + off + 1 + new_want, st->data + tail_off, tail_len);
                if (new_want > old_want) {
                    for (size_t k = old_want; k < new_want; k++)
                        st->data[off + 1 + k] = (uint8_t)(xorshift64() & 0xff);
                }
                st->data[off] = (uint8_t)new_want;
                st->len = (uint16_t)(off + 1 + new_want + tail_len);
            }
        }
        break;
    }
    default:
        ensure_step_len(st, (uint16_t)(off + sz));
        st->data[off] ^= 0x5a;
        break;
    }
}

/* ---- Stage B: Field-Level Sensitivity Ablation (pt1 == 0 -> ROUTING) ---- */

static struct op_step *get_prog_step_mut(struct prog_seed *p, int slot) {
    if (slot < (int)p->n_steps)
        return &p->steps[slot];
    if (p->mode == LA_MODE_RACE || p->mode == LA_MODE_PREP_RACE) {
        if (slot == (int)p->n_steps)
            return &p->race_a;
        if (slot == (int)p->n_steps + 1)
            return &p->race_b;
    }
    return NULL;
}

static int prog_total_steps(const struct prog_seed *p) {
    int n = (int)p->n_steps;
    if (p->mode == LA_MODE_RACE || p->mode == LA_MODE_PREP_RACE)
        n += 2;
    return n;
}

static void probe_field_ablation(int cid, int child_timeout, int setup_in_child,
                                 int usb_remote, int enable_netns,
                                 double max_ablation_sec, const char *corpus_dir,
                                 int trace_inputs) {
    if (cid < 0 || cid >= g_corpus_n)
        return;
    if (g_ablation_seeds >= MAX_ABLATION_SEEDS || g_ablation_time_used >= max_ablation_sec)
        return;
    struct corpus_item *it = &g_corpus[cid];
    if (!it->is_tier1 || it->run_t1_uniq <= 0)
        return;
    g_ablation_seeds++;

    int probes = 0;
    int total_s = prog_total_steps(&it->prog);
    uint8_t wire[MAX_INPUT_LEN];
    double t_ab0 = now_sec();

    for (int s = 0; s < total_s && probes < MAX_ABLATION_PROBES; s++) {
        struct op_step *orig_st = get_prog_step_mut(&it->prog, s);
        if (!orig_st || orig_st->op_id >= MAX_OPS)
            continue;
        struct op_schema *os = &g_op_schemas[orig_st->op_id];
        for (int fi = 0; fi < os->n_fields && probes < MAX_ABLATION_PROBES; fi++) {
            if (g_ablation_time_used + (now_sec() - t_ab0) >= max_ablation_sec)
                break;
            struct field_schema *f = &os->fields[fi];
            if (f->role == ROLE_ROUTING || f->role == ROLE_SEMANTIC)
                continue;

            struct prog_seed cand = it->prog;
            struct op_step *cst = get_prog_step_mut(&cand, s);
            if (!cst)
                continue;
            mutate_single_field(cst, os, fi, 1);
            size_t wlen = serialize_prog(&cand, wire, sizeof(wire));
            if (wlen == 0)
                continue;

            probes++;
            if (trace_inputs)
                emit_probe_hex(wire, wlen);
            int rc = run_one_forked(wire, wlen, child_timeout, setup_in_child, usb_remote, enable_netns, 0, 0);
            if (rc < 0 || (WIFEXITED(rc) && WEXITSTATUS(rc) == 2)) {
                /* fork() failure or la_setup_env() error: do not misclassify field role */
                continue;
            }
            int clean_exit = (WIFEXITED(rc) && WEXITSTATUS(rc) == 0);
            int abn_signal = WIFSIGNALED(rc);
            int pt1 = 0, pt2 = 0;
            count_run_unique_pcs(&pt1, &pt2);
            int nt1 = 0, nt2 = 0;
            int gained = check_run_new_coverage(&nt1, &nt2);

            if (!clean_exit) {
                /* Signal death (timeout/crash) or unexpected non-2 exit — treat signal/new-cov as SEMANTIC */
                if (abn_signal || gained)
                    f->role = ROLE_SEMANTIC;
                if (gained) {
                    merge_run_coverage(&nt1, &nt2);
                    record_prog_attribution(&cand, nt1, nt2);
                    add_corpus_prog(&cand, nt1 > 0 || pt1 > 0, pt1, pt2, wire, wlen, corpus_dir);
                }
            } else if (pt1 == 0 && clean_exit) {
                /* Re-verify once to avoid false ROUTING locks on async drivers (UHID/USB/BT) */
                if (trace_inputs)
                    emit_probe_hex(wire, wlen);
                int rc2 = run_one_forked(wire, wlen, child_timeout, setup_in_child, usb_remote, enable_netns, 0, 0);
                if (rc2 < 0 || (WIFEXITED(rc2) && WEXITSTATUS(rc2) == 2)) {
                    continue;
                }
                int clean2 = (WIFEXITED(rc2) && WEXITSTATUS(rc2) == 0);
                int pt1_2 = 0, pt2_2 = 0;
                count_run_unique_pcs(&pt1_2, &pt2_2);
                int nt1_2 = 0, nt2_2 = 0;
                int gained2 = check_run_new_coverage(&nt1_2, &nt2_2);
                if (!clean2) {
                    if (WIFSIGNALED(rc2) || gained2)
                        f->role = ROLE_SEMANTIC;
                } else if (pt1_2 == 0 && clean2) {
                    f->role = ROLE_ROUTING;
                } else if (gained2) {
                    f->role = ROLE_SEMANTIC;
                    merge_run_coverage(&nt1_2, &nt2_2);
                    record_prog_attribution(&cand, nt1_2, nt2_2);
                    add_corpus_prog(&cand, nt1_2 > 0 || pt1_2 > 0, pt1_2, pt2_2, wire, wlen, corpus_dir);
                } else if (f->role == ROLE_UNKNOWN) {
                    f->role = ROLE_FREE;
                }
            } else if (gained) {
                f->role = ROLE_SEMANTIC;
                merge_run_coverage(&nt1, &nt2);
                record_prog_attribution(&cand, nt1, nt2);
                add_corpus_prog(&cand, nt1 > 0 || pt1 > 0, pt1, pt2, wire, wlen, corpus_dir);
            } else if (f->role == ROLE_UNKNOWN) {
                f->role = ROLE_FREE;
            }
        }
    }
    g_ablation_time_used += (now_sec() - t_ab0);
}

/* ---- Stage C: Dual-Layer Structured Mutator ---- */

static void mutate_raw_step_inplace(struct op_step *st) {
    if (st->len == 0) {
        st->len = 8;
        memset(st->data, 0, st->len);
    }
    size_t pos = (size_t)(xorshift64() % st->len);
    int op = (int)(xorshift64() % 4);
    if (op == 0) {
        st->data[pos] ^= (uint8_t)(1U << (xorshift64() & 7));
    } else if (op == 1) {
        int delta = (int)(xorshift64() % 16) + 1;
        if (xorshift64() & 1) delta = -delta;
        st->data[pos] = (uint8_t)((int)st->data[pos] + delta);
    } else if (op == 2) {
        uint64_t iv = g_dict_vals[xorshift64() % g_dict_n];
        size_t w = 1U << (xorshift64() % 3);
        if (w > st->len) w = 1;
        if (pos > st->len - w) pos = st->len - w;
        for (size_t k = 0; k < w; k++)
            st->data[pos + k] = (uint8_t)((iv >> (k * 8)) & 0xff);
    } else {
        size_t cnt = (size_t)(xorshift64() % 4) + 1;
        if (pos + cnt > st->len) cnt = st->len - pos;
        for (size_t k = 0; k < cnt; k++)
            st->data[pos + k] = (uint8_t)(xorshift64() & 0xff);
    }
}

static void mutate_op_layer(struct prog_seed *p) {
    int op = (int)(xorshift64() % 6);
    switch (op) {
    case 0: /* Append step in SEQ */
        if (p->mode == LA_MODE_SEQ && p->n_steps < MAX_OP_STEPS) {
            uint8_t nid = (uint8_t)(xorshift64() % (uint64_t)g_n_ops);
            init_step_from_template(&p->steps[p->n_steps++], nid);
        }
        break;
    case 1: /* Delete step in SEQ */
        if (p->mode == LA_MODE_SEQ && p->n_steps > 1) {
            uint8_t del = (uint8_t)(xorshift64() % p->n_steps);
            for (uint8_t i = del; i + 1 < p->n_steps; i++)
                p->steps[i] = p->steps[i + 1];
            p->n_steps--;
        }
        break;
    case 2: /* Swap two steps in SEQ */
        if (p->mode == LA_MODE_SEQ && p->n_steps >= 2) {
            uint8_t a = (uint8_t)(xorshift64() % p->n_steps);
            uint8_t b = (uint8_t)(xorshift64() % p->n_steps);
            struct op_step tmp = p->steps[a];
            p->steps[a] = p->steps[b];
            p->steps[b] = tmp;
        }
        break;
    case 3: { /* Replace one step's op_id */
        int tot = prog_total_steps(p);
        if (tot > 0) {
            struct op_step *st = get_prog_step_mut(p, (int)(xorshift64() % (uint64_t)tot));
            if (st) {
                uint8_t nid = (uint8_t)(xorshift64() % (uint64_t)g_n_ops);
                init_step_from_template(st, nid);
            }
        }
        break;
    }
    case 4: { /* Mode transition: SEQ <-> RACE <-> PREP_RACE */
        uint8_t next_mode = (uint8_t)(xorshift64() % 3);
        if (next_mode == p->mode)
            next_mode = LA_MODE_PREP_RACE;
        if (next_mode == LA_MODE_SEQ) {
            p->mode = LA_MODE_SEQ;
            if (p->n_steps == 0) {
                p->steps[0] = p->race_a;
                p->n_steps = 1;
                if (p->n_steps < MAX_OP_STEPS)
                    p->steps[p->n_steps++] = p->race_b;
            }
        } else if (next_mode == LA_MODE_RACE) {
            if (p->mode == LA_MODE_SEQ && p->n_steps >= 1) {
                p->race_a = p->steps[0];
                p->race_b = p->steps[(p->n_steps > 1) ? 1 : 0];
            }
            p->mode = LA_MODE_RACE;
            p->n_steps = 0;
            p->rounds = (uint8_t)((xorshift64() % 4) + 1);
            p->jitter_a = (uint8_t)(xorshift64() & 0x7f);
            p->jitter_b = (uint8_t)(xorshift64() & 0x7f);
        } else { /* LA_MODE_PREP_RACE: 1..2 prep steps + concurrent race pair */
            if (p->mode == LA_MODE_SEQ && p->n_steps >= 1) {
                uint8_t prep_n = (p->n_steps >= 3) ? 2 : 1;
                uint8_t ia = (uint8_t)(xorshift64() % p->n_steps);
                uint8_t ib = (uint8_t)(xorshift64() % (uint64_t)g_n_ops);
                p->race_a = p->steps[ia];
                init_step_from_template(&p->race_b, ib);
                p->n_steps = prep_n;
            } else if (p->n_steps == 0) {
                uint8_t pid = (uint8_t)(xorshift64() % (uint64_t)g_n_ops);
                init_step_from_template(&p->steps[0], pid);
                p->n_steps = 1;
            }
            p->mode = LA_MODE_PREP_RACE;
            p->rounds = (uint8_t)((xorshift64() % 4) + 1);
            p->jitter_a = (uint8_t)(xorshift64() & 0x7f);
            p->jitter_b = (uint8_t)(xorshift64() & 0x7f);
        }
        break;
    }
    case 5: { /* Whole-step splice from another corpus program (zero field shifting!) */
        if (g_corpus_n >= 2) {
            int other = (int)(xorshift64() % (uint64_t)g_corpus_n);
            struct prog_seed *op_p = &g_corpus[other].prog;
            int tot_a = prog_total_steps(p);
            int tot_b = prog_total_steps(op_p);
            if (tot_a > 0 && tot_b > 0) {
                struct op_step *dst = get_prog_step_mut(p, (int)(xorshift64() % (uint64_t)tot_a));
                struct op_step *src = get_prog_step_mut(op_p, (int)(xorshift64() % (uint64_t)tot_b));
                if (dst && src)
                    *dst = *src;
            }
        }
        break;
    }
    default:
        break;
    }
}

static void mutate_field_layer(struct prog_seed *p) {
    int tot = prog_total_steps(p);
    if (tot <= 0)
        return;
    struct op_step *st = get_prog_step_mut(p, (int)(xorshift64() % (uint64_t)tot));
    if (!st || st->op_id >= MAX_OPS)
        return;
    struct op_schema *os = &g_op_schemas[st->op_id];
    if (os->n_fields <= 0) {
        mutate_raw_step_inplace(st);
        return;
    }

    int fi = (int)(xorshift64() % (uint64_t)os->n_fields);
    /* 45% bias toward proven SEMANTIC fields; 90% skip ROUTING gate fields */
    if ((xorshift64() % 100) < 45) {
        int sem_idxs[MAX_FIELDS_PER_OP];
        int n_sem = 0;
        for (int j = 0; j < os->n_fields; j++) {
            if (os->fields[j].role == ROLE_SEMANTIC)
                sem_idxs[n_sem++] = j;
        }
        if (n_sem > 0)
            fi = sem_idxs[xorshift64() % (uint64_t)n_sem];
    }
    if (os->fields[fi].role == ROLE_ROUTING && (xorshift64() % 100) < 90) {
        for (int tries = 0; tries < 8; tries++) {
            int cand = (int)(xorshift64() % (uint64_t)os->n_fields);
            if (os->fields[cand].role != ROLE_ROUTING) {
                fi = cand;
                break;
            }
        }
    }
    mutate_single_field(st, os, fi, 0);
}

static void mutate_race_hammer(struct prog_seed *out, int race_focus) {
    /* Pick a Tier-1 base seed and construct a high-intensity RACE or PREP_RACE
     * pairing distinct ops with swept microsecond/spin jitter offsets. */
    int pick = (int)(xorshift64() % (uint64_t)g_corpus_n);
    for (int tries = 0; tries < 8; tries++) {
        int cand = (int)(xorshift64() % (uint64_t)g_corpus_n);
        if (g_corpus[cand].is_tier1) {
            pick = cand;
            break;
        }
    }
    struct prog_seed base = g_corpus[pick].prog;
    memset(out, 0, sizeof(*out));
    out->fail_nth = 0;

    /* Choose op_a (bias toward a Tier-1 op) and op_b (strong bias toward op_b != op_a) */
    uint8_t op_a = 0;
    if (base.mode == LA_MODE_SEQ && base.n_steps > 0)
        op_a = base.steps[xorshift64() % base.n_steps].op_id;
    else
        op_a = base.race_a.op_id;
    if (op_a >= (uint8_t)g_n_ops)
        op_a = 0;

    uint8_t op_b = (uint8_t)(xorshift64() % (uint64_t)g_n_ops);
    if (g_n_ops >= 2 && op_b == op_a && (xorshift64() % 100) < 85)
        op_b = (uint8_t)((op_a + 1 + (xorshift64() % (uint64_t)(g_n_ops - 1))) % (uint64_t)g_n_ops);

    /* Copy steps from base when matching op_id, else template */
    int found_a = 0, found_b = 0;
    int btot = prog_total_steps(&base);
    for (int i = 0; i < btot; i++) {
        struct op_step *st = get_prog_step_mut(&base, i);
        if (!st) continue;
        if (!found_a && st->op_id == op_a) { out->race_a = *st; found_a = 1; }
        if (!found_b && st->op_id == op_b) { out->race_b = *st; found_b = 1; }
    }
    if (!found_a) init_step_from_template(&out->race_a, op_a);
    if (!found_b) init_step_from_template(&out->race_b, op_b);

    if ((xorshift64() & 1) == 0) {
        out->mode = LA_MODE_RACE;
        out->n_steps = 0;
    } else {
        out->mode = LA_MODE_PREP_RACE;
        out->n_steps = 1;
        if (base.mode == LA_MODE_SEQ && base.n_steps > 0)
            out->steps[0] = base.steps[0];
        else
            init_step_from_template(&out->steps[0], 0);
    }

    if (race_focus)
        out->rounds = (uint8_t)(2 + (xorshift64() % 9));  /* 2..10 rounds (safe for slow USB ops) */
    else
        out->rounds = (uint8_t)(2 + (xorshift64() % 7));  /* 2..8 rounds */

    /* Skew one thread to 0 and sweep the other across 0..127 (spin + usleep) */
    uint8_t skew = (uint8_t)(xorshift64() & 0x7f);
    if (xorshift64() & 1) {
        out->jitter_a = 0;
        out->jitter_b = skew;
    } else {
        out->jitter_a = skew;
        out->jitter_b = 0;
    }

    /* Optional light field mutation on one racing op */
    if ((xorshift64() % 100) < 40)
        mutate_field_layer(out);
}

static int prog_matches_hint(const struct prog_seed *p) {
    if (!g_has_hint_plan || !p)
        return 0;
    if (p->mode != g_hint_prog.mode || p->n_steps != g_hint_prog.n_steps)
        return 0;
    for (uint8_t i = 0; i < g_hint_prog.n_steps && i < MAX_OP_STEPS; i++) {
        if (p->steps[i].op_id != g_hint_prog.steps[i].op_id)
            return 0;
    }
    if (g_hint_prog.mode == LA_MODE_RACE || g_hint_prog.mode == LA_MODE_PREP_RACE) {
        if (p->race_a.op_id != g_hint_prog.race_a.op_id ||
            p->race_b.op_id != g_hint_prog.race_b.op_id)
            return 0;
    }
    return 1;
}

static int build_hint_prog(struct prog_seed *out) {
    if (!g_used_run_ops || g_n_ops <= 0 || !LA_HINT_PLAN.enabled)
        return 0;
    memset(out, 0, sizeof(*out));
    uint8_t mode = LA_HINT_PLAN.mode;
    if (mode > LA_MODE_PREP_RACE)
        mode = LA_MODE_SEQ;
    out->mode = mode;

    if (mode == LA_MODE_SEQ) {
        uint8_t ns = LA_HINT_PLAN.n_steps;
        if (ns == 0) ns = 1;
        if (ns > MAX_OP_STEPS) ns = MAX_OP_STEPS;
        out->n_steps = ns;
        for (uint8_t i = 0; i < ns; i++) {
            uint8_t oid = (uint8_t)(LA_HINT_PLAN.steps[i] % (uint8_t)g_n_ops);
            init_step_from_template(&out->steps[i], oid);
        }
    } else if (mode == LA_MODE_RACE) {
        out->n_steps = 0;
        uint8_t oa = (uint8_t)(LA_HINT_PLAN.race_a % (uint8_t)g_n_ops);
        uint8_t ob = (uint8_t)(LA_HINT_PLAN.race_b % (uint8_t)g_n_ops);
        init_step_from_template(&out->race_a, oa);
        init_step_from_template(&out->race_b, ob);
        out->rounds = (LA_HINT_PLAN.rounds >= 1 && LA_HINT_PLAN.rounds <= 12) ? LA_HINT_PLAN.rounds : 4;
        out->jitter_a = 0;
        out->jitter_b = 0;
    } else {
        uint8_t ns = LA_HINT_PLAN.n_steps;
        if (ns == 0) ns = 1;
        if (ns > 2) ns = 2;
        out->n_steps = ns;
        for (uint8_t i = 0; i < ns; i++) {
            uint8_t oid = (uint8_t)(LA_HINT_PLAN.steps[i] % (uint8_t)g_n_ops);
            init_step_from_template(&out->steps[i], oid);
        }
        uint8_t oa = (uint8_t)(LA_HINT_PLAN.race_a % (uint8_t)g_n_ops);
        uint8_t ob = (uint8_t)(LA_HINT_PLAN.race_b % (uint8_t)g_n_ops);
        init_step_from_template(&out->race_a, oa);
        init_step_from_template(&out->race_b, ob);
        out->rounds = (LA_HINT_PLAN.rounds >= 1 && LA_HINT_PLAN.rounds <= 12) ? LA_HINT_PLAN.rounds : 4;
        out->jitter_a = 0;
        out->jitter_b = 0;
    }
    return 1;
}

static void format_hint_summary(char *buf, size_t sz) {
    if (!g_has_hint_plan) {
        snprintf(buf, sz, "none");
        return;
    }
    size_t pos = 0;
    if (g_hint_prog.mode == LA_MODE_SEQ) {
        pos += (size_t)snprintf(buf + pos, sz > pos ? sz - pos : 0, "SEQ(");
        for (uint8_t i = 0; i < g_hint_prog.n_steps && pos < sz; i++) {
            pos += (size_t)snprintf(buf + pos, sz - pos, "%s%u", i ? "," : "", (unsigned)g_hint_prog.steps[i].op_id);
        }
        snprintf(buf + pos, sz > pos ? sz - pos : 0, ")@%d%%", g_hint_pct);
    } else if (g_hint_prog.mode == LA_MODE_RACE) {
        snprintf(buf, sz, "RACE(%u||%u)@%d%%",
                 (unsigned)g_hint_prog.race_a.op_id,
                 (unsigned)g_hint_prog.race_b.op_id, g_hint_pct);
    } else {
        pos += (size_t)snprintf(buf + pos, sz > pos ? sz - pos : 0, "PREP_RACE(");
        for (uint8_t i = 0; i < g_hint_prog.n_steps && pos < sz; i++) {
            pos += (size_t)snprintf(buf + pos, sz - pos, "%s%u", i ? "," : "", (unsigned)g_hint_prog.steps[i].op_id);
        }
        snprintf(buf + pos, sz > pos ? sz - pos : 0, "|%u||%u)@%d%%",
                 (unsigned)g_hint_prog.race_a.op_id,
                 (unsigned)g_hint_prog.race_b.op_id, g_hint_pct);
    }
}

static void mutate_hint_locked(struct prog_seed *out) {
    int match_all[MAX_CORPUS];
    int match_t1[MAX_CORPUS];
    int n_all = 0, n_t1 = 0;
    for (int i = 0; i < g_corpus_n; i++) {
        if (prog_matches_hint(&g_corpus[i].prog)) {
            match_all[n_all++] = i;
            if (g_corpus[i].is_tier1)
                match_t1[n_t1++] = i;
        }
    }

    if (n_t1 > 0 && (xorshift64() % 100) < 75) {
        *out = g_corpus[match_t1[xorshift64() % (uint64_t)n_t1]].prog;
    } else if (n_all > 0) {
        *out = g_corpus[match_all[xorshift64() % (uint64_t)n_all]].prog;
    } else {
        *out = g_hint_prog;
    }

    /* Locked-plan track: keep exact mode & op sequence, mutate only parameters, timing, and fail-nth */
    int rounds = (int)(xorshift64() % 3) + 1;
    for (int r = 0; r < rounds; r++)
        mutate_field_layer(out);

    if (out->mode == LA_MODE_RACE || out->mode == LA_MODE_PREP_RACE) {
        if ((xorshift64() % 100) < 65) {
            out->rounds = (uint8_t)(2 + (xorshift64() % 9)); /* 2..10 rounds */
            uint8_t skew = (uint8_t)(xorshift64() & 0x7f);
            if (xorshift64() & 1) {
                out->jitter_a = 0;
                out->jitter_b = skew;
            } else {
                out->jitter_a = skew;
                out->jitter_b = 0;
            }
        }
    }

    if (g_enable_fault_inject) {
        if ((xorshift64() % 100) < 15) {
            if (out->fail_nth > 0 && (xorshift64() & 1))
                out->fail_nth = 0;
            else
                out->fail_nth = (uint16_t)((xorshift64() % 40) + 1);
        } else if (out->fail_nth > 0 && (xorshift64() % 100) < 40) {
            out->fail_nth = 0;
        }
    } else {
        out->fail_nth = 0;
    }
}

static void mutate_prog(struct prog_seed *out, uint64_t execs_since_gain) {
    /* Track 1 (Scheme B): Locked-order parameter/jitter/fail-nth sweep on LA_HINT_* plan */
    if (g_has_hint_plan && g_hint_pct > 0 && (int)(xorshift64() % 100) < g_hint_pct) {
        g_hint_execs++;
        mutate_hint_locked(out);
        return;
    }

    /* Track 2: Free multi-op & race-hammering exploration */
    if (g_used_run_ops && g_n_ops >= 2) {
        unsigned int race_pct = 15;
        if (g_race_focus)
            race_pct = 65;
        else if (execs_since_gain >= 150)
            race_pct = 40;
        if ((xorshift64() % 100) < race_pct) {
            mutate_race_hammer(out, g_race_focus);
            return;
        }
    }

    int pick = (int)(xorshift64() % (uint64_t)g_corpus_n);
    if ((xorshift64() % 100) < 75) {
        for (int tries = 0; tries < 8; tries++) {
            int cand = (int)(xorshift64() % (uint64_t)g_corpus_n);
            if (g_corpus[cand].is_tier1) {
                pick = cand;
                break;
            }
        }
    }
    *out = g_corpus[pick].prog;

    int rounds = (int)(xorshift64() % 3) + 1;
    for (int r = 0; r < rounds; r++) {
        if (g_used_run_ops && g_n_ops > 0 && (xorshift64() % 10) < 3)
            mutate_op_layer(out);
        else
            mutate_field_layer(out);
    }

    /* Built-in /proc/self/fail-nth fault injection mutation (~10% of normal execs) */
    if (g_enable_fault_inject) {
        if ((xorshift64() % 100) < 10) {
            if (out->fail_nth > 0 && (xorshift64() & 1))
                out->fail_nth = 0;
            else
                out->fail_nth = (uint16_t)((xorshift64() % 40) + 1);
        } else if (out->fail_nth > 0 && (xorshift64() % 100) < 40) {
            out->fail_nth = 0;
        }
    } else {
        out->fail_nth = 0;
    }
}

/* ---- Same-Source Semantic Reports (Top-2 Seeds + Stagnation Diagnostics) ---- */

static const char *role_str(uint8_t role) {
    if (role == ROLE_ROUTING) return "ROUTING";
    if (role == ROLE_SEMANTIC) return "SEMANTIC";
    return "FREE";
}

static const char *mode_str(uint8_t mode) {
    if (mode == LA_MODE_RACE) return "RACE";
    if (mode == LA_MODE_PREP_RACE) return "PREP_RACE";
    return "SEQ";
}

static uint64_t decode_field_scalar(const struct op_step *st, const struct op_schema *os, int fi) {
    const struct field_schema *f = &os->fields[fi];
    uint16_t off = compute_field_offset(st, os, fi);
    switch (f->ftype) {
    case LA_FT_BOOL:
        return (off < st->len) ? (st->data[off] & 1) : 0;
    case LA_FT_PICK: {
        uint8_t idx = (off < st->len && f->ntable > 0) ? (uint8_t)(st->data[off] % f->ntable) : 0;
        return (f->ntable > 0) ? (uint64_t)f->table[idx] : (uint64_t)idx;
    }
    case LA_FT_RANGE: {
        uint32_t raw = (uint32_t)read_u_le(st->data, st->len, off, 4);
        uint64_t span = (f->hi >= f->lo) ? (f->hi - f->lo + 1ULL) : 1ULL;
        return f->lo + (raw % span);
    }
    case LA_FT_U8:  return read_u_le(st->data, st->len, off, 1);
    case LA_FT_U16: return read_u_le(st->data, st->len, off, 2);
    case LA_FT_U32: return read_u_le(st->data, st->len, off, 4);
    case LA_FT_U64: return read_u_le(st->data, st->len, off, 8);
    default:        return 0;
    }
}

static void print_step_readable(const struct op_step *st) {
    printf("op%u(", (unsigned)st->op_id);
    if (st->op_id < MAX_OPS && g_op_schemas[st->op_id].n_fields > 0) {
        struct op_schema *os = &g_op_schemas[st->op_id];
        int shown = os->n_fields < 10 ? os->n_fields : 10;
        for (int i = 0; i < shown; i++) {
            struct field_schema *f = &os->fields[i];
            uint16_t off = compute_field_offset(st, os, i);
            if (i > 0) printf(", ");
            if (f->ftype == LA_FT_BYTES) {
                size_t want = (off < st->len) ? st->data[off] : 0;
                size_t avail = (st->len > (size_t)(off + 1)) ? (st->len - off - 1) : 0;
                if (want > avail) want = avail;
                printf("%s=len%zu:", f->name, want);
                size_t hd = want < 6 ? want : 6;
                for (size_t k = 0; k < hd; k++)
                    printf("%02x", st->data[off + 1 + k]);
                if (want > hd) printf("..");
                printf("[%s]", role_str(f->role));
            } else {
                uint64_t val = decode_field_scalar(st, os, i);
                if (val > 255)
                    printf("%s=0x%llx[%s]", f->name, (unsigned long long)val, role_str(f->role));
                else
                    printf("%s=%llu[%s]", f->name, (unsigned long long)val, role_str(f->role));
            }
        }
        if (os->n_fields > shown)
            printf(", +%d more", os->n_fields - shown);
    } else {
        printf("raw_len=%u", (unsigned)st->len);
    }
    printf(")");
}

static void print_top_seed(int rank, int cid) {
    struct corpus_item *it = &g_corpus[cid];
    struct prog_seed *p = &it->prog;
    if (p->fail_nth > 0) {
        printf("[TOP_SEED] #%d corpus_idx=%d mode=%s fail_nth=%u tier1_pcs=%d tier2_pcs=%d\n",
               rank, cid, mode_str(p->mode), (unsigned)p->fail_nth, it->run_t1_uniq, it->run_t2_uniq);
    } else {
        printf("[TOP_SEED] #%d corpus_idx=%d mode=%s tier1_pcs=%d tier2_pcs=%d\n",
               rank, cid, mode_str(p->mode), it->run_t1_uniq, it->run_t2_uniq);
    }
    if (p->mode == LA_MODE_SEQ) {
        printf("[TOP_SEED]   seq: ");
        for (uint8_t i = 0; i < p->n_steps && i < MAX_OP_STEPS; i++) {
            if (i > 0) printf(" -> ");
            print_step_readable(&p->steps[i]);
        }
        printf("\n");
    } else {
        if (p->mode == LA_MODE_PREP_RACE && p->n_steps > 0) {
            printf("[TOP_SEED]   prep: ");
            for (uint8_t i = 0; i < p->n_steps && i < MAX_OP_STEPS; i++) {
                if (i > 0) printf(" -> ");
                print_step_readable(&p->steps[i]);
            }
            printf("\n");
        }
        printf("[TOP_SEED]   race(r=%u,j=%u,%u): A=",
               (unsigned)p->rounds, (unsigned)p->jitter_a, (unsigned)p->jitter_b);
        print_step_readable(&p->race_a);
        printf(" || B=");
        print_step_readable(&p->race_b);
        printf("\n");
    }
}

static void emit_semantic_reports(void) {
    /* Report 2: Op/Mode attribution summary */
    printf("[OP_STATS] seq_corpus=%u race_corpus=%u prep_race_corpus=%u",
           g_seq_corpus, g_race_corpus, g_prep_race_corpus);
    if (g_max_op_seen >= 0) {
        printf(" ops=");
        for (int b = 0; b <= g_max_op_seen; b++) {
            if (b > 0) printf(",");
            if (g_op_t1_corpus[b] == 0 && g_op_t2_corpus[b] == 0)
                printf("op%d(DEAD:exec=%u)", b, g_op_exec_seen[b]);
            else
                printf("op%d(t1=%u,t2=%u)", b, g_op_t1_corpus[b], g_op_t2_corpus[b]);
        }
    }
    printf("\n");

    /* Report 3a: Top-2 distinct seeds printed directly from prog_seed + schema (race-faithful!) */
    if (g_corpus_n > 0) {
        int best1 = 0;
        for (int i = 1; i < g_corpus_n; i++) {
            if (g_corpus[i].run_t1_uniq > g_corpus[best1].run_t1_uniq ||
                (g_corpus[i].run_t1_uniq == g_corpus[best1].run_t1_uniq &&
                 g_corpus[i].run_t2_uniq > g_corpus[best1].run_t2_uniq))
                best1 = i;
        }
        print_top_seed(1, best1);

        int best2 = -1;
        for (int i = 0; i < g_corpus_n; i++) {
            if (i == best1) continue;
            int diff_bonus = (g_corpus[i].prog.mode != g_corpus[best1].prog.mode ||
                              g_corpus[i].prog.n_steps != g_corpus[best1].prog.n_steps) ? 1 : 0;
            if (best2 < 0) {
                best2 = i;
            } else {
                int s_cur = g_corpus[i].run_t1_uniq * 100 + g_corpus[i].run_t2_uniq * 2 + diff_bonus;
                int s_b2 = g_corpus[best2].run_t1_uniq * 100 + g_corpus[best2].run_t2_uniq * 2;
                if (s_cur > s_b2)
                    best2 = i;
            }
        }
        if (best2 >= 0)
            print_top_seed(2, best2);
    }

    /* Report 3b: Stagnation diagnostics (routing, semantic, constant-in-corpus, winning pairs) */
    int any_r = 0, any_s = 0, any_c = 0;
    printf("[STAGNATION_DIAG] routing_fields=");
    for (int op = 0; op < MAX_OPS; op++) {
        for (int fi = 0; fi < g_op_schemas[op].n_fields; fi++) {
            if (g_op_schemas[op].fields[fi].role == ROLE_ROUTING) {
                printf("%sop%d.%s", any_r ? "," : "", op, g_op_schemas[op].fields[fi].name);
                any_r = 1;
            }
        }
    }
    if (!any_r) printf("none");

    printf(" | semantic_fields=");
    for (int op = 0; op < MAX_OPS; op++) {
        for (int fi = 0; fi < g_op_schemas[op].n_fields; fi++) {
            if (g_op_schemas[op].fields[fi].role == ROLE_SEMANTIC) {
                printf("%sop%d.%s", any_s ? "," : "", op, g_op_schemas[op].fields[fi].name);
                any_s = 1;
            }
        }
    }
    if (!any_s) printf("none");

    printf(" | constant_in_corpus=");
    if (g_corpus_n >= 2) {
        for (int op = 0; op < MAX_OPS; op++) {
            for (int fi = 0; fi < g_op_schemas[op].n_fields; fi++) {
                struct field_schema *f = &g_op_schemas[op].fields[fi];
                if (f->ftype == LA_FT_BYTES) continue;
                int seen = 0, varied = 0;
                uint64_t first_v = 0;
                for (int ci = 0; ci < g_corpus_n && !varied; ci++) {
                    int tot = prog_total_steps(&g_corpus[ci].prog);
                    for (int si = 0; si < tot; si++) {
                        struct op_step *st = get_prog_step_mut(&g_corpus[ci].prog, si);
                        if (!st || st->op_id != op) continue;
                        uint64_t v = decode_field_scalar(st, &g_op_schemas[op], fi);
                        if (!seen) { first_v = v; seen = 1; }
                        else if (v != first_v) { varied = 1; break; }
                    }
                }
                if (seen && !varied) {
                    printf("%sop%d.%s(%llu)", any_c ? "," : "", op, f->name, (unsigned long long)first_v);
                    any_c = 1;
                }
            }
        }
    }
    if (!any_c) printf("none");

    printf(" | winning_pairs=");
    int any_p = 0;
    for (int a = 0; a < MAX_OPS; a++) {
        for (int b = 0; b < MAX_OPS; b++) {
            if (g_seq_pair_gain[a][b] > 0) {
                printf("%sop%d->op%d(+%u)", any_p ? "," : "", a, b, g_seq_pair_gain[a][b]);
                any_p = 1;
            }
            if (g_race_pair_gain[a][b] > 0) {
                printf("%sop%d||op%d(+%u)", any_p ? "," : "", a, b, g_race_pair_gain[a][b]);
                any_p = 1;
            }
        }
    }
    if (!any_p) printf("none");
    printf(" | timeout_kills=%llu\n", (unsigned long long)g_timeout_kills);

    /* Report 3c: Quantitative parameter exposure audit (restrained exposure verification) */
    int n_total_f = 0, n_routing_f = 0, n_semantic_f = 0, n_free_f = 0, n_dead_ops = 0;
    for (int op = 0; op < MAX_OPS; op++) {
        for (int fi = 0; fi < g_op_schemas[op].n_fields; fi++) {
            n_total_f++;
            uint8_t r = g_op_schemas[op].fields[fi].role;
            if (r == ROLE_ROUTING) n_routing_f++;
            else if (r == ROLE_SEMANTIC) n_semantic_f++;
            else n_free_f++;
        }
    }
    if (g_max_op_seen >= 0) {
        for (int b = 0; b <= g_max_op_seen; b++) {
            if (g_op_t1_corpus[b] == 0 && g_op_t2_corpus[b] == 0 && g_op_exec_seen[b] > 0)
                n_dead_ops++;
        }
    }
    int eff_pct = (n_total_f > 0) ? ((n_total_f - n_routing_f) * 100 / n_total_f) : 100;
    printf("[PARAM_AUDIT] total_fields=%d semantic=%d routing=%d free=%d dead_ops=%d effective_pct=%d\n",
           n_total_f, n_semantic_f, n_routing_f, n_free_f, n_dead_ops, eff_pct);
}

static uint8_t *read_seed_file(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return NULL;
    uint8_t *buf = (uint8_t *)malloc(MAX_INPUT_LEN);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    size_t n = fread(buf, 1, MAX_INPUT_LEN, fp);
    fclose(fp);
    *out_len = n;
    return buf;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);

    int mode = 0; /* 1=smoke, 2=fuzz, 3=replay */
    const char *ranges_path = NULL;
    const char *dict_path = NULL;
    const char *seed_path = NULL;
    const char *replay_path = NULL;
    const char *corpus_dir = NULL;
    const char *pcs_out = "/tmp/hit_pcs.txt";
    const char *smoke_raw_out = NULL;
    int budget_sec = 60;
    int probe_budget_sec = 0;
    int max_budget_sec = 0;
    uint64_t min_execs = 0;
    uint64_t max_execs = 10000;
    uint64_t stagnate_execs = 1500;
    int stagnate_sec = 45;
    int child_timeout = 2;
    int setup_in_child = 0;
    int enable_usb_remote = 0;
    int enable_netns = 0;
    int per_exec_netns = 0;
    int trace_inputs = 0;
    int replay_fail_nth = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--smoke") == 0) {
            mode = 1;
        } else if (strcmp(argv[i], "--fuzz") == 0) {
            mode = 2;
        } else if (strcmp(argv[i], "--replay") == 0 && i + 1 < argc) {
            mode = 3;
            replay_path = argv[++i];
        } else if (strcmp(argv[i], "--ranges") == 0 && i + 1 < argc) {
            ranges_path = argv[++i];
        } else if (strcmp(argv[i], "--dict") == 0 && i + 1 < argc) {
            dict_path = argv[++i];
        } else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            seed_path = argv[++i];
        } else if (strcmp(argv[i], "--corpus-dir") == 0 && i + 1 < argc) {
            corpus_dir = argv[++i];
        } else if (strcmp(argv[i], "--pcs-out") == 0 && i + 1 < argc) {
            pcs_out = argv[++i];
        } else if (strcmp(argv[i], "--smoke-raw-pcs") == 0 && i + 1 < argc) {
            smoke_raw_out = argv[++i];
        } else if (strcmp(argv[i], "--budget") == 0 && i + 1 < argc) {
            budget_sec = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--probe-budget") == 0 && i + 1 < argc) {
            probe_budget_sec = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--max-budget") == 0 && i + 1 < argc) {
            max_budget_sec = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--min-execs") == 0 && i + 1 < argc) {
            min_execs = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-execs") == 0 && i + 1 < argc) {
            max_execs = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--stagnate-execs") == 0 && i + 1 < argc) {
            stagnate_execs = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--stagnate-sec") == 0 && i + 1 < argc) {
            stagnate_sec = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--child-timeout") == 0 && i + 1 < argc) {
            child_timeout = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--setup-in-child") == 0) {
            setup_in_child = 1;
        } else if (strcmp(argv[i], "--usb-remote") == 0) {
            enable_usb_remote = 1;
        } else if (strcmp(argv[i], "--netns") == 0) {
            enable_netns = 1;
        } else if (strcmp(argv[i], "--per-exec-netns") == 0) {
            per_exec_netns = 1;
            setup_in_child = 1;
        } else if (strcmp(argv[i], "--trace-inputs") == 0) {
            trace_inputs = 1;
        } else if (strcmp(argv[i], "--fault-inject") == 0) {
            g_enable_fault_inject = 1;
        } else if (strcmp(argv[i], "--no-fault-inject") == 0) {
            g_enable_fault_inject = 0;
        } else if (strcmp(argv[i], "--race-focus") == 0) {
            g_race_focus = 1;
        } else if (strcmp(argv[i], "--hint-pct") == 0 && i + 1 < argc) {
            g_hint_pct = atoi(argv[++i]);
            if (g_hint_pct < 0) g_hint_pct = 0;
            if (g_hint_pct > 100) g_hint_pct = 100;
        } else if (strcmp(argv[i], "--fail-nth") == 0 && i + 1 < argc) {
            replay_fail_nth = atoi(argv[++i]);
        }
    }

    if (mode == 3) {
        size_t slen = 0;
        uint8_t *sbuf = read_seed_file(replay_path, &slen);
        if (!sbuf) {
            fprintf(stderr, "[REPLAY] failed to read %s\n", replay_path);
            return 1;
        }
        if (replay_fail_nth > 0) {
            ensure_debugfs();
            init_fault_injection();
        }
        if (enable_netns || per_exec_netns)
            enter_isolated_netns();
        if (la_setup_env && la_setup_env() != 0) {
            fprintf(stderr, "[REPLAY] la_setup_env() failed\n");
            free(sbuf);
            return 2;
        }
        if (replay_fail_nth > 0)
            set_self_fail_nth(replay_fail_nth);
        la_fuzz_one(sbuf, slen);
        if (replay_fail_nth > 0)
            set_self_fail_nth(0);
        if (la_cleanup_iter)
            la_cleanup_iter();
        free(sbuf);
        return 0;
    }

    if (mode == 0 || !ranges_path) {
        fprintf(stderr, "Usage: %s --smoke|--fuzz --ranges <path> [--dict <path>] [--netns] [--fault-inject|--no-fault-inject] [--race-focus] | --replay <seed.bin> [--fail-nth N]\n", argv[0]);
        return 1;
    }

    if (load_ranges(ranges_path) <= 0) {
        fprintf(stderr, "[FAST_FUZZ] no valid target ranges loaded\n");
        return 1;
    }
    int dict_added = load_dict(dict_path);

    ensure_debugfs();
    if (g_enable_fault_inject && mode == 2)
        init_fault_injection();
    g_shm = (struct run_shm *)mmap(NULL, sizeof(struct run_shm),
                                   PROT_READ | PROT_WRITE,
                                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (g_shm == MAP_FAILED) {
        fprintf(stderr, "[FAST_FUZZ] mmap shm failed: %s\n", strerror(errno));
        return 1;
    }

    if (enable_netns && !per_exec_netns)
        enter_isolated_netns();

    if (!setup_in_child && !per_exec_netns && la_setup_env) {
        if (la_setup_env() != 0) {
            fprintf(stderr, "[FAST_FUZZ] la_setup_env() failed\n");
            return 2;
        }
    }

    const uint8_t *init_ptr = LA_SEED_INIT;
    size_t init_len = LA_SEED_INIT_LEN;
    uint8_t *loaded_seed = NULL;
    if (seed_path) {
        loaded_seed = read_seed_file(seed_path, &init_len);
        if (loaded_seed && init_len > 0)
            init_ptr = loaded_seed;
    }

    if (corpus_dir && corpus_dir[0])
        mkdir(corpus_dir, 0755);

    /* ---- Mode 1: --smoke (Stage A: Reachability Gate) ---- */
    if (mode == 1) {
        g_shm->smoke_raw_n = 0;
        g_shm->capture_raw_pcs = (smoke_raw_out && smoke_raw_out[0]) ? 1 : 0;
        run_one_forked(init_ptr, init_len, child_timeout > 0 ? child_timeout : 5,
                       setup_in_child, enable_usb_remote, per_exec_netns, 1, 0);
        g_shm->capture_raw_pcs = 0;
        merge_run_coverage(NULL, NULL);
        save_pcs_file(pcs_out);
        if (smoke_raw_out && smoke_raw_out[0])
            save_smoke_raw_pcs_file(smoke_raw_out);
        const char *gate = "FAIL";
        if (g_t1_pc_count > 0)
            gate = "PASS_TIER1";
        else if (g_t2_pc_count > 0 || g_t3_pc_count > 0)
            gate = "PASS_TIER2";
        printf("[SMOKE] tier1_pcs=%u tier2_pcs=%u total_raw=%llu gate=%s\n",
               g_t1_pc_count, g_t2_pc_count + g_t3_pc_count,
               (unsigned long long)g_shm->raw_total, gate);
        free(loaded_seed);
        return (strcmp(gate, "FAIL") == 0) ? 10 : 0;
    }

    /* ---- Mode 2: --fuzz (Unified exec=0 Probe + Field Ablation + Structured Fast Track) ---- */
    g_rng_state ^= (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
    double max_ablation_sec = (budget_sec > 0) ? ((double)budget_sec * 0.15) : 6.0;
    if (max_ablation_sec < 1.5)
        max_ablation_sec = 1.5;

    g_shm->smoke_raw_n = 0;
    g_shm->capture_raw_pcs = (smoke_raw_out && smoke_raw_out[0]) ? 1 : 0;
    if (trace_inputs)
        emit_input_hex(0, init_ptr, init_len, 0);
    run_one_forked(init_ptr, init_len, child_timeout, setup_in_child,
                   enable_usb_remote, per_exec_netns, 1, 0);
    g_shm->capture_raw_pcs = 0;
    if (smoke_raw_out && smoke_raw_out[0])
        save_smoke_raw_pcs_file(smoke_raw_out);
    uint64_t init_raw_total = g_shm->raw_total;
    int init_timed_out = (g_timeout_kills > 0) ? 1 : 0;
    ingest_captured_schema();

    int base_t1 = 0, base_t2 = 0;
    count_run_unique_pcs(&base_t1, &base_t2);
    int init_new_t1 = 0, init_new_t2 = 0;
    merge_run_coverage(&init_new_t1, &init_new_t2);

    int in_probe_mode = (probe_budget_sec > 0 && g_t1_pc_count == 0) ? 1 : 0;
    printf("[INIT_EXEC] tier1_pcs=%u tier2_pcs=%u total_raw=%llu probe=%d\n",
           g_t1_pc_count, g_t2_pc_count,
           (unsigned long long)init_raw_total, in_probe_mode);
    fflush(stdout);

    if (init_raw_total == 0 || (init_timed_out && g_t1_pc_count == 0 && g_t2_pc_count == 0)) {
        const char *fast_fail_reason = (init_raw_total == 0) ? "INIT_NO_KCOV" : "INIT_TIMEOUT";
        save_pcs_file(pcs_out);
        printf("[FUZZ_DONE] reason=%s execs=1 elapsed=0.00 rate=0.0 tier1_pcs=%u tier2_pcs=%u corpus=0 race_execs=0 fault_execs=0 fault_gains=0\n",
               fast_fail_reason, g_t1_pc_count, g_t2_pc_count);
        free(loaded_seed);
        return 0;
    }

    struct prog_seed init_prog;
    lift_init_seed(init_ptr, init_len, &init_prog);
    record_prog_attribution(&init_prog, init_new_t1, init_new_t2);

    uint8_t wire_buf[MAX_INPUT_LEN];
    size_t init_wlen = serialize_prog(&init_prog, wire_buf, sizeof(wire_buf));
    int cid0 = add_corpus_prog(&init_prog, base_t1 > 0, base_t1, base_t2,
                               wire_buf, init_wlen, corpus_dir);
    if (cid0 >= 0 && base_t1 > 0) {
        probe_field_ablation(cid0, child_timeout, setup_in_child,
                             enable_usb_remote, per_exec_netns, max_ablation_sec, corpus_dir, trace_inputs);
    }

    /* Scheme B: Initialize & seed optional LLM-recommended LA_HINT_* plan */
    if (build_hint_prog(&g_hint_prog)) {
        g_has_hint_plan = 1;
        if (prog_matches_hint(&init_prog)) {
            g_hint_prog = init_prog;
        } else {
            size_t hint_wlen = serialize_prog(&g_hint_prog, wire_buf, sizeof(wire_buf));
            if (hint_wlen > 0) {
                if (trace_inputs)
                    emit_input_hex(0, wire_buf, hint_wlen, 0);
                run_one_forked(wire_buf, hint_wlen, child_timeout, setup_in_child,
                               enable_usb_remote, per_exec_netns, 1, 0);
                ingest_captured_schema();
                /* Heal step lengths for any ops whose schema was first captured by the hint exec */
                int htot = prog_total_steps(&g_hint_prog);
                for (int si = 0; si < htot; si++) {
                    struct op_step *hst = get_prog_step_mut(&g_hint_prog, si);
                    if (hst && hst->op_id < MAX_OPS) {
                        uint16_t ml = g_op_schemas[hst->op_id].min_len;
                        if (ml > hst->len && ml <= MAX_OP_DATA) {
                            memset(hst->data + hst->len, 0, (size_t)(ml - hst->len));
                            hst->len = ml;
                        }
                        record_op_template(hst);
                    }
                }
                int ht1 = 0, ht2 = 0;
                count_run_unique_pcs(&ht1, &ht2);
                int hnew1 = 0, hnew2 = 0;
                merge_run_coverage(&hnew1, &hnew2);
                if (in_probe_mode && g_t1_pc_count > 0)
                    in_probe_mode = 0;
                record_prog_attribution(&g_hint_prog, hnew1, hnew2);
                hint_wlen = serialize_prog(&g_hint_prog, wire_buf, sizeof(wire_buf));
                int cid_h = add_corpus_prog(&g_hint_prog, ht1 > 0 || hnew1 > 0, ht1, ht2,
                                            wire_buf, hint_wlen, corpus_dir);
                if (cid_h >= 0 && ht1 > 0 && hnew1 > 0) {
                    probe_field_ablation(cid_h, child_timeout, setup_in_child,
                                         enable_usb_remote, per_exec_netns, max_ablation_sec, corpus_dir, trace_inputs);
                }
            }
        }
    }

    int total_schema_fields = 0;
    for (int op = 0; op < MAX_OPS; op++)
        total_schema_fields += g_op_schemas[op].n_fields;
    int eff_max_budget = max_budget_sec;
    if (min_execs > 0 && eff_max_budget <= budget_sec)
        eff_max_budget = (budget_sec * 3 > 300) ? (budget_sec * 3) : 300;
    char hint_desc[96];
    format_hint_summary(hint_desc, sizeof(hint_desc));
    printf("[FUZZ] exec=0 corpus=%d tier1_pcs=%u tier2_pcs=%u ops=%d schema_fields=%d dict=%zu(+%d) netns=%d fault_inject=%d race_focus=%d hint=%s min_execs=%llu max_budget=%d rate=0.0/s\n",
           g_corpus_n, g_t1_pc_count, g_t2_pc_count, g_n_ops, total_schema_fields,
           g_dict_n, dict_added, enable_netns, g_enable_fault_inject, g_race_focus,
           hint_desc, (unsigned long long)min_execs, eff_max_budget);

    double t_start = now_sec();
    double t_last_gain = t_start;
    uint64_t execs_since_gain = 0;
    const char *stop_reason = "MAX_EXECS";
    uint64_t exec_id = 0;
    uint64_t execs_done = 0;
    int fault_sweeps_done = 0;
    int fault_sweep_next = 0; /* 1..40 when sweeping */
    int fault_sweep_cid = 0;

    for (exec_id = 1; exec_id <= max_execs; exec_id++) {
        double now = now_sec();
        double elapsed = now - t_start;
        if (in_probe_mode) {
            if (g_t1_pc_count > 0) {
                in_probe_mode = 0;
                printf("[FUZZ] PROMOTED_TO_FULL_BUDGET exec=%llu elapsed=%.2f tier1_pcs=%u tier2_pcs=%u\n",
                       (unsigned long long)execs_done, elapsed, g_t1_pc_count, g_t2_pc_count);
            } else if (elapsed >= (double)probe_budget_sec) {
                stop_reason = "PROBE_NO_TARGET";
                break;
            }
        }
        if (eff_max_budget > 0 && elapsed >= (double)eff_max_budget) {
            stop_reason = (min_execs > 0 && execs_done < min_execs) ? "MAX_BUDGET_LOW_RATE" : "BUDGET";
            break;
        }
        if (budget_sec > 0 && elapsed >= (double)budget_sec &&
            (min_execs == 0 || execs_done >= min_execs)) {
            stop_reason = "BUDGET";
            break;
        }
        if (!in_probe_mode && stagnate_execs > 0 && execs_done >= min_execs &&
            execs_since_gain >= stagnate_execs &&
            (stagnate_sec <= 0 || (now - t_last_gain) >= (double)stagnate_sec)) {
            stop_reason = "STAGNATED";
            break;
        }

        /* Trigger deterministic /proc/self/fail-nth sweep (1..40) on best Tier-1 seed
         * shortly after reaching Tier-1 or upon stagnation (max 3 sweeps/run). */
        if (g_enable_fault_inject && fault_sweep_next == 0 && fault_sweeps_done < 3 &&
            g_t1_pc_count > 0 && (exec_id == 25 || (execs_since_gain == 120 && fault_sweeps_done < 3))) {
            int best_cid = 0;
            for (int c = 1; c < g_corpus_n; c++) {
                if (g_corpus[c].prog.fail_nth == 0 &&
                    (g_corpus[c].run_t1_uniq > g_corpus[best_cid].run_t1_uniq ||
                     (g_corpus[c].run_t1_uniq == g_corpus[best_cid].run_t1_uniq &&
                      g_corpus[c].run_t2_uniq > g_corpus[best_cid].run_t2_uniq)))
                    best_cid = c;
            }
            fault_sweep_cid = best_cid;
            fault_sweep_next = 1;
            fault_sweeps_done++;
        }

        struct prog_seed cand;
        if (fault_sweep_next > 0 && fault_sweep_cid < g_corpus_n) {
            cand = g_corpus[fault_sweep_cid].prog;
            cand.fail_nth = (uint16_t)fault_sweep_next;
            fault_sweep_next++;
            if (fault_sweep_next > 40)
                fault_sweep_next = 0;
        } else {
            mutate_prog(&cand, execs_since_gain);
        }

        size_t wlen = serialize_prog(&cand, wire_buf, sizeof(wire_buf));
        if (wlen == 0)
            continue;
        if (trace_inputs)
            emit_input_hex(exec_id, wire_buf, wlen, cand.fail_nth);

        /* Capture schema lazily whenever an op has not reported fields yet */
        int need_cap = 0;
        if (cand.fail_nth == 0) {
            int tot_s = prog_total_steps(&cand);
            for (int s = 0; s < tot_s; s++) {
                struct op_step *st = get_prog_step_mut(&cand, s);
                if (st && st->op_id < MAX_OPS && g_op_schemas[st->op_id].n_fields == 0 &&
                    g_op_exec_seen[st->op_id] < 2) {
                    need_cap = 1;
                    break;
                }
            }
        }

        if (cand.mode == LA_MODE_RACE || cand.mode == LA_MODE_PREP_RACE)
            g_race_execs++;
        if (cand.fail_nth > 0)
            g_fault_execs++;

        run_one_forked(wire_buf, wlen, child_timeout, setup_in_child,
                       enable_usb_remote, per_exec_netns, need_cap, (int)cand.fail_nth);
        execs_done++;
        if (need_cap)
            ingest_captured_schema();

        int rt1 = 0, rt2 = 0;
        count_run_unique_pcs(&rt1, &rt2);
        int new_t1 = 0, new_t2 = 0;
        if (merge_run_coverage(&new_t1, &new_t2)) {
            if (cand.fail_nth > 0)
                g_fault_gains++;
            record_prog_attribution(&cand, new_t1, new_t2);
            int cid = add_corpus_prog(&cand, new_t1 > 0 || rt1 > 0, rt1, rt2,
                                      wire_buf, wlen, corpus_dir);
            if (cid >= 0 && new_t1 > 0 && rt1 > 0 && cand.fail_nth == 0) {
                probe_field_ablation(cid, child_timeout, setup_in_child,
                                     enable_usb_remote, per_exec_netns, max_ablation_sec, corpus_dir, trace_inputs);
            }

            if (new_t1 > 0 || (g_t1_pc_count > 0 && new_t2 > 0) || g_t1_pc_count == 0) {
                execs_since_gain = 0;
                t_last_gain = now_sec();
            } else {
                execs_since_gain++;
            }
            double dt = now_sec() - t_start;
            double rate = dt > 0.001 ? ((double)execs_done / dt) : 0.0;
            printf("[FUZZ] exec=%llu corpus=%d tier1_pcs=%u tier2_pcs=%u (+t1=%d +t2=%d) mode=%s fn=%u rate=%.1f/s\n",
                   (unsigned long long)execs_done, g_corpus_n, g_t1_pc_count, g_t2_pc_count,
                   new_t1, new_t2, mode_str(cand.mode), (unsigned)cand.fail_nth, rate);
        } else {
            execs_since_gain++;
            if ((execs_done % 250) == 0) {
                double dt = now_sec() - t_start;
                double rate = dt > 0.001 ? ((double)execs_done / dt) : 0.0;
                printf("[FUZZ] exec=%llu corpus=%d tier1_pcs=%u tier2_pcs=%u race=%llu fault=%llu rate=%.1f/s\n",
                       (unsigned long long)execs_done, g_corpus_n, g_t1_pc_count, g_t2_pc_count,
                       (unsigned long long)g_race_execs, (unsigned long long)g_fault_execs, rate);
            }
        }
    }

    double total_dt = now_sec() - t_start;
    double final_rate = total_dt > 0.001 ? ((double)execs_done / total_dt) : 0.0;
    save_pcs_file(pcs_out);
    emit_semantic_reports();
    printf("[FUZZ_DONE] reason=%s execs=%llu elapsed=%.2f rate=%.1f tier1_pcs=%u tier2_pcs=%u corpus=%d race_execs=%llu fault_execs=%llu fault_gains=%llu hint_execs=%llu\n",
           stop_reason, (unsigned long long)execs_done, total_dt, final_rate,
           g_t1_pc_count, g_t2_pc_count, g_corpus_n,
           (unsigned long long)g_race_execs, (unsigned long long)g_fault_execs,
           (unsigned long long)g_fault_gains, (unsigned long long)g_hint_execs);

    free(loaded_seed);
    return 0;
}
