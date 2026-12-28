/*
 * la_fuzz_input.h — Structured per-op byte-stream input consumer, auto-captured
 * field schema hooks, and SEQ / RACE / PREP_RACE scheduler for standalone
 * Target-Scoped KCOV fast fuzzing.
 *
 * Harness contract (implement in poc.c / harness_fuzz.c):
 *   #include "la_fuzz_input.h"
 *   int  la_setup_env(void);                           // optional (weak default returns 0)
 *   void la_cleanup_iter(void);                        // optional (weak default no-op, called before _exit)
 *   void la_fuzz_one(const uint8_t *buf, size_t len);  // consumes buf via la_in_t
 *   const uint8_t LA_SEED_INIT[] = { ... };            // initial reachable seed
 *   const size_t  LA_SEED_INIT_LEN = sizeof(LA_SEED_INIT);
 *
 * Prefer named macros (LA_U8, LA_BOOL, LA_U16, LA_U32, LA_U64, LA_RANGE, LA_PICK, LA_BYTES)
 * so fast_mutator automatically captures each op's field schema (type, offset, range, table)
 * for typed field-level mutation, field-level ROUTING/SEMANTIC ablation, and race-faithful
 * Top-2 seed traces — with zero boilerplate structs or offsetof tables!
 */
#ifndef LLM_ASSIST_LA_FUZZ_INPUT_H
#define LLM_ASSIST_LA_FUZZ_INPUT_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Field type tags shared with fast_mutator.c */
#define LA_FT_U8    1
#define LA_FT_BOOL  2
#define LA_FT_U16   3
#define LA_FT_U32   4
#define LA_FT_U64   5
#define LA_FT_RANGE 6
#define LA_FT_PICK  7
#define LA_FT_BYTES 8

/* Program execution modes shared with fast_mutator.c */
#define LA_MODE_SEQ       0
#define LA_MODE_RACE      1
#define LA_MODE_PREP_RACE 2

/* Framed structured packet magic ("LAP1") */
#define LA_WIRE_MAGIC0 0x4c
#define LA_WIRE_MAGIC1 0x41
#define LA_WIRE_MAGIC2 0x50
#define LA_WIRE_MAGIC3 0x31

/* Hooks provided by fast_mutator.c (weak defaults allow standalone compile checks). */
extern void la_fast_kcov_collect_buf(const unsigned long *buf, unsigned long n);
extern void la_fast_note_op(int op_idx, int is_race) __attribute__((weak));
extern void la_fast_note_run_ops(int n_ops, uint8_t mode) __attribute__((weak));
extern void la_fast_note_init_step(int step_pos, int op_id, size_t start_off, size_t end_off,
                                   int role, uint8_t rounds, uint8_t jitter_a, uint8_t jitter_b) __attribute__((weak));
extern void la_fast_note_field(int op_id, const char *name, uint8_t ftype,
                               uint16_t rel_off, uint16_t size,
                               uint64_t lo, uint64_t hi,
                               const uint32_t *table, uint8_t ntable) __attribute__((weak));
extern int g_la_capture_schema;

#ifndef LA_KCOV_THREAD_COLLECT
#define LA_KCOV_THREAD_COLLECT(buf, n) la_fast_kcov_collect_buf((buf), (n))
#endif
#ifndef LA_NO_KCOV_MAIN
#define LA_NO_KCOV_MAIN 1
#endif

#include "kcov_harness.h"

/* ---- Layer 1: Structured byte-stream consumption primitives ---- */

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    size_t base_off;    /* start offset of current op inside buf (0 in LAP1 framed mode) */
    size_t logical_pos; /* monotonic per-op byte offset even past end of short LA_SEED_INIT */
    int cur_op_id;      /* op index owning this slice (0 in direct single-op mode) */
} la_in_t;

static inline la_in_t la_in_init(const uint8_t *buf, size_t len) {
    la_in_t in;
    in.buf = buf;
    in.len = len;
    in.pos = 0;
    in.base_off = 0;
    in.logical_pos = 0;
    in.cur_op_id = 0;
    return in;
}

static inline size_t la_in_remaining(const la_in_t *in) {
    return (in && in->pos < in->len) ? (in->len - in->pos) : 0;
}

static inline uint8_t la_u8(la_in_t *in) {
    if (!in)
        return 0;
    in->logical_pos++;
    if (!in->buf || in->pos >= in->len)
        return 0;
    return in->buf[in->pos++];
}

static inline int la_bool(la_in_t *in) {
    return (la_u8(in) & 1) != 0;
}

static inline uint16_t la_u16(la_in_t *in) {
    uint16_t lo = la_u8(in);
    uint16_t hi = la_u8(in);
    return (uint16_t)(lo | (hi << 8));
}

static inline uint32_t la_u32(la_in_t *in) {
    uint32_t b0 = la_u8(in);
    uint32_t b1 = la_u8(in);
    uint32_t b2 = la_u8(in);
    uint32_t b3 = la_u8(in);
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
}

static inline uint64_t la_u64(la_in_t *in) {
    uint64_t lo = la_u32(in);
    uint64_t hi = la_u32(in);
    return lo | (hi << 32);
}

static inline uint32_t la_range_u32(la_in_t *in, uint32_t lo, uint32_t hi) {
    if (lo >= hi)
        return lo;
    uint32_t v = la_u32(in);
    uint64_t span = (uint64_t)hi - (uint64_t)lo + 1ULL;
    return (uint32_t)(lo + (v % span));
}

static inline uint64_t la_range_u64(la_in_t *in, uint64_t lo, uint64_t hi) {
    if (lo >= hi)
        return lo;
    uint64_t v = la_u64(in);
    uint64_t span = hi - lo;
    if (span == UINT64_MAX)
        return v;
    return lo + (v % (span + 1ULL));
}

static inline uint32_t la_pick_u32(la_in_t *in, const uint32_t *table, size_t n) {
    if (!table || n == 0)
        return 0;
    return table[la_u8(in) % n];
}

/* Consume variable-length bytes (1-byte length hint capped at max_len). */
static inline size_t la_bytes(la_in_t *in, void *dst, size_t max_len) {
    if (!dst || max_len == 0)
        return 0;
    size_t want = la_u8(in);
    if (want > max_len)
        want = max_len;
    size_t rem = la_in_remaining(in);
    if (want > rem)
        want = rem;
    if (want > 0) {
        memcpy(dst, in->buf + in->pos, want);
        in->pos += want;
        in->logical_pos += want;
    }
    return want;
}

/* Consume exact_len bytes (zero-padded if input runs short). */
static inline void la_bytes_exact(la_in_t *in, void *dst, size_t exact_len) {
    if (!dst || exact_len == 0)
        return;
    memset(dst, 0, exact_len);
    size_t rem = la_in_remaining(in);
    size_t take = rem < exact_len ? rem : exact_len;
    if (take > 0) {
        memcpy(dst, in->buf + in->pos, take);
        in->pos += take;
    }
    if (in)
        in->logical_pos += exact_len;
}

/* ---- Named-slot wrappers (auto-capture schema on first run; zero overhead during fuzzing) ---- */

static inline uint16_t la_rel_off(const la_in_t *in) {
    if (!in)
        return 0;
    return (in->logical_pos > 0xffff) ? 0xffff : (uint16_t)in->logical_pos;
}

static inline uint8_t la_u8_n(la_in_t *in, const char *name) {
    uint16_t ro = la_rel_off(in);
    uint8_t v = la_u8(in);
    if (g_la_capture_schema && la_fast_note_field && in && name)
        la_fast_note_field(in->cur_op_id, name, LA_FT_U8, ro, 1, 0, 0xff, NULL, 0);
    return v;
}

static inline int la_bool_n(la_in_t *in, const char *name) {
    uint16_t ro = la_rel_off(in);
    int v = la_bool(in);
    if (g_la_capture_schema && la_fast_note_field && in && name)
        la_fast_note_field(in->cur_op_id, name, LA_FT_BOOL, ro, 1, 0, 1, NULL, 0);
    return v;
}

static inline uint16_t la_u16_n(la_in_t *in, const char *name) {
    uint16_t ro = la_rel_off(in);
    uint16_t v = la_u16(in);
    if (g_la_capture_schema && la_fast_note_field && in && name)
        la_fast_note_field(in->cur_op_id, name, LA_FT_U16, ro, 2, 0, 0xffff, NULL, 0);
    return v;
}

static inline uint32_t la_u32_n(la_in_t *in, const char *name) {
    uint16_t ro = la_rel_off(in);
    uint32_t v = la_u32(in);
    if (g_la_capture_schema && la_fast_note_field && in && name)
        la_fast_note_field(in->cur_op_id, name, LA_FT_U32, ro, 4, 0, 0xffffffffULL, NULL, 0);
    return v;
}

static inline uint64_t la_u64_n(la_in_t *in, const char *name) {
    uint16_t ro = la_rel_off(in);
    uint64_t v = la_u64(in);
    if (g_la_capture_schema && la_fast_note_field && in && name)
        la_fast_note_field(in->cur_op_id, name, LA_FT_U64, ro, 8, 0, UINT64_MAX, NULL, 0);
    return v;
}

static inline uint32_t la_range_u32_n(la_in_t *in, const char *name, uint32_t lo, uint32_t hi) {
    uint16_t ro = la_rel_off(in);
    uint32_t v = la_range_u32(in, lo, hi);
    if (g_la_capture_schema && la_fast_note_field && in && name)
        la_fast_note_field(in->cur_op_id, name, LA_FT_RANGE, ro, 4, lo, hi, NULL, 0);
    return v;
}

static inline uint32_t la_pick_u32_n(la_in_t *in, const char *name, const uint32_t *table, size_t n) {
    uint16_t ro = la_rel_off(in);
    uint32_t v = la_pick_u32(in, table, n);
    if (g_la_capture_schema && la_fast_note_field && in && name) {
        uint8_t nt = (n > 32) ? 32 : (uint8_t)n;
        la_fast_note_field(in->cur_op_id, name, LA_FT_PICK, ro, 1, 0, n ? (n - 1) : 0, table, nt);
    }
    return v;
}

static inline size_t la_bytes_n(la_in_t *in, const char *name, void *dst, size_t max_len) {
    uint16_t ro = la_rel_off(in);
    size_t n = la_bytes(in, dst, max_len);
    uint16_t sz = (uint16_t)(1 + n);
    if (g_la_capture_schema && la_fast_note_field && in && name)
        la_fast_note_field(in->cur_op_id, name, LA_FT_BYTES, ro, sz, 0,
                           (uint64_t)(max_len > 255 ? 255 : max_len), NULL, 0);
    return n;
}

#define LA_U8(in, name)                la_u8_n((in), (name))
#define LA_BOOL(in, name)              la_bool_n((in), (name))
#define LA_U16(in, name)               la_u16_n((in), (name))
#define LA_U32(in, name)               la_u32_n((in), (name))
#define LA_U64(in, name)               la_u64_n((in), (name))
#define LA_RANGE(in, name, lo, hi)     la_range_u32_n((in), (name), (lo), (hi))
#define LA_PICK(in, name, tbl, n)      la_pick_u32_n((in), (name), (tbl), (n))
#define LA_BYTES(in, name, dst, maxl)  la_bytes_n((in), (name), (dst), (maxl))

/* ---- Layer 2: Structured per-op SEQ / RACE / PREP_RACE scheduler ---- */

typedef void (*la_op_fn_t)(la_in_t *in);

struct la_op_race_ctx {
    pthread_barrier_t *bar;
    volatile int *abort_flag;
    la_op_fn_t fn;
    int op_id;
    const uint8_t *buf;
    size_t len;
    int rounds;
    unsigned int jitter_us;
};

static inline unsigned int la_jitter_code_to_us(unsigned int code) {
    if (code < 64U)
        return code;
    unsigned int k = code - 64U;
    if (k > 63U)
        k = 63U;
    /* Smooth quadratic sweep from 64 us (k=0) up to ~20 ms (k=63) to bridge
     * fast syscalls (close/ioctl) against slower USB/sysfs teardown paths. */
    return 64U + k * k * 5U;
}

static inline void *la_op_race_worker(void *arg) {
    struct la_op_race_ctx *ctx = (struct la_op_race_ctx *)arg;
    unsigned long *kbuf = NULL;
    int kfd = kcov_thread_enable(&kbuf);

    for (int r = 0; r < ctx->rounds; r++) {
        pthread_barrier_wait(ctx->bar);
        if (ctx->abort_flag && __atomic_load_n(ctx->abort_flag, __ATOMIC_ACQUIRE))
            break;
        if (ctx->jitter_us > 0) {
            if (ctx->jitter_us < 64) {
                for (volatile unsigned int sp = 0; sp < ctx->jitter_us * 64U; sp++) {}
            } else {
                usleep(la_jitter_code_to_us(ctx->jitter_us));
            }
        }
        la_in_t local = la_in_init(ctx->buf, ctx->len);
        local.cur_op_id = ctx->op_id;
        if (ctx->fn)
            ctx->fn(&local);
        pthread_barrier_wait(ctx->bar);
    }

    kcov_thread_disable(kfd, kbuf);
    return NULL;
}

static inline void la_exec_race_pair(const la_op_fn_t *ops, size_t n_ops,
                                     uint8_t idx_a, const uint8_t *buf_a, size_t len_a,
                                     uint8_t idx_b, const uint8_t *buf_b, size_t len_b,
                                     int rounds, uint8_t jitter_a, uint8_t jitter_b) {
    if (n_ops == 0)
        return;
    idx_a = (uint8_t)(idx_a % n_ops);
    idx_b = (uint8_t)(idx_b % n_ops);
    if (rounds < 1)
        rounds = 1;
    if (rounds > 16)
        rounds = 16;
    /* Cap rounds when using multi-ms skew so a single exec stays fast and avoids the 2s alarm. */
    if ((jitter_a >= 80 || jitter_b >= 80) && rounds > 4)
        rounds = 4;

    if (la_fast_note_op) {
        la_fast_note_op((int)idx_a, 1);
        la_fast_note_op((int)idx_b, 1);
    }

    pthread_barrier_t bar;
    if (pthread_barrier_init(&bar, NULL, 2) != 0)
        return;

    volatile int abort_flag = 0;
    struct la_op_race_ctx ca = { &bar, &abort_flag, ops[idx_a], (int)idx_a, buf_a, len_a, rounds, jitter_a };
    struct la_op_race_ctx cb = { &bar, &abort_flag, ops[idx_b], (int)idx_b, buf_b, len_b, rounds, jitter_b };
    pthread_t ta, tb;
    if (pthread_create(&ta, NULL, la_op_race_worker, &ca) == 0) {
        if (pthread_create(&tb, NULL, la_op_race_worker, &cb) == 0) {
            pthread_join(tb, NULL);
        } else {
            __atomic_store_n(&abort_flag, 1, __ATOMIC_RELEASE);
            pthread_barrier_wait(&bar);
        }
        pthread_join(ta, NULL);
    }
    pthread_barrier_destroy(&bar);
}

static inline int la_read_framed_step(la_in_t *in, size_t n_ops,
                                      uint8_t *out_op, const uint8_t **out_ptr, size_t *out_len) {
    if (la_in_remaining(in) < 3)
        return 0;
    uint8_t op = (uint8_t)(la_u8(in) % n_ops);
    uint16_t slen = la_u16(in);
    size_t rem = la_in_remaining(in);
    if (slen > rem)
        slen = (uint16_t)rem;
    *out_op = op;
    *out_ptr = (slen > 0) ? (in->buf + in->pos) : NULL;
    *out_len = slen;
    in->pos += slen;
    return 1;
}

/*
 * Decode either:
 *   (A) Framed "LAP1" structured packet produced by fast_mutator.c (each op gets its own
 *       isolated byte slice; supports SEQ, RACE, and PREP_RACE modes), OR
 *   (B) Legacy flat seed (LA_SEED_INIT written by hand): automatically lifts each step's
 *       consumed byte range into fast_mutator's structured prog_seed on exec=0!
 */
static inline void la_run_ops(la_in_t *in, const la_op_fn_t *ops, size_t n_ops) {
    if (!in || !ops || n_ops == 0)
        return;

    /* (A) Framed "LAP1" structured packet */
    if (la_in_remaining(in) >= 6 &&
        in->buf[in->pos] == LA_WIRE_MAGIC0 &&
        in->buf[in->pos + 1] == LA_WIRE_MAGIC1 &&
        in->buf[in->pos + 2] == LA_WIRE_MAGIC2 &&
        in->buf[in->pos + 3] == LA_WIRE_MAGIC3) {
        in->pos += 4;
        uint8_t mode = la_u8(in);
        if (mode > LA_MODE_PREP_RACE)
            mode = LA_MODE_SEQ;
        uint8_t n_steps = la_u8(in);
        if (n_steps > 6)
            n_steps = 6;
        if (la_fast_note_run_ops)
            la_fast_note_run_ops((int)n_ops, mode);

        /* Run sequential steps (all steps for SEQ; 1..2 prep steps for PREP_RACE) */
        for (uint8_t i = 0; i < n_steps; i++) {
            uint8_t op_id = 0;
            const uint8_t *sptr = NULL;
            size_t slen = 0;
            if (!la_read_framed_step(in, n_ops, &op_id, &sptr, &slen))
                break;
            if (la_fast_note_op)
                la_fast_note_op((int)op_id, 0);
            la_in_t sub = la_in_init(sptr, slen);
            sub.cur_op_id = (int)op_id;
            if (ops[op_id])
                ops[op_id](&sub);
        }

        if (mode == LA_MODE_RACE || mode == LA_MODE_PREP_RACE) {
            uint8_t rounds = (uint8_t)((la_u8(in) & 0x0f) + 1);
            uint8_t jitter_a = la_u8(in) & 0x7f;
            uint8_t jitter_b = la_u8(in) & 0x7f;
            uint8_t op_a = 0, op_b = 0;
            const uint8_t *ptr_a = NULL, *ptr_b = NULL;
            size_t len_a = 0, len_b = 0;
            if (la_read_framed_step(in, n_ops, &op_a, &ptr_a, &len_a) &&
                la_read_framed_step(in, n_ops, &op_b, &ptr_b, &len_b)) {
                la_exec_race_pair(ops, n_ops, op_a, ptr_a, len_a,
                                  op_b, ptr_b, len_b, rounds, jitter_a, jitter_b);
            }
        }
        return;
    }

    /* (B) Legacy flat seed format (hand-written LA_SEED_INIT) */
    uint8_t hdr = la_u8(in);
    int race_mode = (hdr & 0x01) != 0;

    if (!race_mode) {
        size_t steps = (size_t)(((hdr >> 1) & 0x07) % 6) + 1;
        uint8_t sels[6];
        for (size_t i = 0; i < steps; i++)
            sels[i] = (uint8_t)(la_u8(in) % n_ops);
        if (la_fast_note_run_ops)
            la_fast_note_run_ops((int)n_ops, LA_MODE_SEQ);

        for (size_t i = 0; i < steps; i++) {
            size_t s0 = in->pos;
            in->base_off = s0;
            in->logical_pos = 0;
            in->cur_op_id = (int)sels[i];
            if (la_fast_note_op)
                la_fast_note_op((int)sels[i], 0);
            if (ops[sels[i]])
                ops[sels[i]](in);
            size_t s1 = in->pos;
            if (g_la_capture_schema && la_fast_note_init_step)
                la_fast_note_init_step((int)i, (int)sels[i], s0, s1, 0, 0, 0, 0);
        }
        return;
    }

    uint8_t idx_a = (uint8_t)(la_u8(in) % n_ops);
    uint8_t idx_b = (uint8_t)(la_u8(in) % n_ops);
    uint8_t jitter_a = la_u8(in) & 0x3f;
    uint8_t jitter_b = la_u8(in) & 0x3f;
    uint8_t rounds = (uint8_t)(((hdr >> 4) & 0x03) + 1);
    if (la_fast_note_run_ops)
        la_fast_note_run_ops((int)n_ops, LA_MODE_RACE);

    size_t rem = la_in_remaining(in);
    size_t half = rem / 2;
    size_t s0_a = in->pos;
    size_t s1_a = in->pos + half;
    size_t s0_b = s1_a;
    size_t s1_b = in->len;
    const uint8_t *buf_a = rem > 0 ? (in->buf + s0_a) : NULL;
    const uint8_t *buf_b = (rem > half) ? (in->buf + s0_b) : NULL;
    in->pos = in->len;

    if (g_la_capture_schema && la_fast_note_init_step) {
        la_fast_note_init_step(0, (int)idx_a, s0_a, s1_a, 1, rounds, jitter_a, jitter_b);
        la_fast_note_init_step(1, (int)idx_b, s0_b, s1_b, 2, rounds, jitter_a, jitter_b);
    }

    la_exec_race_pair(ops, n_ops, idx_a, buf_a, half,
                      idx_b, buf_b, rem - half, rounds, jitter_a, jitter_b);
}

/* Harness entrypoints implemented by harness_fuzz.c / poc.c */
extern int la_setup_env(void) __attribute__((weak));
extern void la_cleanup_iter(void) __attribute__((weak));
extern void la_fuzz_one(const uint8_t *buf, size_t len);
extern const uint8_t LA_SEED_INIT[];
extern const size_t LA_SEED_INIT_LEN;

/*
 * Optional LLM-recommended execution plan (Scheme B: Dual-Track Scheduling).
 * Declare ONE of LA_HINT_SEQ / LA_HINT_RACE / LA_HINT_PREP_RACE at file scope
 * in poc.c to tell fast_mutator your primary hypothesized sequence or race pair.
 * fast_mutator will seed this plan automatically and split mutation energy
 * (~50% parameter/jitter/fail-nth sweep on the locked plan, ~50% free op/mode
 * exploration). Omit completely if you want 100% free scheduling.
 */
struct la_hint_plan {
    uint8_t enabled;
    uint8_t mode;      /* LA_MODE_SEQ, LA_MODE_RACE, LA_MODE_PREP_RACE */
    uint8_t n_steps;   /* SEQ: 1..6; RACE: 0; PREP_RACE: 1..2 */
    uint8_t steps[6];  /* op indices for SEQ or PREP steps */
    uint8_t race_a;    /* op index for thread A (RACE / PREP_RACE) */
    uint8_t race_b;    /* op index for thread B (RACE / PREP_RACE) */
    uint8_t rounds;    /* 0 -> auto (default 4) */
};

#define LA_NARGS_IMPL(_1, _2, _3, _4, _5, _6, N, ...) N
#define LA_NARGS(...) LA_NARGS_IMPL(__VA_ARGS__, 6, 5, 4, 3, 2, 1, 0)

#define LA_HINT_SEQ(...)                                                       \
    const struct la_hint_plan LA_HINT_PLAN = {                                 \
        .enabled = 1,                                                          \
        .mode = LA_MODE_SEQ,                                                   \
        .n_steps = (uint8_t)(LA_NARGS(__VA_ARGS__)),                           \
        .steps = { __VA_ARGS__ },                                              \
        .race_a = 0,                                                           \
        .race_b = 0,                                                           \
        .rounds = 0,                                                           \
    }

#define LA_HINT_RACE(op_a, op_b)                                               \
    const struct la_hint_plan LA_HINT_PLAN = {                                 \
        .enabled = 1,                                                          \
        .mode = LA_MODE_RACE,                                                  \
        .n_steps = 0,                                                          \
        .steps = { 0 },                                                        \
        .race_a = (uint8_t)(op_a),                                             \
        .race_b = (uint8_t)(op_b),                                             \
        .rounds = 4,                                                           \
    }

#define LA_HINT_PREP1_RACE(p0, op_a, op_b)                                     \
    const struct la_hint_plan LA_HINT_PLAN = {                                 \
        .enabled = 1,                                                          \
        .mode = LA_MODE_PREP_RACE,                                             \
        .n_steps = 1,                                                          \
        .steps = { (uint8_t)(p0) },                                            \
        .race_a = (uint8_t)(op_a),                                             \
        .race_b = (uint8_t)(op_b),                                             \
        .rounds = 4,                                                           \
    }

#define LA_HINT_PREP2_RACE(p0, p1, op_a, op_b)                                 \
    const struct la_hint_plan LA_HINT_PLAN = {                                 \
        .enabled = 1,                                                          \
        .mode = LA_MODE_PREP_RACE,                                             \
        .n_steps = 2,                                                          \
        .steps = { (uint8_t)(p0), (uint8_t)(p1) },                             \
        .race_a = (uint8_t)(op_a),                                             \
        .race_b = (uint8_t)(op_b),                                             \
        .rounds = 4,                                                           \
    }

#define LA_HINT_PREP_DISPATCH(_1, _2, _3, _4, NAME, ...) NAME
#define LA_HINT_PREP_RACE(...)                                                 \
    LA_HINT_PREP_DISPATCH(__VA_ARGS__, LA_HINT_PREP2_RACE, LA_HINT_PREP1_RACE)(__VA_ARGS__)

#endif /* LLM_ASSIST_LA_FUZZ_INPUT_H */
