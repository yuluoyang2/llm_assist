/*
 * example_harness_template.c — Minimal reference harness showing the contract
 * expected by fast_mutator.c (no Syzkaller, no syzlang, zero-recompile mutation).
 *
 * Build check (compile-only, no VM needed):
 *   gcc -O1 -pthread -Wall -Werror -static -DLA_NO_KCOV_MAIN \
 *       -Illm_assist/harness -Illm_assist/fast_fuzz \
 *       llm_assist/fast_fuzz/example_harness_template.c \
 *       llm_assist/fast_fuzz/fast_mutator.c -o /tmp/test_fuzz_bin
 */
#include "la_fuzz_input.h"
#include "net_base.h"

static int g_sock = -1;

/* Optional one-time prerequisite setup (stays intact across mutations). */
int la_setup_env(void) {
    g_sock = socket(AF_INET, SOCK_DGRAM, 0);
    return (g_sock >= 0) ? 0 : -1;
}

/* Optional per-iteration cleanup called before forked child exits. */
void la_cleanup_iter(void) {
    /* Clean up any temporary kernel state created inside op_* here. */
}

/* Atomic operation 0: mutate scalar / range fields from byte stream (named slots). */
static void op_send_payload(la_in_t *in) {
    uint32_t flags_tbl[] = { 0, MSG_DONTWAIT, MSG_MORE };
    int flags = (int)LA_PICK(in, "send_flags", flags_tbl, 3);
    uint8_t payload[64];
    size_t n = LA_BYTES(in, "payload", payload, sizeof(payload));
    (void)flags;
    (void)n;
    (void)g_sock;
}

/* Atomic operation 1: stateful toggle / teardown candidate for sequence & race fuzzing. */
static void op_setsockopt_toggle(la_in_t *in) {
    int val = (int)LA_RANGE(in, "sndbuf", 0, 65536);
    if (g_sock >= 0)
        setsockopt(g_sock, SOL_SOCKET, SO_SNDBUF, &val, sizeof(val));
}

static const la_op_fn_t OPS[] = {
    op_send_payload,
    op_setsockopt_toggle,
};

/* Called on every fast-track mutation with a mutated byte buffer. */
void la_fuzz_one(const uint8_t *buf, size_t len) {
    la_in_t in = la_in_init(buf, len);
    la_run_ops(&in, OPS, sizeof(OPS) / sizeof(OPS[0]));
}

/* Initial reachable seed: sequential mode (hdr=0x02 -> 2 steps: op0, op1) + sample payload. */
const uint8_t LA_SEED_INIT[] = {
    0x02,       /* bit0=0 (seq), steps=2 */
    0x00, 0x01, /* op0, op1 */
    0x00, 0x04, 0x41, 0x42, 0x43, 0x44,
    0x00, 0x10, 0x00, 0x00,
};
const size_t LA_SEED_INIT_LEN = sizeof(LA_SEED_INIT);
