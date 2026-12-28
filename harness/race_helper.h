/*
 * race_helper.h — Layer 0 generic concurrency / race-condition helper.
 * Synchronizes two worker threads via pthread_barrier_t and collects per-thread KCOV.
 */
#ifndef LLM_ASSIST_RACE_HELPER_H
#define LLM_ASSIST_RACE_HELPER_H

#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include "kcov_harness.h"

typedef void (*la_race_fn_t)(void *arg, int round);

struct la_race_shared {
    pthread_barrier_t bar;
    la_race_fn_t fn_a;
    la_race_fn_t fn_b;
    void *arg;
    int rounds;
    volatile int abort_flag;
};

struct la_race_worker_arg {
    struct la_race_shared *shared;
    int is_b;
};

static inline void *la_race_worker_main(void *p) {
    struct la_race_worker_arg *wa = (struct la_race_worker_arg *)p;
    struct la_race_shared *s = wa->shared;
    la_race_fn_t fn = wa->is_b ? s->fn_b : s->fn_a;

    unsigned long *kbuf = NULL;
    int kfd = kcov_thread_enable(&kbuf);
    for (int r = 0; r < s->rounds; r++) {
        pthread_barrier_wait(&s->bar);
        if (__atomic_load_n(&s->abort_flag, __ATOMIC_ACQUIRE))
            break;
        if (fn)
            fn(s->arg, r);
        pthread_barrier_wait(&s->bar);
    }
    kcov_thread_disable(kfd, kbuf);
    return NULL;
}

/*
 * Run fn_a and fn_b concurrently for `rounds` barrier-synchronized iterations (with KCOV).
 * Returns 0 on success, -1 on failure.
 */
static inline int la_race_run(la_race_fn_t fn_a, la_race_fn_t fn_b, void *arg, int rounds) {
    if (rounds <= 0)
        rounds = 1;
    struct la_race_shared sh;
    memset(&sh, 0, sizeof(sh));
    sh.fn_a = fn_a;
    sh.fn_b = fn_b;
    sh.arg = arg;
    sh.rounds = rounds;
    if (pthread_barrier_init(&sh.bar, NULL, 2) != 0)
        return -1;

    struct la_race_worker_arg wa = { &sh, 0 };
    struct la_race_worker_arg wb = { &sh, 1 };
    pthread_t ta, tb;
    if (pthread_create(&ta, NULL, la_race_worker_main, &wa) != 0) {
        pthread_barrier_destroy(&sh.bar);
        return -1;
    }
    if (pthread_create(&tb, NULL, la_race_worker_main, &wb) != 0) {
        __atomic_store_n(&sh.abort_flag, 1, __ATOMIC_RELEASE);
        pthread_barrier_wait(&sh.bar);
        pthread_join(ta, NULL);
        pthread_barrier_destroy(&sh.bar);
        return -1;
    }
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);
    pthread_barrier_destroy(&sh.bar);
    return 0;
}

#endif /* LLM_ASSIST_RACE_HELPER_H */
