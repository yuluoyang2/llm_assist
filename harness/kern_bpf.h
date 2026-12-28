/*
 * kern_bpf.h — Layer 2 derived primitive for kernel/bpf family.
 * Inherits kern_base.h. Provides Linux 6.6 aligned union la_bpf_attr, standard eBPF
 * instruction macros, and verifier-log printing wrapper.
 */
#ifndef LLM_ASSIST_KERN_BPF_H
#define LLM_ASSIST_KERN_BPF_H

#include "kern_base.h"
#include <linux/bpf.h>

#ifndef __NR_bpf
#define __NR_bpf 321
#endif

union la_bpf_attr {
    struct { /* BPF_MAP_CREATE */
        uint32_t map_type;
        uint32_t key_size;
        uint32_t value_size;
        uint32_t max_entries;
        uint32_t map_flags;
        uint32_t inner_map_fd;
        uint32_t numa_node;
        char     map_name[16];
        uint32_t map_ifindex;
        uint32_t btf_fd;
        uint32_t btf_key_type_id;
        uint32_t btf_value_type_id;
        uint32_t btf_vmlinux_value_type_id;
        uint64_t map_extra;
    };
    struct { /* BPF_MAP_*_ELEM */
        uint32_t map_fd;
        uint32_t _pad_elem;
        uint64_t key;
        union {
            uint64_t value;
            uint64_t next_key;
        };
        uint64_t flags;
    } elem;
    struct { /* BPF_PROG_LOAD */
        uint32_t prog_type;
        uint32_t insn_cnt;
        uint64_t insns;
        uint64_t license;
        uint32_t log_level;
        uint32_t log_size;
        uint64_t log_buf;
        uint32_t kern_version;
        uint32_t prog_flags;
        char     prog_name[16];
        uint32_t prog_ifindex;
        uint32_t expected_attach_type;
        uint32_t prog_btf_fd;
        uint32_t func_info_rec_size;
        uint64_t func_info;
        uint32_t func_info_cnt;
        uint32_t line_info_rec_size;
        uint64_t line_info;
        uint32_t line_info_cnt;
        uint32_t attach_btf_id;
        union {
            uint32_t attach_prog_fd;
            uint32_t attach_btf_obj_fd;
        };
        uint32_t core_relo_cnt;
        uint32_t _pad_relo;
        uint64_t fd_array;
        uint64_t core_relos;
        uint32_t core_relo_rec_size;
        uint32_t log_true_size;
    } prog;
    struct { /* BPF_RAW_TRACEPOINT_OPEN */
        uint64_t name;
        uint32_t prog_fd;
    } raw_tp;
    struct { /* BPF_BTF_LOAD */
        uint64_t btf;
        uint64_t btf_log_buf;
        uint32_t btf_size;
        uint32_t btf_log_size;
        uint32_t btf_log_level;
        uint32_t btf_log_true_size;
    } btf;
    struct { /* BPF_LINK_CREATE */
        uint32_t prog_fd;
        uint32_t target_fd;
        uint32_t attach_type;
        uint32_t flags;
        uint32_t target_btf_id;
        uint32_t _pad_link;
        uint64_t cookie;
    } link_create;
    uint8_t raw[160];
} __attribute__((aligned(8)));

#ifndef BPF_RAW_INSN
#define BPF_RAW_INSN(CODE, DST, SRC, OFF, IMM) \
    ((struct bpf_insn){ .code = (CODE), .dst_reg = (DST), .src_reg = (SRC), .off = (OFF), .imm = (IMM) })
#endif
#ifndef BPF_MOV64_IMM
#define BPF_MOV64_IMM(DST, IMM) BPF_RAW_INSN(BPF_ALU64 | BPF_MOV | BPF_K, DST, 0, 0, IMM)
#endif
#ifndef BPF_MOV64_REG
#define BPF_MOV64_REG(DST, SRC) BPF_RAW_INSN(BPF_ALU64 | BPF_MOV | BPF_X, DST, SRC, 0, 0)
#endif
#ifndef BPF_ALU64_IMM
#define BPF_ALU64_IMM(OP, DST, IMM) BPF_RAW_INSN(BPF_ALU64 | (OP) | BPF_K, DST, 0, 0, IMM)
#endif
#ifndef BPF_STX_MEM
#define BPF_STX_MEM(SIZE, DST, SRC, OFF) BPF_RAW_INSN(BPF_STX | (SIZE) | BPF_MEM, DST, SRC, OFF, 0)
#endif
#ifndef BPF_LDX_MEM
#define BPF_LDX_MEM(SIZE, DST, SRC, OFF) BPF_RAW_INSN(BPF_LDX | (SIZE) | BPF_MEM, DST, SRC, OFF, 0)
#endif
#ifndef BPF_LD_MAP_FD
#define BPF_LD_MAP_FD(DST, MAP_FD) \
    BPF_RAW_INSN(BPF_LD | BPF_DW | BPF_IMM, DST, 1 /* BPF_PSEUDO_MAP_FD */, 0, (int32_t)(MAP_FD)), \
    BPF_RAW_INSN(0, 0, 0, 0, 0)
#endif
#ifndef BPF_EMIT_CALL
#define BPF_EMIT_CALL(FUNC) BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, (int32_t)(FUNC))
#endif
#ifndef BPF_EXIT_INSN
#define BPF_EXIT_INSN() BPF_RAW_INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
#endif

static inline int la_sys_bpf(int cmd, union la_bpf_attr *attr, size_t size) {
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

static inline int la_bpf_prog_load(uint32_t prog_type, const struct bpf_insn *insns,
                                   uint32_t insn_cnt, uint32_t expected_attach_type) {
    static char vlog[8192];
    vlog[0] = '\0';
    union la_bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.prog.prog_type = prog_type;
    attr.prog.insn_cnt = insn_cnt;
    attr.prog.insns = (uint64_t)(uintptr_t)insns;
    attr.prog.license = (uint64_t)(uintptr_t)"GPL";
    attr.prog.expected_attach_type = expected_attach_type;
    attr.prog.log_level = 1;
    attr.prog.log_size = sizeof(vlog);
    attr.prog.log_buf = (uint64_t)(uintptr_t)vlog;
    int fd = la_sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr.prog));
    if (fd < 0 && vlog[0]) {
        fprintf(stdout, "[BPF_VERIFIER_LOG] %s\n", vlog);
        fflush(stdout);
    }
    return fd;
}

#endif /* LLM_ASSIST_KERN_BPF_H */
