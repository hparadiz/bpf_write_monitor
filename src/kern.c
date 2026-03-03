/* SPDX-License-Identifier: GPL-2.0 */
/*
 * kern.c – BPF kernel program for write monitoring.
 *
 * Hooks write/writev/pwrite64/sendto/sendmsg/sendmmsg/splice/sendfile
 * on monitored PIDs.  Propagates monitored set to fork children;
 * cleans up on exit.
 *
 * Compiled with (arch selected by Makefile via -D__TARGET_ARCH_<arch>):
 *   clang -O2 -target bpf -g -D__TARGET_ARCH_x86   -c -o kern.o kern.c  # x86-64
 *   clang -O2 -target bpf -g -D__TARGET_ARCH_arm64 -c -o kern.o kern.c  # aarch64
 *   clang -O2 -target bpf -g -D__TARGET_ARCH_arm   -c -o kern.o kern.c  # arm32
 *   clang -O2 -target bpf -g -D__TARGET_ARCH_riscv -c -o kern.o kern.c  # riscv64
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/* ── constants ───────────────────────────────────────────────── */

#define EVENT_WRITE   1
#define EVENT_EXEC    2

#define WRITE_MAX     4096

/* ── shared event structure ──────────────────────────────────── */

struct write_event {
    __u32 type;       /* EVENT_WRITE or EVENT_EXEC               */
    __u32 pid;        /* tgid (userspace PID)                    */
    __u32 tid;        /* kernel tid                              */
    __s32 fd;         /* 1 or 2                                  */
    __u64 timestamp;  /* ktime_get_ns()                          */
    __u32 data_len;   /* bytes valid in data[]                   */
    __u32 orig_len;   /* original write() count (may be larger)  */
    __u64 user_ptr;   /* userspace buffer address (first iovec)  */
    __u32 user_count; /* bytes at user_ptr (min(iov_len,4096))   */
    __u32 _pad;       /* explicit padding to 8-byte alignment    */
    char  comm[16];   /* process name at time of write           */
    char  data[WRITE_MAX];
};

/* ── maps ────────────────────────────────────────────────────── */

/* perf output — one slot per CPU */
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size,   sizeof(int));
    __uint(value_size, sizeof(int));
} events SEC(".maps");

/*
 * monitored_pids: key = tgid (u32), value = fd_mask (u8).
 * bit 0 = watch fd 1 (stdout), bit 1 = watch fd 2 (stderr).
 * Populated from userspace; propagated by fork tracepoint;
 * cleaned up by exit tracepoint.
 * max_entries resized at load time to match /proc/sys/kernel/pid_max.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key,   __u32);
    __type(value, __u8);
} monitored_pids SEC(".maps");

/*
 * self_pid: single-entry array (key=0) holding the PID of the
 * bpf_write_monitor process itself.  should_capture rejects it
 * unconditionally so our own stdout/stderr writes never re-enter
 * the perf buffer and cause an infinite feedback loop.
 * Set by userspace immediately after load, before any attach.
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key,   __u32);
    __type(value, __u32);
} self_pid SEC(".maps");

/*
 * write_probes_enabled: single-entry array (key=0), value is 1 when write
 * monitoring is active, 0 when dormant.
 *
 * This is checked first in should_capture() — before the self_pid lookup,
 * before the monitored_pids hash lookup, and before any memory copy.
 * When 0, every write/writev/sendto/sendmsg syscall returns in a single
 * array lookup with near-zero overhead.
 *
 * The write tracepoints are also dynamically attached/detached by userspace
 * around this flag, giving two independent layers of zero-overhead idle:
 *   1. Detached probes  — kernel has zero knowledge of the tracepoints.
 *   2. Flag == 0        — if a probe somehow fires, it exits immediately.
 *
 * Set to 1 by userspace after PIDs are registered and fork/exit/exec probes
 * are live; cleared back to 0 before write probe links are destroyed.
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key,   __u32);
    __type(value, __u8);
} write_probes_enabled SEC(".maps");

/*
 * Per-CPU scratch — avoids the 512-byte BPF stack limit for the
 * large write_event struct.
 */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key,   __u32);
    __type(value, struct write_event);
} scratch SEC(".maps");

/* ── helpers ─────────────────────────────────────────────────── */

/* Check mask and fd, return 1 if this write should be captured. */
static __always_inline int should_capture(__u32 pid, __u32 fd)
{
    /*
     * Fast path: bail out immediately if write monitoring is disabled.
     * This is a single BPF_MAP_TYPE_ARRAY lookup — O(1), no hash, no copy.
     * It fires before everything else so the cost when idle is minimal.
     */
    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&write_probes_enabled, &zero);
    if (!enabled || !*enabled) return 0;

    if (fd != 1 && fd != 2) return 0;

    /* Never capture writes from the monitor process itself — doing so
     * creates a feedback loop: our fwrite() → BPF event → handle_event
     * → fwrite() → … */
    __u32 *self = bpf_map_lookup_elem(&self_pid, &zero);
    if (self && *self && pid == *self) return 0;

    __u8 *mask = bpf_map_lookup_elem(&monitored_pids, &pid);
    if (!mask) return 0;
    if (fd == 1 && !(*mask & 1)) return 0;
    if (fd == 2 && !(*mask & 2)) return 0;
    return 1;
}

/* Fill common event fields from pid_tgid and fd. */
static __always_inline struct write_event *
get_scratch(__u64 pid_tgid, __u32 fd)
{
    __u32 zero = 0;
    struct write_event *ev = bpf_map_lookup_elem(&scratch, &zero);
    if (!ev) return 0;
    ev->type       = EVENT_WRITE;
    ev->pid        = (__u32)(pid_tgid >> 32);
    ev->tid        = (__u32)pid_tgid;
    ev->fd         = (__s32)fd;
    ev->timestamp  = bpf_ktime_get_ns();
    ev->data_len   = 0;
    ev->orig_len   = 0;
    ev->user_ptr   = 0;
    ev->user_count = 0;
    ev->_pad       = 0;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    return ev;
}

/* ── iovec helper types ──────────────────────────────────────── */

struct iovec_user {
    void          *iov_base;
    unsigned long  iov_len;
};

struct msghdr_user {
    void               *msg_name;
    int                 msg_namelen;
    struct iovec_user  *msg_iov;
    unsigned long       msg_iovlen;
    void               *msg_control;
    unsigned long       msg_controllen;
    unsigned int        msg_flags;
};

/* ── tracepoint argument structs ─────────────────────────────── */

struct tp_write_args {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    int            __syscall_nr;
    unsigned long  fd;
    unsigned long  buf;
    unsigned long  count;
};

struct tp_pwrite64_args {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    int            __syscall_nr;
    unsigned long  fd;
    unsigned long  buf;
    unsigned long  count;
    unsigned long  pos;
};

struct tp_writev_args {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    int            __syscall_nr;
    unsigned long  fd;
    unsigned long  iov;
    unsigned long  iovcnt;
};

struct tp_sendto_args {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    int            __syscall_nr;
    unsigned long  fd;
    unsigned long  buff;
    unsigned long  len;
    unsigned long  flags;
    unsigned long  addr;
    unsigned long  addrlen;
};

struct tp_sendmsg_args {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    int            __syscall_nr;
    unsigned long  fd;
    unsigned long  msg;
    unsigned long  flags;
};

struct tp_fork_args {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    char           parent_comm[16];
    __u32          parent_pid;
    char           child_comm[16];
    __u32          child_pid;
};

struct tp_exit_args {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    char           comm[16];
    __s32          pid;
    int            prio;
};

struct tp_exec_args {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    __u32          __data_loc_filename;
    __u32          pid;
    __u32          old_pid;
};

/* ── write() ─────────────────────────────────────────────────── */

SEC("tracepoint/syscalls/sys_enter_write")
int tp_enter_write(struct tp_write_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);
    __u32 fd  = (__u32)ctx->fd;

    if (!should_capture(pid, fd)) return 0;

    struct write_event *ev = get_scratch(pid_tgid, fd);
    if (!ev) return 0;

    unsigned long cnt = ctx->count;
    ev->orig_len   = (__u32)(cnt > 0xffffffff ? 0xffffffff : cnt);
    ev->user_ptr   = (__u64)ctx->buf;
    ev->user_count = (__u32)(cnt > WRITE_MAX ? WRITE_MAX : cnt);

    __u32 to_copy = ev->user_count;
    if (to_copy > 0) {
        int r = bpf_probe_read_user(ev->data, to_copy, (void *)ctx->buf);
        ev->data_len = (r == 0) ? to_copy : 0;
    }

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                          ev, sizeof(*ev));
    return 0;
}

/* ── pwrite64() ──────────────────────────────────────────── */

SEC("tracepoint/syscalls/sys_enter_pwrite64")
int tp_enter_pwrite64(struct tp_pwrite64_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);
    __u32 fd  = (__u32)ctx->fd;

    if (!should_capture(pid, fd)) return 0;

    struct write_event *ev = get_scratch(pid_tgid, fd);
    if (!ev) return 0;

    unsigned long cnt = ctx->count;
    ev->orig_len   = (__u32)(cnt > 0xffffffff ? 0xffffffff : cnt);
    ev->user_ptr   = (__u64)ctx->buf;
    ev->user_count = (__u32)(cnt > WRITE_MAX ? WRITE_MAX : cnt);

    __u32 to_copy = ev->user_count;
    if (to_copy > 0) {
        int r = bpf_probe_read_user(ev->data, to_copy, (void *)ctx->buf);
        ev->data_len = (r == 0) ? to_copy : 0;
    }

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                          ev, sizeof(*ev));
    return 0;
}

/* ── writev() ────────────────────────────────────────────── */

SEC("tracepoint/syscalls/sys_enter_writev")
int tp_enter_writev(struct tp_writev_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);
    __u32 fd  = (__u32)ctx->fd;

    if (!should_capture(pid, fd)) return 0;
    if (!ctx->iov || ctx->iovcnt == 0) return 0;

    struct write_event *ev = get_scratch(pid_tgid, fd);
    if (!ev) return 0;

    unsigned long iovcnt = ctx->iovcnt;
    if (iovcnt > 16) iovcnt = 16;

    /*
     * Iterate all iovecs to sum orig_len.  Capture data only from iovec[0]
     * into ev->data — variable-offset packing across iovecs cannot be
     * proved safe by the BPF verifier (the pointer arithmetic trips the
     * map-value bounds check).  iovec[0] covers the common case (most
     * writev callers put all content in a single scatter-gather element).
     *
     * user_ptr/user_count also reference iovec[0] for the userspace
     * fallback path.
     */
    __u32 copied = 0;
    for (unsigned long i = 0; i < 16; i++) {
        if (i >= iovcnt) break;
        struct iovec_user iov;
        if (bpf_probe_read_user(&iov, sizeof(iov),
                (const void *)(ctx->iov + i * sizeof(iov))) != 0)
            break;
        if (!iov.iov_base || iov.iov_len == 0) continue;
        ev->orig_len += (__u32)iov.iov_len;
        if (i == 0) {
            ev->user_ptr   = (__u64)iov.iov_base;
            __u32 take = (__u32)(iov.iov_len > WRITE_MAX ? WRITE_MAX : iov.iov_len);
            ev->user_count = take;
            if (take > 0 &&
                bpf_probe_read_user(ev->data, take, iov.iov_base) == 0)
                copied = take;
        }
    }

    if (copied == 0) return 0;
    ev->data_len = copied;

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                          ev, sizeof(*ev));
    return 0;
}

/* ── sendto() ────────────────────────────────────────────────── */

SEC("tracepoint/syscalls/sys_enter_sendto")
int tp_enter_sendto(struct tp_sendto_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);
    __u32 fd  = (__u32)ctx->fd;

    if (!should_capture(pid, fd)) return 0;

    struct write_event *ev = get_scratch(pid_tgid, fd);
    if (!ev) return 0;

    unsigned long cnt = ctx->len;
    ev->orig_len   = (__u32)(cnt > 0xffffffff ? 0xffffffff : cnt);
    ev->user_ptr   = (__u64)ctx->buff;
    ev->user_count = (__u32)(cnt > WRITE_MAX ? WRITE_MAX : cnt);

    __u32 to_copy = ev->user_count;
    if (to_copy > 0) {
        int r = bpf_probe_read_user(ev->data, to_copy, (void *)ctx->buff);
        ev->data_len = (r == 0) ? to_copy : 0;
    }

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                          ev, sizeof(*ev));
    return 0;
}

/* ── sendmsg() ───────────────────────────────────────────── */

SEC("tracepoint/syscalls/sys_enter_sendmsg")
int tp_enter_sendmsg(struct tp_sendmsg_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);
    __u32 fd  = (__u32)ctx->fd;

    if (!should_capture(pid, fd)) return 0;

    struct msghdr_user msgh;
    if (bpf_probe_read_user(&msgh, sizeof(msgh), (void *)ctx->msg) != 0)
        return 0;
    if (!msgh.msg_iov || msgh.msg_iovlen == 0) return 0;

    struct write_event *ev = get_scratch(pid_tgid, fd);
    if (!ev) return 0;

    unsigned long iovcnt = msgh.msg_iovlen;
    if (iovcnt > 16) iovcnt = 16;

    /* Iterate all iovecs for orig_len; capture data from iovec[0] only. */
    __u32 copied = 0;
    for (unsigned long i = 0; i < 16; i++) {
        if (i >= iovcnt) break;
        struct iovec_user iov;
        if (bpf_probe_read_user(&iov, sizeof(iov),
                (const void *)((unsigned long)msgh.msg_iov + i * sizeof(iov))) != 0)
            break;
        if (!iov.iov_base || iov.iov_len == 0) continue;
        ev->orig_len += (__u32)iov.iov_len;
        if (i == 0) {
            ev->user_ptr   = (__u64)iov.iov_base;
            __u32 take = (__u32)(iov.iov_len > WRITE_MAX ? WRITE_MAX : iov.iov_len);
            ev->user_count = take;
            if (take > 0 &&
                bpf_probe_read_user(ev->data, take, iov.iov_base) == 0)
                copied = take;
        }
    }

    if (copied == 0) return 0;
    ev->data_len = copied;

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                          ev, sizeof(*ev));
    return 0;
}

/* ── sendmmsg() ──────────────────────────────────────────── */

/*
 * struct mmsghdr: { struct msghdr msg_hdr; unsigned int msg_len; }
 * We only need msg_hdr which is the first member.
 */
struct tp_sendmmsg_args {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    int            __syscall_nr;
    unsigned long  fd;
    unsigned long  mmsg;   /* struct mmsghdr __user * */
    unsigned long  vlen;
    unsigned long  flags;
};

SEC("tracepoint/syscalls/sys_enter_sendmmsg")
int tp_enter_sendmmsg(struct tp_sendmmsg_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);
    __u32 fd  = (__u32)ctx->fd;

    if (!should_capture(pid, fd)) return 0;
    if (!ctx->mmsg || ctx->vlen == 0) return 0;

    /*
     * Read the first mmsghdr's embedded msghdr.  mmsghdr layout:
     *   struct msghdr msg_hdr;   // offset 0
     *   unsigned int  msg_len;   // after msg_hdr
     * We only need msg_hdr so reading sizeof(msghdr_user) is sufficient.
     */
    struct msghdr_user msgh;
    if (bpf_probe_read_user(&msgh, sizeof(msgh), (void *)ctx->mmsg) != 0)
        return 0;
    if (!msgh.msg_iov || msgh.msg_iovlen == 0) return 0;

    struct write_event *ev = get_scratch(pid_tgid, fd);
    if (!ev) return 0;

    unsigned long iovcnt = msgh.msg_iovlen;
    if (iovcnt > 16) iovcnt = 16;

    /* Iterate all iovecs for orig_len; capture data from iovec[0] only. */
    __u32 copied = 0;
    for (unsigned long i = 0; i < 16; i++) {
        if (i >= iovcnt) break;
        struct iovec_user iov;
        if (bpf_probe_read_user(&iov, sizeof(iov),
                (const void *)((unsigned long)msgh.msg_iov + i * sizeof(iov))) != 0)
            break;
        if (!iov.iov_base || iov.iov_len == 0) continue;
        ev->orig_len += (__u32)iov.iov_len;
        if (i == 0) {
            ev->user_ptr   = (__u64)iov.iov_base;
            __u32 take = (__u32)(iov.iov_len > WRITE_MAX ? WRITE_MAX : iov.iov_len);
            ev->user_count = take;
            if (take > 0 &&
                bpf_probe_read_user(ev->data, take, iov.iov_base) == 0)
                copied = take;
        }
    }

    if (copied == 0) return 0;
    ev->data_len = copied;

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                          ev, sizeof(*ev));
    return 0;
}

/* ── splice() ─────────────────────────────────────────────── */

/*
 * splice() transfers data between a pipe and an fd without copying through
 * userspace, so there is no userspace buffer to read.  We emit a zero-payload
 * event so userspace can at least account for the byte count.
 */
struct tp_splice_args {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    int            __syscall_nr;
    int            fd_in;
    unsigned long  off_in;   /* loff_t __user * */
    int            fd_out;
    unsigned long  off_out;  /* loff_t __user * */
    unsigned long  len;
    unsigned int   flags;
};

SEC("tracepoint/syscalls/sys_enter_splice")
int tp_enter_splice(struct tp_splice_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);
    __u32 fd  = (__u32)ctx->fd_out;

    if (!should_capture(pid, fd)) return 0;

    struct write_event *ev = get_scratch(pid_tgid, fd);
    if (!ev) return 0;

    unsigned long cnt = ctx->len;
    ev->orig_len  = (__u32)(cnt > 0xffffffff ? 0xffffffff : cnt);
    ev->data_len  = 0;  /* no userspace buffer to read */
    ev->user_ptr  = 0;
    ev->user_count = 0;

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                          ev, sizeof(*ev));
    return 0;
}

/* ── sendfile() ──────────────────────────────────────────── */

/*
 * sendfile64() copies between two fds in-kernel.  Like splice, there is
 * no userspace buffer, so we emit a zero-payload accounting event.
 */
struct tp_sendfile_args {
    unsigned short common_type;
    unsigned char  common_flags;
    unsigned char  common_preempt_count;
    int            common_pid;
    int            __syscall_nr;
    int            out_fd;
    int            in_fd;
    unsigned long  offset;  /* loff_t __user * */
    unsigned long  count;
};

SEC("tracepoint/syscalls/sys_enter_sendfile64")
int tp_enter_sendfile(struct tp_sendfile_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);
    __u32 fd  = (__u32)ctx->out_fd;

    if (!should_capture(pid, fd)) return 0;

    struct write_event *ev = get_scratch(pid_tgid, fd);
    if (!ev) return 0;

    unsigned long cnt = ctx->count;
    ev->orig_len   = (__u32)(cnt > 0xffffffff ? 0xffffffff : cnt);
    ev->data_len   = 0;  /* kernel-only transfer, no userspace buffer */
    ev->user_ptr   = 0;
    ev->user_count = 0;

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                          ev, sizeof(*ev));
    return 0;
}

/* ── sched_process_fork: inherit monitored fds ───────────────── */

SEC("tracepoint/sched/sched_process_fork")
int tp_fork(struct tp_fork_args *ctx)
{
    __u32 parent = ctx->parent_pid;
    __u32 child  = ctx->child_pid;

    __u8 *mask = bpf_map_lookup_elem(&monitored_pids, &parent);
    if (!mask) return 0;

    __u8 val = *mask;
    bpf_map_update_elem(&monitored_pids, &child, &val, BPF_ANY);
    return 0;
}

/* ── sched_process_exit: remove dead PIDs ────────────────────── */

SEC("tracepoint/sched/sched_process_exit")
int tp_exit(struct tp_exit_args *ctx)
{
    /* Only remove on group-leader exit (pid == tgid). */
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    __u32 tid  = (__u32)(pid_tgid & 0xffffffff);
    if (tid != tgid) return 0;

    bpf_map_delete_elem(&monitored_pids, &tgid);
    return 0;
}

/* ── sched_process_exec: notify userspace of new image ───────── */

SEC("tracepoint/sched/sched_process_exec")
int tp_exec(struct tp_exec_args *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(pid_tgid >> 32);

    /*
     * Emit exec events unconditionally, not just for already-monitored PIDs.
     * A fork child that immediately calls execve may exec before the fork
     * tracepoint propagates its monitored_pids entry (zero-window in practice,
     * but emitting unconditionally lets userspace handle re-registration for
     * any PID that becomes relevant after exec, including orphan-stdout style
     * monitoring in the future).
     *
     * Use get_scratch() so that bpf_get_current_comm() fills ev->comm
     * correctly — the previous manual approach left comm uninitialised.
     */
    struct write_event *ev = get_scratch(pid_tgid, (__u32)-1);
    if (!ev) return 0;

    ev->type      = EVENT_EXEC;
    ev->fd        = -1;
    ev->data_len  = 0;
    ev->orig_len  = 0;

    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
                          ev, sizeof(*ev));
    return 0;
}

char _license[] SEC("license") = "GPL";
