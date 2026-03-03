/*
 * bpf_write_monitor — CLI tool to capture stdout/stderr writes from a process.
 *
 * Usage:
 *   sudo bpf_write_monitor --pid <PID> [options]
 *
 * Options:
 *   --pid <PID>                   PID to monitor (required)
 *   --stdout                      Capture fd 1 (stdout)  [default if neither specified]
 *   --stderr                      Capture fd 2 (stderr)
 *   --with-timestamp              Prefix each line with HH:MM:SS.mmm
 *   --with-origin-pid             Prefix each line with the writing PID
 *   --with-origin-process-name    Prefix each line with the process name
 *   --include-descendants         Also monitor all descendant processes
 *   --exclude-kernel              Skip writes from kernel threads (comm in brackets)
 *
 * Requires root / CAP_BPF + CAP_PERFMON.
 * Loads kern.o from the same directory as the binary.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <dirent.h>
#include <limits.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

/* ── wire format (must match kern.c) ─────────────────────────── */

#define EVENT_WRITE  1
#define EVENT_EXEC   2
#define WRITE_MAX    4096

struct write_event {
    uint32_t type;
    uint32_t pid;
    uint32_t tid;
    int32_t  fd;
    uint64_t timestamp;
    uint32_t data_len;
    uint32_t orig_len;
    uint64_t user_ptr;    /* first-buffer userspace address for fallback read */
    uint32_t user_count;  /* bytes at user_ptr, capped at WRITE_MAX          */
    uint32_t _pad;
    char     comm[16];
    char     data[WRITE_MAX];
};

/* ── configuration ───────────────────────────────────────────── */

typedef struct {
    pid_t  root_pid;
    int    watch_stdout;          /* capture fd 1 */
    int    watch_stderr;          /* capture fd 2 */
    int    with_timestamp;
    int    with_origin_pid;
    int    with_origin_name;
    int    include_descendants;
    int    exclude_kernel;
} config_t;

/* ── runtime state ───────────────────────────────────────────── */

typedef struct {
    struct bpf_object     *obj;
    /* Write syscall probes — attached AFTER PIDs are registered and
     * write_probes_enabled is set to 1; destroyed BEFORE the flag is cleared. */
    struct bpf_link       *link_write;
    struct bpf_link       *link_pwrite64;
    struct bpf_link       *link_writev;
    struct bpf_link       *link_sendto;
    struct bpf_link       *link_sendmsg;
    struct bpf_link       *link_sendmmsg;
    struct bpf_link       *link_splice;
    struct bpf_link       *link_sendfile;
    /* Lifecycle probes — attached before write probes, stay up for the
     * full session so fork/exit/exec are always tracked. */
    struct bpf_link       *link_fork;
    struct bpf_link       *link_exit;
    struct bpf_link       *link_exec;
    struct perf_buffer    *pb;
    int                    map_fd;       /* monitored_pids map fd */
    int                    enabled_fd;   /* write_probes_enabled map fd */
} state_t;

static volatile int g_running = 1;

/* ── signal handler ──────────────────────────────────────────── */

static void on_signal(int sig)
{
    (void)sig;
    g_running = 0;
}

/* ── /proc helpers ───────────────────────────────────────────── */

/* Read the comm name for a pid into name_out (max name_sz bytes). */
static void read_comm(pid_t pid, char *name_out, size_t name_sz)
{
    name_out[0] = '\0';
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/comm", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f) return;
    if (fgets(name_out, (int)name_sz, f)) {
        size_t l = strlen(name_out);
        if (l > 0 && name_out[l - 1] == '\n') name_out[l - 1] = '\0';
    }
    fclose(f);
}

/*
 * Build a flat list of every live PID from /proc, recording each one's PPid.
 * Returns a malloc'd array of {pid, ppid} pairs and sets *count.
 * Caller must free() the result.
 *
 * We scan /proc directly rather than using /proc/<pid>/task/<tid>/children
 * because:
 *   1. task/<tid>/children requires CONFIG_PROC_CHILDREN=y (often absent).
 *   2. It only lists children of ONE thread; multithreaded parents (like
 *      systemd/PID 1) have children under many task/<tid>/children files.
 */
typedef struct { pid_t pid; pid_t ppid; } pid_entry_t;

static pid_entry_t *read_all_pids(size_t *count)
{
    size_t cap = 1024, n = 0;
    pid_entry_t *arr = malloc(cap * sizeof(*arr));
    if (!arr) return NULL;

    DIR *d = opendir("/proc");
    if (!d) { free(arr); return NULL; }

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_type != DT_DIR && de->d_type != DT_UNKNOWN) continue;
        /* only numeric entries are PIDs */
        char *end;
        long v = strtol(de->d_name, &end, 10);
        if (*end != '\0' || v <= 0) continue;

        pid_t pid = (pid_t)v;
        pid_t ppid = 0;

        char path[64];
        snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        char line[64];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "PPid:\t", 6) == 0) {
                ppid = (pid_t)atoi(line + 6);
                break;
            }
        }
        fclose(f);

        if (n == cap) {
            cap *= 2;
            pid_entry_t *tmp = realloc(arr, cap * sizeof(*arr));
            if (!tmp) { free(arr); closedir(d); return NULL; }
            arr = tmp;
        }
        arr[n].pid  = pid;
        arr[n].ppid = ppid;
        n++;
    }
    closedir(d);
    *count = n;
    return arr;
}

/*
 * Register all descendants of `root` into the BPF map using an iterative
 * BFS (breadth-first) traversal over the pre-built flat pid table.
 *
 * A recursive implementation overflows the C stack on deep process trees
 * (e.g. monitoring PID 1 with hundreds of nesting levels).  The BFS queue
 * is heap-allocated and grows as needed, so depth is not a concern.
 */
static void subscribe_subtree(int map_fd, pid_t root, uint8_t fd_mask,
                               const pid_entry_t *pids, size_t count)
{
    /* BFS queue of PIDs whose children we still need to process. */
    size_t   q_cap  = 256;
    size_t   q_head = 0;
    size_t   q_tail = 0;
    pid_t   *q      = malloc(q_cap * sizeof(*q));
    if (!q) {
        fprintf(stderr, "bpf_write_monitor: warning: BFS queue alloc failed\n");
        return;
    }
    q[q_tail++] = root;

    while (q_head < q_tail) {
        pid_t parent = q[q_head++];
        for (size_t i = 0; i < count; i++) {
            if (pids[i].ppid != parent) continue;
            pid_t child    = pids[i].pid;
            uint32_t key   = (uint32_t)child;
            bpf_map_update_elem(map_fd, &key, &fd_mask, BPF_ANY);
            /* Enqueue child for its own children to be processed. */
            if (q_tail == q_cap) {
                q_cap *= 2;
                pid_t *tmp = realloc(q, q_cap * sizeof(*q));
                if (!tmp) {
                    fprintf(stderr, "bpf_write_monitor: warning: BFS queue realloc failed\n");
                    free(q);
                    return;
                }
                q = tmp;
            }
            q[q_tail++] = child;
        }
    }
    free(q);
}

static void subscribe_children(int map_fd, pid_t pid, uint8_t fd_mask)
{
    size_t count = 0;
    pid_entry_t *pids = read_all_pids(&count);
    if (!pids) {
        fprintf(stderr, "bpf_write_monitor: warning: failed to enumerate /proc\n");
        return;
    }
    subscribe_subtree(map_fd, pid, fd_mask, pids, count);
    free(pids);
}

/* ── BPF map registration ─────────────────────────────────────── */

static void register_pid(int map_fd, pid_t pid, uint8_t fd_mask)
{
    uint32_t key  = (uint32_t)pid;
    uint8_t  mask = fd_mask;
    int rc = bpf_map_update_elem(map_fd, &key, &mask, BPF_ANY);
    if (rc != 0)
        fprintf(stderr, "bpf_write_monitor: failed to register pid %d: %s\n",
                (int)pid, strerror(errno));
}

/* ── per-PID line buffer ─────────────────────────────────────── */

/* Forward declaration — print_line is defined after flush_buf below. */
static void print_line(const config_t *cfg, pid_t pid, int fd,
                       const char *comm, const char *line, size_t line_len);

/*
 * Each writing PID gets its own pair of partial-line tail buffers
 * (one for stdout, one for stderr).  Without this, interleaved writes
 * from concurrent descendants corrupt each other's output.
 */
typedef struct pid_buf {
    pid_t  pid;
    char   tail[2][WRITE_MAX + 1];  /* [0]=stdout [1]=stderr */
    size_t tail_len[2];
    struct pid_buf *next;
} pid_buf_t;

#define PID_BUF_BUCKETS 256
typedef struct {
    pid_buf_t *buckets[PID_BUF_BUCKETS];
} pid_buf_map_t;

static pid_buf_t *pid_buf_get(pid_buf_map_t *m, pid_t pid)
{
    unsigned int slot = (unsigned int)pid % PID_BUF_BUCKETS;
    for (pid_buf_t *b = m->buckets[slot]; b; b = b->next)
        if (b->pid == pid) return b;
    pid_buf_t *b = calloc(1, sizeof(*b));
    if (!b) return NULL;
    b->pid = pid;
    b->next = m->buckets[slot];
    m->buckets[slot] = b;
    return b;
}

static void pid_buf_flush_all(pid_buf_map_t *m, const config_t *cfg)
{
    for (int i = 0; i < PID_BUF_BUCKETS; i++) {
        for (pid_buf_t *b = m->buckets[i]; b; b = b->next) {
            for (int fd_idx = 0; fd_idx < 2; fd_idx++) {
                if (b->tail_len[fd_idx] > 0)
                    print_line(cfg, b->pid, fd_idx + 1, "",
                               b->tail[fd_idx], b->tail_len[fd_idx]);
            }
        }
    }
}

static void pid_buf_free(pid_buf_map_t *m)
{
    for (int i = 0; i < PID_BUF_BUCKETS; i++) {
        pid_buf_t *b = m->buckets[i];
        while (b) { pid_buf_t *next = b->next; free(b); b = next; }
        m->buckets[i] = NULL;
    }
}

/* ── perf buffer callback ─────────────────────────────────────── */

typedef struct {
    const config_t *cfg;
    int             map_fd;    /* monitored_pids map fd for exec re-register */
    pid_buf_map_t   bufs;
} cb_ctx_t;
/*
 * Strip ANSI / VT escape sequences and non-printable bytes from `in`.
 *
 * State machine:
 *   0  – ground (normal text)
 *   1  – saw ESC, waiting for the sequence introducer
 *   2  – inside CSI (ESC [) parameter/intermediate bytes, waiting for final
 *   3  – inside OSC (ESC ]), waiting for ST (ESC \ or BEL 0x07)
 *   4  – inside OSC string, saw ESC — waiting for \ to close ST
 *
 * Any other ESC+byte two-character sequence (SS2, SS3, RIS, etc.) is
 * consumed as a two-byte pair without emitting anything.
 *
 * Passes through: \n, \t, printable ASCII (0x20–0x7E).
 */
static size_t sanitise(const char *in, size_t in_len, char *out, size_t out_max)
{
    size_t out_len = 0;
    int    state   = 0;
    for (size_t i = 0; i < in_len && out_len < out_max; i++) {
        unsigned char ch = (unsigned char)in[i];
        switch (state) {
        case 0: /* ground */
            if (ch == 0x1B) { state = 1; break; }
            if (ch == '\n' || ch == '\t' || (ch >= 0x20 && ch <= 0x7E))
                out[out_len++] = (char)ch;
            break;
        case 1: /* ESC seen */
            if (ch == '[')       { state = 2; break; }  /* CSI */
            if (ch == ']')       { state = 3; break; }  /* OSC */
            /* All other two-byte ESC sequences (SS2=N, SS3=O, RIS=c, …)
             * are consumed as a two-byte pair; return to ground. */
            state = 0;
            break;
        case 2: /* inside CSI: param/intermediate bytes */
            /* Final byte: 0x40–0x7E ends the sequence. */
            if (ch >= 0x40 && ch <= 0x7E) state = 0;
            /* else parameter/intermediate bytes 0x20–0x3F — stay in state 2 */
            break;
        case 3: /* inside OSC string */
            if (ch == 0x07)  { state = 0; break; }  /* BEL terminates OSC */
            if (ch == 0x1B)  { state = 4; break; }  /* ESC may start ST */
            /* All other OSC content is consumed. */
            break;
        case 4: /* OSC + ESC: waiting for \ to complete ST */
            /* ESC \ is String Terminator; any other char restarts OSC body. */
            state = (ch == '\\') ? 0 : 3;
            break;
        }
    }
    return out_len;
}

/*
 * Print a prefix based on enabled options, then the line content.
 * line is not NUL-terminated; line_len is its length.
 */
static void print_line(const config_t *cfg, pid_t pid, int fd,
                        const char *comm,
                        const char *line, size_t line_len)
{
    int need_sep = 0;

    if (cfg->with_timestamp) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        struct tm tm_info;
        localtime_r(&ts.tv_sec, &tm_info);
        char ts_buf[32];
        int n = (int)strftime(ts_buf, sizeof(ts_buf), "%H:%M:%S", &tm_info);
        snprintf(ts_buf + n, sizeof(ts_buf) - (size_t)n, ".%03ld",
                 ts.tv_nsec / 1000000L);
        fputs(ts_buf, stdout);
        need_sep = 1;
    }

    if (cfg->with_origin_pid) {
        if (need_sep) fputc(' ', stdout);
        fprintf(stdout, "%d", (int)pid);
        need_sep = 1;
    }

    if (cfg->with_origin_name) {
        const char *name = (comm && comm[0]) ? comm : "?";
        if (need_sep) fputc(' ', stdout);
        fputs(name, stdout);
        need_sep = 1;
    }

    if (cfg->watch_stdout && cfg->watch_stderr) {
        /* show fd tag only when monitoring both */
        if (need_sep) fputc(' ', stdout);
        fputs(fd == 1 ? "stdout" : "stderr", stdout);
        need_sep = 1;
    }

    if (need_sep) fputs(": ", stdout);

    fwrite(line, 1, line_len, stdout);
    fputc('\n', stdout);
    fflush(stdout);
}

/*
 * Flush buffered partial lines for a given fd tail buffer,
 * splitting on newlines and printing each complete line.
 *
 * After draining all newline-terminated lines, if the incoming data
 * contained no newline at all (the entire write was a partial line with
 * nothing already buffered), flush the tail immediately rather than
 * holding it.  This covers short-lived processes that write once without
 * a trailing newline and then exit — without this their output would
 * only appear at Ctrl+C when pid_buf_flush_all runs.
 *
 * We still buffer across calls when prior tail bytes exist (start != tail
 * after the loop), because that means we're in the middle of assembling a
 * line spread across multiple write() syscalls and should wait for the \n.
 */
static void flush_buf(const config_t *cfg, pid_t pid, int fd,
                       const char *comm,
                       char *tail, size_t *tail_len,
                       const char *new_data, size_t new_len)
{
    size_t prior_len = *tail_len;

    /* Append new data to tail */
    size_t avail = WRITE_MAX - *tail_len;
    size_t to_copy = new_len < avail ? new_len : avail;
    memcpy(tail + *tail_len, new_data, to_copy);
    *tail_len += to_copy;

    /* Print all complete lines */
    char *start = tail;
    char *end   = tail + *tail_len;
    char *nl;
    while ((nl = memchr(start, '\n', (size_t)(end - start))) != NULL) {
        print_line(cfg, pid, fd, comm, start, (size_t)(nl - start));
        start = nl + 1;
    }

    /* Move remaining bytes to front */
    size_t remaining = (size_t)(end - start);
    if (remaining > 0 && start != tail)
        memmove(tail, start, remaining);
    *tail_len = remaining;

    /*
     * If there are leftover bytes AND there was nothing already buffered
     * before this call, the new data contained no newline at all.
     * Print and clear the tail immediately so short-lived writers aren't
     * silenced until the next write event (which may never come).
     */
    if (*tail_len > 0 && prior_len == 0) {
        print_line(cfg, pid, fd, comm, tail, *tail_len);
        *tail_len = 0;
    }
}

static void handle_event(void *ctx_ptr, int cpu, void *data, uint32_t size)
{
    (void)cpu;
    cb_ctx_t *ctx = ctx_ptr;
    const config_t *cfg = ctx->cfg;

    if (size < sizeof(struct write_event) - WRITE_MAX) return;

    const struct write_event *ev = data;

    /* ── exec event: re-register the PID so the new image is still watched ──
     *
     * kern.c now emits exec events unconditionally for all processes.  Only
     * insert into the map if this PID is actually one we care about:
     *   - the root pid itself, OR
     *   - a descendant (when --include-descendants is set).
     *
     * We do NOT guard this on include_descendants alone; the root PID must
     * always be re-confirmed after exec so monitoring survives execve().
     * For descendants we rely on the BPF fork tracepoint having already
     * inserted the child; the re-registration here is belt-and-suspenders.
     */
    if (ev->type == EVENT_EXEC) {
        if (ctx->map_fd >= 0) {
            uint32_t key     = ev->pid;
            uint8_t  fd_mask = 0;
            if (cfg->watch_stdout) fd_mask |= 1;
            if (cfg->watch_stderr) fd_mask |= 2;
            /* Only insert if the PID is already tracked or is the root. */
            uint8_t existing = 0;
            bool is_root     = ((pid_t)ev->pid == cfg->root_pid);
            bool is_tracked  = (bpf_map_lookup_elem(ctx->map_fd, &key, &existing) == 0);
            if (is_root || (cfg->include_descendants && is_tracked)) {
                bpf_map_update_elem(ctx->map_fd, &key, &fd_mask, BPF_ANY);
            }
        }
        return;
    }

    if (ev->type != EVENT_WRITE) return;

    pid_t pid = (pid_t)ev->pid;
    int   fd  = ev->fd;

    /* fd filter */
    if (fd == 1 && !cfg->watch_stdout) return;
    if (fd == 2 && !cfg->watch_stderr) return;

    /* kernel thread filter — use the comm captured in-kernel at write time,
     * so we never race against process exit.  A bracketed comm or an empty
     * comm (no userspace image) both indicate a kernel thread. */
    if (cfg->exclude_kernel) {
        const char *c = ev->comm;
        if (c[0] == '[' || c[0] == '\0') return;
    }

    /*
     * Determine data source.
     *
     * Primary path: BPF copied the data directly into ev->data (data_len > 0).
     *
     * Fallback path: bpf_probe_read_user failed (data_len == 0) but we know
     * orig_len > 0, meaning there are bytes to read.  We cannot recover the
     * exact userspace pointer from this event (kern.c does not yet include it
     * in the wire format), so this branch is a placeholder that skips the
     * event with a diagnostic.  When kern.c is extended to carry user_ptr,
     * the process_vm_readv call below can be filled in.
     *
     * If orig_len is also 0 the event carries no information; drop it.
     */
    char fallback_buf[WRITE_MAX];
    uint32_t effective_len = ev->data_len;
    const char *data_src   = ev->data;

    if (effective_len == 0) {
        if (ev->orig_len == 0) return;  /* truly empty write, nothing to show */

        if (ev->user_ptr != 0 && ev->user_count > 0) {
            /*
             * BPF bpf_probe_read_user failed (e.g. under memory pressure or
             * a VDSO page), but kern.c recorded the userspace pointer and
             * byte count.  Recover the data with process_vm_readv, which
             * reads directly from the target process's address space.
             */
            struct iovec local_iov  = { fallback_buf, ev->user_count };
            struct iovec remote_iov = { (void *)(uintptr_t)ev->user_ptr,
                                        ev->user_count };
            ssize_t n = process_vm_readv((pid_t)ev->pid,
                                         &local_iov,  1,
                                         &remote_iov, 1, 0);
            if (n > 0) {
                effective_len = (uint32_t)n;
                data_src      = fallback_buf;
            } else {
                /* process_vm_readv also failed — process likely already exited */
                return;
            }
        } else {
            /*
             * splice/sendfile kernel-only transfer: no userspace buffer.
             * Emit a synthetic accounting line so the byte count is visible.
             */
            if (ev->orig_len > 0) {
                char acct[64];
                int n = snprintf(acct, sizeof(acct),
                                 "[%u bytes via kernel transfer]", ev->orig_len);
                pid_buf_t *buf = pid_buf_get(&ctx->bufs, pid);
                if (!buf) return;
                int fd_idx = (fd == 2) ? 1 : 0;
                flush_buf(cfg, pid, fd, ev->comm,
                          buf->tail[fd_idx], &buf->tail_len[fd_idx],
                          acct, (size_t)(n > 0 ? n : 0));
                /* Force the line out immediately (no newline needed). */
                if (buf->tail_len[fd_idx] > 0) {
                    print_line(cfg, pid, fd, ev->comm,
                               buf->tail[fd_idx], buf->tail_len[fd_idx]);
                    buf->tail_len[fd_idx] = 0;
                }
            }
            return;
        }
    }

    /* sanitise */
    char clean[WRITE_MAX + 1];
    size_t clean_len = sanitise(data_src,
                                effective_len < WRITE_MAX ? effective_len : WRITE_MAX,
                                clean, WRITE_MAX);
    if (clean_len == 0) return;

    /* per-pid line buffer — prevents interleaved writes from different
     * descendants corrupting each other's partial output lines */
    pid_buf_t *buf = pid_buf_get(&ctx->bufs, pid);
    if (!buf) return;
    int fd_idx = (fd == 2) ? 1 : 0;
    flush_buf(cfg, pid, fd, ev->comm,
              buf->tail[fd_idx], &buf->tail_len[fd_idx],
              clean, clean_len);
}

static void handle_lost(void *ctx_ptr, int cpu, __u64 lost)
{
    (void)ctx_ptr; (void)cpu;
    fprintf(stderr, "bpf_write_monitor: lost %llu events\n",
            (unsigned long long)lost);
}

/* ── BPF object path ─────────────────────────────────────────── */

/* Resolve path to kern.o next to the executable, or in CWD. */
static int find_kern_obj(char *out, size_t out_sz)
{
    /* Try next to the binary */
    char self[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n > 0) {
        self[n] = '\0';
        char *slash = strrchr(self, '/');
        if (slash) {
            *(slash + 1) = '\0';
            /* Ensure there's room for "kern.o" (6 chars + NUL) */
            size_t dir_len = strlen(self);
            if (dir_len + 7 <= out_sz) {
                memcpy(out, self, dir_len);
                memcpy(out + dir_len, "kern.o", 7);
            } else {
                snprintf(out, out_sz, "kern.o");
            }
            if (access(out, R_OK) == 0) return 0;
        }
    }
    /* Try CWD */
    snprintf(out, out_sz, "kern.o");
    if (access(out, R_OK) == 0) return 0;

    return -1;
}

/* ── attach helper ───────────────────────────────────────────── */

static struct bpf_link *attach_prog(struct bpf_object *obj, const char *name)
{
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, name);
    if (!prog) {
        fprintf(stderr, "bpf_write_monitor: program '%s' not found in kern.o\n",
                name);
        return NULL;
    }
    struct bpf_link *link = bpf_program__attach(prog);
    if (!link || libbpf_get_error(link)) {
        fprintf(stderr, "bpf_write_monitor: failed to attach '%s': %s\n",
                name, strerror(errno));
        return NULL;
    }
    return link;
}

/* ── usage ───────────────────────────────────────────────────── */

static void usage(const char *argv0)
{
    fprintf(stderr,
        "Usage: %s --pid <PID> [options]\n"
        "\n"
        "Options:\n"
        "  --pid <PID>                    PID to monitor (required)\n"
        "  --stdout                       Capture fd 1 (stdout)\n"
        "  --stderr                       Capture fd 2 (stderr)\n"
        "    (default: stdout only if neither --stdout nor --stderr is given)\n"
        "  --with-timestamp               Prefix lines with HH:MM:SS.mmm\n"
        "  --with-origin-pid              Prefix lines with the writing PID\n"
        "  --with-origin-process-name     Prefix lines with the process name\n"
        "  --include-descendants          Monitor descendant processes too\n"
        "  --exclude-kernel               Skip writes from kernel threads\n"
        "\n"
        "Requires root (CAP_BPF + CAP_PERFMON).\n",
        argv0);
}

/* ── main ────────────────────────────────────────────────────── */

int main(int argc, char **argv)
{
    config_t cfg = {
        .root_pid            = 0,
        .watch_stdout        = 0,
        .watch_stderr        = 0,
        .with_timestamp      = 0,
        .with_origin_pid     = 0,
        .with_origin_name    = 0,
        .include_descendants = 0,
        .exclude_kernel      = 0,
    };

    /* ── parse arguments ── */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--pid") == 0) {
            if (++i >= argc) { fprintf(stderr, "--pid requires an argument\n"); return 1; }
            cfg.root_pid = (pid_t)atoi(argv[i]);
        } else if (strcmp(argv[i], "--stdout") == 0) {
            cfg.watch_stdout = 1;
        } else if (strcmp(argv[i], "--stderr") == 0) {
            cfg.watch_stderr = 1;
        } else if (strcmp(argv[i], "--with-timestamp") == 0) {
            cfg.with_timestamp = 1;
        } else if (strcmp(argv[i], "--with-origin-pid") == 0) {
            cfg.with_origin_pid = 1;
        } else if (strcmp(argv[i], "--with-origin-process-name") == 0) {
            cfg.with_origin_name = 1;
        } else if (strcmp(argv[i], "--include-descendants") == 0) {
            cfg.include_descendants = 1;
        } else if (strcmp(argv[i], "--exclude-kernel") == 0) {
            cfg.exclude_kernel = 1;
        } else if (strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            usage(argv[0]);
            return 1;
        }
    }

    if (cfg.root_pid <= 0) {
        fprintf(stderr, "Error: --pid is required\n\n");
        usage(argv[0]);
        return 1;
    }

    /* Default: stdout only */
    if (!cfg.watch_stdout && !cfg.watch_stderr)
        cfg.watch_stdout = 1;

    /* Verify pid exists */
    {
        char path[64];
        snprintf(path, sizeof(path), "/proc/%d", (int)cfg.root_pid);
        if (access(path, F_OK) != 0) {
            fprintf(stderr, "Error: PID %d does not exist\n", (int)cfg.root_pid);
            return 1;
        }
    }

    /* ── bump memlock ── */
    {
        struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
        setrlimit(RLIMIT_MEMLOCK, &rl);
    }

    /* ── find kern.o ── */
    char kern_path[PATH_MAX];
    if (find_kern_obj(kern_path, sizeof(kern_path)) != 0) {
        fprintf(stderr, "Error: kern.o not found next to binary or in CWD\n");
        return 1;
    }

    /* ── load BPF object ── */
    state_t st = {0};

    st.obj = bpf_object__open(kern_path);
    if (!st.obj || libbpf_get_error(st.obj)) {
        fprintf(stderr, "Error: failed to open %s: %s\n", kern_path, strerror(errno));
        return 1;
    }

    /* Resize monitored_pids to match live pid_max */
    {
        uint32_t pid_max = 32768;
        FILE *f = fopen("/proc/sys/kernel/pid_max", "r");
        if (f) {
            unsigned long v;
            if (fscanf(f, "%lu", &v) == 1 && v > 0 && v <= 4194304)
                pid_max = (uint32_t)v;
            fclose(f);
        }
        struct bpf_map *m = bpf_object__find_map_by_name(st.obj, "monitored_pids");
        if (m) bpf_map__set_max_entries(m, pid_max);
    }

    if (bpf_object__load(st.obj) != 0) {
        fprintf(stderr, "Error: BPF load failed: %s\n"
                "       (requires root + kernel ≥ 5.8)\n", strerror(errno));
        bpf_object__close(st.obj);
        return 1;
    }

    /* ── find monitored_pids map fd ── */
    st.map_fd = bpf_object__find_map_fd_by_name(st.obj, "monitored_pids");
    if (st.map_fd < 0) {
        fprintf(stderr, "Error: monitored_pids map not found\n");
        bpf_object__close(st.obj);
        return 1;
    }

    /* ── write our own PID into self_pid so the BPF program never
     *    captures our own stdout/stderr writes (feedback loop guard) ── */
    {
        int self_map_fd = bpf_object__find_map_fd_by_name(st.obj, "self_pid");
        if (self_map_fd >= 0) {
            uint32_t key = 0;
            uint32_t val = (uint32_t)getpid();
            bpf_map_update_elem(self_map_fd, &key, &val, BPF_ANY);
        }
    }

    /* ── find write_probes_enabled map fd ── */
    st.enabled_fd = bpf_object__find_map_fd_by_name(st.obj, "write_probes_enabled");
    if (st.enabled_fd < 0) {
        fprintf(stderr, "Error: write_probes_enabled map not found\n");
        bpf_object__close(st.obj);
        return 1;
    }

#define ATTACH(field, name) \
    st.field = attach_prog(st.obj, name); \
    if (!st.field) goto cleanup;

    /* ── Step 1: attach lifecycle probes first ──────────────────────────
     * fork/exit/exec must be live before any PIDs enter the map so that
     * children created in the window between registration and write-probe
     * attach are correctly tracked. */
    ATTACH(link_fork, "tp_fork")
    ATTACH(link_exit, "tp_exit")
    ATTACH(link_exec, "tp_exec")

    /* ── Step 2: register PIDs ──────────────────────────────────────────
     * Populate monitored_pids before write probes are attached so there
     * is never a window where a probe fires against an empty map. */
    uint8_t fd_mask = 0;
    if (cfg.watch_stdout) fd_mask |= 1;
    if (cfg.watch_stderr) fd_mask |= 2;

    register_pid(st.map_fd, cfg.root_pid, fd_mask);

    if (cfg.include_descendants)
        subscribe_children(st.map_fd, cfg.root_pid, fd_mask);

    /* Remove ourselves from the monitored set.  If root_pid is an ancestor
     * of this process (e.g. PID 1), subscribe_children will have inserted
     * our own PID.  Any write() we make to stdout/stderr would then trigger
     * the BPF hook → perf buffer → handle_event → fwrite/fputs → write()
     * → BPF hook again: an infinite feedback loop. */
    {
        uint32_t self = (uint32_t)getpid();
        bpf_map_delete_elem(st.map_fd, &self);
    }

    /* ── Step 3: enable the global flag ────────────────────────────────
     * Set write_probes_enabled = 1 so that should_capture() passes the
     * fast-path check.  This is set before probes are attached so the
     * flag and the probe are never out of sync (flag=1 + no probe is
     * fine; probe live + flag=0 means every call returns immediately). */
    {
        uint32_t key = 0;
        uint8_t  val = 1;
        bpf_map_update_elem(st.enabled_fd, &key, &val, BPF_ANY);
    }

    /* ── Step 4: attach write probes ───────────────────────────────────
     * Now that the map is populated and the flag is set, attach the write
     * syscall tracepoints.  From this moment writes from monitored PIDs
     * will produce events. */
    ATTACH(link_write,    "tp_enter_write")
    ATTACH(link_pwrite64, "tp_enter_pwrite64")
    ATTACH(link_writev,   "tp_enter_writev")
    ATTACH(link_sendto,   "tp_enter_sendto")
    ATTACH(link_sendmsg,  "tp_enter_sendmsg")
    ATTACH(link_sendmmsg, "tp_enter_sendmmsg")
    ATTACH(link_splice,   "tp_enter_splice")
    ATTACH(link_sendfile, "tp_enter_sendfile")

#undef ATTACH

    /* ── set up perf buffer ── */
    cb_ctx_t cb_ctx = { .cfg = &cfg, .map_fd = st.map_fd };

    st.pb = perf_buffer__new(
        bpf_object__find_map_fd_by_name(st.obj, "events"),
        64,                   /* pages per CPU */
        handle_event,
        handle_lost,
        &cb_ctx,
        NULL);                /* opts: NULL = use libbpf defaults */

    if (!st.pb || libbpf_get_error(st.pb)) {
        fprintf(stderr, "Error: failed to create perf buffer: %s\n",
                strerror(errno));
        goto cleanup;
    }

    /* ── signals ── */
    signal(SIGINT,  on_signal);
    signal(SIGTERM, on_signal);

    fprintf(stderr, "bpf_write_monitor: watching PID %d", (int)cfg.root_pid);
    {
        char name[64];
        read_comm(cfg.root_pid, name, sizeof(name));
        if (name[0]) fprintf(stderr, " (%s)", name);
    }
    if (cfg.include_descendants) fprintf(stderr, " + descendants");
    fprintf(stderr, "  [%s%s%s]  Ctrl-C to stop\n",
            cfg.watch_stdout ? "stdout" : "",
            (cfg.watch_stdout && cfg.watch_stderr) ? "+" : "",
            cfg.watch_stderr ? "stderr" : "");

    /* ── event loop ── */
    while (g_running) {
        int err = perf_buffer__poll(st.pb, 100 /* ms */);
        if (err < 0 && errno != EINTR) {
            fprintf(stderr, "bpf_write_monitor: perf_buffer__poll: %s\n",
                    strerror(errno));
            break;
        }
    }

    /* Flush any partial lines remaining in per-pid tail buffers */
    pid_buf_flush_all(&cb_ctx.bufs, &cfg);
    pid_buf_free(&cb_ctx.bufs);

cleanup:
    if (st.pb) perf_buffer__free(st.pb);

    /* Tear down in reverse order of setup:
     *   1. Clear the global flag — any in-flight write probe fires after this
     *      point will return immediately from should_capture().
     *   2. Destroy write probe links — detaches tracepoints from the kernel.
     *   3. Destroy lifecycle links — fork/exit/exec stay up until last so that
     *      PIDs created during teardown are still cleaned up correctly.
     *   4. Close the BPF object.
     */
    if (st.enabled_fd >= 0) {
        uint32_t key = 0;
        uint8_t  val = 0;
        bpf_map_update_elem(st.enabled_fd, &key, &val, BPF_ANY);
    }
    if (st.link_write)    bpf_link__destroy(st.link_write);
    if (st.link_pwrite64) bpf_link__destroy(st.link_pwrite64);
    if (st.link_writev)   bpf_link__destroy(st.link_writev);
    if (st.link_sendto)   bpf_link__destroy(st.link_sendto);
    if (st.link_sendmsg)  bpf_link__destroy(st.link_sendmsg);
    if (st.link_sendmmsg) bpf_link__destroy(st.link_sendmmsg);
    if (st.link_splice)   bpf_link__destroy(st.link_splice);
    if (st.link_sendfile) bpf_link__destroy(st.link_sendfile);
    if (st.link_fork)     bpf_link__destroy(st.link_fork);
    if (st.link_exit)     bpf_link__destroy(st.link_exit);
    if (st.link_exec)     bpf_link__destroy(st.link_exec);
    if (st.obj)           bpf_object__close(st.obj);

    return 0;
}
