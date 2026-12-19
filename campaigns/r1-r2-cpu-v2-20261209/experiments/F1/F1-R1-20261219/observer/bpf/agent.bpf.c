/* SPDX-License-Identifier: GPL-2.0 */
/* F1. Exercise only the isolated RuntimeGuard audit path, outside any live
 * policy or agent map. This object cannot enforce or change a syscall. */
#include <linux/bpf.h>
#include <linux/in.h>
struct trace_event_raw_sys_enter {
    __u64 unused;
    long id;
    unsigned long args[6];
} __attribute__((preserve_access_index));
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include <bpf/bpf_endian.h>
#include "common.h"

char LICENSE[] SEC("license") = "GPL";

/* ---- Maps ---------------------------------------------------------- */

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64); /* cgroup_id */
	__type(value, struct cgroup_config);
} cgroup_configs SEC(".maps");

/* Separate lookup table so C1 still has an actual miss for other events. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64); /* cgroup_id */
	__type(value, struct cgroup_config);
} f1_exec_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct path_rule_key);
	__type(value, struct rule_action);
} exec_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct path_rule_key);
	__type(value, struct rule_action);
} file_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct net_rule_key);
	__type(value, struct rule_action);
} net_rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20); /* 1 MiB */
} events SEC(".maps");

/* Task 05 (Experiment B1): per-CPU so increments never contend/lose a race;
 * userspace sums all CPUs' slots to get the node-wide total. See
 * common.h's COUNTER_* doc comment for exactly what each slot means. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, NUM_EVENT_COUNTERS);
	__type(key, __u32);
	__type(value, __u64);
} event_counters SEC(".maps");

/* ---- Helpers --------------------------------------------------------- */

/* Converts a signed byte count from bpf_probe_read_*_str() (which returns
 * the string length including the NUL terminator on success, or a negative
 * errno on failure) into a length clamped to [0, MAX_PATH_LEN-1], using an
 * explicit branch rather than a ternary+bitmask.
 *
 * This distinction matters and was not obvious in advance: a ternary
 * (`n > 0 ? (__u32)n - 1 : 0`) followed by a bitwise AND still left the
 * verifier unable to prove bpf_probe_read_kernel()'s size argument was
 * non-negative in emit_event() ("R2 min value is negative"), even though the
 * *unsigned* upper bound was already tight (umax=255) — the verifier tracks
 * signed and unsigned bounds separately, and arithmetic/ternary chains can
 * leave a stale negative smin (inherited from the original signed `n`, which
 * can be as low as roughly -4095 on a kernel errno) even after later
 * operations tighten the unsigned range. An explicit `if (n > limit) n =
 * limit;` branch is the idiom that reliably lets the verifier narrow *both*
 * bounds on each side of the branch — confirmed empirically against a real
 * kernel verifier run in kind (see EXPERIMENTS_LOG.md Phase 4), not merely
 * reasoned about, since prior attempts that looked correct still failed.
 */
static __always_inline __u32 clamp_len(long n)
{
	if (n <= 0)
		return 0;
	__u32 len = (__u32)n - 1;
	if (len > MAX_PATH_LEN - 1)
		len = MAX_PATH_LEN - 1;
	return len;
}

/* FNV-1a over a bounded, already-read local buffer. Hashing a fixed-size
 * local array (rather than following a pointer) keeps this trivially
 * verifier-safe: no unbounded loop, no pointer arithmetic past a known size.
 */
static __always_inline __u64 hash_path(const char *buf, __u32 len)
{
	__u64 hash = 0xcbf29ce484222325ULL; /* FNV offset basis */

	/* clamp_len returns at most 255. Preserve that byte bound after
	 * inlining on every branch and avoid partially unrolled tail reads. */
	asm volatile("" : "+r"(len));
	len &= MAX_PATH_LEN - 1;
#pragma clang loop unroll(disable)
	for (__u64 i = 0; i < len; i++) {
		hash ^= (unsigned char)buf[i];
		hash *= 0x100000001b3ULL;
	}
	return hash;
}

static __always_inline struct cgroup_config *get_cgroup_config(__u64 cgroup_id)
{
	return bpf_map_lookup_elem(&cgroup_configs, &cgroup_id);
}

/* Resolves the allow/deny decision for a path-based hook (exec or
 * file/device open) against the per-cgroup rule map, falling back to the
 * cgroup's configured default-allow flag when no exact-match rule exists. */
static __always_inline __u8 resolve_path_decision(void *rules_map, __u64 cgroup_id,
						   const char *path, __u32 path_len,
						   __u8 default_allow)
{
	struct path_rule_key key = {
		.cgroup_id = cgroup_id,
		.path_hash = hash_path(path, path_len),
	};
	struct rule_action *action = bpf_map_lookup_elem(rules_map, &key);
	if (action)
		return action->allow;
	return default_allow;
}

/* Resolves the allow/deny decision for connect(), checking an exact
 * (cgroup_id, dest_addr, dest_port) rule first, then falling back to a
 * (cgroup_id, dest_addr, 0) "any port" wildcard rule — port 0 is never a
 * valid connect() destination port, so it is safe to reuse as the wildcard
 * sentinel. This mirrors the RuntimeSecurityPolicy CRD's
 * "AllowedPorts: [] means any port" semantics (see
 * NetworkEgressPolicy.AllowedPorts doc comment in the Operator's API types):
 * the Go loader emits a single port=0 rule for a CIDR/IP entry that has no
 * port restriction, instead of one rule per possible port. */
static __always_inline __u8 resolve_net_decision(__u64 cgroup_id, __u32 dest_addr_v4,
						  __u16 dest_port, __u8 default_allow)
{
	struct net_rule_key key = { .cgroup_id = cgroup_id, .dest_addr_v4 = dest_addr_v4, .dest_port = dest_port };
	struct rule_action *action = bpf_map_lookup_elem(&net_rules, &key);
	if (action)
		return action->allow;

	key.dest_port = 0;
	action = bpf_map_lookup_elem(&net_rules, &key);
	if (action)
		return action->allow;

	return default_allow;
}

static __always_inline void bump_event_counter(__u32 idx)
{
	__u64 *val = bpf_map_lookup_elem(&event_counters, &idx);
	if (val)
		(*val)++;
}

static __always_inline void emit_event(__u64 cgroup_id, __u8 type, __u8 decision,
					__u8 hook_mode, const char *path, __u32 path_len,
					__u32 dest_addr_v4, __u16 dest_port)
{
	__u32 generated_idx = COUNTER_GENERATED;
	bump_event_counter(generated_idx);

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		__u32 dropped_idx = COUNTER_DROPPED;
		bump_event_counter(dropped_idx);
		return;
	}

	__builtin_memset(e, 0, sizeof(*e));
	e->cgroup_id = cgroup_id;
	e->timestamp_ns = bpf_ktime_get_ns();
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	e->tgid = pid_tgid >> 32;
	e->pid = (__u32)pid_tgid;
	e->type = type;
	e->decision = decision;
	e->hook_mode = hook_mode;
	e->dest_addr_v4 = dest_addr_v4;
	e->dest_port = dest_port;
	if (path && path_len > 0) {
		/* Callers already clamp path_len via clamp_len/clamp_len_raw,
		 * but the verifier analyzes this always_inline body fresh at
		 * every call site, so it must be re-derived here too. An
		 * explicit if-branch (n > const ? const : n) sufficed for
		 * every tracepoint call site and the lsm_exec/lsm_connect LSM
		 * call sites, but NOT for lsm_file_open's: there the verifier
		 * still rejected this bpf_probe_read_kernel with "R2
		 * unbounded memory access, use 'var &= const' or 'if (var <
		 * const)'" -- evidently is_device's array-index reads on
		 * `path` (between clamp_len_raw() and here) leave less
		 * precision on path_len's tracked bound by the time it
		 * crosses this inline-function boundary than the tracepoint/
		 * lsm_exec/lsm_connect call sites do. An unconditional AND
		 * mask (MAX_PATH_LEN is a power of 2) gives the verifier an
		 * exact bound no branch-precision loss can undermine, and
		 * works for every call site, so it replaces the branch here
		 * rather than special-casing just lsm_file_open.
		 */
		__u32 n = path_len;
		/* Retain the explicit byte bound even after LLVM inlining. */
		asm volatile("" : "+r"(n));
		n &= MAX_PATH_LEN - 1;
		bpf_probe_read_kernel(e->path, n, path);
	}

	bpf_ringbuf_submit(e, 0);
	__u32 emitted_idx = COUNTER_EMITTED;
	bump_event_counter(emitted_idx);
}

/* ================= Audit-only path: tracepoints ===================== */

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	struct cgroup_config *cfg = bpf_map_lookup_elem(&f1_exec_config, &cgroup_id);
	if (!cfg)
		return 0; /* no policy loaded for this cgroup: not our concern (yet) */

	char path[MAX_PATH_LEN] = {};
	long n = bpf_probe_read_user_str(path, sizeof(path), (const char *)ctx->args[0]);
	__u32 len = clamp_len(n);

	__u8 allow = !cfg->deny_override && resolve_path_decision(&exec_rules, cgroup_id, path, len, cfg->exec_default_allow);
	__u8 decision = allow ? DECISION_ALLOWED : DECISION_AUDIT_WOULD_DENY;
    /* The decision is a compiler input also on the no-emission arm. */
    asm volatile("" : : "r"((__u64)decision) : "memory");
    if (cfg->benchmark_mode == 3)
        emit_event(cgroup_id, EVENT_TYPE_EXEC, decision, HOOK_MODE_AUDIT, path, len, 0, 0);
	return 0;
}

/* Shared by trace_open and trace_openat: the two syscalls differ only in
 * which argument carries the filename pointer (open()'s is args[0],
 * openat()'s is args[1] since args[0] is the directory fd). Both must be
 * hooked: on x86_64 the legacy open(2) syscall still exists alongside
 * openat(2), and different libc/applet implementations pick one or the
 * other for the same logical "open a file" operation — busybox's `cat` was
 * empirically observed on this project's kind nodes to use plain open(),
 * which sys_enter_openat alone never sees at all (not even as a denial —
 * silently invisible), while other code paths (e.g. musl's resolver used by
 * wget) use openat(). Hooking only one of the two would make file-open
 * evidence silently incomplete for exactly the kind of process whose
 * accesses the "unauthorized file/model read" attack scenario is supposed
 * to catch. See EXPERIMENTS_LOG.md Phase 5. */
static __always_inline void handle_file_open(struct trace_event_raw_sys_enter *ctx, __u64 filename_arg_index)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	struct cgroup_config *cfg = get_cgroup_config(cgroup_id);
	if (!cfg)
		return;

	char path[MAX_PATH_LEN] = {};
	const char *filename_ptr = (const char *)(filename_arg_index == 0 ? ctx->args[0] : ctx->args[1]);
	long n = bpf_probe_read_user_str(path, sizeof(path), filename_ptr);
	__u32 len = clamp_len(n);

	__u8 is_device = (len > 5 && path[0] == '/' && path[1] == 'd' && path[2] == 'e' &&
			   path[3] == 'v' && path[4] == '/');
	__u8 default_allow = is_device ? cfg->device_default_allow : cfg->file_default_allow;
	__u8 allow = !cfg->deny_override && resolve_path_decision(&file_rules, cgroup_id, path, len, default_allow);
	__u8 decision = allow ? DECISION_ALLOWED : DECISION_AUDIT_WOULD_DENY;
	__u8 type = is_device ? EVENT_TYPE_DEVICE_OPEN : EVENT_TYPE_FILE_OPEN;
    /* The decision is a compiler input also on the no-emission arm. */
    asm volatile("" : : "r"((__u64)decision) : "memory");
    if (cfg->benchmark_mode == 3)
        emit_event(cgroup_id, type, decision, HOOK_MODE_AUDIT, path, len, 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_open")
int trace_open(struct trace_event_raw_sys_enter *ctx)
{
	/* open(const char *pathname, int flags, umode_t mode) */
	handle_file_open(ctx, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int trace_openat(struct trace_event_raw_sys_enter *ctx)
{
	/* openat(int dfd, const char *filename, int flags, umode_t mode) */
	handle_file_open(ctx, 1);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int trace_connect(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	struct cgroup_config *cfg = get_cgroup_config(cgroup_id);
	if (!cfg)
		return 0;

	/* connect(int fd, struct sockaddr *uservaddr, int addrlen) */
	struct sockaddr_in addr = {};
	if (bpf_probe_read_user(&addr, sizeof(addr), (const void *)ctx->args[1]) != 0)
		return 0;
	if (addr.sin_family != AF_INET)
		return 0; /* IPv6 out of scope for this phase — documented limitation */

	__u32 daddr = addr.sin_addr.s_addr;
	__u16 dport = bpf_ntohs(addr.sin_port);

	__u8 allow = !cfg->deny_override && resolve_net_decision(cgroup_id, daddr, dport, cfg->net_default_allow);
	__u8 decision = allow ? DECISION_ALLOWED : DECISION_AUDIT_WOULD_DENY;
    /* The decision is a compiler input also on the no-emission arm. */
    asm volatile("" : : "r"((__u64)decision) : "memory");
    if (cfg->benchmark_mode == 3)
        emit_event(cgroup_id, EVENT_TYPE_CONNECT, decision, HOOK_MODE_AUDIT, 0, 0, daddr, dport);
	return 0;
}
