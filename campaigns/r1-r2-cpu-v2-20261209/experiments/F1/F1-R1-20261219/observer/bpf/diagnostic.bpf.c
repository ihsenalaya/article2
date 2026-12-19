/* SPDX-License-Identifier: GPL-2.0 */
/* Counting only, during the separate profile. No path or user data. */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
char LICENSE[] SEC("license") = "GPL";
struct {
    __uint(type,BPF_MAP_TYPE_HASH);
    __uint(max_entries,1);
    __type(key,__u64);
    __type(value,__u32);
} f1_target SEC(".maps");
struct {
    __uint(type,BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries,4);
    __type(key,__u32);
    __type(value,__u64);
} f1_calls SEC(".maps");

static __always_inline int count(__u32 index) {
    __u64 id=bpf_get_current_cgroup_id();
    if (!bpf_map_lookup_elem(&f1_target,&id)) return 0;
    __u64 *v=bpf_map_lookup_elem(&f1_calls,&index);
    if(v) (*v)++;
    return 0;
}
SEC("tracepoint/syscalls/sys_enter_execve")
int total_execve(void *ctx){return count(0);}
SEC("tracepoint/syscalls/sys_enter_open")
int total_open(void *ctx){return count(1);}
SEC("tracepoint/syscalls/sys_enter_openat")
int total_openat(void *ctx){return count(2);}
SEC("tracepoint/syscalls/sys_enter_connect")
int total_connect(void *ctx){return count(3);}
