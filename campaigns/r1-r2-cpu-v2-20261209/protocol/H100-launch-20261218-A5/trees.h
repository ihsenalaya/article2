/* A5 profile. A signed marker authorizes children at a component boundary.
 * Only normal files and directories use this secondary lookup. */
static __always_inline __u8 h0_file(struct file *file, __u64 id,
                                    const char *path, __u32 len, __u8 fallback)
{
    struct path_rule_key key = {.cgroup_id=id, .path_hash=hash_path(path,len)};
    struct rule_action *v = bpf_map_lookup_elem(&file_rules,&key);
    if (v) return v->allow;
    if (len < 2 || path[0] != '/') return fallback;
    __u16 kind = BPF_CORE_READ(file, f_inode, i_mode) & 0170000;
    if (kind != 0100000 && kind != 0040000) return fallback;
    __u64 h = TREE_SEED;
    asm volatile("" : "+r"(len));
    len &= 255;
#pragma clang loop unroll(disable)
    for (__u64 i=0; i<64 && i<len; ++i) {
        __u8 c=path[i];
        if (i>1 && c=='/') {
            key.path_hash=h;
            struct rule_action *rule=bpf_map_lookup_elem(&file_rules,&key);
            if (rule) return rule->allow;
        }
        h ^= c;
        h *= 0x100000001b3ULL;
    }
    return fallback;
}
