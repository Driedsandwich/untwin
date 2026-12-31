/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef UNTWIN_COLLECT_H
#define UNTWIN_COLLECT_H

typedef unsigned int u32;
typedef unsigned long long u64;

struct fault_key {
    u64 pfn;
    u32 tgid;
    u32 reserved;
};

struct fault_value {
    u64 rip;
    u64 first_ns;
    u32 hits;
    u32 reserved;
};

static __attribute__((always_inline)) inline void record_write(
    const void *faults, const void *lost, struct fault_key *key, u64 rip)
{
    enum { no_exist = 1, exists = -17, max_attempts = 16 };
    struct fault_value *value = map_lookup(faults, key);
    if (!value) {
        struct fault_value first = { .rip = rip, .first_ns = time_ns(), .hits = 1 };
        long result = map_update(faults, key, &first, no_exist);
        if (result == 0)
            return;
        if (result == exists) {
            /* Another CPU inserted the key after the initial lookup. */
            value = map_lookup(faults, key);
        }
    }

    if (value) {
        const u32 max_hits = (u32)-1;
        u32 hits = __atomic_load_n(&value->hits, __ATOMIC_RELAXED);
        /* Bound retries for the verifier and count exhausted retries as lost. */
        for (int attempt = 0; hits != max_hits && attempt < max_attempts; attempt++) {
            u32 previous = __sync_val_compare_and_swap(&value->hits, hits, hits + 1);
            if (previous == hits)
                return;
            hits = previous;
        }
        if (hits == max_hits)
            return;
    }

    u32 index = 0;
    u64 *count = map_lookup(lost, &index);
    if (count)
        __sync_fetch_and_add(count, 1);
}

#endif
