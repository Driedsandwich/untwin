/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#define SEC(name) __attribute__((section(name), used))

/* Linux BPF helper IDs. */
static void *(*const map_lookup)(const void *, const void *) = (void *)1;
static long (*const map_update)(const void *, const void *, const void *, unsigned long long) = (void *)2;
static unsigned long long (*const time_ns)(void) = (void *)5;
static unsigned long long (*const pid_tgid)(void) = (void *)14;

#include "collect.h"

struct map_def {
    u32 type;
    u32 key_size;
    u32 value_size;
    u32 max_entries;
    u32 flags;
};

enum { hash_map = 1, per_cpu_array = 6 };

/* The loader sets the hash capacity before creating the map. */
struct map_def faults SEC("maps") = { hash_map, sizeof(struct fault_key), sizeof(struct fault_value), 1, 0 };
struct map_def lost SEC("maps") = { per_cpu_array, sizeof(u32), sizeof(u64), 1, 0 };

/* The loader replaces these instruction offsets using the validated tracefs format. */
#define LOAD64(out, ctx, marker) \
    __asm__ volatile("%0 = *(u64 *)(%1 + " #marker ")" : "=r"(out) : "r"(ctx))

const volatile u32 target_tgid SEC(".rodata") = 0;

SEC("tracepoint/kvm/kvm_page_fault")
int collect_fault(void *ctx)
{
    u32 tgid = pid_tgid() >> 32;
    if (tgid != target_tgid)
        return 0;

    u64 error_code;
    LOAD64(error_code, ctx, 0x6a33);
    if (!(error_code & 2))
        return 0;

    u64 address, rip;
    LOAD64(address, ctx, 0x6a22);
    LOAD64(rip, ctx, 0x6a11);
    struct fault_key key = { .pfn = address >> 12, .tgid = tgid };
    record_write(&faults, &lost, &key, rip);
    return 0;
}

char license_tag[] SEC("license") = "Dual MIT/GPL";

/* Keep the SPDX expression in the distributable ELF as well. */
__asm__(".ident \"SPDX-License-Identifier: GPL-2.0-only OR MIT\"");
