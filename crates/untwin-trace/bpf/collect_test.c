/* SPDX-License-Identifier: Apache-2.0 */
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <errno.h>

static void *map_lookup(const void *map, const void *key);
static long map_update(const void *map, const void *key, const void *value, unsigned long long flags);
static unsigned long long time_ns(void);

#include "collect.h"

struct model {
    bool occupied;
    long update_error;
    u32 race_hits;
    struct fault_key key;
    struct fault_value value;
};

static struct model faults;
static u64 lost;
static u64 clock_ns;

static void *map_lookup(const void *map, const void *key)
{
    if (map == &lost) {
        assert(*(const u32 *)key == 0);
        return &lost;
    }
    assert(map == &faults);
    const struct fault_key *wanted = key;
    if (faults.occupied && wanted->pfn == faults.key.pfn && wanted->tgid == faults.key.tgid)
        return &faults.value;
    return NULL;
}

static long map_update(const void *map, const void *key, const void *value, u64 flags)
{
    assert(map == &faults && flags == 1);
    if (faults.occupied)
        return -E2BIG;
    if (faults.update_error) {
        if (faults.update_error == -EEXIST && faults.race_hits) {
            faults.occupied = true;
            faults.key = *(const struct fault_key *)key;
            faults.value = (struct fault_value){ .rip = 42, .first_ns = 58, .hits = faults.race_hits };
        }
        return faults.update_error;
    }
    faults.occupied = true;
    faults.key = *(const struct fault_key *)key;
    faults.value = *(const struct fault_value *)value;
    return 0;
}

static u64 time_ns(void) { return ++clock_ns; }

static void test_first_write(void)
{
    faults = (struct model){0};
    clock_ns = 10;
    struct fault_key key = { .pfn = 10, .tgid = 100 };
    record_write(&faults, &lost, &key, 1234);
    record_write(&faults, &lost, &key, 5678);
    assert(faults.value.rip == 1234 && faults.value.first_ns == 11 && faults.value.hits == 2);
}

static void test_full(void)
{
    struct fault_key existing = { .pfn = 10, .tgid = 100 };
    struct fault_key extra = { .pfn = 10, .tgid = 101 };
    faults = (struct model){0};
    lost = 0;
    record_write(&faults, &lost, &existing, 1234);
    record_write(&faults, &lost, &extra, 4321);
    record_write(&faults, &lost, &existing, 5678);
    record_write(&faults, &lost, &extra, 8765);
    assert(lost == 2 && faults.value.rip == 1234 && faults.value.hits == 2);
}

static void test_insert_race(void)
{
    struct fault_key key = { .pfn = 10, .tgid = 100 };
    faults = (struct model){ .update_error = -EEXIST, .race_hits = 1 };
    lost = 0;
    record_write(&faults, &lost, &key, 1234);
    assert(lost == 0 && faults.value.rip == 42 && faults.value.first_ns == 58 && faults.value.hits == 2);
}

static void test_update_failure(long error)
{
    struct fault_key key = { .pfn = 10, .tgid = 100 };
    faults = (struct model){ .update_error = error };
    lost = 0;
    record_write(&faults, &lost, &key, 1234);
    assert(lost == 1 && !faults.occupied);
}

static void test_insert_race_missing(void)
{
    struct fault_key key = { .pfn = 10, .tgid = 100 };
    faults = (struct model){ .update_error = -EEXIST };
    lost = 0;
    record_write(&faults, &lost, &key, 1234);
    assert(lost == 1 && !faults.occupied);
}

static void test_saturating_hits(void)
{
    const u32 max_hits = (u32)-1;
    struct fault_key key = { .pfn = 10, .tgid = 100 };
    faults = (struct model){ .occupied = true, .key = key, .value = { .hits = max_hits - 1 } };
    lost = 0;
    record_write(&faults, &lost, &key, 1234);
    assert(faults.value.hits == max_hits);
    record_write(&faults, &lost, &key, 1234);
    assert(faults.value.hits == max_hits && lost == 0);
}

static void test_saturating_insert_race(void)
{
    const u32 max_hits = (u32)-1;
    struct fault_key key = { .pfn = 10, .tgid = 100 };
    faults = (struct model){ .update_error = -EEXIST, .race_hits = max_hits };
    lost = 0;
    record_write(&faults, &lost, &key, 1234);
    assert(lost == 0 && faults.value.rip == 42 && faults.value.first_ns == 58 && faults.value.hits == max_hits);
}

int main(void)
{
    test_first_write();
    test_full();
    test_insert_race();
    test_update_failure(-EBUSY);
    test_update_failure(-ENOMEM);
    test_insert_race_missing();
    test_saturating_hits();
    test_saturating_insert_race();
    puts("8 collector tests passed");
    return 0;
}
