/* Known writers, for checking what untwin names. Serve warms and lists the pages.
   Go starts the writes and waits for both writers to finish. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>
#define PAGE 4096
#define N 8192
#define NOINLINE __attribute__((noinline, noclone))
enum { NEW_END = 1000, SAME_END = 1700, FREE_END = 2100, READ_END = 6100, SECOND_END = 300 };
enum { GO_SECONDS = 30, FOREVER = -1 };
enum { FORK_FAILED = 3, PAGEMAP_FAILED, MADVISE_FAILED, SETUP_FAILED, WAIT_FAILED };
static volatile uint8_t *area;
static uint32_t order[N];
static volatile uint64_t sink;

static void shuffle(uint32_t seed) {
    for (uint32_t i = 0; i < N; i++) order[i] = i;
    for (uint32_t i = N - 1; i; i--) {
        seed = seed * 1664525u + 1013904223u;
        uint32_t j = (seed >> 8) % (i + 1), t = order[i];
        order[i] = order[j]; order[j] = t;
    }
}
static int warm(void) {
    area = mmap(0, N * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED) return -1;
    for (uint32_t i = 0; i < N * PAGE; i++) area[i] = (uint8_t)(i * 31 + i / PAGE);
    return 0;
}
NOINLINE void write_new_bytes(int a, int b) { for (int i = a; i < b; i++) for (int k = 0; k < PAGE; k += 8) area[order[i] * PAGE + k] ^= 0x5a; }
NOINLINE void write_same_bytes(int a, int b) { for (int i = a; i < b; i++) { volatile uint8_t *p = area + order[i] * PAGE; *p = *p; } }
NOINLINE void write_too_late(int a, int b) { for (int i = a; i < b; i++) area[order[i] * PAGE + 9] ^= 0x33; }
NOINLINE int write_then_free(int a, int b) {
    for (int i = a; i < b; i++) area[order[i] * PAGE + 17] ^= 0x77;
    for (int i = a; i < b; i++)
        if (madvise((void *)(area + order[i] * PAGE), PAGE, MADV_DONTNEED) == -1)
            return -1;
    return 0;
}
NOINLINE void write_in_second_process(int a, int b) { for (int i = a; i < b; i++) area[order[i] * PAGE + 33] ^= 0x11; }
NOINLINE void only_read(int a, int b) { uint64_t s = 0; for (int i = a; i < b; i++) s += area[order[i] * PAGE + 5]; sink = s; }

static int dump_region(FILE *out, int pagemap, const char *writer, int a, int b) {
    const uint64_t present = UINT64_C(1) << 63;
    const uint64_t pfn_mask = (UINT64_C(1) << 55) - 1;
    for (int i = a; i < b; i++) {
        uintptr_t address = (uintptr_t)(area + order[i] * PAGE);
        uint64_t entry;
        ssize_t size = pread(pagemap, &entry, sizeof entry, (off_t)(address / PAGE * sizeof entry));
        if (size < 0) return -1;
        if (size != sizeof entry || !(entry & present)) {
            errno = EIO;
            return -1;
        }
        uint64_t pfn = entry & pfn_mask;
        if (pfn == 0) {
            errno = EACCES;
            return -1;
        }
        if (fprintf(out, "%s %" PRIu64 "\n", writer, pfn) < 0) return -1;
    }
    return 0;
}

static int dump_pages(int first) {
    int pagemap = open("/proc/self/pagemap", O_RDONLY);
    if (pagemap == -1) return -1;
    FILE *out = fopen(first ? "/pages-first" : "/pages-second", "w");
    if (!out) {
        int error = errno;
        close(pagemap);
        errno = error;
        return -1;
    }
    int failed;
    if (first) {
        failed = dump_region(out, pagemap, "write_new_bytes", 0, NEW_END)
            || dump_region(out, pagemap, "write_same_bytes", NEW_END, SAME_END)
            || dump_region(out, pagemap, "write_then_free", SAME_END, FREE_END)
            || dump_region(out, pagemap, "only_read", FREE_END, READ_END);
    } else {
        failed = dump_region(out, pagemap, "write_in_second_process", 0, SECOND_END);
    }
    int error = failed ? errno : 0;
    if (fclose(out) == EOF && !error) error = errno;
    if (close(pagemap) == -1 && !error) error = errno;
    errno = error;
    return error ? -1 : 0;
}

static int touch(const char *path) {
    int fd = open(path, O_CREAT | O_WRONLY, 0644);
    return fd == -1 ? -1 : close(fd);
}

static int stage(const char *role, const char *status) {
    char path[64];
    snprintf(path, sizeof path, "/run-%s-%s", role, status);
    return touch(path);
}

static int fail(const char *role, const char *operation, int code) {
    perror(operation);
    stage(role, "failed");
    return code;
}

static int wait_for(const char *first, const char *second, int seconds) {
    struct timespec start, now;
    if (clock_gettime(CLOCK_MONOTONIC, &start) == -1) return -1;
    for (;;) {
        if (access("/run-first-failed", F_OK) == 0 || access("/run-second-failed", F_OK) == 0) {
            errno = EIO;
            return -1;
        }
        if (access(first, F_OK) == 0 && (!second || access(second, F_OK) == 0)) return 0;
        if (clock_gettime(CLOCK_MONOTONIC, &now) == -1) return -1;
        time_t elapsed = now.tv_sec - start.tv_sec - (now.tv_nsec < start.tv_nsec);
        if (seconds != FOREVER && elapsed >= seconds) {
            errno = ETIMEDOUT;
            return -1;
        }
        usleep(20000);
    }
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "go")) {
        if (touch("/go") == -1) {
            perror("create /go");
            return SETUP_FAILED;
        }
        if (wait_for("/run-first-done", "/run-second-done", GO_SECONDS) == -1) {
            perror("wait for the known writers");
            return WAIT_FAILED;
        }
        return 0;
    }
    if (argc != 2 || strcmp(argv[1], "serve")) {
        fprintf(stderr, "Usage: %s serve|go\n", argv[0]);
        return 2;
    }
    pid_t child = fork();
    if (child == -1) return fail("first", "fork", FORK_FAILED);
    int first = child > 0;
    const char *role = first ? "first" : "second";
    shuffle(first ? 7 : 11);
    if (warm() == -1) return fail(role, "mmap", SETUP_FAILED);
    if (prctl(PR_SET_NAME, first ? "kw-first" : "kw-second") == -1)
        return fail(role, "name the writer process", SETUP_FAILED);
    if (dump_pages(first) == -1) return fail(role, "list pages from pagemap", PAGEMAP_FAILED);
    if (stage(role, "ready") == -1) return fail(role, "mark the writer ready", SETUP_FAILED);
    if (wait_for("/go", NULL, FOREVER) == -1)
        return fail(role, "wait for /go", WAIT_FAILED);
    if (first) {
        write_new_bytes(0, NEW_END);
        write_same_bytes(NEW_END, SAME_END);
        write_too_late(0, NEW_END);    /* These pages already have a first writer. */
        if (write_then_free(SAME_END, FREE_END) == -1)
            return fail(role, "madvise(MADV_DONTNEED)", MADVISE_FAILED);
        only_read(FREE_END, READ_END);
    } else {
        write_in_second_process(0, SECOND_END);
    }
    if (stage(role, "done") == -1) return fail(role, "mark the writer done", SETUP_FAILED);
    if (first && wait_for("/run-second-done", NULL, GO_SECONDS) == -1)
        return fail(role, "wait for the second writer", WAIT_FAILED);
    for (;;) pause();    /* Keep the mappings alive while untwin samples their owners. */
}
