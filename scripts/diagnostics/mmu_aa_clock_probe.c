/* Standalone clock probe: retain monotonic wall time and collect thread CPU and rusage data
 * to distinguish transaction work, page faults and scheduling interference without changing the product or system settings.
 * Build from the repository root after creating target/mmu-aa-investigation:
 *   cc -shared -fPIC -O2 -Wall -Wextra -Werror scripts/diagnostics/mmu_aa_clock_probe.c -ldl -o target/mmu-aa-investigation/clock-probe.so
 * Pass --probe-library <path-to-library> to mmu_aa_check.py measure, then run
 * mmu_aa_diagnose.py <run-directory> for attribution. Exclude the probe from formal acceptance samples.
 * Each process writes clock.csv. CPU/rusage reads add overhead, so use the probe for diagnosis only.
 * Parser tests: PYTHONPATH=scripts/tests python3 -B -m unittest scripts/tests/test_mmu_aa_check.py
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define CAPACITY 65536
struct sample {
    long tid;
    uint64_t wall, cpu;
    long minor, major, voluntary, involuntary;
};
static struct sample samples[CAPACITY];
static _Atomic unsigned count;
static _Atomic unsigned errors;
static int (*native_clock)(clockid_t, struct timespec *);
static int ready;

static uint64_t nanos(struct timespec t) {
    return (uint64_t)t.tv_sec * 1000000000ULL + t.tv_nsec;
}

__attribute__((constructor)) static void initialize(void) {
    native_clock = dlsym(RTLD_NEXT, "clock_gettime");
    /* Fault in the diagnostic buffer before the workload starts. */
    for (unsigned i = 0; i < CAPACITY; i++) samples[i].tid = -1;
    ready = native_clock != NULL;
}

int clock_gettime(clockid_t id, struct timespec *value) {
    int result = native_clock ? native_clock(id, value)
                              : syscall(SYS_clock_gettime, id, value);
    int saved_errno = errno;
    if (ready && result == 0 && id == CLOCK_MONOTONIC) {
        unsigned index = atomic_fetch_add(&count, 1);
        if (index < CAPACITY) {
            struct timespec cpu;
            struct rusage usage;
            if (syscall(SYS_clock_gettime, CLOCK_THREAD_CPUTIME_ID, &cpu) ||
                syscall(SYS_getrusage, RUSAGE_THREAD, &usage)) {
                atomic_fetch_add(&errors, 1);
            } else {
                samples[index] = (struct sample){syscall(SYS_gettid), nanos(*value),
                    nanos(cpu), usage.ru_minflt, usage.ru_majflt,
                    usage.ru_nvcsw, usage.ru_nivcsw};
            }
        }
    }
    errno = saved_errno;
    return result;
}

__attribute__((destructor)) static void finish(void) {
    ready = 0;
    const char *path = getenv("MMU_AA_DIAGNOSTIC_TRACE");
    if (!path) return;
    FILE *file = fopen(path, "wx");
    if (!file) return; /* The reader treats a missing trace as failure. */
    unsigned total = atomic_load(&count);
    fprintf(file, "# total=%u capacity=%u errors=%u\n", total, CAPACITY, atomic_load(&errors));
    fputs("tid,wall_ns,cpu_ns,minor_faults,major_faults,voluntary_switches,involuntary_switches\n", file);
    for (unsigned i = 0; i < total && i < CAPACITY; i++) {
        struct sample s = samples[i];
        fprintf(file, "%ld,%llu,%llu,%ld,%ld,%ld,%ld\n", s.tid,
            (unsigned long long)s.wall, (unsigned long long)s.cpu,
            s.minor, s.major, s.voluntary, s.involuntary);
    }
    fclose(file);
}
