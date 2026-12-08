/* Unscored scalar CPU prelude, followed by exec on the same pinned CPU.
 * Does not modify the workload, driver, or any service/transaction clock. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value)) { perror("clock_gettime"); exit(125); }
    return (uint64_t)value.tv_sec * UINT64_C(1000000000) + (uint64_t)value.tv_nsec;
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: pgo_cpu_prelude milliseconds program [args...]\n"); return 125; }
    char *end;
    errno = 0;
    unsigned long milliseconds = strtoul(argv[1], &end, 10);
    if (errno || *end || milliseconds > 1000) { fprintf(stderr, "invalid prelude duration\n"); return 125; }
    uint64_t until = now_ns() + milliseconds * UINT64_C(1000000);
    volatile uint64_t state = 1;
    while (now_ns() < until) {
        for (unsigned i = 0; i < 1024; ++i) state = state * UINT64_C(6364136223846793005) + 1;
    }
    execvp(argv[2], argv + 2);
    perror("execvp");
    return 125;
}
