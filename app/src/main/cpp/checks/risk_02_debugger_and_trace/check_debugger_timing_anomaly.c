#include "risk_checks.h"
#include <stdint.h>
#include <time.h>

/*
 * Detection Point 55: Single-step / instruction-trace timing delta check
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so): direct svc #0 __NR_clock_gettime (113) / #169
 *   - 03_娜迦加固 (libxloader.so & libnMg.so): gettimeofday timing delta
 */
int check_debugger_timing_anomaly(void)
{
    struct timespec t0;
    struct timespec t1;
    volatile uint64_t acc = 0x9e3779b97f4a7c15ULL;
    unsigned int i;
    int64_t elapsed_ns;

    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
        return RISK_ERROR;
    }

    for (i = 0; i < 4096U; ++i) {
        acc ^= (acc << 13) + i;
        acc ^= (acc >> 7);
    }
    (void)acc;

    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
        return RISK_ERROR;
    }

    elapsed_ns = ((int64_t)t1.tv_sec - (int64_t)t0.tv_sec) * 1000000000LL +
                 ((int64_t)t1.tv_nsec - (int64_t)t0.tv_nsec);

    /* 4096 register ops take <0.1 ms natively; >250 ms indicates single-step */
    if (elapsed_ns > 250000000LL) {
        return RISK_DETECTED;
    }
    return RISK_CLEAN;
}
