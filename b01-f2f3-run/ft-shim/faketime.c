/* Minimal frozen-clock LD_PRELOAD shim (libfaketime substitute).
 *
 * Freezes CLOCK_REALTIME / time() / gettimeofday() at the instant
 * given by the FAKETIME env var, format "YYYY-MM-DD HH:MM:SS"
 * interpreted as UTC. Monotonic clocks are passed through to the
 * real functions so timeouts and sleeps keep working. Built for
 * the Tau live-node rig after a VM replacement wiped both the
 * vendored and the system libfaketime; semantics match what the
 * rig relies on (block timestamps land exactly on the step time).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>

static time_t frozen = -1;

static time_t parse_faketime(void) {
    const char *s = getenv("FAKETIME");
    if (!s) return -1;
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    /* "YYYY-MM-DD HH:MM:SS" by field position. */
    if (strlen(s) < 19) return -1;
    char buf[8];
    #define FIELD(off, len, dst) do { \
        memcpy(buf, s + (off), (len)); buf[(len)] = 0; (dst) = atoi(buf); \
    } while (0)
    FIELD(0, 4, tmv.tm_year); tmv.tm_year -= 1900;
    FIELD(5, 2, tmv.tm_mon);  tmv.tm_mon -= 1;
    FIELD(8, 2, tmv.tm_mday);
    FIELD(11, 2, tmv.tm_hour);
    FIELD(14, 2, tmv.tm_min);
    FIELD(17, 2, tmv.tm_sec);
    #undef FIELD
    return timegm(&tmv);
}

static void ensure_init(void) {
    if (frozen == -1) frozen = parse_faketime();
}

time_t time(time_t *t) {
    ensure_init();
    if (frozen != -1) {
        if (t) *t = frozen;
        return frozen;
    }
    static time_t (*real_time)(time_t *) = NULL;
    if (!real_time) real_time = dlsym(RTLD_NEXT, "time");
    return real_time(t);
}

int gettimeofday(struct timeval *tv, void *tz) {
    ensure_init();
    if (frozen != -1) {
        if (tv) { tv->tv_sec = frozen; tv->tv_usec = 0; }
        if (tz) memset(tz, 0, sizeof(struct timezone));
        return 0;
    }
    static int (*real_gtod)(struct timeval *, void *) = NULL;
    if (!real_gtod) real_gtod = dlsym(RTLD_NEXT, "gettimeofday");
    return real_gtod(tv, tz);
}

int clock_gettime(clockid_t clk, struct timespec *ts) {
    static int (*real_cgt)(clockid_t, struct timespec *) = NULL;
    if (!real_cgt) real_cgt = dlsym(RTLD_NEXT, "clock_gettime");
    if (clk == CLOCK_REALTIME || clk == CLOCK_REALTIME_COARSE) {
        ensure_init();
        if (frozen != -1) {
            ts->tv_sec = frozen;
            ts->tv_nsec = 0;
            return 0;
        }
    }
    return real_cgt(clk, ts);
}
