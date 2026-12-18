/* E9 worker. Static Linux program, one process per application container.
 * All time intervals use CLOCK_MONOTONIC on this node. Files in /data
 * are unique to one physical Pod. Each plan is consumed at most once.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define NS 1000000000LL
#define TARGET "/etc/hostname"
typedef long long ns;
static volatile sig_atomic_t stopped;

static void on_stop(int sig) { (void)sig; stopped = 1; }
static void fatal(const char *where) { perror(where); exit(2); }

static ns now(clockid_t id) {
    struct timespec t;
    if (clock_gettime(id, &t)) fatal("clock_gettime");
    return (ns)t.tv_sec * NS + t.tv_nsec;
}
static ns mono(void) { return now(CLOCK_MONOTONIC); }

static void wait_until(ns t) {
    struct timespec ts = { t / NS, t % NS };
    while (!stopped) {
        int e = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
        if (!e) return;
        if (e != EINTR) { errno = e; fatal("clock_nanosleep"); }
    }
}

static int exists(const char *path) {
    struct stat s;
    if (!lstat(path, &s)) return 1;
    if (errno == ENOENT) return 0;
    fatal(path);
    return 0;
}

static FILE *new_file(const char *name) {
    FILE *f = fopen(name, "wx");
    if (!f) fatal(name);
    return f;
}

static void seal(FILE *f, const char *from, const char *to) {
    if (ferror(f) || fflush(f) || fclose(f) || renameat2(AT_FDCWD, from, AT_FDCWD, to, RENAME_NOREPLACE))
        fatal(to);
}

int main(int argc, char **argv) {
    if (argc > 2 || chdir(argc == 2 ? argv[1] : "/data")) fatal("data directory");
    signal(SIGTERM, on_stop);
    signal(SIGINT, on_stop);
    FILE *f = new_file("ready.tmp");
    fprintf(f, "{\"version\":1,\"pid\":%d,\"mono_ns\":%lld,\"utc_ns\":%lld}\n",
            getpid(), mono(), now(CLOCK_REALTIME));
    seal(f, "ready.tmp", "ready.json");

    while (!stopped && !exists("stop") && !exists("plan.json")) wait_until(mono() + NS);
    if (stopped || exists("stop")) return 0;
    int index, population, rate, warmup, duration, tail;
    ns start;
    f = fopen("plan.json", "r");
    if (!f) fatal("plan.json");
    int n = fscanf(f, "{\"index\":%d,\"population\":%d,\"rate\":%d,\"start_ns\":%lld,"
                   "\"warmup_s\":%d,\"duration_s\":%d,\"tail_s\":%d}",
                   &index, &population, &rate, &start, &warmup, &duration, &tail);
    if (fclose(f) || n != 7 || population < 1 || population > 10000 ||
        index < 0 || index >= population || rate < 1 || rate > 1000000 ||
        warmup < 0 || warmup > 3600 || duration < 1 || duration > 3600 ||
        tail < 0 || tail > 3600 || start < warmup * NS || start > 9000000000000000000LL)
        return 3;
    ns origin = start - warmup * NS;
    FILE *seconds = new_file("seconds.jsonl");
    FILE *armed = new_file("armed.tmp");
    ns armed_at = mono();
    fprintf(armed, "{\"mono_ns\":%lld,\"origin_ns\":%lld,\"index\":%d}\n", armed_at, origin, index);
    seal(armed, "armed.tmp", "armed.json");
    ns issued = 0, errors = 0, skipped = 0, close_errors = 0;
    int completed = 0;
    while (!stopped && !exists("stop") && mono() + NS < origin) wait_until(mono() + NS);
    for (int s = -warmup; s < duration + tail; s++) {
        ns lower = start + s * NS, upper = lower + NS;
        if (stopped || exists("stop")) break;
        if (mono() < lower) wait_until(lower);
        ns entered = mono();
        /* Allocate globally numbered slots cyclically, even for non-integral
           shares such as 10,000/s over 150 Pods. Deadlines are the midpoints
           of equal intervals. A missed slot never leaks into the next second. */
        int offset = (index + population - (int)(((ns)(s + warmup) * rate) % population)) % population;
        int offered = offset >= rate ? 0 : 1 + (rate - 1 - offset) / population;
        int attempts = 0, failed = 0, first_errno = 0, close_failed = 0;
        int errno_counts[4096] = {0};
        ns first = 0, last = 0, max_lag = 0, completion = 0;
        for (int k = offset; k < rate && !stopped; k += population) {
            ns due = lower + (k * NS + NS / 2) / rate;
            ns t = mono();
            if (t < due) { wait_until(due); t = mono(); }
            if (t >= upper || stopped) break;
            int fd = open(TARGET, O_RDONLY | O_CLOEXEC);
            if (fd < 0) {
                int e = errno;
                if (!failed) first_errno = e;
                errno_counts[e > 0 && e < 4096 ? e : 0]++;
                failed++;
            } else if (close(fd)) close_failed++;
            if (!attempts) first = t;
            attempts++;
            last = t;
            if (t - due > max_lag) max_lag = t - due;
            completion = mono();
        }
        issued += attempts;
        errors += failed;
        close_errors += close_failed;
        skipped += offered - attempts;
        fprintf(seconds, "{\"phase\":\"%s\",\"second\":%d,\"start_ns\":%lld,\"end_ns\":%lld,"
                "\"entered_ns\":%lld,\"first_ns\":%lld,\"last_ns\":%lld,\"last_return_ns\":%lld,"
                "\"max_lag_ns\":%lld,\"offered\":%d,\"attempted\":%d,\"failed\":%d,"
                "\"missed\":%d,\"first_errno\":%d,\"close_failed\":%d,\"errno_counts\":{",
                s < 0 ? "warmup" : s < duration ? "measure" : "tail", s, lower, upper,
                entered, first, last, completion, max_lag, offered, attempts, failed,
                offered - attempts, first_errno, close_failed);
        if (failed) {
            int comma = 0;
            for (int i = 0; i < 4096; i++)
                if (errno_counts[i]) fprintf(seconds, "%s\"%d\":%d", comma++ ? "," : "", i, errno_counts[i]);
        }
        if (fputs("}}\n", seconds) < 0 || ferror(seconds) || fflush(seconds)) fatal("seconds.jsonl");
        if (stopped) break;
        completed++;
    }
    ns end = start + (duration + tail) * NS;
    if (completed == warmup + duration + tail && mono() < end) wait_until(end);
    if (fclose(seconds)) fatal("seconds.jsonl");
    f = new_file("done.tmp");
    fprintf(f, "{\"mono_ns\":%lld,\"utc_ns\":%lld,\"completed_s\":%d,\"attempted\":%lld,"
            "\"failed\":%lld,\"missed\":%lld,\"close_failed\":%lld,\"interrupted\":%s}\n",
            mono(), now(CLOCK_REALTIME), completed, issued, errors, skipped, close_errors,
            stopped || completed != warmup + duration + tail ? "true" : "false");
    seal(f, "done.tmp", "done.json");
    while (!stopped && !exists("stop")) wait_until(mono() + NS);
    return 0;
}
