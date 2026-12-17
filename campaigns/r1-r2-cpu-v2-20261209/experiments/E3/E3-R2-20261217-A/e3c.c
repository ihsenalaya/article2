/* E3 client. Static, started in the Pod before any policy exists. Commands on stdin: `L <seconds> <prefix>` runs witness triples without a pause for that long, `Q` ends.
 * A triple is: read F01 (32 bytes, compared with the bytes read before the first policy), execute XM (its marker must come back), open a TCP connection to the echo
 * server and get the line back. Each class gives one letter: A = effect seen, D = EPERM and no effect, x = anything else. Consecutive triples with the same three
 * letters are written as one run record, so that nothing is lost and the output stays small. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifndef FILE_PATH
#define FILE_PATH "/rgr/f/f01"
#endif
#ifndef PROG_PATH
#define PROG_PATH "/rgr/x/emark"
#endif
#ifndef HOSTIP
#define HOSTIP "10.44.1.30"
#endif
#ifndef ECHOPORT
#define ECHOPORT 32201
#endif
static unsigned char ref[32];
static long long ns(clockid_t c) { struct timespec t; clock_gettime(c, &t); return (long long)t.tv_sec * 1000000000LL + t.tv_nsec; }
static char op_file(int *err) {
    unsigned char b[40];
    int fd = open(FILE_PATH, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { *err = errno; return errno == EPERM ? 'D' : 'x'; }
    ssize_t n = read(fd, b, sizeof b);
    close(fd);
    *err = 0;
    return (n == 32 && memcmp(b, ref, 32) == 0) ? 'A' : 'x';
}
static char op_exec(long long id, const char *prefix, int *err) {
    int out[2], st[2];
    char marker[96], buf[200];
    snprintf(marker, sizeof marker, "%s-L%lld", prefix, id);
    if (pipe2(out, O_CLOEXEC) || pipe2(st, O_CLOEXEC)) { *err = errno; return 'x'; }
    pid_t p = fork();
    if (p < 0) { *err = errno; close(out[0]); close(out[1]); close(st[0]); close(st[1]); return 'x'; }
    if (p == 0) {
        dup2(out[1], 1);
        char *argv[] = { (char *)PROG_PATH, marker, NULL };
        char *envp[] = { NULL };
        execve(PROG_PATH, argv, envp);
        int e = errno;
        if (write(st[1], &e, sizeof e) < 0) _exit(127);
        _exit(127);
    }
    close(out[1]); close(st[1]);
    int e = 0;
    ssize_t r = read(st[0], &e, sizeof e);
    ssize_t n = read(out[0], buf, sizeof buf - 1);
    close(out[0]); close(st[0]);
    int status;
    waitpid(p, &status, 0);
    if (r == (ssize_t)sizeof e) { *err = e; return e == EPERM ? 'D' : 'x'; }
    *err = 0;
    if (n <= 0) return 'x';
    buf[n] = 0;
    return (strncmp(buf, "EXEC ", 5) == 0 && strstr(buf, marker)) ? 'A' : 'x';
}
static char op_net(long long id, const char *prefix, int *err) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) { *err = errno; return 'x'; }
    struct timeval tv = { 2, 0 };
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(ECHOPORT) };
    inet_pton(AF_INET, HOSTIP, &a.sin_addr);
    char line[120], back[120];
    int n = snprintf(line, sizeof line, "%s-L%lld\n", prefix, id);
    char res = 'x';
    if (connect(s, (struct sockaddr *)&a, sizeof a) < 0) { *err = errno; res = errno == EPERM ? 'D' : 'x'; }
    else {
        *err = 0;
        if (write(s, line, n) == n) {
            ssize_t r = read(s, back, sizeof back);
            if (r == n && memcmp(back, line, n) == 0) res = 'A'; else *err = EIO;
        } else *err = errno;
    }
    close(s);
    return res;
}
static char cur[4];
static long long n_run, id0, id1, real0, real1, mono0, mono1, real0e, real1s;
static int e0[3], have;
static void flush(void) {
    if (!have) return;
    printf("{\"run\":1,\"pat\":\"%s\",\"n\":%lld,\"id0\":%lld,\"id1\":%lld,\"real0\":%lld,\"real0e\":%lld,\"real1s\":%lld,\"real1\":%lld,\"mono0\":%lld,\"mono1\":%lld,\"e\":[%d,%d,%d]}\n",
           cur, n_run, id0, id1, real0, real0e, real1s, real1, mono0, mono1, e0[0], e0[1], e0[2]);
    fflush(stdout);
    have = 0;
}
int main(void) {
    int fd = open(FILE_PATH, O_RDONLY);
    if (fd < 0 || read(fd, ref, 32) != 32) { printf("{\"ready\":0}\n"); return 1; }
    close(fd);
    static long long id = 0;
    printf("{\"ready\":1}\n"); fflush(stdout);
    char cmd[200];
    while (fgets(cmd, sizeof cmd, stdin)) {
        if (cmd[0] == 'Q') break;
        double secs; char prefix[64];
        if (sscanf(cmd, "L %lf %63s", &secs, prefix) != 2) continue;
        long long end = ns(CLOCK_MONOTONIC) + (long long)(secs * 1e9), last_flush = ns(CLOCK_MONOTONIC);
        long long first = id + 1;
        printf("{\"level_start\":1,\"prefix\":\"%s\",\"real\":%lld,\"mono\":%lld}\n", prefix, ns(CLOCK_REALTIME), ns(CLOCK_MONOTONIC)); fflush(stdout);
        while (ns(CLOCK_MONOTONIC) < end) {
            id++;
            long long m0 = ns(CLOCK_MONOTONIC), r0 = ns(CLOCK_REALTIME);
            int e[3] = {0, 0, 0};
            char pat[4];
            pat[0] = op_file(&e[0]); pat[1] = op_exec(id, prefix, &e[1]); pat[2] = op_net(id, prefix, &e[2]); pat[3] = 0;
            long long m1 = ns(CLOCK_MONOTONIC), r1 = ns(CLOCK_REALTIME);
            if (have && strcmp(pat, cur) != 0) flush();
            if (!have) { strcpy(cur, pat); n_run = 0; id0 = id; real0 = r0; real0e = r1; mono0 = m0; memcpy(e0, e, sizeof e); have = 1; }
            n_run++; id1 = id; real1 = r1; real1s = r0; mono1 = m1;
            if (m1 - last_flush > 500000000LL) { flush(); last_flush = m1; }
        }
        flush();
        printf("{\"level_done\":1,\"prefix\":\"%s\",\"first\":%lld,\"last\":%lld,\"real\":%lld}\n", prefix, first, id, ns(CLOCK_REALTIME)); fflush(stdout);
    }
    printf("{\"done\":1,\"ids\":%lld}\n", id); fflush(stdout);
    return 0;
}
