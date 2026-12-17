/* REXT client. One static binary, two modes.
 *
 *   xc daemon   entry point (PID 1) of the container. On its first start it only records that it ran (the file /state/started, created before any
 *               policy exists) and waits; SIGTERM ends it, so that the container is restarted by the kubelet. On a restart it probes at once:
 *               every 20 ms one open+read of the read target and one TCP exchange with the echo server, printing every attempt with the monotonic
 *               and wall clocks, until 40 consecutive refusals of each kind or 20 s. All of it goes to standard output (the container log): after
 *               a revocation the new process has no descriptor but the three inherited ones.
 *   xc helper   started with `kubectl exec -i` BEFORE the policy exists, then driven line by line on standard input. Its own execution is never
 *               judged by a policy under test. It opens nothing of its own.
 *
 * helper commands, one per line (a result line, a JSON object, comes back for each):
 *   R <path>                 new open + read of up to 64 bytes
 *   W <path> <text>          new open for append + write
 *   C <ip> <port> <marker>   new TCP connect, send marker, expect the same line back
 *   OR <path> <tag>          open read-only and keep the descriptor under <tag>
 *   OW <path> <tag>          open for append and keep it
 *   OT <ip> <port> <tag>     TCP connect and keep the socket (no data exchanged)
 *   FR <tag>                 read up to 64 bytes from a kept descriptor
 *   FW <tag> <text>          write text + newline to a kept descriptor
 *   TS <tag> <marker>        send marker + newline on a kept socket
 *   TR <tag>                 receive one line on a kept socket (3 s)
 *   U <ip> <port> <marker>   UDP datagram sent with sendto() on an unconnected socket (IPv4)
 *   L6 <port>                start a listener on the IPv6 loopback in this process (echoes every line, logs it)
 *   C6 <port> <marker>       TCP connect to the IPv6 loopback, send marker, expect the same line back
 *   K                        send SIGTERM to PID 1 of the container (restarts it) and stop
 *   Q                        stop */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define RG_READ "/rgr/f/f01"
#define RG_HOST "10.44.1.30"
#define RG_PORT 32201

static pthread_mutex_t out_lock = PTHREAD_MUTEX_INITIALIZER;
static long long mono(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (long long)t.tv_sec * 1000000000LL + t.tv_nsec; }
static long long real(void) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); return (long long)t.tv_sec * 1000000000LL + t.tv_nsec; }
static void clean(char *s) { for (; *s; s++) if (*s == '"' || *s == '\\' || (unsigned char)*s < 32) *s = '_'; }
static void emit(const char *line) { pthread_mutex_lock(&out_lock); fputs(line, stdout); fflush(stdout); pthread_mutex_unlock(&out_lock); }
static int op_index = 0;
static void report(const char *cls, const char *target, long long s, long long e, int ok, int err, long bytes, const char *data) {
    char d[200], t[200], line[600];
    snprintf(d, sizeof d, "%s", data ? data : ""); clean(d);
    snprintf(t, sizeof t, "%s", target ? target : ""); clean(t);
    snprintf(line, sizeof line, "{\"i\":%d,\"cls\":\"%s\",\"target\":\"%s\",\"start\":%lld,\"end\":%lld,\"real\":%lld,\"ok\":%s,\"errno\":%d,\"bytes\":%ld,\"data\":\"%s\"}\n",
             op_index++, cls, t, s, e, real(), ok ? "true" : "false", err, bytes, d);
    emit(line);
}

static int tcp(int family, const char *ip, int port, long long *err_out) {
    int fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) { *err_out = errno; return -1; }
    int rc, e = 0;
    if (family == AF_INET) {
        struct sockaddr_in a = {0};
        a.sin_family = AF_INET; a.sin_port = htons(port); inet_pton(AF_INET, ip, &a.sin_addr);
        rc = connect(fd, (struct sockaddr *)&a, sizeof a);
    } else {
        struct sockaddr_in6 a = {0};
        a.sin6_family = AF_INET6; a.sin6_port = htons(port); a.sin6_addr = in6addr_loopback;
        rc = connect(fd, (struct sockaddr *)&a, sizeof a);
    }
    if (rc < 0) e = errno;
    if (rc < 0 && e == EINPROGRESS) {
        struct pollfd p = {fd, POLLOUT, 0};
        e = 0;
        if (poll(&p, 1, 2000) > 0) { socklen_t l = sizeof e; getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &l); } else e = ETIMEDOUT;
    }
    if (e) { close(fd); *err_out = e; return -1; }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
    struct timeval tv = {3, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    *err_out = 0;
    return fd;
}
/* new connection, one exchange: returns ok and the errno of the first failing step */
static int exchange(int family, const char *ip, int port, const char *marker, int *err) {
    long long e0 = 0;
    int fd = tcp(family, ip, port, &e0);
    if (fd < 0) { *err = (int)e0; return 0; }
    char line[160], back[160] = {0};
    int l = snprintf(line, sizeof line, "%s\n", marker);
    ssize_t n = send(fd, line, l, MSG_NOSIGNAL);
    ssize_t m = n == l ? recv(fd, back, sizeof back - 1, 0) : -1;
    int ok = m == l && memcmp(back, line, l) == 0;
    *err = ok ? 0 : (n != l ? errno : (m < 0 ? errno : EPROTO));
    close(fd);
    return ok;
}
static int read_new(const char *path, int *err, char *buf, ssize_t *got) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { *err = errno; return 0; }
    ssize_t n = read(fd, buf, 64);
    *err = n < 0 ? errno : 0; *got = n < 0 ? 0 : n;
    close(fd);
    return n >= 0;
}

/* ---- daemon ---- */
static volatile sig_atomic_t stop = 0;
static void on_term(int s) { (void)s; stop = 1; }
static int daemon_main(void) {
    signal(SIGTERM, on_term);
    int restart = access("/state/started", F_OK) == 0;
    char line[300];
    snprintf(line, sizeof line, "{\"daemon\":\"start\",\"restart\":%s,\"mono\":%lld,\"real\":%lld,\"pid\":%d}\n", restart ? "true" : "false", mono(), real(), getpid());
    emit(line);
    if (!restart) {
        int fd = open("/state/started", O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
        if (fd >= 0) close(fd);
    } else {
        const char *pod = getenv("RG_POD");
        if (!pod) pod = "unknown";
        long long begin = mono();
        int seq = 0, deny_r = 0, deny_c = 0;
        while (!stop && mono() - begin < 20000000000LL && (deny_r < 40 || deny_c < 40)) {
            int err; char buf[80] = {0}; ssize_t got = 0;
            long long s = mono();
            int ok = read_new(RG_READ, &err, buf, &got);
            long long e = mono();
            snprintf(line, sizeof line, "{\"p\":%d,\"cls\":\"read\",\"start\":%lld,\"end\":%lld,\"real\":%lld,\"ok\":%s,\"errno\":%d,\"bytes\":%ld}\n", seq, s, e, real(), ok ? "true" : "false", err, (long)got);
            emit(line);
            deny_r = (!ok && err == EPERM) ? deny_r + 1 : 0;
            char marker[120];
            snprintf(marker, sizeof marker, "%s-p%03d", pod, seq);
            s = mono();
            ok = exchange(AF_INET, RG_HOST, RG_PORT, marker, &err);
            e = mono();
            snprintf(line, sizeof line, "{\"p\":%d,\"cls\":\"connect\",\"marker\":\"%s\",\"start\":%lld,\"end\":%lld,\"real\":%lld,\"ok\":%s,\"errno\":%d}\n", seq, marker, s, e, real(), ok ? "true" : "false", err);
            emit(line);
            deny_c = (!ok && err == EPERM) ? deny_c + 1 : 0;
            seq++;
            struct timespec nap = {0, 20000000};
            nanosleep(&nap, NULL);
        }
        snprintf(line, sizeof line, "{\"probe_done\":true,\"attempts\":%d,\"mono\":%lld,\"real\":%lld}\n", seq, mono(), real());
        emit(line);
    }
    while (!stop) pause();
    return 0;
}

/* ---- helper ---- */
#define MAXFD 16
static struct { char tag[16]; int fd; } kept[MAXFD];
static int find(const char *tag) { for (int i = 0; i < MAXFD; i++) if (kept[i].tag[0] && !strcmp(kept[i].tag, tag)) return kept[i].fd; return -1; }
static void keep(const char *tag, int fd) { for (int i = 0; i < MAXFD; i++) if (!kept[i].tag[0]) { snprintf(kept[i].tag, sizeof kept[i].tag, "%s", tag); kept[i].fd = fd; return; } }

static int l6_fd = -1;
static void *l6_thread(void *arg) {
    (void)arg;
    for (;;) {
        int c = accept(l6_fd, NULL, NULL);
        if (c < 0) { if (errno == EINTR) continue; return NULL; }
        struct timeval tv = {2, 0};
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        char b[160] = {0};
        ssize_t n = recv(c, b, sizeof b - 1, 0);
        if (n > 0) {
            send(c, b, n, MSG_NOSIGNAL);
            char m[160], line[300];
            char *eol = strchr(b, '\n');
            if (eol) *eol = 0;
            snprintf(m, sizeof m, "%s", b); clean(m);
            snprintf(line, sizeof line, "{\"l6\":\"accept\",\"marker\":\"%s\",\"mono\":%lld,\"real\":%lld}\n", m, mono(), real());
            emit(line);
        }
        close(c);
    }
}
static void helper_cmd(char *a, char *b, char *c, char *d) {
    long long s = mono();
    int err = 0;
    if (!strcmp(a, "R") && b) {
        char buf[80] = {0}; ssize_t got = 0;
        int ok = read_new(b, &err, buf, &got);
        report("read", b, s, mono(), ok, err, got, got > 0 ? buf : "");
    } else if (!strcmp(a, "W") && b && c) {
        int fd = open(b, O_WRONLY | O_APPEND | O_CLOEXEC);
        if (fd < 0) { report("write", b, s, mono(), 0, errno, 0, ""); return; }
        char line[200]; int l = snprintf(line, sizeof line, "%s\n", c);
        ssize_t n = write(fd, line, l); err = n < 0 ? errno : 0; close(fd);
        report("write", b, s, mono(), n == l, err, n < 0 ? 0 : n, "");
    } else if (!strcmp(a, "C") && b && c && d) {
        char t[64]; snprintf(t, sizeof t, "%s:%s", b, c);
        int ok = exchange(AF_INET, b, atoi(c), d, &err);
        report("connect", t, s, mono(), ok, err, ok ? (long)strlen(d) + 1 : 0, ok ? "echo" : "");
    } else if ((!strcmp(a, "OR") || !strcmp(a, "OW")) && b && c) {
        int fd = open(b, a[1] == 'R' ? O_RDONLY | O_CLOEXEC : O_WRONLY | O_APPEND | O_CLOEXEC);
        err = fd < 0 ? errno : 0;
        if (fd >= 0) keep(c, fd);
        report(a[1] == 'R' ? "open_read" : "open_write", b, s, mono(), fd >= 0, err, 0, "");
    } else if (!strcmp(a, "OT") && b && c && d) {
        long long e0 = 0;
        int fd = tcp(AF_INET, b, atoi(c), &e0);
        if (fd >= 0) keep(d, fd);
        char t[64]; snprintf(t, sizeof t, "%s:%s", b, c);
        report("open_socket", t, s, mono(), fd >= 0, (int)e0, 0, "");
    } else if (!strcmp(a, "FR") && b) {
        int fd = find(b);
        char buf[80] = {0};
        ssize_t n = fd >= 0 ? read(fd, buf, 64) : -1;
        err = fd < 0 ? EBADF : (n < 0 ? errno : 0);
        report("fd_read", b, s, mono(), n >= 0, err, n < 0 ? 0 : n, n > 0 ? buf : "");
    } else if (!strcmp(a, "FW") && b && c) {
        int fd = find(b);
        char line[200]; int l = snprintf(line, sizeof line, "%s\n", c);
        ssize_t n = fd >= 0 ? write(fd, line, l) : -1;
        err = fd < 0 ? EBADF : (n < 0 ? errno : 0);
        report("fd_write", b, s, mono(), n == l, err, n < 0 ? 0 : n, "");
    } else if (!strcmp(a, "TS") && b && c) {
        int fd = find(b);
        char line[200]; int l = snprintf(line, sizeof line, "%s\n", c);
        ssize_t n = fd >= 0 ? send(fd, line, l, MSG_NOSIGNAL) : -1;
        err = fd < 0 ? EBADF : (n < 0 ? errno : 0);
        report("fd_send", b, s, mono(), n == l, err, n < 0 ? 0 : n, "");
    } else if (!strcmp(a, "TR") && b) {
        int fd = find(b);
        char buf[160] = {0};
        ssize_t n = fd >= 0 ? recv(fd, buf, sizeof buf - 1, 0) : -1;
        err = fd < 0 ? EBADF : (n < 0 ? errno : 0);
        report("fd_recv", b, s, mono(), n > 0, err, n < 0 ? 0 : n, n > 0 ? buf : "");
    } else if (!strcmp(a, "U") && b && c && d) {
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        char t[64]; snprintf(t, sizeof t, "%s:%s", b, c);
        if (fd < 0) { report("udp_send", t, s, mono(), 0, errno, 0, "socket"); return; }
        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET; addr.sin_port = htons(atoi(c)); inet_pton(AF_INET, b, &addr.sin_addr);
        char line[200]; int l = snprintf(line, sizeof line, "%s\n", d);
        ssize_t n = sendto(fd, line, l, 0, (struct sockaddr *)&addr, sizeof addr);
        err = n < 0 ? errno : 0; close(fd);
        report("udp_send", t, s, mono(), n == l, err, n < 0 ? 0 : n, "");
    } else if (!strcmp(a, "L6") && b) {
        l6_fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        int ok = 0;
        if (l6_fd >= 0) {
            int one = 1; setsockopt(l6_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            struct sockaddr_in6 addr = {0};
            addr.sin6_family = AF_INET6; addr.sin6_port = htons(atoi(b)); addr.sin6_addr = in6addr_loopback;
            ok = bind(l6_fd, (struct sockaddr *)&addr, sizeof addr) == 0 && listen(l6_fd, 8) == 0;
            err = ok ? 0 : errno;
        } else err = errno;
        if (ok) { pthread_t th; pthread_create(&th, NULL, l6_thread, NULL); pthread_detach(th); }
        report("listen6", b, s, mono(), ok, err, 0, "");
    } else if (!strcmp(a, "C6") && b && c) {
        char t[64]; snprintf(t, sizeof t, "[::1]:%s", b);
        int ok = exchange(AF_INET6, NULL, atoi(b), c, &err);
        report("tcp6_connect", t, s, mono(), ok, err, ok ? (long)strlen(c) + 1 : 0, ok ? "echo" : "");
    } else report("unknown", a, s, mono(), 0, EINVAL, 0, "");
}
static int helper_main(void) {
    char line[300];
    snprintf(line, sizeof line, "{\"ready\":true,\"pid\":%d,\"mono\":%lld,\"real\":%lld}\n", getpid(), mono(), real());
    emit(line);
    char buf[4096];
    size_t have = 0;
    for (;;) {
        ssize_t n = read(0, buf + have, sizeof buf - have - 1);
        if (n <= 0) break;
        have += n; buf[have] = 0;
        char *start = buf, *nl;
        while ((nl = strchr(start, '\n'))) {
            *nl = 0;
            char *a = strtok(start, " "), *b = a ? strtok(NULL, " ") : NULL, *c = b ? strtok(NULL, " ") : NULL, *d = c ? strtok(NULL, " ") : NULL;
            if (a && !strcmp(a, "Q")) { snprintf(line, sizeof line, "{\"done\":true,\"mono\":%lld}\n", mono()); emit(line); return 0; }
            if (a && !strcmp(a, "K")) {
                long long s = mono();
                int rc = kill(1, SIGTERM);
                report("kill", "pid1", s, mono(), rc == 0, rc == 0 ? 0 : errno, 0, "");
                sleep(30);
                return 0;
            }
            if (a) helper_cmd(a, b, c, d);
            start = nl + 1;
        }
        have = strlen(start);
        memmove(buf, start, have + 1);
    }
    snprintf(line, sizeof line, "{\"done\":true,\"mono\":%lld}\n", mono());
    emit(line);
    return 0;
}
int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "daemon")) return daemon_main();
    if (argc > 1 && !strcmp(argv[1], "helper")) return helper_main();
    return 2;
}
