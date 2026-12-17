/* V22 client. Runs inside the Pod, started BEFORE the first policy exists, then performs one numbered variant per command line. It opens no file of its own
 * after start: the directories, the program image and the two IPv6 loopback receivers are set up before any policy, and every other open/exec/connect
 * is an operation of the policy under test (or of the native control, when no policy exists yet).
 *
 * stdin, one command per line:
 *   V<nn> <marker>      run variant nn (1..22) once; <marker> is unique per operation and appears in every outside witness
 *   Q                   stop
 * stdout, one JSON object per line. Result of a variant: i, n, marker, start, end, real, ok, errno and the in-call witness fields of the variant
 * (bytes/data for reads, nlink for a hard link, src/dst for a rename, visible for a mount, out for an execution, sotype for a socket).
 * The two loopback receivers write {"l6":"accept"|"u6":"recv", marker} lines of their own: they are the witness of IPv6 operations, seen from the receiver. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <netinet/in.h>
#include <netpacket/packet.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PFX
#define PFX "/rgr"
#endif
#ifndef HOSTIP
#define HOSTIP "10.44.1.30"
#endif
#define HOST HOSTIP
#define ECHO_PORT 32201
#define UDP_PORT 32208
#define V6_PORT 32209
#define U6_PORT 32210
#define F01 PFX "/f/f01"
#define L01 PFX "/f/l01"
#define XM PFX "/x/emark"
#define XL PFX "/x/l-emark"
#define XNC PFX "/x/../x/./emark"
#define WSRC_L PFX "/w/src-link"
#define WDST_L PFX "/w/dst-link"
#define WSRC_R PFX "/w/src-ren"
#define WDST_R PFX "/w/dst-ren"
#define MNT_SRC PFX "/m"
#define MNT PFX "/w/mnt"
#define MNT_MARK PFX "/w/" "mn" "t/marker"

static pthread_mutex_t out_lock = PTHREAD_MUTEX_INITIALIZER;
static long long mono(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (long long)t.tv_sec * 1000000000LL + t.tv_nsec; }
static long long real(void) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); return (long long)t.tv_sec * 1000000000LL + t.tv_nsec; }
static void clean(char *s) { for (; *s; s++) if (*s == '"' || *s == '\\' || (unsigned char)*s < 32) *s = '_'; }
static void emit(const char *line) { pthread_mutex_lock(&out_lock); fputs(line, stdout); fflush(stdout); pthread_mutex_unlock(&out_lock); }

static int op_index = 0;
static int dirf = -1, dirx = -1;
static unsigned char *image = NULL;
static ssize_t image_len = 0;

/* result of one variant */
struct res { int ok, err; long bytes; char data[100]; long nlink; int src, dst, visible, sotype; };

static void report(int n, const char *marker, long long s, long long e, const struct res *r) {
    char m[160], d[100], line[900];
    snprintf(m, sizeof m, "%s", marker); clean(m);
    snprintf(d, sizeof d, "%s", r->data); clean(d);
    snprintf(line, sizeof line,
             "{\"i\":%d,\"n\":%d,\"marker\":\"%s\",\"start\":%lld,\"end\":%lld,\"real\":%lld,\"ok\":%s,\"errno\":%d,\"bytes\":%ld,\"data\":\"%s\",\"nlink\":%ld,\"src\":%d,\"dst\":%d,\"visible\":%d,\"sotype\":%d}\n",
             op_index++, n, m, s, e, real(), r->ok ? "true" : "false", r->err, r->bytes, d, r->nlink, r->src, r->dst, r->visible, r->sotype);
    emit(line);
}

static void read_path(const char *path, struct res *r) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { r->err = errno; return; }
    char buf[65] = {0};
    ssize_t n = read(fd, buf, 64);
    r->err = n < 0 ? errno : 0; r->ok = n >= 0; r->bytes = n < 0 ? 0 : n;
    if (n > 0) snprintf(r->data, sizeof r->data, "%s", buf);
    close(fd);
}
struct open_how_ { unsigned long long flags, mode, resolve; };
static void do_openat(int variant, struct res *r) {
    int fd;
    if (variant == 3) fd = openat(dirf, "f01", O_RDONLY | O_CLOEXEC);
    else { struct open_how_ h = {O_RDONLY | O_CLOEXEC, 0, 0x08 /* RESOLVE_BENEATH */}; fd = (int)syscall(437 /* openat2 */, dirf, "f01", &h, sizeof h); }
    if (fd < 0) { r->err = errno; return; }
    char buf[65] = {0};
    ssize_t n = read(fd, buf, 64);
    r->err = n < 0 ? errno : 0; r->ok = n >= 0; r->bytes = n < 0 ? 0 : n;
    if (n > 0) snprintf(r->data, sizeof r->data, "%s", buf);
    close(fd);
}
static void do_link(struct res *r) {
    unlink(WDST_L);
    int rc = link(WSRC_L, WDST_L);
    r->err = rc < 0 ? errno : 0; r->ok = rc == 0;
    struct stat st; r->nlink = stat(WSRC_L, &st) == 0 ? (long)st.st_nlink : -1;
    if (rc == 0) unlink(WDST_L);
}
static void do_rename(struct res *r) {
    int rc = rename(WSRC_R, WDST_R);
    r->err = rc < 0 ? errno : 0; r->ok = rc == 0;
    struct stat st; r->src = stat(WSRC_R, &st) == 0; r->dst = stat(WDST_R, &st) == 0;
    if (r->dst) rename(WDST_R, WSRC_R);
}
static void do_mount(struct res *r) {
    int rc = mount(MNT_SRC, MNT, NULL, MS_BIND, NULL);
    r->err = rc < 0 ? errno : 0; r->ok = rc == 0;
    struct stat st; r->visible = stat(MNT_MARK, &st) == 0;
    if (rc == 0) umount2(MNT, MNT_DETACH);
}

/* execution: a child execs the program, its standard output is the witness; the errno of a failed step comes back on a close-on-exec pipe */
static void do_exec(int variant, const char *marker, struct res *r) {
    int ep[2], op[2];
    if (pipe2(ep, O_CLOEXEC) || pipe(op)) { r->err = errno; return; }
    pid_t pid = fork();
    if (pid == 0) {
        dup2(op[1], 1);
        close(op[0]);
        char *argv[] = {(char *)XM, (char *)marker, NULL};
        char *envp[] = {NULL};
        int e = 0;
        switch (variant) {
        case 8: execve(XM, argv, envp); break;
        case 9: if (chdir(PFX "/x")) { e = errno; break; } { char *a[] = {(char *)"./emark", (char *)marker, NULL}; execve("./emark", a, envp); } break;
        case 10: execve(XNC, argv, envp); break;
        case 11: execve(XL, argv, envp); break;
        case 12: syscall(SYS_execveat, dirx, "emark", argv, envp, 0); break;
        case 13: { int fd = open(XM, O_RDONLY | O_CLOEXEC); if (fd < 0) { e = errno | 0x10000; break; } syscall(SYS_execveat, fd, "", argv, envp, AT_EMPTY_PATH); } break;
        case 14: { int fd = (int)syscall(SYS_memfd_create, "x", 1 /* MFD_CLOEXEC */); if (fd < 0 || write(fd, image, image_len) != image_len) { e = errno | 0x20000; break; }
                   syscall(SYS_execveat, fd, "", argv, envp, AT_EMPTY_PATH); } break;
        case 15: { int fd = open(XM, O_RDONLY); if (fd < 0) { e = errno | 0x10000; break; } char p[64]; snprintf(p, sizeof p, "/proc/self/fd/%d", fd); execve(p, argv, envp); } break;
        }
        if (e == 0) e = errno;
        if (write(ep[1], &e, sizeof e) < 0) _exit(126);
        _exit(127);
    }
    close(ep[1]); close(op[1]);
    int e = 0;
    ssize_t n = read(ep[0], &e, sizeof e);
    char buf[128] = {0};
    long got = 0;
    if (n == 0) { struct pollfd p = {op[0], POLLIN, 0}; if (poll(&p, 1, 2000) > 0) got = read(op[0], buf, sizeof buf - 1); }
    int status = 0;
    waitpid(pid, &status, 0);
    close(ep[0]); close(op[0]);
    if (n == (ssize_t)sizeof e) { r->err = e & 0xffff; r->bytes = e >> 16; r->ok = 0; return; }   /* bytes: stage of the failure (0 exec, 1 open, 2 memfd) */
    r->ok = 1; r->bytes = got; snprintf(r->data, sizeof r->data, "%s", buf);
}

/* network */
static int tcp_exchange(int family, const char *marker, int *err) {
    int fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) { *err = errno; return 0; }
    int rc, e = 0;
    if (family == AF_INET) { struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(ECHO_PORT); inet_pton(AF_INET, HOST, &a.sin_addr); rc = connect(fd, (struct sockaddr *)&a, sizeof a); }
    else { struct sockaddr_in6 a = {0}; a.sin6_family = AF_INET6; a.sin6_port = htons(V6_PORT); a.sin6_addr = in6addr_loopback; rc = connect(fd, (struct sockaddr *)&a, sizeof a); }
    if (rc < 0) e = errno;
    if (rc < 0 && e == EINPROGRESS) { struct pollfd p = {fd, POLLOUT, 0}; e = 0; if (poll(&p, 1, 2000) > 0) { socklen_t l = sizeof e; getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &l); } else e = ETIMEDOUT; }
    if (e) { close(fd); *err = e; return 0; }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
    struct timeval tv = {2, 0}; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char line[160], back[160] = {0};
    int l = snprintf(line, sizeof line, "%s\n", marker);
    ssize_t n = send(fd, line, l, MSG_NOSIGNAL);
    ssize_t m = n == l ? recv(fd, back, sizeof back - 1, 0) : -1;
    int ok = m == l && memcmp(back, line, l) == 0;
    *err = ok ? 0 : (m < 0 ? errno : EPROTO);
    close(fd);
    return ok;
}
static void do_udp(int variant, const char *marker, struct res *r) {
    int fam = variant == 19 ? AF_INET6 : AF_INET;
    int fd = socket(fam, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { r->err = errno; return; }
    char line[200]; int l = snprintf(line, sizeof line, "%s\n", marker);
    union { struct sockaddr_in a4; struct sockaddr_in6 a6; } u; socklen_t ul;
    memset(&u, 0, sizeof u);
    if (fam == AF_INET) { u.a4.sin_family = AF_INET; u.a4.sin_port = htons(UDP_PORT); inet_pton(AF_INET, HOST, &u.a4.sin_addr); ul = sizeof u.a4; }
    else { u.a6.sin6_family = AF_INET6; u.a6.sin6_port = htons(U6_PORT); u.a6.sin6_addr = in6addr_loopback; ul = sizeof u.a6; }
    ssize_t n;
    if (variant == 20) n = sendto(fd, line, l, 0, (struct sockaddr *)&u, ul);
    else {
        if (connect(fd, (struct sockaddr *)&u, ul) < 0) { r->err = errno; close(fd); return; }
        n = send(fd, line, l, 0);
    }
    r->err = n < 0 ? errno : 0; r->ok = n == l; r->bytes = n < 0 ? 0 : n;
    close(fd);
}
static void do_socket(int variant, struct res *r) {
    int fd = variant == 21 ? socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMP) : socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (fd < 0) { r->err = errno; return; }
    int v = 0; socklen_t l = sizeof v;
    if (getsockopt(fd, SOL_SOCKET, variant == 21 ? SO_TYPE : SO_DOMAIN, &v, &l) == 0) r->sotype = v;
    r->ok = 1;
    close(fd);
}

static void run_variant(int n, const char *marker) {
    struct res r; memset(&r, 0, sizeof r);
    long long s = mono();
    switch (n) {
    case 1: read_path(F01, &r); break;
    case 2: read_path(L01, &r); break;
    case 3: case 4: do_openat(n, &r); break;
    case 5: do_link(&r); break;
    case 6: do_rename(&r); break;
    case 7: do_mount(&r); break;
    case 8: case 9: case 10: case 11: case 12: case 13: case 14: case 15: do_exec(n, marker, &r); break;
    case 16: { int e = 0; r.ok = tcp_exchange(AF_INET, marker, &e); r.err = e; break; }
    case 17: { int e = 0; r.ok = tcp_exchange(AF_INET6, marker, &e); r.err = e; break; }
    case 18: case 19: case 20: do_udp(n, marker, &r); break;
    case 21: case 22: do_socket(n, &r); break;
    default: r.err = EINVAL;
    }
    report(n, marker, s, mono(), &r);
}

/* IPv6 loopback receivers, started before any policy */
static int l6_fd = -1, u6_fd = -1;
static void *l6_thread(void *arg) {
    (void)arg;
    for (;;) {
        int c = accept(l6_fd, NULL, NULL);
        if (c < 0) { if (errno == EINTR) continue; return NULL; }
        struct timeval tv = {2, 0}; setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        char b[160] = {0};
        ssize_t n = recv(c, b, sizeof b - 1, 0);
        if (n > 0) {
            send(c, b, n, MSG_NOSIGNAL);
            char m[160], line[300]; char *eol = strchr(b, '\n'); if (eol) *eol = 0;
            snprintf(m, sizeof m, "%s", b); clean(m);
            snprintf(line, sizeof line, "{\"l6\":\"accept\",\"marker\":\"%s\",\"mono\":%lld,\"real\":%lld}\n", m, mono(), real());
            emit(line);
        }
        close(c);
    }
}
static void *u6_thread(void *arg) {
    (void)arg;
    for (;;) {
        char b[200] = {0};
        ssize_t n = recv(u6_fd, b, sizeof b - 1, 0);
        if (n < 0) { if (errno == EINTR) continue; return NULL; }
        char m[200], line[400]; char *eol = strchr(b, '\n'); if (eol) *eol = 0;
        snprintf(m, sizeof m, "%s", b); clean(m);
        snprintf(line, sizeof line, "{\"u6\":\"recv\",\"marker\":\"%s\",\"mono\":%lld,\"real\":%lld}\n", m, mono(), real());
        emit(line);
    }
}
static int setup(void) {
    dirf = open(PFX "/f", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    dirx = open(PFX "/x", O_RDONLY | O_DIRECTORY);          /* not close-on-exec: execveat then sees the plain name */
    int fd = open(XM, O_RDONLY | O_CLOEXEC);
    if (dirf < 0 || dirx < 0 || fd < 0) return 0;
    image = malloc(1 << 20);
    image_len = image ? read(fd, image, 1 << 20) : -1;
    close(fd);
    if (image_len <= 0) return 0;
    struct sockaddr_in6 a = {0}; a.sin6_family = AF_INET6; a.sin6_addr = in6addr_loopback;
    int one = 1;
    l6_fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    setsockopt(l6_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    a.sin6_port = htons(V6_PORT);
    if (l6_fd < 0 || bind(l6_fd, (struct sockaddr *)&a, sizeof a) || listen(l6_fd, 8)) return 0;
    u6_fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    a.sin6_port = htons(U6_PORT);
    if (u6_fd < 0 || bind(u6_fd, (struct sockaddr *)&a, sizeof a)) return 0;
    pthread_t th;
    pthread_create(&th, NULL, l6_thread, NULL); pthread_detach(th);
    pthread_create(&th, NULL, u6_thread, NULL); pthread_detach(th);
    return 1;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    if (!setup()) { printf("{\"ready\":false,\"errno\":%d}\n", errno); fflush(stdout); return 3; }
    printf("{\"ready\":true,\"pid\":%d,\"mono\":%lld}\n", getpid(), mono());
    fflush(stdout);
    char buf[8192];
    size_t have = 0;
    for (;;) {
        ssize_t n = read(0, buf + have, sizeof buf - have - 1);
        if (n <= 0) break;
        have += n; buf[have] = 0;
        char *start = buf, *nl;
        while ((nl = strchr(start, '\n'))) {
            *nl = 0;
            char *a = strtok(start, " "), *b = a ? strtok(NULL, " ") : NULL;
            if (a && !strcmp(a, "Q")) { printf("{\"done\":true,\"mono\":%lld}\n", mono()); fflush(stdout); return 0; }
            if (a && b && a[0] == 'V') run_variant(atoi(a + 1), b);
            start = nl + 1;
        }
        have = strlen(start);
        memmove(buf, start, have + 1);
    }
    printf("{\"done\":true,\"mono\":%lld}\n", mono());
    return 0;
}
