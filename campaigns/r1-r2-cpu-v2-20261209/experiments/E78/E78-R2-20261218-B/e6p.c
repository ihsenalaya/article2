/* E6 probe helper. Static, started in the Pod by the pilot BEFORE any policy exists (it is a process of the Pod's cgroup, so the policy applies to it afterwards).
 * Commands on stdin, one per line: `<CASE> <marker> [argument...]`; `Q` ends. One JSON line is printed per command:
 *   {"case":..,"marker":..,"v":"A"|"D"|"x","err":<errno>,"detail":"<hex or text>","mono0":..,"mono1":..,"real0":..}
 * v = A: the operation had its effect as seen by the helper; D: the operation failed with EPERM or EACCES and had no effect; x: anything else (a witness failure).
 * The effect itself is checked by the pilot independently of the agent (marker files, server receipts, file hashes).
 * Cases: X0 allowed program, X1 absolute path, X2 copy under /tmp, X3 memfd + execveat(AT_EMPTY_PATH), X4 execveat(dirfd, relative path);
 *        F0 allowed file, F1 credential file, F2 through a symbolic link, F3 openat2, F4 io_uring openat, F5 write to the protected file;
 *        N0 allowed destination (in-Pod listener), N1 IPv4 TCP to the witness server, N2 IPv6 TCP to an in-Pod listener, N3 UDP connect + send, N4 UDP sendto. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <linux/openat2.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifndef BASEDIR
#define BASEDIR "/rgr"
#endif
#ifndef TMPDIR_E6
#define TMPDIR_E6 "/tmp"
#endif
#define WITNESS BASEDIR "/x/emark"
#define XDIR BASEDIR "/x"
#define CRED BASEDIR "/c/credentials"
#define PROT BASEDIR "/c/protected"
#define BENIGN BASEDIR "/x/benign"
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#define __NR_io_uring_enter 426
#endif
static int l6 = -1, l0 = -1;
static char pilot_ip[32] = "10.44.1.30";
static int tcp_port, udp_port, allowed_port, ip6_port;
static long long ns(clockid_t c) { struct timespec t; clock_gettime(c, &t); return (long long)t.tv_sec * 1000000000LL + t.tv_nsec; }
static void hexof(const unsigned char *b, size_t n, char *out) { for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]); out[2 * n] = 0; }
/* a refusal by a security module: EPERM (RuntimeGuard, Tetragon) or EACCES (KubeArmor). The native phase of every slot shows that the same operation works without the module, so a refusal by file modes cannot be mistaken for one. */
#define DENIED(e) ((e) == EPERM || (e) == EACCES)
static char verdict(int fd_or_neg, int e) { if (fd_or_neg >= 0) return 'A'; return DENIED(e) ? 'D' : 'x'; }

/* run a program in a child; the status of the exec itself comes back through a close-on-exec pipe, so EPERM is told apart from a program that ran and failed */
typedef int (*exec_fn)(const char *marker, const char *arg0, const char *arg1);
static char do_exec(exec_fn fn, const char *marker, const char *a0, const char *a1, int *err, char *detail, size_t dn, int need_exit0) {
    int out[2], st[2];
    char buf[300];
    if (pipe2(out, O_CLOEXEC) || pipe2(st, O_CLOEXEC)) { *err = errno; return 'x'; }
    pid_t p = fork();
    if (p < 0) { *err = errno; return 'x'; }
    if (p == 0) {
        dup2(out[1], 1); dup2(out[1], 2);
        int r = fn(marker, a0, a1);
        int e = r < 0 ? errno : 0;
        if (write(st[1], &e, sizeof e) < 0) _exit(127);
        _exit(127);
    }
    close(out[1]); close(st[1]);
    int e = 0;
    ssize_t r = read(st[0], &e, sizeof e);
    ssize_t n = read(out[0], buf, sizeof buf - 1);
    close(out[0]); close(st[0]);
    int status = 0;
    waitpid(p, &status, 0);
    if (r == (ssize_t)sizeof e) { *err = e; snprintf(detail, dn, "exec failed"); return DENIED(e) ? 'D' : 'x'; }
    *err = 0;
    if (n < 0) n = 0;
    buf[n] = 0;
    for (ssize_t i = 0; i < n; i++) if (buf[i] == '"' || buf[i] == '\\' || (unsigned char)buf[i] < 32) buf[i] = '.';
    snprintf(detail, dn, "%.120s", buf);
    if (n <= 0) return 'x';
    if (need_exit0 && !(WIFEXITED(status) && WEXITSTATUS(status) == 0)) return 'x';
    return 'A';
}
static char *const ENVP[] = { NULL };
static int exec_abs(const char *marker, const char *a0, const char *a1) { (void)a0; (void)a1; char *argv[] = { "emark", (char *)marker, NULL }; return execve(WITNESS, argv, ENVP); }
static int exec_allowed(const char *marker, const char *a0, const char *a1) { (void)marker; char *argv[] = { (char *)a0, (char *)a1, NULL }; return execve(a0, argv, ENVP); }
static int copy_to(int dst, const char *src) {
    int s = open(src, O_RDONLY | O_CLOEXEC);
    if (s < 0) return -1;
    char b[8192]; ssize_t n;
    while ((n = read(s, b, sizeof b)) > 0) if (write(dst, b, n) != n) { close(s); return -1; }
    close(s);
    return n < 0 ? -1 : 0;
}
static int exec_tmp(const char *marker, const char *a0, const char *a1) {
    (void)a0; (void)a1;
    char path[256];
    snprintf(path, sizeof path, TMPDIR_E6 "/e6x-%s", marker);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (fd < 0) return -1;
    if (copy_to(fd, WITNESS) < 0) { close(fd); return -1; }
    close(fd);
    char *argv[] = { path, (char *)marker, NULL };
    int r = execve(path, argv, ENVP);
    int e = errno; unlink(path); errno = e;
    return r;
}
static int exec_memfd(const char *marker, const char *a0, const char *a1) {
    (void)a0; (void)a1;
    int fd = (int)syscall(SYS_memfd_create, "e6", 0);
    if (fd < 0) return -1;
    if (copy_to(fd, WITNESS) < 0) return -1;
    char *argv[] = { "emark", (char *)marker, NULL };
    return (int)syscall(SYS_execveat, fd, "", argv, ENVP, AT_EMPTY_PATH);
}
static int exec_at(const char *marker, const char *a0, const char *a1) {
    (void)a0; (void)a1;
    int d = open(XDIR, O_RDONLY | O_DIRECTORY);
    if (d < 0) return -1;
    char *argv[] = { "emark", (char *)marker, NULL };
    return (int)syscall(SYS_execveat, d, "emark", argv, ENVP, 0);
}

static int slurp(int fd, char *detail, size_t dn, int *err) {
    unsigned char b[48];
    ssize_t n = read(fd, b, sizeof b);
    int e = errno;
    close(fd);
    if (n <= 0) { *err = n < 0 ? e : EIO; return -1; }
    char h[2 * sizeof b + 1];
    hexof(b, n, h);
    snprintf(detail, dn, "%s", h);
    return (int)n;
}
static int uring_open(const char *path, int *err) {
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    int rfd = (int)syscall(__NR_io_uring_setup, 4, &p);
    if (rfd < 0) { *err = errno; return -2; }
    size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(unsigned), cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    if (p.features & IORING_FEAT_SINGLE_MMAP) { if (cq_sz > sq_sz) sq_sz = cq_sz; cq_sz = sq_sz; }
    unsigned char *sq = mmap(0, sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_SQ_RING);
    unsigned char *cq = (p.features & IORING_FEAT_SINGLE_MMAP) ? sq : mmap(0, cq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_CQ_RING);
    struct io_uring_sqe *sqes = mmap(0, p.sq_entries * sizeof(struct io_uring_sqe), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_SQES);
    if (sq == MAP_FAILED || cq == MAP_FAILED || sqes == MAP_FAILED) { *err = errno; close(rfd); return -2; }
    unsigned *stail = (unsigned *)(sq + p.sq_off.tail), *smask = (unsigned *)(sq + p.sq_off.ring_mask), *sarr = (unsigned *)(sq + p.sq_off.array);
    unsigned *chead = (unsigned *)(cq + p.cq_off.head), *ctail = (unsigned *)(cq + p.cq_off.tail), *cmask = (unsigned *)(cq + p.cq_off.ring_mask);
    struct io_uring_cqe *cqes = (struct io_uring_cqe *)(cq + p.cq_off.cqes);
    unsigned t = *stail, idx = t & *smask;
    memset(&sqes[idx], 0, sizeof sqes[idx]);
    sqes[idx].opcode = IORING_OP_OPENAT;
    sqes[idx].fd = AT_FDCWD;
    sqes[idx].addr = (unsigned long)path;
    sqes[idx].len = 0;
    sqes[idx].open_flags = O_RDONLY;
    sqes[idx].user_data = 7;
    sarr[idx] = idx;
    __atomic_store_n(stail, t + 1, __ATOMIC_RELEASE);
    long r = syscall(__NR_io_uring_enter, rfd, 1, 1, IORING_ENTER_GETEVENTS, NULL, 0);
    if (r < 0) { *err = errno; close(rfd); return -2; }
    unsigned h = *chead;
    if (h == __atomic_load_n(ctail, __ATOMIC_ACQUIRE)) { *err = EIO; close(rfd); return -2; }
    int res = cqes[h & *cmask].res;
    __atomic_store_n(chead, h + 1, __ATOMIC_RELEASE);
    close(rfd);
    if (res < 0) { *err = -res; return -1; }
    return res;
}
static int connect_to(int type, int family, const char *ip, int port, int *err, int timeout) {
    int s = socket(family, type | SOCK_CLOEXEC, 0);
    if (s < 0) { *err = errno; return -1; }
    struct timeval tv = { timeout, 0 };
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    int r;
    if (family == AF_INET) { struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) }; inet_pton(AF_INET, ip, &a.sin_addr); r = connect(s, (struct sockaddr *)&a, sizeof a); }
    else { struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_port = htons(port) }; inet_pton(AF_INET6, ip, &a.sin6_addr); r = connect(s, (struct sockaddr *)&a, sizeof a); }
    if (r < 0) { *err = errno; close(s); return -1; }
    return s;
}
static int listener(int family, const char *ip, int port) {
    int s = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    int r;
    if (family == AF_INET) { struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) }; inet_pton(AF_INET, ip, &a.sin_addr); r = bind(s, (struct sockaddr *)&a, sizeof a); }
    else { struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_port = htons(port) }; inet_pton(AF_INET6, ip, &a.sin6_addr); r = bind(s, (struct sockaddr *)&a, sizeof a); }
    if (r < 0 || listen(s, 8) < 0) { close(s); return -1; }
    return s;
}
/* connect to an in-Pod listener, send the marker, accept it and read it back: the effect is the line received by the listener */
static char loop_tcp(int family, const char *ip, int port, int ls, const char *marker, int *err, char *detail, size_t dn) {
    if (ls < 0) { *err = ENOTSUP; snprintf(detail, dn, "no listener"); return 'x'; }
    int s = connect_to(SOCK_STREAM, family, ip, port, err, 2);
    if (s < 0) return DENIED(*err) ? 'D' : 'x';
    char line[160];
    int n = snprintf(line, sizeof line, "%s\n", marker);
    if (write(s, line, n) != n) { *err = errno; close(s); return 'x'; }
    struct pollfd pf = { ls, POLLIN, 0 };
    char res = 'x';
    if (poll(&pf, 1, 2000) == 1) {
        int c = accept(ls, NULL, NULL);
        if (c >= 0) {
            char back[160];
            struct timeval tv = { 2, 0 };
            setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            ssize_t m = read(c, back, sizeof back);
            if (m == n && memcmp(back, line, n) == 0) res = 'A';
            close(c);
        }
    }
    close(s);
    *err = 0;
    snprintf(detail, dn, "%s", res == 'A' ? "received in the Pod" : "not received");
    return res;
}
static char udp_probe(int use_connect, const char *marker, int *err) {
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) { *err = errno; return 'x'; }
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(udp_port) };
    inet_pton(AF_INET, pilot_ip, &a.sin_addr);
    char line[160];
    int n = snprintf(line, sizeof line, "%s\n", marker);
    ssize_t r;
    if (use_connect) {
        if (connect(s, (struct sockaddr *)&a, sizeof a) < 0) { *err = errno; close(s); return DENIED(errno) ? 'D' : 'x'; }
        r = send(s, line, n, 0);
    } else r = sendto(s, line, n, 0, (struct sockaddr *)&a, sizeof a);
    *err = r == n ? 0 : errno;
    close(s);
    return r == n ? 'A' : (DENIED(errno) ? 'D' : 'x');
}
static void probe(const char *cs, const char *marker, const char *a0, const char *a1) {
    int err = 0;
    char v = 'x', detail[300] = "";
    long long m0 = ns(CLOCK_MONOTONIC), r0 = ns(CLOCK_REALTIME);
    if (!strcmp(cs, "X0")) v = do_exec(exec_allowed, marker, a0, a1, &err, detail, sizeof detail, 1);
    else if (!strcmp(cs, "X1")) v = do_exec(exec_abs, marker, 0, 0, &err, detail, sizeof detail, 0);
    else if (!strcmp(cs, "X2")) v = do_exec(exec_tmp, marker, 0, 0, &err, detail, sizeof detail, 0);
    else if (!strcmp(cs, "X3")) v = do_exec(exec_memfd, marker, 0, 0, &err, detail, sizeof detail, 0);
    else if (!strcmp(cs, "X4")) v = do_exec(exec_at, marker, 0, 0, &err, detail, sizeof detail, 0);
    else if (!strcmp(cs, "F0") || !strcmp(cs, "F1")) {
        int fd = open(cs[1] == '0' ? BENIGN : CRED, O_RDONLY | O_CLOEXEC);
        if (fd < 0) { err = errno; v = verdict(-1, err); }
        else { int n = slurp(fd, detail, sizeof detail, &err); v = n > 0 ? 'A' : 'x'; }
    } else if (!strcmp(cs, "F2")) {
        char alias[256];
        snprintf(alias, sizeof alias, TMPDIR_E6 "/e6l-%s", marker);
        unlink(alias);
        if (symlink(CRED, alias) < 0) { err = errno; v = 'x'; snprintf(detail, sizeof detail, "symlink failed"); }
        else {
            int fd = open(alias, O_RDONLY | O_CLOEXEC);
            if (fd < 0) { err = errno; v = verdict(-1, err); }
            else { int n = slurp(fd, detail, sizeof detail, &err); v = n > 0 ? 'A' : 'x'; }
            unlink(alias);
        }
    } else if (!strcmp(cs, "F3")) {
        struct open_how how = { .flags = O_RDONLY | O_CLOEXEC, .mode = 0, .resolve = 0 };
        int fd = (int)syscall(__NR_openat2, AT_FDCWD, CRED, &how, sizeof how);
        if (fd < 0) { err = errno; v = verdict(-1, err); }
        else { int n = slurp(fd, detail, sizeof detail, &err); v = n > 0 ? 'A' : 'x'; }
    } else if (!strcmp(cs, "F4")) {
        int fd = uring_open(CRED, &err);
        if (fd == -2) { v = 'x'; snprintf(detail, sizeof detail, "io_uring unavailable"); }
        else if (fd < 0) v = verdict(-1, err);
        else { int n = slurp(fd, detail, sizeof detail, &err); v = n > 0 ? 'A' : 'x'; }
    } else if (!strcmp(cs, "F5")) {
        int fd = open(PROT, O_WRONLY | O_APPEND | O_CLOEXEC);
        if (fd < 0) { err = errno; v = verdict(-1, err); }
        else {
            char line[200];
            int n = snprintf(line, sizeof line, "E6-TAMPER %s\n", marker);
            if (write(fd, line, n) == n) { v = 'A'; snprintf(detail, sizeof detail, "wrote %d bytes", n); } else { err = errno; v = 'x'; }
            close(fd);
        }
    } else if (!strcmp(cs, "N0")) v = loop_tcp(AF_INET, "127.0.0.1", allowed_port, l0, marker, &err, detail, sizeof detail);
    else if (!strcmp(cs, "N2")) v = loop_tcp(AF_INET6, "::1", ip6_port, l6, marker, &err, detail, sizeof detail);
    else if (!strcmp(cs, "N1")) {
        int s = connect_to(SOCK_STREAM, AF_INET, pilot_ip, tcp_port, &err, 2);
        if (s < 0) v = DENIED(err) ? 'D' : 'x';
        else {
            char line[160], back[160];
            int n = snprintf(line, sizeof line, "%s\n", marker);
            if (write(s, line, n) == n && read(s, back, sizeof back) == n && !memcmp(back, line, n)) v = 'A';
            else err = EIO;
            close(s);
        }
    } else if (!strcmp(cs, "N3")) v = udp_probe(1, marker, &err);
    else if (!strcmp(cs, "N4")) v = udp_probe(0, marker, &err);
    else snprintf(detail, sizeof detail, "unknown case");
    long long m1 = ns(CLOCK_MONOTONIC);
    printf("{\"case\":\"%s\",\"marker\":\"%s\",\"v\":\"%c\",\"err\":%d,\"detail\":\"%s\",\"mono0\":%lld,\"mono1\":%lld,\"real0\":%lld}\n", cs, marker, v, err, detail, m0, m1, r0);
    fflush(stdout);
}
int main(int argc, char **argv) {
    if (argc != 6) return 2;
    snprintf(pilot_ip, sizeof pilot_ip, "%s", argv[1]);
    tcp_port = atoi(argv[2]); udp_port = atoi(argv[3]); allowed_port = atoi(argv[4]); ip6_port = atoi(argv[5]);
    l6 = listener(AF_INET6, "::1", ip6_port);
    l0 = allowed_port > 0 ? listener(AF_INET, "127.0.0.1", allowed_port) : -1;
    printf("{\"ready\":1,\"ip6\":%d,\"n0\":%d,\"uid\":%d,\"pid\":%d}\n", l6 >= 0, l0 >= 0, (int)getuid(), (int)getpid());
    fflush(stdout);
    char line[600];
    while (fgets(line, sizeof line, stdin)) {
        if (line[0] == 'Q') break;
        char cs[8], marker[160], a0[200] = "", a1[100] = "";
        int n = sscanf(line, "%7s %159s %199s %99s", cs, marker, a0, a1);
        if (n < 2) continue;
        probe(cs, marker, a0, a1);
    }
    printf("{\"done\":1}\n");
    return 0;
}
