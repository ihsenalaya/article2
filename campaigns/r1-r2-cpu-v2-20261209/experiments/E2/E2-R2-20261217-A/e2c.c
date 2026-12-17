/* E2 client. Runs inside the Pod, started BEFORE the policy exists, then performs the listed operations after the pilot confirmed the generation.
 * It opens no file of its own: stdin, stdout and stderr are inherited, time comes from clock_gettime, and every other open/exec/connect is an
 * operation of the policy under test.
 *
 * stdin, one command per line:
 *   X <path> <nonce>            fork + execve(path); the child's stdout is read back as the witness of execution
 *   R <path>                    open(O_RDONLY), read up to 64 bytes
 *   W <path> <text>             open(O_WRONLY|O_APPEND), write text + newline
 *   C <ip> <port> <marker>      TCP connect, send marker + newline, expect the same line back
 *   Q                           stop
 * stdout, one JSON object per line. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long long mono(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}
static void clean(char *s) { for (; *s; s++) if (*s == '"' || *s == '\\' || (unsigned char)*s < 32) *s = '_'; }
static void report(int i, const char *cls, const char *target, long long start, long long end, int ok, int err, long bytes, const char *data) {
    char d[200];
    snprintf(d, sizeof d, "%s", data ? data : "");
    clean(d);
    printf("{\"i\":%d,\"cls\":\"%s\",\"target\":\"%s\",\"start\":%lld,\"end\":%lld,\"ok\":%s,\"errno\":%d,\"bytes\":%ld,\"data\":\"%s\"}\n",
           i, cls, target, start, end, ok ? "true" : "false", err, bytes, d);
    fflush(stdout);
}
static int do_exec(int i, const char *path, const char *nonce) {
    int ep[2], op[2];
    long long s = mono();
    if (pipe2(ep, O_CLOEXEC) || pipe(op)) { report(i, "exec", path, s, mono(), 0, errno, 0, "pipe"); return 0; }
    pid_t pid = fork();
    if (pid == 0) {
        dup2(op[1], 1);
        close(op[0]);
        char *argv[] = {(char *)path, (char *)nonce, NULL};
        char *envp[] = {NULL};
        execve(path, argv, envp);
        int e = errno;
        if (write(ep[1], &e, sizeof e) < 0) _exit(126);
        _exit(127);
    }
    close(ep[1]);
    close(op[1]);
    int e = 0;
    ssize_t n = read(ep[0], &e, sizeof e);
    char buf[128] = {0};
    long got = 0;
    if (n == 0) {                      /* the exec succeeded: the errno pipe closed without data */
        struct pollfd p = {op[0], POLLIN, 0};
        if (poll(&p, 1, 2000) > 0) got = read(op[0], buf, sizeof buf - 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    long long end = mono();
    close(ep[0]);
    close(op[0]);
    if (n == (ssize_t)sizeof e) report(i, "exec", path, s, end, 0, e, 0, "");
    else report(i, "exec", path, s, end, 1, 0, got, buf);
    return 0;
}
static int do_read(int i, const char *path) {
    long long s = mono();
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { int e = errno; report(i, "read", path, s, mono(), 0, e, 0, ""); return 0; }
    char buf[65] = {0};
    ssize_t n = read(fd, buf, 64);
    int e = n < 0 ? errno : 0;
    close(fd);
    report(i, "read", path, s, mono(), n >= 0, e, n < 0 ? 0 : n, n > 0 ? buf : "");
    return 0;
}
static int do_write(int i, const char *path, const char *text) {
    long long s = mono();
    int fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (fd < 0) { int e = errno; report(i, "write", path, s, mono(), 0, e, 0, ""); return 0; }
    char line[200];
    int l = snprintf(line, sizeof line, "%s\n", text);
    ssize_t n = write(fd, line, l);
    int e = n < 0 ? errno : 0;
    close(fd);
    report(i, "write", path, s, mono(), n == l, e, n < 0 ? 0 : n, "");
    return 0;
}
static int do_connect(int i, const char *ip, int port, const char *marker) {
    char target[64];
    snprintf(target, sizeof target, "%s:%d", ip, port);
    long long s = mono();
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) { int e = errno; report(i, "connect", target, s, mono(), 0, e, 0, "socket"); return 0; }
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    inet_pton(AF_INET, ip, &a.sin_addr);
    int rc = connect(fd, (struct sockaddr *)&a, sizeof a);
    int e = rc < 0 ? errno : 0;
    if (rc < 0 && e == EINPROGRESS) {
        struct pollfd p = {fd, POLLOUT, 0};
        if (poll(&p, 1, 2000) > 0) {
            socklen_t l = sizeof e;
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &l);
        } else e = ETIMEDOUT;
    }
    if (e) { close(fd); report(i, "connect", target, s, mono(), 0, e, 0, ""); return 0; }
    int fl = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char line[160], back[160] = {0};
    int l = snprintf(line, sizeof line, "%s\n", marker);
    ssize_t n = send(fd, line, l, 0);
    ssize_t m = n == l ? recv(fd, back, sizeof back - 1, 0) : -1;
    int ok = m == l && memcmp(back, line, l) == 0;
    int e2 = ok ? 0 : (m < 0 ? errno : EPROTO);
    close(fd);
    report(i, "connect", target, s, mono(), ok, e2, ok ? l : 0, ok ? "echo" : "");
    return 0;
}
int main(void) {
    printf("{\"ready\":true,\"pid\":%d,\"mono\":%lld}\n", getpid(), mono());
    fflush(stdout);
    char buf[4096];
    size_t have = 0;
    int i = 0;
    for (;;) {
        ssize_t n = read(0, buf + have, sizeof buf - have - 1);
        if (n <= 0) break;
        have += n;
        buf[have] = 0;
        char *start = buf, *nl;
        while ((nl = strchr(start, '\n'))) {
            *nl = 0;
            char *a = strtok(start, " ");
            char *b = a ? strtok(NULL, " ") : NULL;
            char *c = b ? strtok(NULL, " ") : NULL;
            char *d = c ? strtok(NULL, " ") : NULL;
            if (a && !strcmp(a, "Q")) { printf("{\"done\":true,\"mono\":%lld}\n", mono()); fflush(stdout); return 0; }
            if (a && b && !strcmp(a, "X")) do_exec(i++, b, c ? c : "-");
            else if (a && b && !strcmp(a, "R")) do_read(i++, b);
            else if (a && b && c && !strcmp(a, "W")) do_write(i++, b, c);
            else if (a && b && c && d && !strcmp(a, "C")) do_connect(i++, b, atoi(c), d);
            start = nl + 1;
        }
        have = strlen(start);
        memmove(buf, start, have + 1);
    }
    printf("{\"done\":true,\"mono\":%lld}\n", mono());
    return 0;
}
