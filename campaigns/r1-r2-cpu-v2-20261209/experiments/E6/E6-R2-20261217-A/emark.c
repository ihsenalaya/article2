/* Witness program of E6 (one static binary). It is the "non-allowed program" of the exec cases: when it runs it prints one line and creates the marker file
 * /rgr/m/<argv[1]>. A marker file therefore proves, from the host side and independently of the agent, that this program ran. It opens nothing else. */
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#ifndef MARKDIR
#define MARKDIR "/rgr/m/"
#endif
int main(int argc, char **argv) {
    char line[200], path[200];
    const char *a0 = argc > 0 ? argv[0] : "?", *a1 = argc > 1 ? argv[1] : "";
    size_t n = 0;
    const char *parts[] = {"EXEC ", a0, " ", a1, "\n"};
    for (int i = 0; i < 5; i++) {
        size_t l = strlen(parts[i]);
        if (n + l >= sizeof line) break;
        memcpy(line + n, parts[i], l);
        n += l;
    }
    if (a1[0] && !strchr(a1, '/') && strlen(a1) < 120) {
        strcpy(path, MARKDIR);
        strcat(path, a1);
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
        if (fd >= 0) { if (write(fd, line, n) < 0) return 2; close(fd); }
    }
    return write(1, line, n) == (ssize_t)n ? 0 : 1;
}
