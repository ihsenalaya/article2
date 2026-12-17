/* Exec target of the E2 series. One static binary, installed under 16 different absolute paths. It prints one line and exits: the line is the witness
 * that the program ran. It opens no file. */
#include <unistd.h>
#include <string.h>
int main(int argc, char **argv) {
    char line[160];
    const char *a0 = argc > 0 ? argv[0] : "?", *a1 = argc > 1 ? argv[1] : "?";
    size_t n = 0;
    const char *parts[] = {"EXEC ", a0, " ", a1, "\n"};
    for (int i = 0; i < 5; i++) {
        size_t l = strlen(parts[i]);
        if (n + l >= sizeof line) break;
        memcpy(line + n, parts[i], l);
        n += l;
    }
    return write(1, line, n) == (ssize_t)n ? 0 : 1;
}
