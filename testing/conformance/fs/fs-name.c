// RUN: %cc %s -o %t && rm -rf %t.fixture && %t prep %t.fixture
// RUN: case "%runner" in *--unsafe*) : ;; *chimera*) %t drive %t.fixture "%runner" ;; *) : ;; esac
//
// Naming: `run -n <name>` keeps its filesystem under the name instead of a
// generated id, so `--resume`, `--from` and `fs diff` take the name, and
// `--name` spells the same option. A name that is taken is refused rather
// than resumed, and so are a name that would read back as something else
// (`host`, a path, a scheme) and a name combined with `--resume` or
// `--unsafe`. A name asks for a fresh branch, so an inherited CHIMERA_FS does
// not turn the run into a resume. Every refusal happens before any guest
// runs, so the state directory afterward holds exactly the named
// filesystems.

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int write_file(const char *path, const char *content) {
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0) return -1;
    ssize_t n = (ssize_t)strlen(content);
    if (write(fd, content, n) != n) return -1;
    return close(fd);
}

static int prep(const char *fixture) {
    char path[PATH_MAX];
    if (mkdir(fixture, 0755) != 0 && errno != EEXIST) return 11;
    snprintf(path, sizeof(path), "%s/lower", fixture);
    if (mkdir(path, 0755) != 0 && errno != EEXIST) return 12;
    return 0;
}

static int mark(const char *name, const char *fixture) {
    char lower[PATH_MAX], canon[PATH_MAX], path[PATH_MAX];
    snprintf(lower, sizeof(lower), "%s/lower", fixture);
    if (!realpath(lower, canon)) return 21;
    snprintf(path, sizeof(path), "%s/mark-%s", canon, name);
    return write_file(path, name) == 0 ? 0 : 22;
}

/// The filesystems the state directory holds, joined in sorted order with
/// spaces.
static int entries(const char *state, char *out, size_t size) {
    char fsdir[PATH_MAX];
    snprintf(fsdir, sizeof(fsdir), "%s/chimera/fs", state);
    struct dirent **names;
    int n = scandir(fsdir, &names, NULL, alphasort);
    if (n < 0) return 1;
    out[0] = 0;
    for (int i = 0; i < n; i++) {
        if (names[i]->d_name[0] != '.') {
            if (out[0]) strncat(out, " ", size - strlen(out) - 1);
            strncat(out, names[i]->d_name, size - strlen(out) - 1);
        }
        free(names[i]);
    }
    free(names);
    return 0;
}

/// The filesystem's change-set adds exactly the marks in `want`, a
/// space-separated list, and nothing else.
static int check_diff(const char *chim, const char *id, const char *want) {
    char cmd[PATH_MAX * 2];
    snprintf(cmd, sizeof(cmd), "%s fs diff %s 2>/dev/null", chim, id);
    FILE *p = popen(cmd, "r");
    if (!p) return 1;
    int seen = 0, other = 0;
    char line[PATH_MAX];
    while (fgets(line, sizeof(line), p)) {
        char *mark = strstr(line, "/mark-");
        if (line[0] != 'A' || !mark) {
            other++;
            continue;
        }
        mark += strlen("/mark-");
        mark[strcspn(mark, "\n")] = 0;
        char needle[64];
        snprintf(needle, sizeof(needle), " %s ", mark);
        char hay[256];
        snprintf(hay, sizeof(hay), " %s ", want);
        if (strstr(hay, needle)) seen++;
        else other++;
    }
    if (pclose(p) != 0) return 2;
    int expected = 0;
    for (const char *w = want; *w; w++)
        if (*w != ' ' && (w == want || w[-1] == ' ')) expected++;
    return seen == expected && other == 0 ? 0 : 3;
}

static int run(const char *runner, const char *flags, const char *self,
               const char *name, const char *fixture) {
    char cmd[PATH_MAX * 4];
    snprintf(cmd, sizeof(cmd), "%s %s %s mark %s %s >/dev/null 2>&1", runner,
             flags, self, name, fixture);
    return system(cmd);
}

static int drive(const char *fixture, const char *runner, const char *self) {
    char chim[PATH_MAX], state[PATH_MAX], list[256];
    // The chimera binary is the runner's first token.
    if (sscanf(runner, "%s", chim) != 1) return 31;
    snprintf(state, sizeof(state), "%s/state", fixture);
    if (setenv("XDG_STATE_HOME", state, 1) != 0) return 32;

    // -n keeps the filesystem under the name.
    if (run(runner, "-n work", self, "one", fixture) != 0) return 33;
    if (entries(state, list, sizeof(list)) != 0) return 34;
    if (strcmp(list, "work") != 0) return 35;

    // --resume takes the name, and changes accumulate into it.
    if (run(runner, "--resume work", self, "two", fixture) != 0) return 36;
    if (check_diff(chim, "work", "one two") != 0) return 37;

    // --from takes the name too, and --name spells -n.
    if (run(runner, "--from work --name fork", self, "three", fixture) != 0)
        return 38;
    if (check_diff(chim, "fork", "one two three") != 0) return 39;
    if (check_diff(chim, "work", "one two") != 0) return 40;

    // A name asks for a fresh branch: an inherited CHIMERA_FS is not resumed.
    char env[PATH_MAX];
    snprintf(env, sizeof(env), "%s/chimera/fs/work", state);
    if (setenv("CHIMERA_FS", env, 1) != 0) return 41;
    if (run(runner, "-n fresh", self, "four", fixture) != 0) return 42;
    if (unsetenv("CHIMERA_FS") != 0) return 43;
    if (check_diff(chim, "fresh", "four") != 0) return 44;
    if (check_diff(chim, "work", "one two") != 0) return 45;

    // The guard rails: each command must be refused.
    if (run(runner, "-n work", self, "refused", fixture) == 0) return 46;
    if (run(runner, "-n host", self, "refused", fixture) == 0) return 47;
    if (run(runner, "-n a/b", self, "refused", fixture) == 0) return 48;
    if (run(runner, "-n a:b", self, "refused", fixture) == 0) return 49;
    if (run(runner, "-n .hidden", self, "refused", fixture) == 0) return 50;
    if (run(runner, "-n other --resume work", self, "refused", fixture) == 0)
        return 51;
    if (run(runner, "-n other --unsafe", self, "refused", fixture) == 0)
        return 52;

    // No refusal ran a guest or minted a filesystem.
    if (entries(state, list, sizeof(list)) != 0) return 53;
    if (strcmp(list, "fork fresh work") != 0) return 54;
    if (check_diff(chim, "work", "one two") != 0) return 55;
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "prep") == 0) return prep(argv[2]);
    if (argc == 4 && strcmp(argv[1], "mark") == 0) return mark(argv[2], argv[3]);
    if (argc == 4 && strcmp(argv[1], "drive") == 0)
        return drive(argv[2], argv[3], argv[0]);
    return 10;
}
