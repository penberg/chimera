// RUN: %cc %s -o %t && rm -rf %t.d && %t prep %t.d
// RUN: case "%runner" in ""|*--unsafe*) : ;; *) cd %t.d/home/project && HOME=%t.d/home CHIMERA_CONFIG=%t.d/config.toml %runner -i agent ./check check %t.d/home ;; esac
//
// The Linux calls that take a path without opening it, inotify_add_watch
// and name_to_handle_at, see the same view as open and stat: a secret the
// identity does not hold does not exist for them either, while the
// directory the run started in does.

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

static int write_file(const char *path, const char *text, mode_t mode) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, mode);
    if (fd < 0) return -1;
    ssize_t n = (ssize_t)strlen(text);
    if (write(fd, text, (size_t)n) != n) return -1;
    return close(fd);
}

static int prep(const char *self, const char *d) {
    char p[4096];
    const char *dirs[] = {"", "/home", "/home/.ssh", "/home/project"};
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
        snprintf(p, sizeof p, "%s%s", d, dirs[i]);
        if (mkdir(p, 0755) != 0) return 2;
    }
    snprintf(p, sizeof p, "%s/home/.ssh/id", d);
    if (write_file(p, "key\n", 0600) != 0) return 3;
    snprintf(p, sizeof p, "%s/home/project/p", d);
    if (write_file(p, "project\n", 0644) != 0) return 4;
    // The program lives in the project: the suite's temporary directory is
    // closed to the run.
    char cmd[8192];
    snprintf(cmd, sizeof cmd, "cp '%s' '%s/home/project/check'", self, d);
    if (system(cmd) != 0) return 5;
    snprintf(p, sizeof p, "%s/config.toml", d);
    if (write_file(p,
                   "[secrets.ssh]\npath = \"~/.ssh\"\n\n"
                   "[identities.agent]\nsecrets = []\n",
                   0644) != 0)
        return 6;
    return 0;
}

static int handle(const char *path) {
    struct file_handle *h = malloc(sizeof *h + MAX_HANDLE_SZ);
    h->handle_bytes = MAX_HANDLE_SZ;
    int mount_id;
    int r = name_to_handle_at(AT_FDCWD, path, h, &mount_id, 0);
    free(h);
    return r;
}

static int check(const char *home) {
    char secret[4096];
    snprintf(secret, sizeof secret, "%s/.ssh/id", home);
    int in = inotify_init1(0);
    if (in < 0) return 10;
    if (inotify_add_watch(in, secret, IN_ALL_EVENTS) >= 0 || errno != ENOENT) return 11;
    if (handle(secret) == 0 || errno != ENOENT) return 12;
    if (inotify_add_watch(in, "p", IN_ALL_EVENTS) < 0) return 13;
    if (handle("p") != 0) return 14;
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "prep")) return prep(argv[0], argv[2]);
    if (argc == 3 && !strcmp(argv[1], "check")) return check(argv[2]);
    return 1;
}
