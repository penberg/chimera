// RUN: %cc %s -o %t && rm -rf %t.d && %t prep %t.d
// RUN: case "%runner" in ""|*--unsafe*) : ;; *) cd %t.d/home/project && HOME=%t.d/home CHIMERA_CONFIG=%t.d/config.toml TEST_TOKEN=token-value OTHER_VAR=other %runner -i agent ./check check %t.d/home ;; esac
// RUN: %t verify %t.d
//
// A run as an identity sees the home directory closed: only the directory
// it starts in and the paths it is granted exist there, the secret of a tool
// it is not granted can be neither seen nor created, and a file it creates in the
// closed home lands in the change-set, not on the host. Of the environment
// it gets a short list, the variables it is granted, and its own name and
// grants. The identity `agent` is granted `token`, an environment variable,
// but not `ssh`, a directory in the home. Natively, and with --unsafe,
// which takes no identity, the run is skipped and only the host check
// remains.

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int write_file(const char *path, const char *text) {
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    fputs(text, f);
    return fclose(f);
}

static int copy_self(const char *self, const char *dst) {
    char buf[65536];
    int in = open(self, O_RDONLY);
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (in < 0 || out < 0) return -1;
    ssize_t n;
    while ((n = read(in, buf, sizeof buf)) > 0)
        if (write(out, buf, (size_t)n) != n) return -1;
    close(in);
    return close(out);
}

// The fixture: a home with a project, a secret directory and an unrelated
// directory, the program inside the project (the temporary directory the
// suite builds in is closed to the run too), and the store.
static int prep(const char *self, const char *d) {
    char p[4096];
    const char *dirs[] = {"", "/home", "/home/.ssh", "/home/other", "/home/project"};
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
        snprintf(p, sizeof p, "%s%s", d, dirs[i]);
        if (mkdir(p, 0755) != 0) return 2;
    }
    snprintf(p, sizeof p, "%s/home/.ssh/id", d);
    if (write_file(p, "key\n") != 0) return 3;
    snprintf(p, sizeof p, "%s/home/other/f", d);
    if (write_file(p, "other\n") != 0) return 4;
    snprintf(p, sizeof p, "%s/home/project/p", d);
    if (write_file(p, "project\n") != 0) return 5;
    snprintf(p, sizeof p, "%s/home/project/check", d);
    if (copy_self(self, p) != 0) return 6;
    snprintf(p, sizeof p, "%s/config.toml", d);
    if (write_file(p,
                   "[tools.ssh]\nsecrets = [\"~/.ssh\"]\n\n"
                   "[tools.token]\nsecrets = [\"env:TEST_TOKEN\"]\n\n"
                   "[identities.agent]\ngrants = [\"token\"]\n") != 0)
        return 7;
    return 0;
}

static int env_is(const char *name, const char *want) {
    const char *v = getenv(name);
    if (!want) return v == NULL;
    return v && strcmp(v, want) == 0;
}

static int check(const char *home) {
    char p[4096];
    struct stat st;

    // A secret the identity is not granted does not exist, and cannot be
    // made.
    snprintf(p, sizeof p, "%s/.ssh", home);
    if (stat(p, &st) == 0 || errno != ENOENT) return 10;
    if (mkdir(p, 0700) == 0 || errno != EACCES) return 11;
    snprintf(p, sizeof p, "%s/.ssh/id", home);
    if (open(p, O_RDONLY) >= 0 || errno != ENOENT) return 12;

    // The rest of the closed home does not exist either.
    snprintf(p, sizeof p, "%s/other", home);
    if (stat(p, &st) == 0 || errno != ENOENT) return 13;

    // The directory the run started in is open.
    if (open("p", O_RDONLY) < 0) return 14;

    // The home lists only the way to the project.
    DIR *dir = opendir(home);
    if (!dir) return 15;
    struct dirent *e;
    while ((e = readdir(dir))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (strcmp(e->d_name, "project") != 0) return 16;
    }
    closedir(dir);

    // New files can be created in the closed home.
    snprintf(p, sizeof p, "%s/created", home);
    if (write_file(p, "new\n") != 0) return 17;
    if (stat(p, &st) != 0) return 18;

    // The environment: the granted variable, nothing unlisted, and the
    // identity's own name and grants.
    if (!env_is("TEST_TOKEN", "token-value")) return 20;
    if (!env_is("OTHER_VAR", NULL)) return 21;
    if (!env_is("CHIMERA_IDENTITY", "agent")) return 22;
    if (!env_is("CHIMERA_GRANTS", "token")) return 23;
    if (!env_is("HOME", home)) return 24;
    return 0;
}

// On the host, nothing the run did is visible.
static int verify(const char *d) {
    char p[4096];
    struct stat st;
    snprintf(p, sizeof p, "%s/home/created", d);
    if (stat(p, &st) == 0) return 30;
    snprintf(p, sizeof p, "%s/home/.ssh/id", d);
    if (stat(p, &st) != 0) return 31;
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "prep")) return prep(argv[0], argv[2]);
    if (argc == 3 && !strcmp(argv[1], "check")) return check(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "verify")) return verify(argv[2]);
    return 1;
}
