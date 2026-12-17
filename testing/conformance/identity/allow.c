// RUN: %cc %s -o %t && rm -rf %t.d && %t prep %t.d
// RUN: case "%runner" in ""|*--unsafe*) : ;; *) cd %t.d/home/project && HOME=%t.d/home CHIMERA_CONFIG=%t.d/config.toml OTHER_VAR=other %runner ./check unnamed %t.d/home ;; esac
// RUN: case "%runner" in ""|*--unsafe*) : ;; *) cd %t.d/home/project && HOME=%t.d/home CHIMERA_CONFIG=%t.d/config.toml OTHER_VAR=other %runner --allow %t.d/home/other --allow env:OTHER_VAR ./check allowed %t.d/home ;; esac
// RUN: case "%runner" in ""|*--unsafe*) : ;; *) cd %t.d/home/project && HOME=%t.d/home CHIMERA_CONFIG=%t.d/config.toml %runner --allow %t.d/home ./check home %t.d/home ;; esac
// RUN: case "%runner" in ""|*--unsafe*) : ;; *) cd %t.d/home/project && HOME=%t.d/home CHIMERA_CONFIG=%t.d/config.toml GH_TOKEN=gh-token %runner --allow gh ./check tool %t.d/home ;; esac
//
// A run with no identity is granted nothing: of the home directory it sees
// only the directory it starts in, and of the environment only a short
// list. --allow grants it more for that run alone: a path, or a variable
// written `env:NAME`. The secrets of a tool stay hidden even when the run
// is allowed the directory that holds them, here the whole home, whether the
// tool is in the store or, like gh, one Chimera knows; allowing the tool
// shows them. Natively, and with --unsafe, the runs are skipped.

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

// A home with a project, an unrelated directory and a tool's secret.
// The program lives in the project: the suite's temporary directory is
// closed to the run.
static int prep(const char *self, const char *d) {
    char p[4096];
    const char *dirs[] = {"", "/home", "/home/project", "/home/other", "/home/.ssh",
                          "/home/.config", "/home/.config/gh"};
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
        snprintf(p, sizeof p, "%s%s", d, dirs[i]);
        if (mkdir(p, 0755) != 0) return 2;
    }
    snprintf(p, sizeof p, "%s/home/other/o", d);
    if (write_file(p, "other\n") != 0) return 3;
    snprintf(p, sizeof p, "%s/home/.ssh/id", d);
    if (write_file(p, "key\n") != 0) return 4;
    snprintf(p, sizeof p, "%s/home/.config/gh/config.yml", d);
    if (write_file(p, "config\n") != 0) return 7;
    snprintf(p, sizeof p, "%s/home/.config/gh/hosts.yml", d);
    if (write_file(p, "token\n") != 0) return 8;
    snprintf(p, sizeof p, "%s/home/project/check", d);
    if (copy_self(self, p) != 0) return 5;
    snprintf(p, sizeof p, "%s/config.toml", d);
    if (write_file(p, "[tools.ssh]\nsecrets = [\"~/.ssh\"]\n") != 0) return 6;
    return 0;
}

static int exists(const char *home, const char *rel) {
    char p[4096];
    struct stat st;
    snprintf(p, sizeof p, "%s/%s", home, rel);
    if (stat(p, &st) == 0) return 1;
    return errno == ENOENT ? 0 : -1;
}

static int env_is(const char *name, const char *want) {
    const char *v = getenv(name);
    if (!want) return v == NULL;
    return v && strcmp(v, want) == 0;
}

static int check(const char *mode, const char *home) {
    if (exists(home, ".ssh") != 0) return 10;
    if (exists(home, "project/check") != 1) return 11;
    if (!getenv("PATH")) return 12;
    if (!env_is("CHIMERA_IDENTITY", NULL)) return 13;
    if (!strcmp(mode, "unnamed")) {
        if (exists(home, "other") != 0) return 20;
        if (!env_is("OTHER_VAR", NULL)) return 21;
        if (!env_is("CHIMERA_GRANTS", "")) return 22;
        return 0;
    }
    if (!strcmp(mode, "allowed")) {
        if (exists(home, "other/o") != 1) return 30;
        if (!env_is("OTHER_VAR", "other")) return 31;
        if (!env_is("CHIMERA_GRANTS", "~/other,env:OTHER_VAR")) return 32;
        return 0;
    }
    if (!strcmp(mode, "home")) {
        if (exists(home, "other/o") != 1) return 40;
        if (exists(home, ".ssh/id") != 0) return 41;
        if (exists(home, ".config/gh/config.yml") != 1) return 42;
        if (exists(home, ".config/gh/hosts.yml") != 0) return 43;
        return 0;
    }
    if (!strcmp(mode, "tool")) {
        if (exists(home, ".config/gh/config.yml") != 1) return 50;
        if (exists(home, ".config/gh/hosts.yml") != 1) return 51;
        if (!env_is("GH_TOKEN", "gh-token")) return 52;
        if (exists(home, "other") != 0) return 53;
        return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "prep")) return prep(argv[0], argv[2]);
    if (argc == 3) return check(argv[1], argv[2]);
    return 1;
}
