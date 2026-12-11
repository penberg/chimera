// RUN: %cc %s -o %t
// RUN: case "%runner" in ""|*--unsafe*) : ;; *) DENIED_VAR=denied %runner %t ;; esac
//
// A run is given only some of the environment it starts in, and the kernel
// reports a process's environment again in /proc/self/environ. Under
// interposition the guest runs in Chimera's own process, which started with
// the whole environment, so that copy must not hold what the guest was
// denied either.

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    if (getenv("DENIED_VAR")) return 2;
    static char buf[1 << 20];
    int fd = open("/proc/self/environ", O_RDONLY);
    if (fd < 0) return 3;
    ssize_t len = 0, n;
    while ((n = read(fd, buf + len, sizeof buf - 1 - (size_t)len)) > 0) len += n;
    for (ssize_t i = 0; i < len; i += (ssize_t)strlen(buf + i) + 1)
        if (!strncmp(buf + i, "DENIED_VAR=", 11)) return 4;
    return 0;
}
