// RUN: %cc %s -o %t && rm -f %t.f
// RUN: %runner %t %t.f
//
// inotify_add_watch and name_to_handle_at name a file by path, and the path
// must resolve to the file the program sees. The file is created by the run
// itself, so under Chimera it exists only in the run's change-set and not at
// its host path: a watch is still placed on it, a write through the program
// is reported to the watch, and the file has a handle.

#define _GNU_SOURCE

#include <fcntl.h>
#include <stdlib.h>
#include <sys/inotify.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    int fd = open(argv[1], O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) return 2;

    int in = inotify_init1(IN_NONBLOCK);
    if (in < 0) return 3;
    if (inotify_add_watch(in, argv[1], IN_MODIFY) < 0) return 4;
    if (write(fd, "x", 1) != 1) return 5;
    char buf[4096];
    if (read(in, buf, sizeof buf) <= 0) return 6;
    if (!(((struct inotify_event *)buf)->mask & IN_MODIFY)) return 7;

    struct file_handle *h = malloc(sizeof *h + MAX_HANDLE_SZ);
    h->handle_bytes = MAX_HANDLE_SZ;
    int mount_id;
    if (name_to_handle_at(AT_FDCWD, argv[1], h, &mount_id, 0) != 0) return 8;
    return 0;
}
