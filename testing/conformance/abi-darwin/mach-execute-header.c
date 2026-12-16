// RUN: %cc %s -o %t && %runner %t
//
// A program finds its own Mach-O image through dyld: `_NSGetMachExecuteHeader`
// and image 0 of `_dyld_get_image_header`, `_dyld_get_image_vmaddr_slide` and
// `_dyld_get_image_name` all describe the main executable, and libmacho's
// `getsegbyname` and `getsectiondata` walk the load commands found there. Bun's
// single-file executables locate their embedded `__BUN` segments this way and
// refuse to run when the header they find does not name them. Each answer
// must describe this executable, not whatever process is hosting it.

#include <crt_externs.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/ldsyms.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

// getsegbyname is deprecated, but it is what Bun calls.
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

__attribute__((used, section("__CHIMERA,__probe"))) static const char probe[] = "own-image";

static uint64_t text_vmaddr(const struct mach_header_64 *mh) {
    const struct load_command *lc = (const void *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const void *)lc;
            if (strcmp(seg->segname, "__TEXT") == 0) return seg->vmaddr;
        }
        lc = (const void *)((const char *)lc + lc->cmdsize);
    }
    return 0;
}

int main(int argc, char **argv) {
    const struct mach_header_64 *self = &_mh_execute_header;

    if ((const void *)_NSGetMachExecuteHeader() != self) return 1;
    if ((const void *)_dyld_get_image_header(0) != self) return 2;
    if ((uintptr_t)_dyld_get_image_vmaddr_slide(0) != (uintptr_t)self - text_vmaddr(self)) return 3;

    const char *name = _dyld_get_image_name(0);
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    const char *tail = name ? strrchr(name, '/') : NULL;
    if (!tail || strcmp(tail + 1, base) != 0) return 4;

    const struct segment_command_64 *seg = getsegbyname("__CHIMERA");
    if (!seg || (const char *)seg < (const char *)self ||
        (const char *)seg >= (const char *)(self + 1) + self->sizeofcmds)
        return 5;

    unsigned long size = 0;
    const uint8_t *data = getsectiondata(self, "__CHIMERA", "__probe", &size);
    if (data != (const uint8_t *)probe || size != sizeof(probe)) return 6;

    puts("ok");
    return 0;
}
