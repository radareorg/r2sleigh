/* loader_values.c shaped like a C library: a shared object that also names an
 * interpreter (PT_INTERP, as libc.so.6 does) and states its DT_SONAME.
 *
 *   gcc -O1 -fPIC -shared -Wl,--build-id=none -Wl,-soname,libloader_values.so.1 \
 *       -o loader_values_libc_shaped.so loader_values_libc_shaped.c
 *
 * PT_INTERP alone does not make it the executable: an image with a DT_SONAME
 * is a library others load, so its default-visibility definitions stay
 * preemptible (ROADMAP D828).
 */

const char interpreter[] __attribute__((section(".interp"))) = "/lib64/ld-linux-x86-64.so.2";

#include "loader_values.c"
