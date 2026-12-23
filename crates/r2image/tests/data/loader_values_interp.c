/* loader_values.c linked as an executable-shaped shared object: PT_INTERP and no DT_SONAME.
 *
 *   gcc -O1 -fPIC -shared -Wl,--build-id=none -o loader_values_interp.so loader_values_interp.c
 *
 * Nothing loads it as a library by name, so the image is the executable and its own
 * definitions bind its references (ROADMAP D828).
 */

const char interpreter[] __attribute__((section(".interp"))) = "/lib64/ld-linux-x86-64.so.2";

#include "loader_values.c"
