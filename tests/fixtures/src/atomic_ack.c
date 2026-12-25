/* A sequentially consistent write-back of an atomic object (ROADMAP D842): `mov; xchg` on x86-64. */
#include <stdatomic.h>

atomic_ulong status;

void ack(void) { atomic_store(&status, atomic_load(&status)); }
