// A pointer's typedef reaches the record before the typedef that names it, and a second one follows.
typedef struct { long k; long m; } *ordered_pointer, ordered, ordered_again;
__attribute__((noinline)) long by_order(ordered_pointer p) { return p->k + p->m; }
__attribute__((noinline)) long by_again(ordered_again *p) { return p->k - p->m; }
// `<stdint.h>` declares this name in every rendering, so none can declare the record's.
typedef struct { long low; long high; } uint16_t;
__attribute__((noinline)) long by_header_name(uint16_t *p) { return p->low * p->high; }
int main(int argc, char **argv) { ordered o = {argc, 2}; return (int)(by_order(&o) + by_again(&o)) + (argv != 0) + (int)by_header_name(&(uint16_t){argc, 3}); }
