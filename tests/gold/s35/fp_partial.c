/* D358's partial paths: a float lane written on one path hands the caller's entry back on the
   other, which no parameter rests on. Build as tests/fixtures/README.md states for fp_partial. */
#define KEEP __attribute__((noinline, used))

KEEP double scale(long *p, int n, double x) { if (n > 3) x = x * 2.5 + *p; return x; }
KEEP float bump(int n, float x, float y) { if (n) x += y; return x; }
KEEP double alone(int n, double x, double y) { if (n) x += y; return x; }

volatile double sink;
long cell;

int main(int argc, char **argv) {
    (void)argv;
    sink = scale(&cell, argc, 1.5);
    sink = bump(argc, 1.5f, 0.5f);
    return 0;
}
