// The compiler names a static local `tab.0` and a clone `pick.isra.0`; C prints both with `_`.
typedef struct { int a; int b; } tab_0;
typedef struct { int a; int b; long c; } picked;
typedef struct { int a; int b; long c; } pick_isra_0;
__attribute__((noinline)) tab_0 *step(tab_0 *p, int n) { return p + n; }
__attribute__((noinline)) int by_static(tab_0 *p, int n) {
    static int tab[4] = {1, 2, 3, 4};
    tab[n & 3]++;
    return step(p, n)->a + tab[1] + p->b;
}
static __attribute__((noinline)) int pick(picked *p, pick_isra_0 *q, int n) { return n ? p->a : (int)p->c; }
__attribute__((noinline)) int by_clone(picked *p, pick_isra_0 *q, int n) { return pick(p, q, n) + p->b + q->b; }
int main(int argc, char **argv) {
    void *p = argv;
    return by_static(p, argc) + by_clone(p, p, argc);
}
