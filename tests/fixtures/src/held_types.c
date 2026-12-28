/* D890: types an interface graph holds whole (bool) and types it holds incompletely. */
#include <stdbool.h>
#define NI __attribute__((noipa))
struct held { bool ready; volatile int *status; long double wide; long last; };
struct plain { bool on; int count; };
struct chain { struct chain *next; volatile int seq; volatile int log[2]; };
typedef int (*callback)(int);
volatile int ticks = 1;
bool armed = true;
NI bool even(unsigned n) { return n == 0 ? true : n == 1 ? false : even(n - 2); }
NI int flagged(bool b, int x) { return b ? x : 7; }
NI bool both(bool a, bool b) { return a & b; }
NI bool over(int k) { bool r = false; if (k > 3) r = true; return r; }
NI int on(struct plain *p) { return p->on ? p->count : 0; }
NI void set_on(struct plain *p, int k) { p->on = k > 3; p->count = k; }
NI int poll(volatile int *status) { return *status; }
NI volatile int *status_of(struct held *h) { return h->status; }
NI long last_of(struct held *h) { return h->last; }
NI int indirect(volatile int **slot) { return **slot; }
NI long double *widen(long double *p) { return p + 1; }
NI int seq_of(struct chain *c) { return c->next->seq; }
NI int tick(void) { return ticks; }
NI bool is_armed(void) { return armed; }
NI int call_slot(callback *slot, int x) { return (*slot)(x); }
NI int call_plain(int (*f)(int), int x) { return f(x); }
NI int watch(int (*f)(volatile int *), volatile int *s) { return f(s); }
int main(int argc, char **argv) {
  struct held h = {argc > 1, &argc, 1.0L, 3}; struct plain p = {argc & 1, argc}; struct chain c = {&c, 2, {0, 0}};
  volatile int *s = &argc; callback f = (callback)call_plain;
  set_on(&p, argc);
  return even(argc) + flagged(argc == 2, 3) + both(argc, 1) + over(argc) + tick() + is_armed() + on(&p) + poll(s) + *status_of(&h) + (int)last_of(&h)
    + indirect(&s) + (widen(&h.wide) != 0) + seq_of(&c) + (argc > 9 ? call_slot(&f, 1) + watch((int (*)(volatile int *))f, s) : 0);
}
