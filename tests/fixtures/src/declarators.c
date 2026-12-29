/* D890: clang states an array's const on the array, gcc on its element; and `_Atomic`, which no node holds. */
#define NI __attribute__((noinline))
typedef int row[4];
struct gauge { _Atomic int hits; _Atomic int *last; _Atomic int log[2]; long end; };
const row unit = {1, 0, 0, 0};
_Atomic int beats = 1;
NI const row *same_row(void *q) { typedef long row[2]; const row *t = q; if ((*t)[1]) return 0; return q; }
NI long end_of(struct gauge *g) { return g->end; }
NI int bump(_Atomic int *p) { return ++*p; }
NI int beat(void) { return beats; }
int main(int argc, char **argv) {
  _Atomic int n = argc; struct gauge g = {argc, &n, {0, 0}, 0}; const row *r = &unit;
  return (same_row(&g) ? (*r)[0] : 0) + (int)end_of(&g) + bump(&n) + beat();
}
