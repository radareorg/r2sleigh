// This unit's `item` is a typedef; the other unit's is a function and an object.
typedef struct { int value; long weight; } item;
typedef struct { long total; long spare; } tally;
struct shelf { item *top; long height; };
extern long other(void *p) __asm__("item");
__attribute__((noinline)) long weigh(item *p) { return p->value + p->weight; }
__attribute__((noinline)) long count(tally *p) { return p->total + p->spare; }
__attribute__((noinline)) item *taken(item *p) { other(p); return p; }
__attribute__((noinline)) long taken_member(struct shelf *s) { return other(s) + s->height; }
