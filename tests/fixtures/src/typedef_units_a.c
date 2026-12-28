// This unit's `item` is a typedef; the other unit's is a function and an object.
typedef struct { int value; long weight; } item;
typedef struct { long total; long spare; } tally;
__attribute__((noinline)) long weigh(item *p) { return p->value + p->weight; }
__attribute__((noinline)) long count(tally *p) { return p->total + p->spare; }
