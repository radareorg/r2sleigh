struct opaque_item;
struct opaque_tally;
long weigh(struct opaque_item *p);
long count(struct opaque_tally *p);
long tally = 7;
__attribute__((noinline)) long item(struct opaque_item *p) { return weigh(p) * 3; }
__attribute__((noinline)) long both(struct opaque_item *p, struct opaque_tally *q) { return item(p) + weigh(p) + count(q) + tally++; }
int main(int argc, char **argv) { return (int)both((void *)argv, (void *)argv); }
