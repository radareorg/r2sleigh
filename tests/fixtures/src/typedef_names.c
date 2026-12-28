// Every way C names a record: by a tag, by a typedef alone, or not at all.
typedef struct { int x; char *s; } ctx;
typedef struct tagged { int y; struct tagged *next; } alias;
typedef struct same { int z; long w; } same;
typedef struct { int a; } clash;
struct clash { long b; long c; };
typedef union { int i; float f; } word;
typedef enum { RED, GREEN = 7 } colour;
enum shade { DARK, LIGHT };
typedef struct { int w; long v; } inner_name;
typedef inner_name outer_name;
typedef struct { int first_member; long pad; } first, second;
typedef struct { long only; long other; } *only_pointer;
typedef struct { long k; long m; } both, *both_pointer;
typedef struct opaque opaque;
typedef struct { int from; ctx *to; } link;
struct holder;
typedef struct { struct holder *up; long depth; } down;
struct holder { down *down_; long height; };
typedef struct { ctx whole; ctx *pointer; ctx array[3]; word value; colour hue; struct { int q; } nested; same tail; } outer;
typedef struct { outer *held; long count; } keeper;
typedef struct { long total; long (*each)(ctx *, both *); } visitor;

ctx shared;
struct { int g1; int g2; } unnamed;
both *table[4];

__attribute__((noinline)) int by_typedef(ctx *p) { return p->x + p->s[0]; }
__attribute__((noinline)) int by_const(const ctx *p) { return p->x; }
__attribute__((noinline)) int by_alias(alias *p) { return p->y + p->next->y; }
__attribute__((noinline)) int by_tag(struct tagged *p) { return p->y + p->next->y; }
__attribute__((noinline)) long by_same(same *p, struct same *q) { return p->z + q->w; }
__attribute__((noinline)) long by_clash(clash *p, struct clash *q) { return p->a + q->b; }
__attribute__((noinline)) int by_union(word *p) { return p->i; }
__attribute__((noinline)) int by_enum(colour c, enum shade s) { return c + s; }
__attribute__((noinline)) long by_chain(outer_name *p) { return p->w + p->v; }
__attribute__((noinline)) long by_two(first *p, second *q) { return p->first_member + q->pad; }
__attribute__((noinline)) long by_pointer(only_pointer p) { return p->only + p->other; }
__attribute__((noinline)) long by_both(both_pointer p) { return p->k + p->m; }
__attribute__((noinline)) int by_opaque(opaque *p, ctx **q) { return p != 0 && q[0]->x; }
__attribute__((noinline)) long by_member(link *p) { return p->from + p->to->x; }
__attribute__((noinline)) long by_cycle(struct holder *p) { return p->height + p->down_->depth; }
__attribute__((noinline)) long by_value(outer *p) { return p->whole.x + p->pointer->x + p->array[1].x + p->value.i + p->hue + p->nested.q + p->tail.w; }
__attribute__((noinline)) long by_undescribed(keeper *p) { return p->count + (p->held != 0); }
__attribute__((noinline)) long by_code(visitor *v, long (*each)(ctx *, both *), ctx *p) { return v->total + each(p, 0); }
__attribute__((noinline)) int by_name(ctx *ctx) { ctx->x += 1; return by_typedef(ctx) + ctx->x; }
// `first` names the parameter from here on, and the next one's type is that record by its other typedef.
__attribute__((noinline)) long by_hidden(first *first, second *q) { return first->pad + q->pad; }
__attribute__((noinline)) int by_none(void) { return unnamed.g1 + unnamed.g2; }
__attribute__((noinline)) ctx *by_result(ctx *p) { p->x = 1; return p; }
__attribute__((noinline)) long by_object(void) { return shared.x + table[1]->k; }
__attribute__((noinline)) int by_local(void) { ctx c; ctx *p = &c; c.x = 3; c.s = "abc"; return by_typedef(p) + by_const(&c); }

int main(int argc, char **argv) {
    struct tagged t = {argc, 0};
    t.next = &t;
    outer o = {.pointer = &shared};
    shared.s = argv[0];
    return by_name(&shared) + by_alias(&t) + by_local() + (int)by_value(&o) + by_none() + (int)by_hidden(&(first){1, 2}, &(second){3, 4}) + (int)by_undescribed(&(keeper){&o, 2}) + (int)by_object();
}
