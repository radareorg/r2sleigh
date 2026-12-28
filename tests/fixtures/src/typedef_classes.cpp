// C++ names a class by its tag, and gives an untagged one its typedef's name for linkage.
class Shape {
public:
    int width;
    long height;
    long area();
};
struct Square : Shape {
    long side;
};
typedef struct {
    int first;
    long second;
} Plain;
typedef Shape ShapeAlias;
template <class T> struct Boxed : Shape {
    T held;
};
namespace one { struct Twin : Shape { int extra; }; }
namespace two { struct Twin { int only; long other; }; }

long __attribute__((noinline)) Shape::area() { return width * height; }
extern "C" {
__attribute__((noinline)) long by_class(Shape *p) { return p->width + p->height; }
__attribute__((noinline)) long by_class_alias(ShapeAlias *p) { return p->width + p->height; }
__attribute__((noinline)) long by_derived(Square *p) { return p->side; }
__attribute__((noinline)) long by_plain(Plain *p) { return p->first + p->second; }
__attribute__((noinline)) long by_template(Boxed<int> *p, Plain *q, unsigned char c) { return p->held + q->first + c; }
__attribute__((noinline)) int by_twins(one::Twin *p, two::Twin *q) { return p->extra + q->only; }
__attribute__((noinline)) int by_twin(one::Twin *p) { return p->extra; }
__attribute__((noinline)) int by_twin_call(one::Twin *p, two::Twin *q) { return by_twin(p) + q->only; }
}

int main(int argc, char **argv) {
    Square s;
    s.width = argc;
    s.height = 2;
    s.side = 3;
    Plain q = {argc, 4};
    Boxed<int> b;
    b.held = 5;
    one::Twin t;
    t.extra = 6;
    two::Twin u = {7, 8};
    long more = by_template(&b, &q, 9) + by_twins(&t, &u) + by_twin_call(&t, &u);
    return (int)(more + s.area() + by_class(&s) + by_class_alias(&s) + by_derived(&s) + by_plain(&q)) + (argv != 0);
}
