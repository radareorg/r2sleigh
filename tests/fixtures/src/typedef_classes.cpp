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

long __attribute__((noinline)) Shape::area() { return width * height; }
extern "C" {
__attribute__((noinline)) long by_class(Shape *p) { return p->width + p->height; }
__attribute__((noinline)) long by_class_alias(ShapeAlias *p) { return p->width + p->height; }
__attribute__((noinline)) long by_derived(Square *p) { return p->side; }
__attribute__((noinline)) long by_plain(Plain *p) { return p->first + p->second; }
}

int main(int argc, char **argv) {
    Square s;
    s.width = argc;
    s.height = 2;
    s.side = 3;
    Plain q = {argc, 4};
    return (int)(s.area() + by_class(&s) + by_class_alias(&s) + by_derived(&s) + by_plain(&q)) + (argv != 0);
}
