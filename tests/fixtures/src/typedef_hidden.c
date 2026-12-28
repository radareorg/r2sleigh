// Each parameter hides its record's typedef, and the same name with `_` after it is taken.
typedef struct { int a; int b; } pin;
typedef struct { long a; int b; } pin_;
typedef struct { int a; int b; } cog;
typedef struct { int a; int b; } rod;
typedef struct { int a; int b; } wag;
int rod_ = 5;
__attribute__((noinline)) pin *next_pin(pin *p, pin_ *q) { return p + q->b; }
__attribute__((noinline)) int cog_(cog *p) { return p->a * 3; }
__attribute__((noinline)) cog *next_cog(cog *p) { return p + p->b; }
__attribute__((noinline)) rod *next_rod(rod *p) { return p + p->b; }
__attribute__((noinline)) int by_typedef(pin *pin, pin_ *q) { return next_pin(pin, q)->a + pin->b; }
__attribute__((noinline)) int by_both(pin *pin, pin_ *pin_) { return next_pin(pin, pin_)->a + pin->b + pin_->b; }
__attribute__((noinline)) int by_function(cog *cog) { return cog_(next_cog(cog)) + cog->b; }
__attribute__((noinline)) int by_object(rod *rod) { return next_rod(rod)->a + rod_++; }
__attribute__((noinline)) wag *next_wag(wag *p) { return p + p->b; }
__attribute__((noinline)) int wag_(wag *wag) { return next_wag(wag)->a - wag->b; }
int main(int argc, char **argv) {
    void *p = argv;
    return by_typedef(p, p) + by_both(p, p) + by_function(p) + by_object(p) + wag_(p);
}
