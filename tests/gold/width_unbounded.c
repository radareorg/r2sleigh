#include <stddef.h>
#include <stdint.h>
/* Results a call reads whose other ways in no call shows: each address is stored in a table, so
 * before D721 no read bounded the width (WidthUnbounded). R3 decides each from its own body. */
__attribute__((noinline)) long wu_triple(long x) { return 3 * x + 1; }
__attribute__((noinline)) int wu_magnitude(int x) { return x < 0 ? -x : x; }
__attribute__((noinline)) unsigned char wu_low_byte(unsigned x) { return (unsigned char)(x ^ 0x5au); }
__attribute__((noinline)) short wu_negate(short x) { return (short)-x; }
__attribute__((noinline)) int wu_is_space(int c) { return c == ' ' || c == '\t'; }
__attribute__((noinline)) const char *wu_skip(const char *s) {
    while (*s == ' ')
        s++;
    return s;
}
void *volatile wu_taken[] = {
    (void *)wu_triple, (void *)wu_magnitude, (void *)wu_low_byte,
    (void *)wu_negate, (void *)wu_is_space, (void *)wu_skip,
};
long wu_sum(long x, unsigned u, short s, const char *p) {
    long total = wu_triple(x) + wu_magnitude((int)x) + wu_low_byte(u) + wu_negate(s);
    total += wu_is_space((int)u);
    return total + (long)(wu_skip(p) - p);
}
