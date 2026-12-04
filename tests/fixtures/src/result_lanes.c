/* Result lanes a body writes, hands back or keeps beside the one its callers read (D734). Every
 * function is noinline so the optimizer keeps it as written. */
#define NOINL __attribute__((noinline))

typedef float v4f __attribute__((vector_size(16)));

static volatile int sink;
static volatile float fsink;

/* `movaps xmm0, xmm1`: the caller's b handed back in the float lane, read as a float. */
NOINL float pickf(float a, float b) { return b; }

/* `addss; movaps`: the float lane written from b. */
NOINL float twice(float a, float b) { return b * 2; }

/* An int result beside a float lane the body writes from a whole vector (`mulps`). */
NOINL int scal(int x, v4f a)
{
    v4f t = a * a;
    return x + (int)t[0];
}

/* Writes no register but rax; `noipa` keeps its callers from relying on that. */
NOINL __attribute__((noipa)) int load(const int *p) { return *p + 1; }

/* Calls `load` twice, holding its work in rbx: the rdx its returns hand back is the caller's. */
NOINL int twice_loaded(const int *p) { return load(p) * load(p + 1); }

/* glibc's `__lll_lock_wait_private` keeps rdx by `push`/`pop`: the lane's own entry handed back
 * unchanged, no read (OR22). */
int keep_rdx(const int *p);
__asm__(".globl keep_rdx\n.type keep_rdx, @function\nkeep_rdx:\n"
        "\tpush %rdx\n\tmov $2, %edx\n\tmov (%rdi), %eax\n\tadd %edx, %eax\n\tpop %rdx\n\tret\n"
        ".size keep_rdx, .-keep_rdx\n");

/* fedora ls's `rev_strcmp_df_name`: `sete dl; sete cl; or edx, ecx` leaves the caller's upper
 * bytes of rdx and rcx in the rdx result lane, which no caller reads. */
int dead_lane(int c);
__asm__(".globl dead_lane\n.type dead_lane, @function\ndead_lane:\n"
        "\tcmp $0x3a, %edi\n\tsete %dl\n\tcmp $0x5f, %edi\n\tsete %cl\n\tor %ecx, %edx\n"
        "\tmovzbl %dl, %eax\n\tret\n.size dead_lane, .-dead_lane\n");

int main(void)
{
    static const int values[2] = {3, 4};
    v4f v = {1, 2, 3, 4};
    fsink = pickf(1.0f, (float)sink) + twice(2.0f, (float)sink);
    sink = scal(sink, v) + twice_loaded(values);
    sink = keep_rdx(values) + dead_lane(sink);
    for (;;)
        ;
}
