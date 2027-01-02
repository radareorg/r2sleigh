# Scratch counterexamples against engine.md; each prints a measured result.
import itertools, random
M64 = (1 << 64) - 1

# C1: relocation-equivariance gamma ("shift root by d, v moves by d or 0") vs alignment/tagging ops.
def equiv_fraction(f, deltas, roots):
    ok = tot = 0
    for r in roots:
        for d in deltas:
            tot += 1
            dv = (f((r + d) & M64) - f(r)) & M64
            ok += dv in (d & M64, 0)
    return ok, tot
random.seed(7)
roots16 = [random.getrandbits(60) << 4 for _ in range(200)]        # 16-aligned roots
for name, f in [("p&~15", lambda p: p & ~15 & M64), ("p|1", lambda p: p | 1), ("p&0xffffffffffff", lambda p: p & 0xFFFFFFFFFFFF), ("p+20&~15", lambda p: (p + 20) & ~15 & M64)]:
    for dname, ds in [("any d", [random.getrandbits(64) for _ in range(200)]), ("d%16==0", [random.getrandbits(60) << 4 for _ in range(200)]), ("d%4096==0,|d|<2^40", [random.getrandbits(28) << 12 for _ in range(200)])]:
        ok, tot = equiv_fraction(f, ds, roots16)
        print(f"C1 {name:18} {dname:20} equivariant {ok}/{tot}")

# C2: certificate F#(S) <= S without init: all-bottom passes on any program.
edges = {0: [1], 1: [2, 1], 2: []}
def F(S, init):
    out = {n: set() for n in edges}
    out[0] |= init
    for n, succs in edges.items():
        for s in succs: out[s] |= S[n]
    return out
S_bot = {n: set() for n in edges}
leq = lambda A, B: all(A[n] <= B[n] for n in A)
print("C2 all-bottom passes check without init:", leq(F(S_bot, set()), S_bot), "| with init:", leq(F(S_bot, {"EntryArg"}), S_bot))

# C3: fixed-path dependence is not compositional across a summary.
def f_len(mem, p):          # callee: result depends on *p only through branches
    n = 0
    while mem[p + n] != 0: n += 1
    return n
def caller(mem, p):          # caller: straight line, one path
    return f_len(mem, p) + 1
base = [ord(c) for c in "abc"] + [0] * 8
pert = [ord(c) for c in "ab"] + [0] * 9
print("C3 callee-summary origin(result)=Local (fixed path in callee); caller path identical; caller result",
      caller(base, 0), "->", caller(pert, 0), "after perturbing EntryForeign bytes only")

# C4: lane relation proven at one lane misses carry; two lanes refute it.
def lanes_of_add_hi(width_bytes):
    if width_bytes < 2: return "no second lane exists: relation 'out[k] <- in[k]' unrefutable"
    for a, b, a2 in itertools.product(range(256), range(256), range(256)):
        x, y, x2 = a, b, a2            # perturb only low byte of x
        hi = lambda u, v: ((u + v) >> 8) & 0xFF
        if hi(x, y) != hi(x2, y):
            return f"refuted at 2 bytes: x=0x{a:02x}->0x{a2:02x}, y=0x{b:02x}"
print("C4 add lane relation, 1 byte:", lanes_of_add_hi(1)); print("C4 add lane relation, 2 bytes:", lanes_of_add_hi(2))

# C5: gfp-as-dual over 'S ordered by ⊇' joins by intersection: phi(Formal0, Num) -> {} (the 681 defect).
dual_join = lambda a, b: a & b; may_join = lambda a, b: a | b
print("C5 phi({Formal0},{Num}) dual-join:", dual_join({"Formal0"}, {"Num"}) or "{} (=Bases{∅}, number vanishes)", "| may-join:", may_join({"Formal0"}, {"Num"}))

# C6: premise on an absence. Demand at import call excludes slot s under FrameIsolation;
# OR-lanes carry presence only, so the complement 'NotArg(s)' reads Stated.
demand_bits, premise_word = 0b0001, 0     # bit1 (slot s) excluded by FrameIsolation; nothing to OR it into
notarg_s = not (demand_bits >> 1) & 1
print("C6 NotArg(s) =", notarg_s, "premises =", premise_word or "none -> Stated, though it rests on FrameIsolation")
