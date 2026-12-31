// Declarations inside a namespace, a struct and a class: a function, and typedefs that alone name
// the unnamed record the parameter points at (each local keeps its typedef in the DWARF). Built into `dwarf_scopes.elf` with clang 18.1.3 on
// x86-64:
//   clang++ -g -O0 -fcf-protection=none -ffile-prefix-map=$PWD=. -nostdlib -static
//     -Wl,-e,0,--build-id=none -o dwarf_scopes.elf dwarf_scopes.cc
namespace scope {
int twice(int count) { return count * 2; }
}
struct Open { typedef struct { int only; } Inner, *Pointer; };
class Closed { public: typedef struct { int only; } Hidden, *Pointer; };
int read_open(Open::Pointer inner) { Open::Inner *same = inner; return same->only; }
int read_closed(Closed::Pointer inner) { Closed::Hidden *same = inner; return same->only; }
