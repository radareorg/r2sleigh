/* Each function's operation states a sign, a class or a pointee that its source does not declare
   (doc/adr-declared-types.md). Names: _c cast, _i implicit conversion, _o compiler's own, _p promotion. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define N __attribute__((noinline,used))
typedef uint8_t u8;typedef uint16_t u16;typedef uint32_t u32;typedef uint64_t u64;
typedef int8_t i8;typedef int16_t i16;typedef int32_t i32;typedef int64_t i64;typedef double f64;
N void g0(void){__asm__ volatile("");}N void g1(void){__asm__ volatile("");}N void g2(void){__asm__ volatile("");}
N void g3(void){__asm__ volatile("");}N void g4(void){__asm__ volatile("");}
extern i32 gi(void);extern u32 gu(void);extern void ei(i32);extern void es(i16);

/* Casts, and the honest readings beside them */
N unsigned div_cast(unsigned u){return (unsigned)((int)u/3);}
N long idx_cast(long*a,unsigned u){return a[(int)u];}
N int cmp_cast(unsigned u){return (int)u<5;}
N int shr_cast(unsigned u){return (int)u>>3;}
N unsigned udiv_cast(int s){return (unsigned)s/3u;}
N int ucmp_cast(int s){return (unsigned)s<5u;}
N int range(int s){return s>=0&&s<10;}
N unsigned ushr_cast(int s){return (unsigned)s>>3;}
N long uidx_cast(long*a,int s){return a[(unsigned)s];}
N int honest_s(int s){return s/3;}
N unsigned honest_u(unsigned u){return u/3;}
N int sd(int a,int b){return a/b;}
N int sr(int a,int b){return a%b;}
N unsigned ud(unsigned a,unsigned b){return a/b;}
N unsigned ur(unsigned a,unsigned b){return a%b;}
N long sd8(long a,long b){return a/b;}
N unsigned long ud8(unsigned long a,unsigned long b){return a/b;}

/* sdiv */
N u32 sdiv_u_c(u32 u,u32 v){return (u32)((i32)u/(i32)v);}

N u32 sdiv_u_i(u32 u,u32 v){i32 a=u,b=v;return a/b;}

N i32 sdiv_u8_p(u8 a,u8 b){return a/b;}

N i32 sdiv_u16_p(u16 a,u16 b){return a/b;}

N u32 sdiv_u_o(u32 u,u32 v){return (u>>1)/((v>>1)|1);}

N u32 srem_u_i(u32 u,u32 v){i32 a=u,b=v;return a%b;}

N u32 srem_u_o(u32 u,u32 v){return (u>>1)%((v>>1)|1);}


/* udiv */
N i32 udiv_s_c(i32 a,i32 b){return (u32)a/(u32)b;}

N u32 udiv_s_i(i32 a,u32 b){return a/b;}

N i32 udiv_s_o(i32 a,i32 b){if(a>=0&&b>0)return a/b;return 0;}

N i32 urem_s_o(i32 a,i32 b){if(a>=0&&b>0)return a%b;return 0;}

N i64 udiv64_s_o(i64 a,i64 b){if(a>=0&&b>0)return a/b;return 0;}


/* sar */
N u32 sar_u_c(u32 u){return (i32)u>>3;}

N u32 sar_u_i(u32 u){i32 t=u;return t>>3;}

N u32 sar_u31_o(u32 u){return -(u>>31);}

N u32 sar_umask_o(u32 u,u32 p){return (u<<1)^((u&0x80000000u)?p:0);}

N u32 sar_uk_o(u32 u){return ((u^0x80000000u)>>3)-0x10000000u;}

N u32 sar_uif_o(u32 u){return u>=0x80000000u?0xffffffffu:0;}

N u32 sar_uor_o(u32 u){return (u>>3)|((u>>31)?0xe0000000u:0);}


/* shr */
N i32 shr_s_c(i32 s){return (u32)s>>3;}

N i32 shr_s_i(i32 s){u32 t=s;return t>>3;}

N i32 shr_sdiv3_o(i32 s){return s/3;}

N i32 shr_sdiv2_o(i32 s){return s/2;}

N i32 shr_sneg_o(i32 s){return s<0;}

N i32 shr_sbit_o(i32 s){return (s>>3)&1;}

N i32 shr_spos_o(i32 s){if(s>=0)return s>>3;return 0;}

N i32 shr_sposdiv_o(i32 s){if(s>=0)return s/8;return 0;}


/* sext */
N u64 sext_u32_c(u32 u){return (i64)(i32)u;}

N u64 sext_u32_i(u32 u){i32 t=u;return t;}

N u64 sext_u32_o(u32 u){return (u^0x80000000ul)-0x80000000ul;}

N u32 sext_u16_o(u16 u){return (u^0x8000u)-0x8000u;}

N u32 sext_u8_o(u8 u){return (u^0x80u)-0x80u;}

N u32 sext_u8of32_o(u32 u){return ((u&0xff)^0x80)-0x80;}

N u32 sext_u8_i(u8 u){i8 t=u;return t;}

N u32 sext_u8shl_i(u8 u){i32 t=u<<24;return t>>24;}

N i64 sext_idx_c(i64*a,u32 u){return a[(i32)u];}


/* zext */
N i64 zext_s32_c(i32 s){return (u64)(u32)s;}

N i64 zext_s32_o(i64*a,i32 s){if(s<0)return 0;return a[s];}

N i32 zext_s16_o(i16 s){return s&0xf0f;}

N i32 zext_s16eq_o(i16 s,i16 t){return s==t;}

N i32 zext_s16eq5_o(i16 s){return s==5;}

N u32 zext_s8_i(i8 s){u8 t=s;return t;}

N i64 zext_loop_o(i64*a,i32 n){i64 r=0;for(i32 i=0;i<n;i++)r+=a[i]*r+1;return r;}


/* scmp */
N i32 scmpc_u_i(u32 u){i32 t=u;return t<100?7:9;}

N i32 scmpc_u_o(u32 u,i32 a,i32 b){return u>5&&u<=0x7fffffffu?a:b;}

N i32 scmpc_u16_p(u16 u,i32 a,i32 b){return u<100?a:b;}

N i32 scmp0_u_o(u32 u,i32 a,i32 b){return u>0x7fffffffu?a:b;}

N i32 scmp0_ubit_o(u32 u,i32 a,i32 b){return u&0x80000000u?a:b;}

N i32 scmp0_ascii_o(u8 c,i32 a,i32 b){return c<0x80?a:b;}

N i32 scmp0_ujg_o(u32 u,i32 a,i32 b){return u!=0&&u<=0x7fffffffu?a:b;}

N i32 scmpv_u_i(u32 u,i32 s,i32 a,i32 b){i32 t=u;return t<s?a:b;}

N i32 scmpv_u_o(u32 u,u32 v,i32 a,i32 b){return (u^0x80000000u)<(v^0x80000000u)?a:b;}

N i32 scmpv_uadd_o(u32 u,u32 v,i32 a,i32 b){return u+0x80000000u<v+0x80000000u?a:b;}

N i32 scmpv_u16_p(u16 u,u16 v,i32 a,i32 b){return u<v?a:b;}

N i32 scmpc_upos_o(u32 u,i32 a,i32 b){return (u>>1)<100?a:b;}


/* ucmp */
N i32 ucmpc_s_i(i32 s,i32 a,i32 b){return s<sizeof(i64[10])?a:b;}

N i32 ucmpc_s_o(i32 s,i32 a,i32 b){return s>=0&&s<10?a:b;}

N void ucmpc_switch_o(i32 s){switch(s){case 0:g0();break;case 1:g1();break;case 2:g2();break;case 3:g3();break;case 4:g4();break;}}

N i32 ucmpc_or_o(i32 s,i32 a,i32 b){return s==4||s==5||s==6?a:b;}

N i32 ucmp0_s_i(i32 s,i32 a,i32 b){return s>0u?a:b;}

N i32 ucmpv_s_i(i32 s,u32 u,i32 a,i32 b){return s<u?a:b;}

N i32 ucmpv_s_o(i32 s,i32 n,i32 a,i32 b){if(n<0)return a;return s>=0&&s<n?a:b;}

N i32 ucmpv_spos_o(i32 s,i32 n){if(s<0||n<0)return 5;return s<n?g0(),1:2;}


/* mulhi */
N u64 smulh_u_i(u64 u,u64 v){i64 a=u,b=v;__int128 p=a;p*=b;return p>>64;}

N u64 smulh_u3_i(u64 u){i64 a=u;return a/3;}

N u32 smulh_upos7_o(u32 u){return (u>>1)/7;}

N u32 smulh_upos_o(u32 u){return (u&0xffffff)/19;}

N u64 smulh_upos64_o(u64 u){return (u>>1)/7;}

N i64 umulh_s_i(i64 a,u64 b){unsigned __int128 p=b;p*=(u64)a;return p>>64;}

N i64 umulh_spos_o(i64 s){if(s<0)return 0;return s/7;}

N i32 umulh_spos32_o(i32 s){if(s<0)return 0;return s/7;}

N void umul_vec_o(i32*restrict a,i32*restrict b,i32 n){for(i32 i=0;i<1024;i++)a[i]*=b[i];}


/* int-to-float */
N double sitof_u_i(u32 u){i32 t=u;return t;}

N double sitof_u_n(u32 u){return u;}

N double sitof_upos_o(u32 u){return u>>1;}

N double uitof_spos_o(i32 s){if(s<0)return 0;return s;}

struct B{u32 ub:5;i32 sb:7;u32 ub2:9;i32 sb2:11;};
struct S{u8 a;i8 b;u16 c;i16 d;u32 e;i32 f;i16 g;i16 h;char pc;};
union U{i32 s;u32 u;};

/* bitfield */
N i32 bf_u_n(struct B*p){return p->ub2;}

N i32 bf_s_n(struct B*p){return p->sb;}

N i32 sbf_u_o(struct B*p){return (p->ub2^0x100)-0x100;}

N u32 sbf_uword_o(u32 u){return (((u>>5)&0x7f)^0x40)-0x40;}

N i32 sbf_u_i(struct B*p){i32 t=p->ub2<<23;return t>>23;}

N i32 ubf_s_o(struct B*p){return p->sb&0x7f;}

N i32 ubf_seq_o(struct B*p,i32 a,i32 b){return p->sb==5?a:b;}

N i32 ubf_sint_o(i32 s){return (s>>5)&0x7f;}

N u32 ubf_s_i(struct B*p){u8 t=p->sb;return t&0x7f;}


/* narrow loads */
N i32 ld_u8_n(struct S*p){return p->a;}

N i32 ld_i8_n(struct S*p){return p->b;}

N i32 ld_char_n(struct S*p){return p->pc;}

N i32 lds_u8_o(struct S*p){return (p->a^0x80)-0x80;}

N i32 lds_u16_o(struct S*p){return (p->c^0x8000)-0x8000;}

N i32 lds_u8_i(struct S*p){i8 t=p->a;return t;}

N i32 lds_u8_c(struct S*p){return (i8)p->a;}

N i64 lds_u32_o(struct S*p){return (p->e^0x80000000ul)-0x80000000ul;}

N i32 ldz_i8and_o(struct S*p){return p->b&0x0f;}

N void ldz_i8copy_o(struct S*p,struct S*q){p->b=q->b;}

N i32 ldz_i8eq_o(struct S*p,struct S*q){return p->b==q->b;}

N i32 ldz_i16eq5_o(struct S*p){return p->d==5;}

N void ldz_i16inc_o(struct S*p,struct S*q){p->d=q->d+1;}

N i64 ldz_i16pos_o(i64*a,struct S*p){i16 t=p->d;if(t<0)return 0;return a[t];}

N i32 ldz_merge_o(struct S*p,struct S*q){return p->g==q->g&&p->h==q->h;}

N i32 ldz_i32eq_o(struct S*p){return p->f>=0&&p->f<10;}


/* member, 32 bits */
N u32 mem_u_sdiv_i(struct S*p){i32 t=p->e;return t/3;}

N u32 mem_u_sdiv_c(struct S*p){return (i32)p->e/3;}

N i32 mem_u_js_o(struct S*p,i32 a,i32 b){return p->e>0x7fffffffu?a:b;}

N u32 mem_s_udiv_i(struct S*p){return p->f/3u;}

N i32 mem_union_p(union U*p,i32 v){p->u=v;if(p->s<100)return p->u/3;return 1;}

N i32 mem_union2_p(union U*p){return p->s<100?p->u/3:1;}


/* narrow params */
N i32 par_i8_n(i8 s){return s;}

N i32 par_u8_n(u8 s){return s;}

N i32 par_i16_n(i16 s){return s;}

N i32 par_u16_n(u16 s){return s;}

N i32 par_i16cmp_n(i16 s,i32 a,i32 b){return s<100?a:b;}

N i32 par_i16shr_n(i16 s){return s>>2;}

N i32 par_u16shr_n(u16 s){return s>>2;}

N i64 par_i16idx_n(i64*a,i16 s){return a[s];}

N i64 par_u16idx_n(i64*a,u16 s){return a[s];}

N void par_i16st_n(i16*a,i16 s){*a=s;}

N void par_i16pass_n(i16 s){ei(s);es(s);}

N void par_int_calls_n(i16*p){es(*p);}


/* loops */
N u64 lp_int_n(u8*a,i32 n){u64 r=0;for(i32 i=0;i<n;i++)r=r*31+a[i];return r;}

N u64 lp_uns_n(u8*a,u32 n){u64 r=0;for(u32 i=0;i<n;i++)r=r*31+a[i];return r;}

N u64 lp_int10_n(u8*a){u64 r=0;for(i32 i=0;i<100;i++)r=r*31+a[i];return r;}

N u64 lp_int_le_n(u8*a,i32 n){u64 r=0;for(i32 i=1;i<=n;i++)r=r*31+a[i];return r;}

N u64 lp_down_n(u8*a,i32 n){u64 r=0;for(i32 i=n-1;i>=0;i--)r=r*31+a[i];return r;}

N u64 lp_downu_n(u8*a,u32 n){u64 r=0;for(u32 i=n;i>0;i--)r=r*31+a[i];return r;}

N u64 lp_step_n(u8*a,i32 n){u64 r=0;for(i32 i=0;i<n;i+=3)r=r*31+a[i];return r;}

N void lp_call_n(i32 n){for(i32 i=0;i<n;i++)ei(i);}


/* slots */
extern void pi(i32*),pu(u32*),pI(i32*,i32),big_i(i32*),big_u(u32*);
N i32 slot_scopes(i32 c){i32 r=0;{i32 a=1;pi(&a);r+=a/3;}{u32 b=2;pu(&b);r+=b/3;}return r;}

N i32 slot_big(i32 c){i32 r=0;{i32 a[16];big_i(a);r+=a[c]/3;}{u32 b[16];big_u(b);r+=b[c]/3;}return r;}

N i32 slot_branch(i32 c){if(c){i32 a=1;pi(&a);return a/3;}else{u32 b=2;pu(&b);return b/3;}}

enum E{E0,E1,E2,E3};enum M{MN=-1,M0,M1};
struct XS{u8 a;i8 b;u16 c;i16 d;u32 e;i32 f;u32 g;i32 h;struct{i32 x;u32 y;}pr;};
#define CLOB_X __asm__ volatile("":::"rax","rbx","rcx","rdx","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15")
#define CLOB_A __asm__ volatile("":::"x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14","x15","x16","x17","x19","x20","x21","x22","x23","x24","x25","x26","x27","x28","x0")
#ifdef __x86_64__
#define CLOB CLOB_X
#else
#define CLOB CLOB_A
#endif

/* natural, unsigned source, signed op */
N f64 u64_to_f64_n(u64 u){return u;}

N float u64_to_f32_n(u64 u){return u;}

N u64 f64_to_u64_n(f64 d){return d;}

N u32 mul_u_n(u32 a,u32 b){return a*b;}

N u32 absdiff_u_o(u32 u){return u>0x7fffffffu?-u:u;}


/* sdiv by the optimiser */
N u32 sdivrange_u_o(u32 u,u32 v){if(u<=0x7fffffffu&&v<=0x7fffffffu&&v)return u/v;return 0;}

N u32 sremrange_u_o(u32 u,u32 v){if(u<=0x7fffffffu&&v<=0x7fffffffu&&v)return u%v;return 0;}

N u32 sdivshift_u_o(u32 u,u32 v){return (u>>1)/((v>>1)|1);}

N u64 sdivshift64_u_o(u64 u,u64 v){return (u>>1)/((v>>1)|1);}

N u32 sdivk_u_o(u32 u){return (u>>1)/1000;}


/* implicit conversion hidden by inlining */
static inline i32 third(i32 x){return x/3;}
static inline u32 uthird(u32 x){return x/3;}
N u32 inl_u_sdiv_i(u32 u){return third(u);}

N i32 inl_s_udiv_i(i32 s){return uthird(s);}


/* range check against another value */
N i32 range8_s_o(i32 s,u8 n,i32 a,i32 b){return s>=0&&s<n?a:b;}

N i32 rangemask_s_o(i32 s,i32 n,i32 a,i32 b){n&=0xffff;return s>=0&&s<n?a:b;}

N i32 rangeneg_s_o(i32 s,i32 n){n&=0xffff;if(s<0||s>=n)return -1;g0();return s;}


/* loops */
N void lpx_whiledec_s(i32 n){while(n--)g0();}

N void lpx_ne_s(i32 n){for(i32 i=0;i!=n;i++)ei(i);}

N void lpx_step_s(i32*a,i32 n){for(i32 i=0;i<n;i+=3)a[i]=0;}

N void lpx_step_u(i32*a,u32 n){for(u32 i=0;i<n;i+=3)a[i]=0;}

N void lpx_bound_u(i32*a,u32 n){if(n>0x7fffffffu)return;for(u32 i=0;i<n;i++)a[i]=i;}

N void lpx_down_s(u8*a,i32 n){for(i32 i=n-1;i>=0;i--)a[i]=i;}


/* other declared types */
N i32 enum_cmp(enum E e,i32 a,i32 b){return e<E2?a:b;}

N i32 enumneg_cmp(enum M e,i32 a,i32 b){return e<M1?a:b;}

N i32 ptr_cmp(char*p,char*q,i32 a,i32 b){return p<q?a:b;}

N i64 ptr_diff(i64*p,i64*q){return p-q;}

N i32 bool_neg(_Bool b){return -b;}


/* members */
N void mem_copy2_o(struct XS*p,struct XS*q){p->pr=q->pr;}

N i32 mem_nonneg_s_o(struct XS*p){if(p->f<0)return 0;return p->f/10;}

N i64 mem_idx_s_o(i64*a,struct XS*p){if(p->f<0)return 0;return a[p->f];}

N i32 mem_eq_no(struct XS*p){return p->e==p->g&&p->f==p->h;}

N void mem_store_no(struct XS*p,i32 v){p->e=v;}


/* slots */
N i32 spill_shared(void){i32 a=gi();CLOB;i32 r=a/3;ei(r);u32 b=gu();CLOB;return b/3;}

struct TB{u32 a:5;u32 b:9;};
N i32 bfdiv(struct TB*p){return p->a/p->b;}
N i32 bfcmp(struct TB*p,i32 x,i32 y){return p->a<7?x:y;}
N void fmt(u32 u,i32 s,i16 h){printf("%d %u %d\n",u,s,h);}
N i32 abs_u(u32 u){return abs(u);}
N void*mal_s(i32 n){return malloc(n);}
N u32 phi(i32 c,u32 u,i32 s){u32 r=u;if(c)r=s;return r/3;}
N i32 retnarrow(u8*p){return p[0]<<24>>24;}
N i32 be16(u8*p){return p[0]<<8|p[1];}
N u64 be32(u8*p){return p[0]<<24|p[1]<<16|p[2]<<8|p[3];}
N u64 mulpromo(u16 a,u16 b){return a*b;}
N u64 u8shl(u8 a){return a<<24;}
N i32 bfrem(struct TB*p){return p->a%p->b;}
N i32 u16rem(u16 a,u16 b){return a%b;}
N i32 u16div(u16 a,u16 b){return a/b;}
N i32 bfidx(i32*t,struct TB*p){return t[p->a];}
N u64 idx1_u(u64*a,u32 u){return a[u];}
N u32 sgnmask(u32 u){return -(u>>31);}

/* A pointer read as an integer, one value holding two structs */
struct A_A{int64_t x;int32_t y;char*z;}; struct A_B{double d;char*n;int32_t k[4];};
N int two(int*p){return p[0]+p[3];}                       /* scalar array, two offsets */
N int64_t union2(void*p,int k){ if(k) return ((struct A_A*)p)->y; return ((struct A_B*)p)->n[0]; } /* one value, two structs */
N int64_t addr(uint64_t u){return *(int32_t*)u;}          /* integer holding an address */
N size_t cstr(const uint8_t*b){return strlen((const char*)b);} /* cast at a declared slot */
N int iserr(void*p){return (intptr_t)p<0?3:7;}            /* signed 64-bit compare of a pointer */
N int64_t pdiv(char*p){return (intptr_t)p/24;}            /* signed divide of a pointer */
N int64_t psar(void*p){return (intptr_t)p>>4;}
N int64_t zidx(char*z,int64_t n){z[n]=0;return n+1;}
N int64_t sbyv(struct{unsigned a;int b;} t){return t.b;}
N int64_t selnc(struct A_A*a,struct A_B*b,int c){ if(c) return a->x; return (int64_t)b->n; }
N void cpy(uint32_t*d,const uint32_t*s,int n){memcpy(d,s,n);}
N int64_t aliasu(uint32_t*q){ return q[0]; }
N uint32_t mask8(uint32_t*f){ return (*f&0x10)?5:9; }
N int16_t mul16(int16_t a,int16_t b){return a*b;}
N int arr2(int (*p)[4]){return p[0][1]+p[1][2];}
N double dbl(double*d){return d[0]+d[2];}
struct B_A{int64_t x;int32_t y;int32_t p;char*z;}; struct B_B{double d;char*n;int32_t k[4];int64_t q;};
struct B_F{uint32_t a;uint32_t flags;uint64_t c;}; struct B_G{uint32_t a;uint8_t flags;uint64_t c;};
N int64_t void2(void*p,int k){ if(k) return ((struct B_A*)p)->p; return ((struct B_B*)p)->q+((struct B_B*)p)->k[0]; }
N int b_f32(struct B_F*f){ return (f->flags&4)?(int)f->a:(int)f->c; }
N int b_f8(struct B_G*f){ return (f->flags&4)?(int)f->a:(int)f->c; }
N unsigned long b_c1(const unsigned char*p){return strlen(p)+1;}
N unsigned long b_c2(const void*p){return strlen(p)+1;}
N int64_t mixs(struct B_A*a,struct B_B*b,int c){void*p; if(c){a->y=1;a->z=0;p=a;}else{b->k[1]=2;b->q=9;p=b;} __asm__ volatile("":"+r"(p)); return *(int64_t*)p;}

/* No explicit cast anywhere: a union, a declared slot, a by-value struct */
/* every line below compiles with no explicit cast */
union V{int64_t i;void*p;uint64_t u;};
N int64_t ub(union V v,int k){ if(k) return v.i>>3; return *(char*)v.p; }
N int64_t uv(union V v){ return v.i/v.i+v.i; }
N int eof2(void*user){ FILE*f=user; return feof(f); }   /* declared FILE* slot, void* source */
N size_t nm(void*b){ return strlen(b)+1; }               /* declared char* slot, void* source */
N size_t mut(char*b){ return strlen(b)+1; }              /* char* source, const char* slot */
N int64_t bfs(struct{unsigned a:12;int b:20;}*p){return p->b;}

int main(void){return 0;}
