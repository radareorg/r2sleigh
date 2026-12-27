/* The externals declared_types.c calls, in a unit of their own so no result is folded. */
#include <stdint.h>
int32_t gi(void){return 7;}
uint32_t gu(void){return 9;}
void ei(int32_t v){__asm__ volatile(""::"r"(v));}
void es(int16_t v){__asm__ volatile(""::"r"(v));}
void pi(int32_t*p){*p+=1;}
void pu(uint32_t*p){*p+=1;}
void big_i(int32_t*p){p[3]=5;}
void big_u(uint32_t*p){p[3]=5;}
