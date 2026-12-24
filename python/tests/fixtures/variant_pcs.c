#include <arm_neon.h>
__attribute__((aarch64_vector_pcs,visibility("default"))) float32x4_t vecfn(float32x4_t a){return a;}
static int r1(void){return 1;} static void* res(void){return r1;}
__attribute__((visibility("default"),ifunc("res"))) int ifn(void);
__attribute__((visibility("default"))) int plain(void){return 3;}
