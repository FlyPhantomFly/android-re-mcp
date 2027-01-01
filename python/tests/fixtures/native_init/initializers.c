/* GAP-6 fixture: two constructors (one with a priority), a destructor, a DT_INIT/DT_FINI pair (linked with
 * -Wl,-init=legacy_init -Wl,-fini=legacy_fini), JNI_OnLoad / JNI_OnUnload, and two entries placed in .init_array by
 * hand: a pointer to the exported legacy_init (preemptible, so the linker writes it with a symbol relocation,
 * R_AARCH64_ABS64 / R_ARM_ABS32) and a -1 sentinel that the loader skips. fixture_tag is an exported constant that
 * lld places in .rodata, before .text, so a code address must not be named after it. With -DMANY_ENTRIES the
 * array gains 100 more slots, enough for several RELR bitmap words and grouped APS2 relocations. */
#include <jni.h>

static volatile int init_trace;

const char fixture_tag[] = "gap6-native-initializers";

__attribute__((constructor(101))) static void early_init(void) { init_trace |= 1; }
__attribute__((constructor)) static void late_init(void) { init_trace |= 2; }
__attribute__((destructor)) static void fini_hook(void) { init_trace |= 4; }

void legacy_init(void) { init_trace |= 8; }
void legacy_fini(void) { init_trace |= 16; }

__attribute__((section(".init_array"), used)) void (*const by_symbol)(void) = legacy_init;
__attribute__((section(".init_array"), used)) static const long sentinel = -1;

#ifdef MANY_ENTRIES
#define X10(f) f, f, f, f, f, f, f, f, f, f
__attribute__((section(".init_array"), used)) static void (*const many[100])(void) = {
    X10(late_init), X10(late_init), X10(late_init), X10(late_init), X10(late_init),
    X10(late_init), X10(late_init), X10(late_init), X10(late_init), X10(late_init),
};
#endif

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) { (void)vm; (void)reserved; return JNI_VERSION_1_6; }
JNIEXPORT void JNI_OnUnload(JavaVM *vm, void *reserved) { (void)vm; (void)reserved; init_trace = 0; }
