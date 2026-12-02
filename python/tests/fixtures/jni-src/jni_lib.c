/*
 * JNI fixture library for the jni_bindings tests (built by build_jni_fixture.sh
 * with the NDK's aarch64 clang). The exports and the static JNINativeMethod
 * table below are chosen so every honesty branch of the linker has a case:
 *
 *   readTag(I)I            short export AND long export -> ambiguous (2 candidates)
 *   writeTag(String,byte[])  long export only           -> matched
 *   writeTag(I)V           long export only + table row -> matched (both provenances)
 *   sharedShort(I)V        short export + unique table  -> matched / table-attributed
 *   hidden(String)V        long export (JniBridge only) + table row shared with
 *                          Other.hidden -> table attribution stays ambiguous
 *   under_score(String)V   short export with the _1 escape -> matched
 *   absentEverywhere(String)V no export, unique table row -> table-attributed only
 *   dangling               table row whose fn pointer is not executable -> unknown
 */
#include <stddef.h>

typedef struct {
    const char* name;
    const char* signature;
    void* fnPtr;
} JNINativeMethod;

static void fn_sharedShort(void) {}
static void fn_writeTagI(void) {}
static void fn_hidden(void) {}
static void fn_absentEverywhere(void) {}
static void fn_readTag(void) {}
static void fn_underScore(void) {}
static void fn_writeTagSB(void) {}

void Java_com_example_notes_JniBridge_readTag(void* env, void* thiz, int i) {
    (void)env; (void)thiz; (void)i;
    fn_readTag();
}

/* long form too: readTag then has two candidates (short + long) -> ambiguous */
void Java_com_example_notes_JniBridge_readTag__I(void* env, void* thiz, int i) {
    (void)env; (void)thiz; (void)i;
    fn_readTag();
}

void Java_com_example_notes_JniBridge_writeTag__Ljava_lang_String_2_3B(
        void* env, void* thiz, void* s, void* d) {
    (void)env; (void)thiz; (void)s; (void)d;
    fn_writeTagSB();
}

void Java_com_example_notes_JniBridge_writeTag__I(void* env, void* thiz, int i) {
    (void)env; (void)thiz; (void)i;
    fn_writeTagI();
}

void Java_com_example_notes_JniBridge_sharedShort(void* env, void* thiz, int a) {
    (void)env; (void)thiz; (void)a;
    fn_sharedShort();
}

void Java_com_example_notes_JniBridge_hidden__Ljava_lang_String_2(
        void* env, void* thiz, void* s) {
    (void)env; (void)thiz; (void)s;
    fn_hidden();
}

void Java_com_example_notes_JniBridge_under_1score(void* env, void* thiz, void* s) {
    (void)env; (void)thiz; (void)s;
    fn_underScore();
}

/* The registration table. `const` + pointers places it in .data.rel.ro with
 * RELATIVE relocations, exactly like a real RegisterNatives array. */
static const JNINativeMethod kTable[] = {
    {"sharedShort", "(I)V", (void*)fn_sharedShort},
    {"writeTag", "(I)V", (void*)fn_writeTagI},
    {"hidden", "(Ljava/lang/String;)V", (void*)fn_hidden},
    {"absentEverywhere", "(Ljava/lang/String;)V", (void*)fn_absentEverywhere},
    {"dangling", "(I)V", (void*)0x1},
};

const JNINativeMethod* jni_fixture_table(void) {
    return kTable;
}

int jni_fixture_table_size(void) {
    return (int)(sizeof(kTable) / sizeof(kTable[0]));
}
