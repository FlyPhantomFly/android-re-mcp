/*
 * jni_bindings fixture for symbol relocations with an addend: the table's
 * name and signature pointers point into exported (preemptible) arrays, so
 * the linker emits R_AARCH64_ABS64 <array> + <offset> for them, and the fn
 * pointer is an exported function (R_AARCH64_ABS64 <fn> + 0).
 */
typedef struct {
    const char* name;
    const char* signature;
    void* fnPtr;
} JNINativeMethod;

char exported_names[] = "xxxxaddendName\0";
char exported_sigs[] = "yy(I)V\0";

void addend_fn(void* env, void* thiz, int i) { (void)env; (void)thiz; (void)i; }

const JNINativeMethod addend_methods[] = {
    {exported_names + 4, exported_sigs + 2, (void*)addend_fn},
};

int JNI_OnLoad(void* vm, void* reserved) { (void)vm; (void)reserved; return (int)sizeof(addend_methods); }
