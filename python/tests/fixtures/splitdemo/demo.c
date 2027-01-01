#include <jni.h>

JNIEXPORT jstring JNICALL
Java_com_example_splitdemo_MainActivity_hello(JNIEnv *env, jclass cls) {
    (void) cls;
    return (*env)->NewStringUTF(env, "splitdemo native ok");
}
