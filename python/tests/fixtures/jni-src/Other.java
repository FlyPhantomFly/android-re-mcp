package com.example.notes;

public class Other {
    // hidden(String)V is deliberately declared here AND in JniBridge: the
    // JNINativeMethod table row for that pair names no class, so it must
    // stay ambiguous between the two declarations.
    public native void hidden(String s);
}
