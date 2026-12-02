package com.example.notes;

public class JniBridge {
    public native String readTag(int i);
    public native void writeTag(String s, byte[] d);
    public native void writeTag(int i);
    public native void sharedShort(int a);
    public native void hidden(String s);
    public native void under_score(String s);
    public native void absentEverywhere(String s);
}
