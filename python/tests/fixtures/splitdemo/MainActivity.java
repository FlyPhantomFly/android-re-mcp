package com.example.splitdemo;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

public final class MainActivity extends Activity {
    static native String hello();

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        System.loadLibrary("demo");
        String text = hello();
        Log.i("splitdemo", text);
        TextView view = new TextView(this);
        view.setText(text);
        setContentView(view);
    }
}
