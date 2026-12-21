# R8 mapping with inline frames

`r8_inline_mapping.txt` is the unedited `--pg-map-output` of R8 9.2.4-dev, the copy in Android build-tools 37.0.0 (`lib/d8.jar`), run on 2026-12-21. `Checks.positive` is inlined into `Calculator.compute` and `Calculator.describe`.

```
javac --release 11 -d cls Main.java
java -cp d8.jar com.android.tools.r8.R8 --release --min-api 24 --lib android-37.2/android.jar --pg-conf rules.pro --pg-map-output r8_inline_mapping.txt --output out.zip cls/com/example/*.class
```

`rules.pro`:

```
-keep class com.example.Main { public static void main(java.lang.String[]); }
-keepattributes SourceFile,LineNumberTable
-keep,allowobfuscation class com.example.Calculator { *; }
-dontwarn **
```

`Main.java`:

```java
package com.example;

public class Main {
    public static void main(String[] args) {
        Calculator c = new Calculator(args.length);
        System.out.println(c.compute(args.length));
        System.out.println(c.describe(args.length));
    }
}

class Calculator {
    private final int state;

    Calculator(int s) {
        state = s;
    }

    int compute(int x) {
        int y = Checks.positive(x);
        if (y > 10) {
            System.out.println("big " + state);
        }
        for (int i = 0; i < y; i++) {
            System.out.println(i * state);
        }
        return y * 3;
    }

    String describe(int x) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < x; i++) {
            b.append(i).append(Checks.positive(state));
        }
        return b.toString();
    }
}

class Checks {
    static int positive(int v) {
        if (v < 0) {
            throw new IllegalArgumentException("negative: " + v);
        }
        return v;
    }
}
```
