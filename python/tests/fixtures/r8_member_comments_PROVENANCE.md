# R8 mapping with member comments

`r8_member_comments.txt` is the unedited `--pg-map-output` of R8 9.2.4-dev, the copy in Android build-tools 37.0.0 (`lib/d8.jar`), run on 2026-12-21. The comments of a member (synthesized, residual signature) are indented.

```
javac --release 11 -d cls Main.java
java -cp d8.jar com.android.tools.r8.R8 --release --min-api 21 --lib android-37.2/android.jar --pg-conf rules.pro --pg-map-output r8_member_comments.txt --output out.zip cls/com/example/*.class
```

`rules.pro`: `-keep class com.example.Main { public static void main(java.lang.String[]); }`

`Main.java`:

```java
package com.example;

import java.util.function.Supplier;

public class Main {
    static Supplier<String> kept;

    public static void main(String[] args) {
        kept = () -> "x" + args.length;
        for (String s : args) {
            System.out.println(Worker.work(new Worker(s.length()), s, 7) + kept.get());
            System.out.println(Worker.work(new Worker(s.length() + 1), s + s, 7));
        }
    }
}

class Worker {
    final int size;

    Worker(int size) {
        this.size = size;
    }

    static String work(Worker w, String s, int unused) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < w.size; i++) {
            b.append(s).append(i * w.size);
            if (b.length() > 100) {
                b.setLength(0);
            }
        }
        return b.toString();
    }
}
```
