# manifest_resource_flags.apk

Resources and a manifest only (no code, unsigned), built with aapt2 from build-tools 36.1.0. `@bool/yes` is true and `@bool/no` is false in `res/values/b.xml`.

```
aapt2 compile --dir res -o r.zip
aapt2 link -o manifest_resource_flags.apk -I platforms/android-36.1/android.jar --manifest AndroidManifest.xml r.zip
```

The manifest: package `com.example.ref`, minSdk 24, targetSdk 34, `<application android:debuggable="@bool/yes" android:allowBackup="@bool/no">`, activity `.A` with `android:exported="@bool/yes"` and activity `.B` with `android:exported="@bool/no"`.
