# nsc_resolve.apk

Resources and a manifest only (no code, unsigned), built on 2026-12-22 with aapt2 2.20-15087165 (build-tools 37.0.0) from the files in `nsc_resolve/`.

```
aapt2 compile --dir res -o r.zip
aapt2 link --no-compile-sdk-metadata -o nsc_resolve.apk -I platforms/android-37.2/android.jar --manifest AndroidManifest.xml r.zip
```

The manifest points `android:networkSecurityConfig` at `@xml/network_security_config` (base cleartext off, system and user CAs trusted, cleartext for legacy.example.com, a pin set for api.example.com that expired 2020-01-01, a user CA under debug-overrides). `res/xml/a.xml` is a second network-security-config that nothing references (cleartext on everywhere): a scan that takes the first one it meets reads that file.
