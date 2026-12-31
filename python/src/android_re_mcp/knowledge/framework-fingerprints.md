# Framework Fingerprints

How to identify the mobile application framework from APK artefacts.

---

## Flutter

### Indicators
- `libflutter.so` in `lib/<abi>/`
- `libapp.so` in `lib/<abi>/` (the Dart AOT snapshot)
- `assets/flutter_assets/` directory
- `assets/flutter_assets/kernel_blob.bin` (debug builds only)
- APKiD reports: `flutter`

### Notes
- Business logic is entirely in `libapp.so` (Dart AOT)
- Check the engine with `flutter_version`, then extract Dart symbols with `blutter_extract` (Blutter) or reFlutter
- SSL pinning requires Dart-level hook (not Java)
- Root detection is often in Dart code, need Frida + Dart VM hooks

---

## React Native

### Indicators
- `lib/<abi>/libreactnativejni.so`, or `libreactnative.so` in recent React Native versions
- `assets/index.android.bundle` (JS bundle)
- `com.facebook.react` in smali / dex
- APKiD reports: `react native`

### Notes
- Business logic is in the JS bundle. A Hermes build ships bytecode: decode it with `hermes_decode` (hermes-decomp, HBC 40-99). A plain-JS bundle is readable as is; beautify it with prettier
- SSL pinning usually OkHttp-based (Java layer), hookable normally
- Can patch JS bundle directly to disable security checks

---

## Unity

### Indicators
- `lib/<abi>/libunity.so`
- `lib/<abi>/libil2cpp.so` (if IL2CPP build)
- `assets/bin/Data/` directory
- APKiD reports: `unity`

### Notes
- IL2CPP: native code; `il2cpp_dump` (Il2CppDumper) recovers class and method symbols from libil2cpp.so and global-metadata.dat
- Mono: managed assemblies in `assets/bin/Data/Managed/*.dll`
- For Mono builds, dnSpy / ILSpy can decompile assemblies

---

## Xamarin

### Indicators
- `assemblies/*.dll` in assets
- `lib/<abi>/libmonosgen-2.0.so` or `libxamarin-app.so`
- `com.xamarin` in smali

### Notes
- Extract DLLs from APK assets
- Decompile with dnSpy / ILSpy
- `libxamarin-app.so` includes AOT-compiled code for some builds

---

## Cordova / Ionic

### Indicators
- `assets/www/index.html` and `assets/www/js/`
- `com.adobe.phonegap` or `org.apache.cordova` in smali
- `config.xml` in assets

### Notes
- Web app wrapped in WebView
- Business logic is pure JS/HTML in assets
- Check `assets/www/js/` for API endpoints, tokens, logic

---

## Native Java / Kotlin

### Indicators
- None of the above
- Standard `classes.dex` + optional native `.so` libs
- Obfuscation: ProGuard / R8 (class and method names are single chars)
- DexGuard: encrypted strings, obfuscated control flow

### Notes
- jadx gives the most readable Java; compare with the smali (`dex_disassemble`) where it disagrees
- Start with exported Activities and BroadcastReceivers
- Search for `OkHttpClient`, `Retrofit`, `HttpURLConnection` for network code
