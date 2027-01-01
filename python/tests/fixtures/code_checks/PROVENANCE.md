# Provenance — GAP-1 code-check fixtures (2026-12-31)

All built by `build_code_check_fixtures.sh` from the committed sources in each directory: `aapt2 link` (**aapt2 2.20-15087165**, `~/Android/Sdk/build-tools/37.0.0`, against `platforms/android-36/android.jar`) for the manifest and resources, then the released **dexfile-cli 0.10.1** jar (sha256 `6e27b676b3e960716a0f357522e9ccd2749ed5ade1b3a1644a0f627dc11b8cb8`) `assemble` per smali class and `merge` into `classes.dex`, added with a fixed 1980-01-01 timestamp. Rebuilding gives the same bytes (checked for each APK).

The expected values in `test_gap1_code_checks.py` are what the dexfile-cli master build (`2fb027d`, `hierarchy` and `xrefs --args`) prints for these APKs.

| APK | sha256 | what it holds |
| --- | --- | --- |
| `infra.apk` | `84c6163e3f43cf8ec4c32dca8fea8a63052dab8be30578e96980238cb880c654` | `setJavaScriptEnabled` with a constant `true` and with a parameter |
| `webview_config.apk` | `7a2c4344f41f306b3af9029e0fb29f2cbe17cd8b1b8e00422d267238a7a30b28` | `setJavaScriptEnabled`, `setAllowFileAccess`, `setAllowUniversalAccessFromFileURLs` and `setWebContentsDebuggingEnabled` with constant true, `setAllowFileAccessFromFileURLs(false)`, a non-constant `setJavaScriptEnabled`, `addJavascriptInterface`, and two `WebViewClient`s whose `onReceivedSslError` calls `proceed()` and `cancel()` |
| `trust_all_tls.apk` | `c2e099d58be80653ea2f639a547c4dd4f00ee43d021ac06eef8ae46a76986c80` | trust managers with an empty, a throwing and a delegating `checkServerTrusted`, an empty `X509ExtendedTrustManager` subclass, hostname verifiers returning `true` and delegating, and Apache `ALLOW_ALL_HOSTNAME_VERIFIER` and `NoopHostnameVerifier` uses |
| `crypto_misuse.apk` | `aa0fa060a31c6c2c3a512e0afe39d121bc0f3939cbdcc8c6ea37edc4ad5ea955` | `Cipher.getInstance` with ECB, bare `AES`, DES, RC4, GCM, RSA/ECB/OAEP and a parameter; `SecretKeySpec` and `IvParameterSpec` from `fill-array-data` and from `SecureRandom`; `java.util.Random` next to a cipher and alone; MD5 and SHA-256 |
| `pending_intent.apk` | `d1176c5c46490dae962647ac357f2b4a294059e39c6aeb465ffc5bec3f2e42fa` | targetSdk 30; `PendingIntent` factories with `FLAG_MUTABLE|FLAG_UPDATE_CURRENT`, no flag, `FLAG_IMMUTABLE`, and flags from a parameter, around implicit intents, an explicit `Intent(Context, Class)` and `setPackage` |
| `intent_redirection.apk` | `849844ad5abb17f474690ac0910daf6918a25510561ae4fd4c95ca6b14b92028` | exported activity and receiver that launch a Parcelable extra (`startActivity`, `sendBroadcast`), an exported activity that only reads one, the same redirect unexported and behind a signature permission |
| `file_provider_paths.apk` | `aab0e24978a9c6d19111ae0984d6904ef6edf4a9a107e39f18f7f913500094ff` | two FileProviders: `root-path`, `files-path path="."` and `cache-path path="images/"` in `res/xml/wide.xml`, `files-path path="shared/"` in `res/xml/narrow.xml` |
| `dynamic_code_loading.apk` | `6d4ce2593e804dfe22c1d10126d1b3f0406fed85969d73e1366f16d7511e0188` | `DexClassLoader` from `/sdcard`, `PathClassLoader` beside `getExternalStorageDirectory` and from a parameter, `System.load` of an app-private path, `InMemoryDexClassLoader` |
| `storage_modes.apk` | `03085c97fe35e44a17a013083a59a585d549fb24ff134e7de069679500332266` | targetSdk 23; world modes through an Activity, a depth-2 subclass, an Application and a plain `Context`, plus `MODE_PRIVATE` calls |
| `sql_injection.apk` | `d7b4af506c9b0619739c43506fd5661029ac26548031034ee2a0c52f1eb8c42e` | `rawQuery`/`execSQL` on SQL from `StringBuilder`, `String.format` and Room's `SupportSQLiteDatabase` with `concat`, a bound constant query and SQL from a parameter |
| `zip_traversal.apk` | `941837c7a12198d8a1456ddabea25acc74068e22102b6c9a92f86109ff2ffd17` | `ZipEntry.getName` into `File`/`FileOutputStream` unchecked, the same with `getCanonicalPath`, and a name that is only returned |
| `manifest_checks.apk` | `55646c36e2271b544e35b2107053b822e82a5ade2069e80357ff6028d37cfb7f` | minSdk 24, `testOnly`; activities with `allowTaskReparenting`, a foreign, own and empty `taskAffinity`; an https deep link without and with `autoVerify` and a custom-scheme link |

## jar_output.json

Every dexfile-cli run `test_gap1_code_checks.py` makes, as the dexfile-cli master build answered it (commit `2fb027d`, built with JDK 17 `gradlew shadowJar`, jar sha256 `86be3ae21c643548ec49602ed0477b2bcb0a1aaf7467a57793c84ca4ece437b8`, reporting version 0.10.1), recorded on 2027-01-01 by running the tests with `CODE_CHECKS_RECORD=1 ANDROID_RE_MCP_TEST_DEXFILE_JAR=<that jar>`. Keys are the argv with the input reduced to its file name; this machine's fixture directory is stripped from the values. The tests replay it when no capable jar is present and compare against it when one is.
