# Provenance — notesdemo_apktool_decode.tar.gz (live-captured)

- Captured 2026-12-03 on this host.
- Input: `tests/fixtures/notesdemo.apk` (the committed 2 KB fixture).
- Command: `java -jar /home/dragon/tools/apktool.jar d <input> -o dec -f`
  (apktool **2.12.1**, the pinned jar — sha66cf4524… verified against the
  `install_tool._PINNED` value).
- Contents: the real decoded tree — text-XML `AndroidManifest.xml`
  (`<?xml version="1.0" encoding="utf-8"?>`…), `apktool.yml` (version
  2.12.1, minSdk 21 / targetSdk 28), `smali/com/example/notes/Notes.smali`,
  `res/values/public.xml`, `original/AndroidManifest.xml`.
- This is the fixture that proves `apk_build_check`'s old manifest-magic
  check raised a false `MANIFEST_UNPARSEABLE` on a healthy decode (the
  decoded manifest is text XML, not binary AXML) and that the dex stage
  glob (`smali_classes*.dex`) never matches apktool's `smali*/` output.
