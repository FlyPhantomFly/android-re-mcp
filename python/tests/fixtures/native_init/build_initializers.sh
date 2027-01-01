#!/usr/bin/env bash
# Build the GAP-6 native_initializers fixtures from initializers.c with the Android NDK (NDK=…, default
# ~/Android/Sdk/ndk/29.0.14206865): one library per relocation form the tool decodes, plus a stripped copy.
#   libinit_arm64.so       RELA (the NDK default)
#   libinit_arm64_aps2.so  Android packed relocations (APS2, DT_ANDROID_RELA), with -DMANY_ENTRIES
#   libinit_arm64_relr.so  RELR with the pre-API-30 DT_ANDROID_RELR tags, with -DMANY_ENTRIES
#   libinit_armv7.so       REL (ARM32 Thumb, addend in the relocated word)
#   libinit_arm64_stripped.so  libinit_arm64.so without .symtab (dynsym names only)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ndk="${NDK:-$HOME/Android/Sdk/ndk/29.0.14206865}"
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
flags=(-O2 -shared -fPIC -Wl,--build-id=none -ffile-prefix-map="$here"=. -Wl,-init=legacy_init -Wl,-fini=legacy_fini)
src="$here/initializers.c"
"$bin/aarch64-linux-android24-clang" "${flags[@]}" -o "$here/libinit_arm64.so" "$src"
"$bin/aarch64-linux-android24-clang" "${flags[@]}" -DMANY_ENTRIES -Wl,--pack-dyn-relocs=android -o "$here/libinit_arm64_aps2.so" "$src"
"$bin/aarch64-linux-android30-clang" "${flags[@]}" -DMANY_ENTRIES -Wl,--pack-dyn-relocs=relr -o "$here/libinit_arm64_relr.so" "$src"
"$bin/armv7a-linux-androideabi24-clang" "${flags[@]}" -mthumb -o "$here/libinit_armv7.so" "$src"
"$bin/llvm-strip" --strip-all -o "$here/libinit_arm64_stripped.so" "$here/libinit_arm64.so"
