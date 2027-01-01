#!/usr/bin/env bash
# Build manifest_surface.apk, the GAP-21 fixture: deep links (one host from @string), autoVerify, BROWSABLE,
# every <data> attribute, custom <permission>s with a group, <queries>, sharedUserId, testOnly,
# requestLegacyExternalStorage, launchMode + taskAffinity, foregroundServiceType, <profileable android:shell>
# directBootAware, and a non-browsable filter with a data scheme. Also writes platform_manifest_attrs.txt, the platform's own enum and flag values for
# the attributes manifest_parse names. The .apk is committed so the tests run without an SDK.
#
# Needs: Android build-tools (aapt2) and a platform android.jar.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
build_tools="${BUILD_TOOLS:-$sdk/build-tools/37.0.0}"
platform="${PLATFORM:-$sdk/platforms/android-36}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

"$build_tools/aapt2" compile --dir "$here/manifest_surface_res" -o "$work/res.zip"
"$build_tools/aapt2" link \
    -o "$here/manifest_surface.apk" \
    --manifest "$here/manifest_surface.xml" \
    -I "$platform/android.jar" \
    "$work/res.zip"
echo "built $here/manifest_surface.apk"
"$build_tools/aapt2" dump resources "$platform/android.jar" \
    | grep -A16 -E 'attr/(launchMode|foregroundServiceType) ' \
    | awk '/resource 0x/ {keep = /attr\/(launchMode|foregroundServiceType) /} keep' \
    > "$here/platform_manifest_attrs.txt"
echo "wrote $here/platform_manifest_attrs.txt"
