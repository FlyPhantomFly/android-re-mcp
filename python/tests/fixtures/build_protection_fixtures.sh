#!/usr/bin/env bash
# Build protection_levels.apk, the GAP-19 fixture: exported components guarded by the app's own
# signature, signature|privileged, normal, dangerous and level-less permissions, an undefined permission
# in the app's namespace, another package's permission, a platform signature permission
# (BIND_JOB_SERVICE), a platform normal permission (RECEIVE_BOOT_COMPLETED), and three providers with
# per-direction guards. Built from the committed protection_levels.xml; the .apk is committed so the
# tests run without an SDK.
#
# Needs: Android build-tools (aapt2) and a platform android.jar.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
build_tools="${BUILD_TOOLS:-$sdk/build-tools/37.0.0}"
platform="${PLATFORM:-$sdk/platforms/android-36}"

"$build_tools/aapt2" link \
    -o "$here/protection_levels.apk" \
    --manifest "$here/protection_levels.xml" \
    -I "$platform/android.jar"
echo "built $here/protection_levels.apk"
"$build_tools/aapt2" dump xmltree --file AndroidManifest.xml "$here/protection_levels.apk" | grep protectionLevel
